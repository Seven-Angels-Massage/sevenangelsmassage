import time
from threading import Barrier, Event
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
import dns.dnssec
import dns.edns
import dns.flags
import dns.message
import dns.rdatatype as rrtype
import dns.rrset

import apex_publication as publication
import apex_switch as switch
import controller as control


ZONE = str(control.OWNER)
ADDRESS = "75.2.60.5"


class PublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ksk_private = ec.generate_private_key(ec.SECP256R1())
        cls.zsk_private = ec.generate_private_key(ec.SECP256R1())
        cls.ksk = dns.dnssec.make_dnskey(cls.ksk_private.public_key(), 13, flags=257)
        cls.zsk = dns.dnssec.make_dnskey(cls.zsk_private.public_key(), 13)
        cls.ds = dns.dnssec.make_ds(control.OWNER, cls.ksk, "SHA256")
        cls.keys = dns.rrset.from_rdata_list(control.OWNER, 900, [cls.ksk, cls.zsk])
        cls.now = int(time.time())

    def signed(self, records, *, ksk=False, expired=False):
        private = self.ksk_private if ksk else self.zsk_private
        key = self.ksk if ksk else self.zsk
        signature = dns.dnssec.sign(records, private, control.OWNER, key,
                                    inception=self.now - 600,
                                    expiration=self.now + (-10 if expired else 600))
        return [records, dns.rrset.from_rdata_list(records.name, records.ttl, [signature])]

    def reply(self, kind, answer=(), authority=()):
        message = dns.message.make_response(dns.message.make_query(ZONE, kind))
        message.flags |= dns.flags.AA
        message.answer.extend(answer)
        message.authority.extend(authority)
        return message

    def denial(self, *, nsec3=False, bitmap="A NS SOA RRSIG DNSKEY", owner=None):
        soa = dns.rrset.from_text(ZONE, 900, "IN", "SOA",
                                   f"ns.{ZONE} hostmaster.{ZONE} 1 3600 600 604800 900")
        if nsec3:
            hashed = dns.dnssec.nsec3_hash(control.OWNER, b"", 0, 1)
            proof = dns.rrset.from_text(owner or f"{hashed}.{ZONE}", 900, "IN", "NSEC3",
                f"1 0 0 - {hashed} {bitmap}")
        else:
            proof = dns.rrset.from_text(owner or ZONE, 900, "IN", "NSEC", f"www.{ZONE} {bitmap}")
        return self.reply("AAAA", authority=[*self.signed(soa), *self.signed(proof)])

    def verify(self, response, kind):
        return publication.verify_answer(response, rrtype.from_text(kind), self.keys,
                                         switch.VALIDATE[kind], switch.TTL)

    def test_dnskey_chain_and_exact_signed_addresses_at_real_endpoint_entry(self):
        address = dns.rrset.from_text(ZONE, 60, "IN", "A", ADDRESS)
        responses = {"DNSKEY": self.reply("DNSKEY", self.signed(self.keys, ksk=True)),
                     "A": self.reply("A", self.signed(address)), "AAAA": self.denial()}
        with patch.object(control, "exchange", side_effect=lambda _, kind, **kw: responses[kind]) as query:
            result = publication.at_endpoint("192.0.2.1", lambda: {self.ds},
                {"A": (ADDRESS,), "AAAA": ()}, switch.VALIDATE, switch.TTL)
        self.assertEqual(query.call_count, 3)
        self.assertTrue(all(call.kwargs == {"nsid": True} for call in query.call_args_list))
        self.assertTrue(all(row["verified"] for row in result))


    def test_apex_wire_ttl_and_original_signature_ttl_both_must_be_60(self):
        for kind, ip in (("A", ADDRESS), ("AAAA", "2606:4700::1111")):
            code = rrtype.from_text(kind)
            for wire, original in ((60,60), (900,900), (60,900), (59,60)):
                with self.subTest(kind=kind, wire=wire, original=original):
                    data = dns.rrset.from_text(ZONE, original, "IN", kind, ip)
                    answer = self.signed(data)
                    data.ttl = wire
                    args = self.reply(kind, answer), code, self.keys, switch.VALIDATE[kind], 60
                    if wire == original == 60:
                        self.assertEqual(publication.verify_answer(*args), (ip,))
                    else:
                        with self.assertRaises(control.ControllerError):
                            publication.verify_answer(*args)

    def test_nsid_identifies_stale_signed_answer_without_changing_verdict(self):
        stale = dns.rrset.from_text(ZONE, 60, "IN", "A", "8.8.8.8")
        a = self.reply("A", self.signed(stale))
        a.use_edns(options=[dns.edns.NSIDOption(b"backend-1")])
        aaaa = self.denial()
        responses = {"DNSKEY": self.reply("DNSKEY", self.signed(self.keys, ksk=True)),
                     "A": a, "AAAA": aaaa}
        with patch.object(control, "exchange", side_effect=lambda _, kind, **kw: responses[kind]) as exchange:
            rows = publication.at_endpoint("192.0.2.1", lambda: {self.ds},
                {"A": (ADDRESS,), "AAAA": ()}, switch.VALIDATE, switch.TTL)
        self.assertEqual(exchange.call_count, 3)
        self.assertTrue(rows[0]["signed"])
        self.assertFalse(rows[0]["verified"])
        self.assertEqual(rows[0]["observed_nsid_hex"], b"backend-1".hex())
        self.assertTrue(rows[1]["verified"])
        self.assertNotIn("observed_nsid_hex", rows[1])

    def test_nsid_option_is_requested_only_when_explicitly_enabled(self):
        def udp(query, *args, **kwargs):
            response = dns.message.make_response(query)
            response.flags |= dns.flags.AA
            return response
        with patch.object(control.dns.query, "udp", side_effect=udp) as transport:
            control.exchange("192.0.2.1", "A")
            control.exchange("192.0.2.1", "AAAA", nsid=True)
        normal, observed = [call.args[0] for call in transport.call_args_list]
        self.assertEqual(normal.options, ())
        self.assertEqual(len(observed.options), 1)
        self.assertIsInstance(observed.options[0], dns.edns.NSIDOption)
        self.assertEqual(observed.options[0].nsid, b"")
        self.assertTrue(normal.ednsflags & dns.flags.DO)
        self.assertTrue(observed.ednsflags & dns.flags.DO)

    def test_nsid_ambiguous_or_oversized_is_ignored(self):
        reply = self.reply("A")
        for options in ([dns.edns.NSIDOption(b"x" * 65)],
                        [dns.edns.NSIDOption(b"a"), dns.edns.NSIDOption(b"b")],
                        [dns.edns.NSIDOption(b"a"), dns.edns.NSIDOption(b"")],
                        [dns.edns.NSIDOption(b"")]):
            reply.use_edns(options=options)
            self.assertIsNone(publication.response_nsid(reply))

    def test_endpoint_fetches_all_three_records_while_parent_authentication_is_pending(self):
        address = dns.rrset.from_text(ZONE, 60, "IN", "A", ADDRESS)
        responses = {"DNSKEY": self.reply("DNSKEY", self.signed(self.keys, ksk=True)),
                     "A": self.reply("A", self.signed(address)), "AAAA": self.denial()}
        arrived = Barrier(4)

        def exchange(_, kind, **kw):
            arrived.wait(timeout=3)
            return responses[kind]

        def parent():
            # Neither answer family nor DNSKEY may wait for this function.
            arrived.wait(timeout=3)
            return {self.ds}

        with patch.object(control, "exchange", side_effect=exchange) as query:
            result = publication.at_endpoint("192.0.2.1", parent,
                {"A": (ADDRESS,), "AAAA": ()}, switch.VALIDATE, switch.TTL)
        self.assertEqual(query.call_count, 3)
        self.assertTrue(all(row["verified"] for row in result))

    def test_actual_authoritative_pass_overlaps_endpoint_reads_with_parent_ds(self):
        address = dns.rrset.from_text(ZONE, 60, "IN", "A", ADDRESS)
        responses = {"DNSKEY": self.reply("DNSKEY", self.signed(self.keys, ksk=True)),
                     "A": self.reply("A", self.signed(address)), "AAAA": self.denial()}
        queried = Event()
        names = (*control.CF_NS, *control.DESEC_NS[:1])
        endpoints = {name: (f"192.0.2.{n}",) for n, name in enumerate(names, 1)}
        target = {"A": (ADDRESS,), "AAAA": ()}

        def exchange(_, kind, **kw):
            queried.set()
            return responses[kind]

        def parent():
            if not queried.wait(timeout=3):
                raise AssertionError("Endpoint queries waited for the parent DS")
            return {self.ds}

        with (patch.object(control, "discover", return_value=(endpoints, True)),
              patch.object(control, "exchange", side_effect=exchange) as exchange_mock,
              patch.object(publication, "trusted_ds", side_effect=parent) as ds):
            self.assertTrue(switch.authoritative({"cloudflare": target, "desec": target},
                                                 full=False))
        ds.assert_called_once()
        self.assertEqual(exchange_mock.call_count, 3 * len(names))

    def test_concurrent_untrusted_parent_and_key_never_verify_raw_answers(self):
        address = dns.rrset.from_text(ZONE, 60, "IN", "A", ADDRESS)
        responses = {"DNSKEY": self.reply("DNSKEY", self.signed(self.keys, ksk=True)),
                     "A": self.reply("A", self.signed(address)), "AAAA": self.denial()}
        for failure in ("parent", "key"):
            with self.subTest(failure=failure):
                def exchange(_, kind, **kw):
                    if kind == "DNSKEY" and failure == "key":
                        raise control.ControllerError("DNSKEY unavailable")
                    return responses[kind]

                def parent():
                    if failure == "parent":
                        raise control.ControllerError("Parent DS authentication quorum unavailable")
                    return {self.ds}

                with patch.object(control, "exchange", side_effect=exchange):
                    rows = publication.at_endpoint("192.0.2.1", parent,
                        {"A": (ADDRESS,), "AAAA": ()}, switch.VALIDATE, switch.TTL)
                self.assertTrue(all(not row["signed"] and not row["verified"] for row in rows))

    def test_concurrent_answer_failure_does_not_invalidate_other_family(self):
        responses = {"DNSKEY": self.reply("DNSKEY", self.signed(self.keys, ksk=True)),
                     "AAAA": self.denial()}

        def exchange(_, kind, **kw):
            if kind == "A":
                raise OSError("test timeout")
            return responses[kind]

        with patch.object(control, "exchange", side_effect=exchange):
            rows = publication.at_endpoint("192.0.2.1", lambda: {self.ds},
                {"A": (ADDRESS,), "AAAA": ()}, switch.VALIDATE, switch.TTL)
        self.assertEqual([row["verified"] for row in rows], [False, True])

    def test_wrong_ds_and_dnskey_signed_only_by_unanchored_key_fail(self):
        for signed_by_ksk, anchors in ((True, set()), (False, {self.ds})):
            with self.subTest(signed_by_ksk=signed_by_ksk):
                with self.assertRaises(control.ControllerError):
                    publication.authenticated_keys(
                        self.reply("DNSKEY", self.signed(self.keys, ksk=signed_by_ksk)), anchors)

    def test_forged_rrset_and_expired_signature_fail(self):
        original = dns.rrset.from_text(ZONE, 60, "IN", "A", ADDRESS)
        modified = dns.rrset.from_text(ZONE, 60, "IN", "A", "8.8.8.8")
        for answer in ([modified, self.signed(original)[1]], self.signed(original, expired=True)):
            with self.assertRaisesRegex(control.ControllerError, "No valid DNSSEC signature"):
                self.verify(self.reply("A", answer), "A")

    def test_nodata_requires_exact_owner_and_authenticated_missing_type(self):
        for nsec3 in (False, True):
            with self.subTest(nsec3=nsec3):
                self.assertEqual(self.verify(self.denial(nsec3=nsec3), "AAAA"), ())
                for answer in (self.denial(nsec3=nsec3, bitmap="AAAA NS SOA"),
                               self.denial(nsec3=nsec3, bitmap="CNAME NS SOA"),
                               self.denial(nsec3=nsec3, owner=f"other.{ZONE}")):
                    with self.assertRaisesRegex(control.ControllerError, "No authenticated proof"):
                        self.verify(answer, "AAAA")
        stripped = self.denial()
        stripped.authority.pop()
        with self.assertRaisesRegex(control.ControllerError, "No authenticated proof"):
            self.verify(stripped, "AAAA")

    def test_resolver_quorum_uses_only_matching_dnssec_authenticated_ds(self):
        ds = dns.rrset.from_rdata_list(control.OWNER, 900, [self.ds])

        def recursive(resolver, kind):
            if resolver not in authenticated:
                raise control.ControllerError("Recursive DNSSEC authentication unavailable")
            message = dns.message.make_response(dns.message.make_query(control.OWNER, kind))
            message.answer.append(ds)
            message.flags |= dns.flags.AD
            return message

        authenticated = set(control.DOH_RESOLVERS[:1])
        with patch.object(publication, "recursive", side_effect=recursive):
            with self.assertRaisesRegex(control.ControllerError, "quorum unavailable"):
                publication.trusted_ds()
            authenticated.add(control.DOH_RESOLVERS[1])
            self.assertEqual(publication.trusted_ds(), {self.ds})

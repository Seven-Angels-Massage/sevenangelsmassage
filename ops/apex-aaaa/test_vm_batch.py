"""Isolated VM admission and signed dual-stack rehearsal. No external traffic."""
import asyncio
from contextlib import contextmanager
from dataclasses import replace
from time import monotonic
from unittest import TestCase
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import parallel_witness as w
import rc2_readers as readers
import vm_batch as vm

A = ("104.21.65.87", "104.21.65.88")
AAAA = ("2606:4700:3034::6815:4157", "2606:4700:3034::6815:4158")


class Paired(TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.grant = w.Grant("actions", 1, "start", 4, "owner")
        self.a = w.Batch(self.grant, "a"*48, "vm4", "A", A)
        self.aaaa = w.Batch(self.grant, "a"*48, "vm6", "AAAA", AAAA)
        self.ready, self.active, self.free = True, True, True
        self.claims = self.done = 0
        self.calls = []
        self.sign = Mock(side_effect=self.key.sign)
        self.opts = dict(deployment="isolated", authorize=lambda a,b:self.active,
                         www_ready=lambda:self.ready, reserve=self.reserve, sign=self.sign)
        self.enterContext(patch.object(vm.os, "geteuid", return_value=10001))
        self.route = self.enterContext(patch.object(w, "no_route", return_value=False))
        self.head = self.enterContext(patch.object(vm, "_head", side_effect=self.record))
        self.prepared = vm.PreparedVM()

    @contextmanager
    def reserve(self, a, aaaa, end):
        self.claims += 1
        try:
            yield self.free
        finally:
            self.done += 1

    async def record(self, ip, tls, guard):
        guard()
        self.calls.append((str(ip), tls))

    def measure(self, **options):
        return self.prepared.measure(self.a, self.aaaa, 3, **dict(self.opts, **options))

    def test_two_signed_families_concurrent_and_one_address_per_family(self):
        barrier = asyncio.Barrier(4)
        async def observe(ip, tls, guard):
            await self.record(ip, tls, guard)
            await barrier.wait()
        self.head.side_effect = observe
        result = self.measure()
        self.assertEqual((self.claims, self.done), (1, 1))
        self.assertEqual(len(self.calls), 8)
        for offset in (0, 1):
            self.assertCountEqual([ip for ip, _ in self.calls[offset*4:offset*4+4]],
                                  [A[offset], AAAA[offset]] * 2)
        self.assertEqual(len({id(t) for _, t in self.calls if t is not None}), 1)
        binding = readers.Binding("isolated", self.key.public_key().public_bytes_raw(),
                                  lambda b, s:result[b.route])
        for b in (self.a, self.aaaa):
            reader = readers.remote(binding, b.route, monotonic)
            self.assertEqual(reader(b, lambda:None, monotonic()+3).results,
                             tuple((ip, "pass") for ip in b.addresses))
        self.assertRaises(w.dns.ControllerError, self.measure)

    def test_unknown_or_paid_capacity_never_starts(self):
        for state in (None, False, 1):
            self.free = state
            self.prepared = vm.PreparedVM()
            self.assertRaises(w.dns.ControllerError, self.measure)
        self.assertEqual((self.claims, self.done), (3,3))
        self.route.assert_not_called()
        self.sign.assert_not_called()

    def test_no_slot_on_unhealthy_www_or_revocation(self):
        for self.ready, self.active in ((False, True), (None, True), (True, False)):
            self.prepared = vm.PreparedVM()
            self.assertRaises(w.dns.ControllerError, self.measure)
        self.assertEqual(self.claims, 0)
        self.head.assert_not_called()

    def test_www_preempts_stalled_reads_and_drains_before_release(self):
        drained = []
        async def wait(ip, tls, guard):
            self.ready = False
            try:
                await asyncio.Event().wait()
            finally:
                drained.append(self.done)
        self.head.side_effect = wait
        with self.assertRaises(ExceptionGroup) as caught:
            self.measure()
        self.assertTrue(caught.exception.subgroup(w.dns.ControllerError))
        self.assertEqual(drained, [0]*4)
        self.assertEqual(self.done, 1)
        self.sign.assert_not_called()

    def test_expiry_cancels_and_never_signs(self):
        async def stall(*args):
            await asyncio.Event().wait()
        self.head.side_effect = stall
        with self.assertRaises((TimeoutError, w.dns.ControllerError, ExceptionGroup)):
            self.prepared.measure(self.a,self.aaaa,0.05,**self.opts)
        self.sign.assert_not_called()
        self.assertEqual(self.claims, self.done)

    def test_route_absence_is_per_address(self):
        self.route.side_effect = lambda ip:ip == AAAA[0]
        self.assertEqual(self.measure()["vm6"][0], ((AAAA[0],"absent"), (AAAA[1],"pass")))
        self.assertEqual(len(self.calls), 6)

    def test_reject_mixed_challenges_before_network(self):
        original = self.aaaa
        for self.aaaa in (replace(original, request="0"*48), replace(original, grant=replace(
                self.grant, owner="northflank")), replace(original, addresses=()), self.a):
            self.prepared = vm.PreparedVM()
            self.assertRaises(w.dns.ControllerError, self.measure)
        self.assertEqual(self.claims, 0)
        self.head.assert_not_called()

    def test_revocation_while_signing_yields_no_pair(self):
        def sign(data):
            self.active = False
            return self.key.sign(data)
        self.assertRaises(w.dns.ControllerError, self.measure, sign=sign)
        self.assertEqual(self.done, 1)

    def test_trust_change_or_root_holds(self):
        with patch.object(vm.os, "geteuid", return_value=0):
            self.assertRaises(w.dns.ControllerError, vm.PreparedVM)
        self.prepared._trust = None
        self.assertRaises(w.dns.ControllerError, self.measure)
        self.head.assert_not_called()

    def test_exact_upgrade_and_hsts(self):
        upgrade = b"HTTP/1.1 301 Moved\r\nLocation: " + vm.policy.HTTPS_APEX.encode()
        dest = b"HTTP/1.1 301 Moved\r\nLocation: " + vm.policy.DESTINATION.encode()
        sts = b"\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains; preload"
        end = b"\r\n\r\n"
        vm._headers(upgrade+end, False)
        vm._headers(dest+sts+end, True)
        for raw in (dest, upgrade+sts, dest+sts*2, dest+sts.replace(b"preload", b""),
                    dest+sts.replace(b"31536000", b"60"), dest+sts+b"\r\nLocation: /",
                    dest.replace(b"301", b"302")+sts):
            self.assertRaises(w.dns.ControllerError, vm._headers, raw+end, True)


class Transport(TestCase):
    def test_pinned_peer_and_tls(self):
        from unittest.mock import AsyncMock
        reader, writer = AsyncMock(), Mock()
        writer.drain = AsyncMock()
        peer = (AAAA[0], 443, 0, 0)
        tls = Mock()
        tls.version.return_value = "TLSv1.3"
        writer.get_extra_info.side_effect = {"peername":peer, "ssl_object":tls}.get
        reader.readuntil.return_value = (
            b"HTTP/1.1 301 Moved\r\nLocation: " + vm.policy.DESTINATION.encode() +
            b"\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains; preload\r\n\r\n")
        with patch.object(vm.asyncio, "open_connection", return_value=(reader, writer)) as dial:
            context = object()
            asyncio.run(vm._head(vm.ip_address(AAAA[0]), context, lambda:None))
            self.assertEqual(dial.call_args.args, (AAAA[0], 443))
            self.assertEqual(dial.call_args.kwargs["server_hostname"], vm.HOST)
            self.assertIs(dial.call_args.kwargs["ssl"], context)
            writer.write.assert_called_once_with(vm.HEAD)
            tls.version.return_value = "TLSv1.1"
            self.assertRaises(w.dns.ControllerError, asyncio.run,
                              vm._head(vm.ip_address(AAAA[0]), context, lambda:None))
            tls.version.return_value = "TLSv1.3"
            self.assertRaises(w.dns.ControllerError, asyncio.run,
                              vm._head(vm.ip_address(AAAA[1]), context, lambda:None))
            self.assertEqual(writer.write.call_count, 1)
            self.assertEqual(writer.close.call_count, 3)


class LocalDiscovery(TestCase):
    def test_verify_authority_and_interrupt(self):
        import vm_discovery as d
        f = Paired()
        self.addCleanup(f.doCleanups)
        f.setUp()
        prepared = lambda: vm.PreparedVM(cloudflare_endpoints=lambda: (d.policy.BOOTSTRAP, True))
        def lookup(ip, kind, guard, deadline):
            guard()
            return {d.rr.A: A, d.rr.AAAA: AAAA}.get(kind)
        with patch.object(d.cf, "HEALTHY_START_INTERVAL", 0), patch.object(d, "lookup", side_effect=lookup) as read:
            f.prepared = prepared()
            f.measure()
            self.assertEqual(read.call_count, 24)
            f.calls.clear()
            f.sign.reset_mock()
            for reason in ("changed", "pressure", "revoked"):
                f.prepared = prepared()
                f.ready = f.active = True
                def interrupt(*args):
                    f.ready = reason != "pressure"
                    f.active = reason != "revoked"
                    return () if reason == "changed" else lookup(*args)
                read.side_effect = interrupt
                self.assertRaises(w.dns.ControllerError, f.measure)
                self.assertFalse(f.calls)
                f.sign.assert_not_called()
            self.assertEqual(f.done, 4)

    def test_signed_metadata_and_answer_scope(self):
        import vm_discovery as d
        import dns.rrset
        import dns.message
        import dns.flags
        def reply(q, ip, timeout):
            r = dns.message.make_response(q)
            r.flags |= dns.flags.AA
            name = d.cf.SOURCE_OWNER
            r.answer.append(dns.rrset.from_text(name, 300, "IN", "A", *A))
            if case != "unsigned":
                expiry = 1 if case == "expired" else 2000000000
                r.answer.append(dns.rrset.from_text(name, 300, "IN", "RRSIG",
                     f"A 13 3 300 {expiry} 0 1 {d.policy.OWNER} YQ=="))
            if case == "non-authoritative":
                r.flags &= ~dns.flags.AA
            return r
        with patch.object(d.dns.query, "tcp", side_effect=reply), patch.object(d, "time", return_value=1800000000):
            args = ("127.0.0.1", d.rr.A, lambda:None, monotonic()+2)
            case = "ok"
            self.assertEqual(d.lookup(*args), A)
            for case in ("expired", "unsigned", "non-authoritative"):
                self.assertRaises(w.dns.ControllerError, d.lookup, *args)

    def test_read_only_route_diagnosis_distinguishes_absence_from_failure(self):
        import qualify_rc2_route as q
        with patch.object(q.rc2,"cloudflare_pair",return_value=dict(A=A,AAAA=AAAA)), \
             patch.object(q.ipv6_witness,"no_local_ipv6_route",side_effect=[True,False]), \
             patch.object(q.candidate_https,"_probe",side_effect=[True,False]) as probe:
            self.assertEqual(q.diagnose(),dict(native6=["native-route-absent","https-held"],
                                               admission=False,writes=0))
            self.assertEqual(probe.call_count,2)

    def test_pressure_gaps_and_www_priority(self):
        from vm_discovery import Headroom
        for signal in ((45,0,0,240000),(0,15,0,240000),(0,0,35,240000),
                       (0,0,0,189999), (0,float("nan"),0,240000), None):
            clear = True
            sample = (15,2,3,240000)
            gate = Headroom(lambda:clear, lambda:sample, clock=lambda:t)
            for t in (0,2,5,7):
                self.assertFalse(gate())
            t = 9
            self.assertTrue(gate())
            clear = signal is not None
            if clear:
                sample = signal
            self.assertFalse(gate())
            clear = True
            sample = (15,2,3,240000)
            self.assertFalse(gate())

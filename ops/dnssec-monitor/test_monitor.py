import copy,json,unittest
import monitor as m

BASE=m.validate_baseline(json.loads((m.ROOT/"baseline.json").read_text()))
def sample():
    return {"parent_error":None,"trusted_ds":BASE["parent"][:],
            "parent":[{"ds":BASE["parent"][:]},{"ds":BASE["parent"][:]}],
            "recursive":[{"resolver":n,"ds":BASE["parent"][:],"apex_ad":True} for n in m.RESOLVERS],
            "servers":[{"server":h,**copy.deepcopy(BASE["servers"][h])} for h in m.SERVERS]}

class Tests(unittest.TestCase):
    def test_verified_baseline(self):
        self.assertEqual(m.assess(sample(),BASE),{"status":"HEALTHY","issues":[],"changes":[]})
    def test_dnskey_add(self):
        x=sample();x["servers"][0]["dnskey"].append("256 3 13 fake")
        self.assertEqual(m.assess(x,BASE)["status"],"CHANGE_DETECTED")
        self.assertEqual(m.assess(x,BASE)["changes"][0]["added"],["256 3 13 fake"])
    def test_dnskey_removal(self):
        x=sample();x["servers"][2]["dnskey"].pop()
        self.assertTrue(m.assess(x,BASE)["changes"][0]["removed"])
    def test_signer_change(self):
        x=sample();x["servers"][1]["soa_signers"]=x["servers"][1]["dnskey_signers"][:]
        self.assertEqual(m.assess(x,BASE)["changes"][0]["field"],"soa_signers")
    def test_optional_cds_difference_baseline(self):
        self.assertNotEqual(BASE["servers"][m.SERVERS[0]]["cds"],BASE["servers"][m.SERVERS[2]]["cds"])
        self.assertEqual(m.assess(sample(),BASE)["status"],"HEALTHY")
    def test_cds_and_cdnskey_change(self):
        x=sample();x["servers"][0]["cds"].pop();x["servers"][0]["cdnskey"].pop()
        self.assertEqual({v["field"] for v in m.assess(x,BASE)["changes"]},{"cds","cdnskey"})
    def test_parent_ds_change(self):
        x=sample();x["trusted_ds"].pop()
        for r in x["recursive"]:r["ds"]=x["trusted_ds"][:]
        self.assertEqual(m.assess(x,BASE)["changes"][0]["scope"],"parent")
    def test_parent_quorum(self):
        x=sample();self.assertEqual(m.parent_trust(x["parent"],x["recursive"]),(BASE["parent"],None))
        x["recursive"][0]["apex_ad"]=False
        self.assertEqual(m.parent_trust(x["parent"],x["recursive"]),(BASE["parent"],None))
        x["recursive"][1]["apex_ad"]=False
        self.assertIsNone(m.parent_trust(x["parent"],x["recursive"])[0])
    def test_parent_disagreement(self):
        x=sample();x["parent"][0]["ds"].pop()
        self.assertIsNone(m.parent_trust(x["parent"],x["recursive"])[0])
    def test_unsigned_or_missing(self):
        x=sample();x["servers"][0]["error"]="signature_invalid_SOA"
        self.assertEqual(m.assess(x,BASE)["status"],"DEGRADED")
    def test_unchanged_one_round(self):
        def forbidden(x):self.fail("unexpected second round")
        a,_,rounds=m.confirm(BASE,observer=sample,sleep=forbidden)
        self.assertEqual((a["status"],rounds),("HEALTHY",1))
    def test_confirm_changed(self):
        x=sample();x["servers"][0]["dnskey"].pop()
        a,_,rounds=m.confirm(BASE,observer=lambda:x,sleep=lambda _:None)
        self.assertEqual((a["status"],rounds),("CHANGE_DETECTED",2))
    def test_inconsistent_rounds(self):
        x=sample();x["servers"][0]["error"]="authoritative_unreachable"
        seq=iter([x,sample()]);a,_,rounds=m.confirm(BASE,observer=lambda:next(seq),sleep=lambda _:None)
        self.assertEqual((a["status"],rounds),("UNSTABLE",2))
    def test_baseline_key_digests(self):
        for host in m.SERVERS:
            r=m.dns.rrset.from_text(str(m.ZONE),3600,"IN","DNSKEY",*BASE["servers"][host]["dnskey"])
            self.assertEqual(sorted(m.dns.dnssec.key_id(k) for k in m.matching_keys(r,BASE["parent"])),[2371,41129])
    def test_full_key_fingerprint(self):
        self.assertNotEqual(m.fingerprint("256 3 13 AAAA"),m.fingerprint("256 3 13 AAAB"))
    def test_checkpoint_dedup(self):
        a=m.assess(sample(),BASE);h=m.fingerprint(BASE);now="2026-12-03T00:00:00+00:00"
        s,save=m.transition(None,a,h,"https://github.com/test/1",now)
        self.assertTrue(save);self.assertEqual(len(s["pending"]),1)
        s["pending"].clear()
        s2,save=m.transition(s,a,h,"https://github.com/test/2",now)
        self.assertFalse(save);self.assertEqual(s2["pending"],[])
        self.assertTrue(m.transition(s,a,h,"https://github.com/test/3","2026-12-04T00:00:00+00:00")[1])
    def test_failed_notification_retained_then_recovery_queued(self):
        h=m.fingerprint(BASE);now="2026-12-03T00:00:00+00:00"
        x=sample();x["servers"][0]["error"]="authoritative_unreachable"
        s,_=m.transition(None,m.assess(x,BASE),h,"https://github.com/test/1",now)
        a,_=m.transition(s,m.assess(x,BASE),h,"https://github.com/test/2",now)
        self.assertEqual(len(a["pending"]),1)
        b,_=m.transition(a,m.assess(sample(),BASE),h,"https://github.com/test/3",now)
        self.assertEqual(len(b["pending"]),2)
    def test_invalid_checkpoint_rejected(self):
        with self.assertRaises(ValueError):m.validate_state({"schema":1})
    def test_queue_bound(self):
        h=m.fingerprint(BASE);now="2026-12-03T00:00:00+00:00";state=None
        for n in range(12):
            a={"status":"DEGRADED","issues":["test"+str(n)],"changes":[]}
            state,_=m.transition(state,a,h,"https://github.com/test/"+str(n),now)
        self.assertEqual(len(state["pending"]),m.MAX_PENDING)
        self.assertIn("coalesced",state["pending"][-1]["message"])
    def test_real_cryptographic_signature_and_exact_key_identity(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        import dns.rdata, dns.rdataclass, dns.rdatatype
        private=ec.generate_private_key(ec.SECP256R1())
        other=ec.generate_private_key(ec.SECP256R1())
        key=m.dns.dnssec.make_dnskey(private.public_key(),13,flags=257)
        wrong=m.dns.dnssec.make_dnskey(other.public_key(),13,flags=257)
        rr=m.dns.rrset.from_rdata_list(m.ZONE,3600,[key])
        sig=m.dns.dnssec.sign(rr,private,m.ZONE,key,lifetime=600)
        response=m.dns.message.Message()
        response.answer=[rr,m.dns.rrset.from_rdata_list(m.ZONE,3600,[sig])]
        self.assertEqual(m.verified_signers(response,rr,[key,wrong]),[m.canon(key)])
        with self.assertRaises(m.CheckError):m.verified_signers(response,rr,[wrong])
        ds=m.dns.dnssec.make_ds(m.ZONE,key,"SHA256")
        self.assertEqual(m.matching_keys([key,wrong],[m.canon(ds)]),[key])
    def test_no_write_methods(self):
        # Only the shared artifact and Chat helpers perform HTTP operations.
        text=(m.ROOT/"monitor.py").read_text()
        self.assertNotIn("api.cloudflare.com",text);self.assertNotIn("desec.io/api",text)
if __name__=="__main__":unittest.main()

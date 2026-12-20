import base64
from copy import deepcopy
import unittest

import broker_scope_shadow as broker
import ordinary_state
import ordinary_apex as ordinary
from warm_provider_adapters import digest

def record(ip, kind="A", **kw):
    return {"name":"sevenangelsmassage.com", "type":kind, "content":ip, "ttl":900,
            "proxied":False, **kw}

NET=record(ordinary.NETLIFY_ADDRESS)
SECOND=record("99.83.231.61")
OLD=record("8.8.8.8")
NEW=record("9.9.9.9")
def live():
    return [{**NET,"id":"1"*32},{**OLD,"id":"2"*32},{**SECOND,"id":"4"*32}]
def target():
    return {SECOND["content"]:SECOND.copy(),NET["content"]:NET.copy(),NEW["content"]:NEW.copy()}
def cf_source():
    return digest(ordinary.inventory_rows(live()))

def pair():
    return {"A":{"ttl":900,"records":[ordinary.NETLIFY_ADDRESS,"8.8.8.8",SECOND["content"]]},"AAAA":None}

class Scope(unittest.TestCase):
    def test_cloudflare_fixed_batch_and_fresh_id(self):
        wanted=target()
        method,url,payload=broker.cloudflare(live(),wanted,digest(wanted),source=cf_source())
        self.assertEqual((method,url),( "POST",broker.dual_controller.CF_URL+"/batch"))
        self.assertEqual(payload,{"deletes":[{"id":"2"*32}],"posts":[NEW]})
        changed=live();changed[1]["id"]="3"*32
        with self.assertRaises(Exception):
            broker.cloudflare(changed,wanted,digest(wanted),source=cf_source())
        self.assertEqual(broker.cloudflare(changed,wanted,digest(wanted),
                         source=digest(ordinary.inventory_rows(changed)))[2]["deletes"],[{"id":"3"*32}])
    def test_cloudflare_rejects_protected_and_nonapex_and_metadata(self):
        for mutation in (lambda t:t.pop(NET["content"]),
                         lambda t:t[NET["content"]].update(comment="changed"),
                         lambda t:t[NEW["content"]].update(name="www.sevenangelsmassage.com"),
                         lambda t:t[NEW["content"]].update(type="TXT"),
                         lambda t:t[NEW["content"]].update(id="3"*32),
                         lambda t:t[NEW["content"]].update(proxied=True)):
            t=target();mutation(t)
            with self.assertRaises(Exception): broker.cloudflare(live(),t,digest(t),source=cf_source())
        bad=live();bad[1]["name"]="www.sevenangelsmassage.com"
        with self.assertRaises(Exception): broker.cloudflare(bad,target(),digest(target()),source=cf_source())
    def test_cloudflare_noop_and_target_digest(self):
        t={x["content"]:{k:v for k,v in x.items() if k!="id"} for x in live()}
        self.assertIsNone(broker.cloudflare(live(),t,digest(t),source=cf_source()))
        with self.assertRaises(Exception): broker.cloudflare(live(),target(),"0"*64,source=cf_source())
    def test_desec_fixed_pair_and_empty_aaaa(self):
        b=pair();b["AAAA"]={"ttl":900,"records":["2606:4700::1111"]}
        t=pair()
        self.assertEqual(broker.desec(b,t,digest(t),initial=b),("PATCH",broker.BULK_URL,
                         [{"subname":"","type":"AAAA","records":[]}]))
        self.assertIsNone(broker.desec(t,t,digest(t),initial=t))
    def test_desec_rejects_wrong_family_scope_ttl_missing_protection_and_digest(self):
        for mutation in (lambda t:t.update(TXT={"ttl":900,"records":["test"]}),
                         lambda t:t["A"].update(records=["8.8.8.8"]),
                         lambda t:t["A"].update(ttl=60),
                         lambda t:t["A"].update(subname="www"),
                         lambda t:t.update(AAAA={"ttl":900,"records":["8.8.8.8"]})):
            t=pair();mutation(t)
            with self.assertRaises(Exception): broker.desec(pair(),t,digest(t),initial=pair())
        with self.assertRaises(Exception): broker.desec(pair(),pair(),"0"*64,initial=pair())
    def test_recovery_fixed_branch_path_and_cas(self):
        b,t=ordinary_state.initial([OLD]),ordinary_state.initial([NEW])
        m,u,p=broker.recovery(b,"a"*40,t,digest(t),previous_digest=digest(b),expected_revision="a"*40)
        self.assertEqual((m,u,p["branch"],p["sha"]),("PUT",
            "https://api.github.com/repos/Seven-Angels-Massage/sam-apex-recovery/contents/ordinary-apex-state.json",
            "main","a"*40))
        self.assertNotEqual(u,ordinary_state.URL)
        self.assertEqual(ordinary_state.BRANCH,"dns/ordinary-apex-state")
        self.assertEqual(ordinary_state.decode(base64.b64decode(p["content"])),t)
        self.assertIsNone(broker.recovery(b,"a"*40,b,digest(b),previous_digest=digest(b)))
        with self.assertRaises(Exception): broker.recovery(b,"main",t,digest(t),previous_digest=digest(b))
        with self.assertRaises(Exception): broker.recovery(b,"a"*40,t,"0"*64,previous_digest=digest(b))
        bad=deepcopy(t);bad["records"][0]["name"]="www.sevenangelsmassage.com"
        with self.assertRaises(Exception): broker.recovery(b,"a"*40,bad,digest(bad),previous_digest=digest(b))

    def test_stale_desec_and_recovery_preconditions(self):
        b,t=pair(),pair()
        b["AAAA"]={"ttl":900,"records":["2606:4700::1111"]}
        with self.assertRaises(Exception):
            broker.desec(b,t,digest(t),initial=t)
        old,new=ordinary_state.initial([OLD]),ordinary_state.initial([NEW])
        for prior,rev in ((digest(new),"a"*40),(digest(old),"b"*40)):
            with self.assertRaises(Exception):
                broker.recovery(old,"a"*40,new,digest(new),previous_digest=prior,expected_revision=rev)

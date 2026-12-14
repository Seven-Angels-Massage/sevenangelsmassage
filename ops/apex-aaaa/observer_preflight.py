"""Manual read compatibility only. Provider permissions must be audited separately."""
import os
import requests
import controller as dns
import dual_controller as cf
from apex_ipv4 import DeSECA
from apex_switch import desec_publication_timing
from chat_notify import utcnow
from ordinary_apex import inventory

class ReadOnly:
    def __init__(self, session, allowed):
        self.session, self.allowed = session, allowed

    def request(self, method, url, **kwargs):
        if (method != "GET" or url not in self.allowed or kwargs.get("json") is not None
                or kwargs.get("allow_redirects") is not False or kwargs.get("verify") is not True):
            raise ValueError("Outside observer scope")
        return self.session.request(method, url, **kwargs)

def verify(env, session):
    c = env.get("CLOUDFLARE_APEX_OBSERVER_TOKEN","")
    d = env.get("DESEC_APEX_OBSERVER_TOKEN","")
    if not c or not d or c == d or any(x.isspace() for x in c+d):
        raise ValueError("Missing or invalid observer inputs")
    inventory(cf.Cloudflare(c,session=ReadOnly(session,{cf.CF_URL}),read_attempts=1))
    ds = ReadOnly(session,{dns.API_DOMAIN,DeSECA.rrset_url,dns.DeSEC.rrset_url})
    a = DeSECA(d,session=ds,read_attempts=1)
    if a.snapshot() is None:
        raise ValueError("Missing apex A")
    v6 = dns.DeSEC(d,session=ds,read_attempts=1).snapshot()
    if desec_publication_timing(a,utcnow)["status"] != "observed":
        raise ValueError("Timing unavailable")
    return "PASS observer reads; AAAA " + ("present" if v6 else "absent")

if __name__ == "__main__":
    with requests.Session() as session:
        session.trust_env = False
        try:
            print(verify(os.environ,session))
        except Exception:
            raise SystemExit("HOLD observer read verification incomplete") from None

"""Read-only direct-source additions for the isolated RC2 runtime.

This planner cannot publish or retire a row. A previously published address
stays in overlap. Retirement requires a separate, verified retirement proof.
The runtime owns the stability window and repeats discovery and eligibility
before handing an exact proposal to the independently validating broker.
"""
from copy import deepcopy
import apex_switch
import controller as dns
import ordinary_apex as ordinary
import parallel_witness as rc2
from warm_provider_adapters import live_view
from warm_routine import Prepared


class DirectPlanner:
    def __init__(self, *, providers, durable, witnesses):
        self.providers, self.durable, self.witnesses = providers, durable, witnesses

    def __call__(self, control, *, inventory_sample=None):
        try:
            return self.prepare(control, inventory_sample)
        except Exception:
            raise dns.ControllerError("Direct RC2 proposal held") from None

    def prepare(self, control, inventory_sample):
        loaded = self.durable.load(control)
        epoch = loaded["epoch"]
        payload = loaded["payload"]
        checkpoints = {k:deepcopy(payload[k]) for k in ("A","AAAA","bunny")}
        grants = []
        sources = {}
        for number in (4,25):
            if control[str(number)]["mode"] != "START":
                continue
            g = self.witnesses.current(number)
            self.witnesses.check(g)
            rc2.require(g.issue==number and g.epoch==epoch and not g.emergency and
                        g.revision==control[str(number)]["revision"])
            grants.append(g)
            if number==4:
                rc2.require(self.witnesses.source_ready() is True)
                sources[number] = rc2.normalize(rc2.cloudflare_pair())
            else:
                sources[number] = rc2.normalize(rc2.bunny_pair())
            self.witnesses.check(g)
        if not grants:
            return None
        before = self.providers.source() if inventory_sample is None else inventory_sample
        live = live_view(before)
        target = dict(live)
        for number, pair in sources.items():
            for ip,row in apex_switch.managed_rows(number,pair).items():
                rc2.require(ip not in ordinary.PROTECTED_ADDRESSES)
                if ip in target:
                    rc2.require(target[ip]==row)
                else:
                    if number==25:
                        b=checkpoints["bunny"]
                        rc2.require(ip not in b["published"] and
                                    b["candidates"].get(ip,{}).get("https") not in ("fail","quarantined"))
                    target[ip]=row
        additions = sorted(target.keys()-live.keys())
        initial = plan = None
        if additions:
            initial = self.providers.bulk.snapshot_pair()
            pairs = {}
            for k,validate in apex_switch.VALIDATE.items():
                saved=set(initial[k].records if initial[k] else ())
                # Refuse ownership collisions or a partially settled baseline.
                rc2.require(not saved.intersection(additions) and
                    {ip for ip,row in live.items() if row["type"]==k} <= saved)
                incoming={ip for ip in additions if target[ip]["type"]==k}
                pairs[k]=validate(sorted(saved|incoming))
                state=checkpoints[k]
                if 4 in sources:
                    cf=sorted(ip for ip,row in target.items() if row["type"]==k and
                              row.get("comment")==apex_switch.MANAGED[4][k])
                    state.update(source=list(sources[4][k]),control="open",desec_managed=cf,
                                 providers={"cloudflare":cf,"desec":list(pairs[k])},
                                 baseline=sorted(set(pairs[k])-set(cf)),
                                 known_desec=sorted(set(state["known_desec"])|set(pairs[k])))
                    if k=="A":
                        state["publication_verified"]=False
            for ip in additions:
                row=target[ip]
                if row["comment"]==apex_switch.MANAGED[25][row["type"]]:
                    checkpoints["bunny"]["published"][ip]={"failures":0,"incident":False}
            plan=apex_switch.Plan({"posts":[target[ip] for ip in additions]},target,pairs)
        for g in grants:
            self.witnesses.check(g)
        rc2.require(self.durable.read_controls()==control)
        proof=self.durable.prepared(loaded,checkpoints,[])
        return Prepared(before,initial,plan,checkpoints,proof,epoch,deepcopy(control),direct_sources=deepcopy(sources))

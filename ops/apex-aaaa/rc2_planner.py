"""Read-only RC2 proposals for the isolated runtime.

Install independent trusted readers on the controller and on the broker.
Direct discovery never calls Globalping. Optional retirement requires verified
publication of the complete prior inventory and positive origin history.
A separate follow-up planner consumes already recorded measurements only.
"""
from copy import deepcopy
from dataclasses import dataclass
import apex_switch
import controller as dns
import ordinary_apex as ordinary
import parallel_witness as rc2
from warm_provider_adapters import live_view
from warm_routine import Prepared


@dataclass(frozen=True)
class Overlap:
    """Output of a private verifier. Never accept from a command or dashboard.

    The verifier authenticates both provider readbacks and matching signed
    publication (including original TTL) against the supplied full inventory.
    It derives direct ownership from durable history, excluding supplements.
    """
    grant: rc2.Grant
    inventory: dict
    desired: dict
    direct_ids: frozenset
    ttl: int
    expires: float


class DirectPlanner:
    followup = False

    def candidates(self, grant, direct, live, deadlines):
        return direct

    def retirements(self, grants, sources, live, before, deadlines):
        if self.overlap is None:
            return set()
        retired=set()
        full={k:tuple(sorted(ip for ip,row in live.items() if row["type"]==k))
              for k in apex_switch.VALIDATE}
        for g in grants:
            pair=sources[g.issue]
            labels=apex_switch.MANAGED[g.issue]
            held={ip for ip,row in live.items() if row.get("comment")==labels[row["type"]]}
            wanted={ip for family in pair.values() for ip in family}
            stale=held-wanted
            if not stale:
                continue
            rc2.require(wanted and wanted <= held)
            # Cached evidence only. Never issue idle deSEC or Globalping polls.
            try:
                args = (deepcopy(before),) if self.bind_rows else ()
                proof=self.overlap(g,deepcopy(full),deepcopy(pair),*args)
            except Exception:
                if not self.bind_rows:
                    raise
                # Absent or invalid cached publication cannot authorize retirement.
                continue
            if proof is None:
                continue
            rc2.require(type(proof) is Overlap and proof.grant==g and
                        proof.inventory==full and proof.desired==pair and
                        type(proof.ttl) is int and proof.ttl==apex_switch.TTL and
                        type(proof.expires) in (int,float) and
                        0 < proof.expires-self.witnesses.clock() <= 60 and
                        type(proof.direct_ids) is frozenset)
            deadlines.append(proof.expires)
            # Unknown provenance or a supplementary IP is never pruned by ECS.
            retired.update(ip for ip in stale if before[ip][0] in proof.direct_ids)
        return retired

    def __init__(self, *, providers, durable, witnesses, overlap=None, bind_rows=False):
        self.bind_rows = bind_rows
        self.overlap = overlap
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
        for number in ((25,) if self.followup else (4,25)):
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
        deadlines=[]
        for g in grants:
            sources[g.issue]=self.candidates(g,sources[g.issue],live,deadlines)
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
        retired = set() if additions else self.retirements(grants,sources,live,before,deadlines)
        for ip in retired:
            rc2.require(ip not in ordinary.PROTECTED_ADDRESSES)
            row=target.pop(ip)
            if row["comment"]==apex_switch.MANAGED[25][row["type"]]:
                checkpoints["bunny"]["published"].pop(ip,None)
        if additions or retired:
            initial = self.providers.bulk.snapshot_pair()
            pairs = {}
            for k,validate in apex_switch.VALIDATE.items():
                saved=set(initial[k].records if initial[k] else ())
                # Refuse ownership collisions or a partially settled baseline.
                rc2.require(not saved.intersection(additions) and
                    {ip for ip,row in live.items() if row["type"]==k} <= saved)
                rc2.require(initial[k] is None or initial[k].ttl==apex_switch.TTL)
                if retired or self.followup:
                    rc2.require(saved=={ip for ip,row in live.items() if row["type"]==k})
                incoming={ip for ip in additions if target[ip]["type"]==k}
                pairs[k]=validate(sorted((saved-retired)|incoming))
                state=checkpoints[k]
                if 4 in sources or (self.followup and control["4"]["mode"]=="START"):
                    cf=sorted(ip for ip,row in target.items() if row["type"]==k and
                              row.get("comment")==apex_switch.MANAGED[4][k])
                    state.update(source=list(sources[4][k]) if 4 in sources else state["source"],control="open",desec_managed=cf,
                                 providers={"cloudflare":cf,"desec":list(pairs[k])},
                                 baseline=sorted(set(pairs[k])-set(cf)),
                                 known_desec=sorted(set(state["known_desec"])|set(pairs[k])))
                    if k=="A":
                        state["publication_verified"]=False
            for ip in additions:
                row=target[ip]
                if row["comment"]==apex_switch.MANAGED[25][row["type"]]:
                    checkpoints["bunny"]["published"][ip]={"failures":0,"incident":False}
            batch=({"posts":[target[ip] for ip in additions]} if additions else
                   {"deletes":[{"id":before[ip][0]} for ip in sorted(retired)]})
            plan=apex_switch.Plan(batch,target,pairs)
        for g in grants:
            self.witnesses.check(g)
        rc2.require(self.durable.read_controls()==control)
        proof=self.durable.prepared(loaded,checkpoints,[])
        if deadlines:
            rc2.require(self.witnesses.clock()<min(deadlines))
        return Prepared(before,initial,plan,checkpoints,proof,epoch,deepcopy(control),direct_sources=deepcopy(sources),
                        followup=self.followup, valid_until=min(deadlines, default=None))

@dataclass(frozen=True)
class Supplement:
    """Authenticated background observation bound to published ECS and free quota."""
    grant: rc2.Grant
    published: dict
    extra: dict
    expires: float
    reservation: str


class FollowupPlanner(DirectPlanner):
    """Dedicated, separately scheduled Bunny addition after ECS publication.

    read_verified must authenticate the fresh, budgeted background result
    and publication of this ECS set. It has no measurement or write authority.
    An unavailable reader affects only this pass. Never install as the primary.
    """
    followup=True

    def __init__(self, *, providers, durable, witnesses, read_verified):
        super().__init__(providers=providers,durable=durable,witnesses=witnesses)
        self.read_verified=read_verified

    def candidates(self, grant, direct, live, deadlines):
        for k,ips in direct.items():
            rc2.require(all(ip in live and live[ip].get("comment")==apex_switch.MANAGED[25][k]
                            for ip in ips))
        note=self.read_verified(grant,deepcopy(direct))
        rc2.require(type(note) is Supplement and note.grant==grant and note.published==direct
                    and type(note.expires) in (float,int)
                    and 0 < note.expires-self.witnesses.clock() <= 60
                    and type(note.reservation) is str and note.reservation.strip())
        deadlines.append(note.expires)
        extra=note.extra
        rc2.require(type(extra) is dict and set(extra)==set(direct))
        combined={}
        for k,ips in direct.items():
            rc2.require(type(extra[k]) in (list,tuple))
            # Limit, validate and deduplicate even when the extra set is one family.
            rc2.require(len(extra[k]) <= 256)
            for ip in set(extra[k]):
                apex_switch.VALIDATE[k]([ip])
                rc2.require(ip not in live or live[ip]["type"]==k)
            additions=set(extra[k])-live.keys()
            combined[k]=sorted(set(ips)|additions)
        return rc2.normalize(combined)


@dataclass(frozen=True)
class SupplementalWithdrawal:
    """Private verifier output for a fresh, positive retirement decision.

    Authenticate full signed overlap, TTL, source history, the completed
    health survey and free reservation independently at both planners.
    Missing or incomplete Globalping evidence cannot authorize removal.
    """
    grant: rc2.Grant
    inventory: dict
    direct: dict
    ttl: int
    expires: float
    reservation: str
    supplemental_ids: frozenset
    failed_ids: frozenset
    complete: bool
    # Prior independently verified survey and exact current healthy siblings.
    previous_failed: frozenset
    passing: frozenset


class WithdrawalPlanner(DirectPlanner):
    """Opt-in background only. Requalify the ECS pair at the final observation."""
    followup = True

    def __init__(self, *, providers, durable, witnesses, read_verified, bind_rows=False):
        super().__init__(providers=providers, durable=durable, witnesses=witnesses, bind_rows=bind_rows)
        self.read_verified = read_verified

    def candidates(self, grant, direct, live, deadlines):
        for family, addresses in direct.items():
            for ip in addresses:
                rc2.require(ip in live and live[ip]["type"] == family and
                            live[ip].get("comment") == apex_switch.MANAGED[25][family])
        return direct

    def retirements(self, grants, sources, live, before, deadlines):
        grant, = grants
        rc2.require(grant.issue == 25 and not grant.emergency)
        direct = sources[25]
        full = {k:tuple(sorted(ip for ip,row in live.items() if row["type"] == k))
                for k in apex_switch.VALIDATE}
        args = (deepcopy(before),) if self.bind_rows else ()
        note = self.read_verified(grant, deepcopy(full), deepcopy(direct), *args)
        rc2.require(type(note) is SupplementalWithdrawal and note.grant == grant and
                    note.inventory == full and note.direct == direct and note.complete is True and
                    type(note.ttl) is int and note.ttl == apex_switch.TTL and
                    type(note.expires) in (float,int) and
                    0 < note.expires - self.witnesses.clock() <= 60 and
                    type(note.reservation) is str and note.reservation.strip() and
                    type(note.failed_ids) is type(note.supplemental_ids) is frozenset and
                    note.failed_ids and note.failed_ids <= note.supplemental_ids and
                    type(note.previous_failed) is type(note.passing) is frozenset and
                    note.failed_ids <= note.previous_failed)
        protected = set(direct["A"]) | set(direct["AAAA"]) | set(ordinary.PROTECTED_ADDRESSES)
        eligible = {before[ip][0]:ip for ip,row in live.items() if ip not in protected
                    and row.get("comment") == apex_switch.MANAGED[25][row["type"]]}
        rc2.require(note.supplemental_ids <= eligible.keys() and
                    len({value[0] for value in before.values()}) == len(before))
        retiring = {eligible[x] for x in note.failed_ids}
        # A positive complete survey must cover every surviving owned peer
        # of each affected family. Unknown, overlapping and stale IDs hold.
        families = {live[ip]["type"] for ip in retiring}
        peers = {before[ip][0] for ip,row in live.items()
                 if ip not in retiring and row["type"] in families and
                 row.get("comment") == apex_switch.MANAGED[25][row["type"]]}
        rc2.require(peers and note.passing == peers)
        deadlines.append(note.expires)
        return retiring

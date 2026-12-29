"""Draft authenticated durable checkpoint and Globalping pre-spend client.

No bootstrap/credentials/transport are created automatically. An approved
migration must seed the verified existing artifacts after exclusive ownership.
"""
from copy import deepcopy
from dataclasses import asdict
from time import monotonic
from threading import Lock
import json

import apex_ipv4
import apex_switch
import bunny_watch
import chat_notify as chat
import controller as dns
import reconcile_state
from warm_provider_adapters import digest, live_view, require


def _fit_candidates(payload):
    """Match the private observer's byte limit on a validated working copy."""
    def size(value):
        return len(json.dumps(value,ensure_ascii=False,separators=(",",":")).encode())

    limit = 32*1024
    remaining = size(payload)
    if remaining <= limit:
        return
    bunny = payload["bunny"]
    cache = bunny["candidates"]
    keep = set(bunny["published"])
    for group in ("manila", "confirmed", "reported_publication"):
        for ips in bunny[group].values():
            keep.update(ips)
    optional = (ip for ip, row in cache.items()
                if ip not in keep and row["last_seen"] != bunny["checked_at"])
    for ip in sorted(optional, key=lambda ip: (chat.parsed_time(cache[ip]["last_seen"]), ip)):
        # Remove one JSON member, including its comma unless it was alone.
        remaining -= size({ip: cache[ip]}) - 2 + int(len(cache)>1)
        del cache[ip]
        if remaining <= limit:
            break
    require(size(payload)<=limit, "Durable managed checkpoint oversized")


def validated(payload):
    require(isinstance(payload,dict) and set(payload)=={"A","AAAA","bunny","alerts"},
            "Incomplete durable managed checkpoint")
    try:
        result = {"A":apex_ipv4.validate(deepcopy(payload["A"])),
                  "AAAA":reconcile_state.validate(deepcopy(payload["AAAA"])),
                  "bunny":bunny_watch.validate(deepcopy(payload["bunny"])),
                  "alerts":deepcopy(payload["alerts"])}
        require(isinstance(result["alerts"],list) and len(result["alerts"])<=64,
                "Durable routine alert backlog held")
        for alert in result["alerts"]:
            require(isinstance(alert,dict) and set(alert)=={"rrtype","kind","records","added","removed"}
                    and alert["rrtype"] in bunny_watch.FAMILIES
                    and alert["kind"] in {"published","restored","stop","withdraw","https_failure","https_recovery"},
                    "Invalid routine alert")
            for field in ("records","added","removed"):
                require(isinstance(alert[field],list) and all(bunny_watch.public_ip(ip,
                        bunny_watch.FAMILIES[alert["rrtype"]])==ip for ip in alert[field]), "Invalid routine alert addresses")
        _fit_candidates(result)
        return result
    except chat.NotificationError as exc:
        raise dns.ControllerError("Managed checkpoint invalid") from exc


class Durable:
    def __init__(self, rpc, *, providers, read_controls):
        self.rpc, self.providers, self.read_controls = rpc,providers,read_controls

    def load(self, control):
        result=self.rpc({"op":"checkpoint-get"})
        value=result["checkpoint"]
        require(not result["active"] and result["control"]==control and value is not None
                and type(value["generation"]) is int and value["generation"]>0,
                "Durable managed checkpoint missing or superseded")
        payload=validated(value["payload"])
        # The coordinator budget, not artifact contents, is authoritative.
        # Do not allow a reboot or restored artifact to replenish it.
        payload["bunny"]["probe_minutes"]={}
        # A switch changed the intent: invalidate cached managed publication
        # and eligibility without losing prior known ownership or alerts.
        if value["control"]["4"]!=control["4"]:
            for family in ("A","AAAA"):
                payload[family]["source"]=None
                payload[family]["providers"]={"cloudflare":None,"desec":None}
                if family=="A": payload[family]["publication_verified"]=False
        if value["control"]["25"]!=control["25"]:
            b=payload["bunny"]
            b.update(manila={},confirmed={},checked_at=None,surveyed_at=None)
            b["candidates"]={ip:{**r,"checked_at":None,"https":"unknown"} for ip,r in b["candidates"].items()}
        return {"epoch":result["epoch"],"generation":value["generation"],"payload":payload}

    def budget(self, *, epoch, control, scope):
        checked=monotonic()
        lock=Lock()
        def reserve(count):
            nonlocal checked
            # Coalesce parallel probe workers' issue reads; catch a newer
            # STOP during a long discovery without spending on stale intent.
            with lock:
                if monotonic()-checked>=1:
                    current=self.read_controls()
                    self.rpc({"op":"observe","control":current})
                    require(current==control,"Probe intent superseded")
                    checked=monotonic()
            # Never issue an external request with an unconfirmed reservation.
            # Keep bounded dispatch slack, independent of client wall clock.
            began=monotonic()
            response=self.rpc({"op":"probe-reserve","epoch":epoch,"control":control,
                               "scope":scope,"count":count})
            return response.get("reserved") is True and monotonic()-began<10
        return reserve

    def seed(self, *, epoch, control, verified_payload, before):
        """Explicit migration entry only; caller needs independent audit and approval."""
        payload=validated(verified_payload)
        pair=self.providers.bulk.snapshot_pair()
        for kind in ("A","AAAA"):
            expected=payload[kind]["providers"]
            cf=tuple(sorted(ip for ip,(_,r) in before.items() if r["type"]==kind and
                            r.get("comment")==apex_switch.MANAGED[4][kind]))
            require(expected["cloudflare"] is not None and tuple(expected["cloudflare"])==cf and
                    expected["desec"] is not None and dns.matches(pair[kind],tuple(expected["desec"]),apex_switch.TTL),
                    "Migrated managed provider checkpoint differs")
        bunny_owned={ip for ip,(_,r) in before.items() if r.get("comment")==apex_switch.MANAGED[25][r["type"]]}
        require(set(payload["bunny"]["published"])==bunny_owned,
                "Migrated Bunny ownership differs")
        require(self.providers.source()==before and self.providers.bulk.snapshot_pair()==pair and
                self.read_controls()==control, "Migration baseline changed")
        return self.rpc({"op":"checkpoint-seed","epoch":epoch,"control":control,
                         "source":digest(live_view(before)),"payload":payload})

    def prepared(self, loaded, checkpoints, alerts):
        # Exact alerts are queued without truncation, preserving older pending
        # migration artifacts. Their delivery is a separate qualified job.
        payload={**checkpoints,"alerts":loaded["payload"]["alerts"]+
                 [json.loads(json.dumps(asdict(a))) for a in alerts]}
        payload["bunny"]["probe_minutes"]={}  # separate durable ledger
        return {"generation":loaded["generation"],"payload":validated(payload)}

    def save_nochange(self, prepared, control):
        # Save the observation itself. The coordinator checks epoch, generation
        # and controls. This checkpoint never authorizes a provider write.
        require(prepared.plan is None and prepared.control==control and self.read_controls()==control,
                "No-change proof superseded")
        if prepared.initial is not None:
            require(self.providers.bulk.snapshot_pair()==prepared.initial,"No-change deSEC snapshot changed")
        self.rpc({"op":"observe","control":control})
        return self.rpc({"op":"checkpoint-save","epoch":prepared.epoch,
                         "control":control,"generation":prepared.durable["generation"],
                         "source":digest(live_view(prepared.before)), "payload":prepared.durable["payload"]})

    def start_bunny(self, *, control, token, discover=apex_switch.candidates, probe_runner=None):
        loaded=self.load(control)
        reserve = self.budget(epoch=loaded["epoch"],control=control,scope="start")
        if probe_runner is not None:
            return probe_runner("bunny-start", {"checkpoint": loaded["payload"]["bunny"]},
                                control=control, reserve_probe=reserve)
        return discover(25,token=token,bunny_checkpoint=loaded["payload"]["bunny"],reserve_probe=reserve)

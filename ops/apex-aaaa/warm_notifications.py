"""Candidate reporting adapters. No credentials, endpoint activation or live scheduler.

The dispatcher uses one-shot Google Chat/Hetrix transports and durable claims.
An ambiguous send remains held for independent review, never auto-replayed.
"""
from datetime import datetime, timezone, timedelta
from urllib.parse import urlencode, urlsplit, urlunsplit
import json
import re

import apex_switch
import chat_notify as chat
import controller as dns
import monthly_report
import warm_reporting
from switch_receipt import render_publication
from warm_provider_adapters import require

REPO = "https://github.com/" + chat.REPOSITORY
VERIFIED = {"routine-checkpoint-verified", "routine-verified"}
ERRORS = (chat.NotificationError, dns.ControllerError, OSError, ValueError, TypeError, KeyError)


class ChatOnce:
    def __init__(self, webhook, http=None):
        self.parsed, pairs = chat.webhook_url(webhook)
        self.url = urlunsplit((self.parsed.scheme,self.parsed.netloc,self.parsed.path,urlencode(pairs),""))
        self.http = http or chat.Http()

    def __call__(self, message):
        if not isinstance(message,str) or not 0 < len(message) <= 12000:
            raise chat.NotificationError("Invalid warm notification")
        try:
            status, _, body = self.http.request("POST",self.url,
                {"Content-Type":"application/json; charset=UTF-8"},
                json.dumps({"text":message},ensure_ascii=False).encode())
            if not 200 <= status < 300:
                return False
            ack=chat.decode_json(body)
            name=ack.get("name") if isinstance(ack,dict) else None
            return isinstance(name,str) and bool(re.fullmatch(
                r"spaces/"+re.escape(self.parsed.path.split("/")[3])+r"/messages/[A-Za-z0-9._~-]{1,256}",name))
        except ERRORS:
            return False


class HeartbeatOnce:
    def __init__(self,url,http=None):
        try:
            p=urlsplit(url)
            documented = p.path == "/hb/" and re.fullmatch(r"s=[A-Za-z0-9_-]+", p.query)
            legacy = not p.query and re.fullmatch(r"/[A-Za-z0-9_-]+", p.path)
            if (p.scheme!="https" or p.netloc!="sm.hetrixtools.net" or "#" in url
                or not (documented or legacy)):
                raise ValueError()
        except (TypeError,ValueError):
            raise chat.NotificationError("Invalid apex heartbeat endpoint") from None
        self.url=url
        self.http=http or chat.Http(timeout=5)

    def __call__(self):
        try:
            status,_,_=self.http.request("GET",self.url)
            return 200 <= status < 300
        except ERRORS:
            return False


def notice_message(item):
    payload=item["payload"]
    kind=item["kind"]
    if kind=="monthly":
        return payload["message"]
    stamp=datetime.fromtimestamp(payload["at"]/1000,timezone(timedelta(hours=8)))
    lines=["Managed apex DNS — recorded observation",
           f"Zone: {chat.DOMAIN}", f"Recorded: {stamp:%Y-%m-%d %H:%M:%S PHT}",
           "Historical evidence. Current DNS availability requires a separate check."]
    if kind=="routine":
        lines += [f"Operation epoch: {payload['epoch']}",
                  "Authoritative publication unconfirmed by this receipt."]
        for provider,label in (("cloudflare","Cloudflare"),("desec","deSEC")):
            changes=[]
            for family in ("A","AAAA"):
                d=payload["delta"][family][provider]
                for action in ("added","removed"):
                    if d[action]:
                        changes.append(f"  {family} {action}: "+", ".join(d[action]))
            if changes:
                lines += [label+" API — Verified for this change",*changes]
            else:
                lines.append(label+" — No managed address changes")
    elif kind=="bunny":
        event=payload["event"]
        label={"published":"Authoritative publication verified","restored":"Authoritative restoration verified",
               "stop":"Authoritative withdrawal verified","withdraw":"Automatic withdrawal verified",
               "https_failure":"Pinned HTTPS eligibility failure","https_recovery":"Pinned HTTPS eligibility recovery"}[event["kind"]]
        lines += [f"Bunny {event['rrtype']}: {label}"]
        for name in ("records","added","removed"):
            if event[name]:
                lines.append(f"{name}: "+", ".join(event[name]))
    else:
        raise chat.NotificationError("Legacy uncertain alert requires review")
    lines.append("Source: "+REPO)
    return "\n".join(lines)


class Reporter:
    """Owner-scoped reporting seam, called separately from the DNS writer lock."""
    def __init__(self,rpc,*,send_chat,heartbeat,read_controls,
                 monthly_authorized=lambda:False,clock=lambda:datetime.now(timezone.utc)):
        self.rpc,self.send_chat,self.heartbeat=rpc,send_chat,heartbeat
        self.read_controls,self.clock=read_controls,clock
        self.monthly_authorized=monthly_authorized
        self.switch=warm_reporting.Delivery(rpc,current=lambda work:self.target_status(work)=="current",
                                            deliver=self.deliver_switch)

    def observed_state(self,work):
        control=self.read_controls()
        self.rpc({"op":"observe","control":control})
        state=self.rpc({"op":"status"})
        return state if control==work.control==state["observed"] else None

    def current(self,work):
        return self.observed_state(work) is not None

    def target_status(self,work):
        state=self.observed_state(work)
        if state is None:
            return "superseded"
        try:
            # Compare both verified journal entries without DNS provider clients.
            if state["active"] is not None:
                return "unknown"
            last=state["last"]
            if not last or last["outcome"]!="verified" or last["epoch"]<work.epoch:
                return "unknown"
            plan=last["plan"]
            targets=plan["journal"]["targets"]
            for provider in ("cloudflare","desec"):
                if (last["stages"][provider]!="verified" or
                        warm_reporting.digest(targets[provider])!=plan["targets"][provider]):
                    return "unknown"
            pair=targets["desec"]
            if any((apex_switch.VALIDATE[k](pair[k]["records"]) if pair[k] else ())!=work.targets["desec"][k]
                   or (pair[k] and pair[k]["ttl"]!=apex_switch.TTL) for k in apex_switch.VALIDATE):
                return "changed"
            rows=targets["cloudflare"]
            cf={k:apex_switch.VALIDATE[k]([ip for ip,r in rows.items() if r["type"]==k])
                for k in apex_switch.VALIDATE}
            return "current" if cf==work.targets["cloudflare"] else "changed"
        except ERRORS:
            return "unknown"

    def deliver_switch(self,work,stage,seconds,operational):
        number=work.receipt["operation"]["issue"]
        text=render_publication(work.receipt,stage,seconds,operational,
                                REPO+f"/issues/{number}",self.clock(),cloudflare_gate=True)
        return self.send_chat(text.replace("Run: ","Control issue: ")+f"\nWarm operation epoch: {work.epoch}")

    def switch_page(self,after=0,**options):
        """Use a separate reporting executor; a publication wait never holds the writer lock."""
        epochs=self.switch.pending(after)
        results=[]
        for epoch in epochs:
            try:
                results.append((epoch,self.switch_one(epoch,**options)))
            except ERRORS:
                results.append((epoch,"held"))
        return (epochs[-1] if epochs else 0),tuple(results)

    def observe_switch(self,epoch,*,on_stage=lambda:None,**options):
        """Persist signed DNS observation stages independently of Chat transport."""
        item=self.rpc({"op":"report-get","epoch":epoch})
        work=warm_reporting.recover(item)
        observed=item.get("observations",{})
        if any(stage in observed for stage in ("full","escalated","superseded","target_changed")):
            return "observed"
        if not work.publication and "api" in observed:
            return "api-only"
        age=(self.clock()-chat.parsed_time(work.receipt["operation"]["event_at"])).total_seconds()
        api_seconds=work.receipt["operation"]["api_verified_seconds"]
        require(age>=api_seconds,"Invalid report clock")
        def record(stage,seconds,operational):
            result=self.rpc({"op":"report-observe","epoch":epoch,"stage":stage,
                             "seconds":seconds,"operational":operational})
            require(result["stage"]==stage,"Observation persistence unconfirmed")
            on_stage()
        status=self.target_status(work)
        if status in ("superseded","changed"):
            record("superseded" if status=="superseded" else "target_changed",age,False)
            return status
        if status!="current":
            return "held-unknown"
        record("api",api_seconds,False)
        if not work.publication:return "api-only"
        # Include initial live API checks and durable API-stage persistence in
        # the event-to-foreground time, not just the subsequent DNS probes.
        age=(self.clock()-chat.parsed_time(work.receipt["operation"]["event_at"])).total_seconds()
        require(age>=api_seconds,"Invalid report clock")
        return warm_reporting.observe_publication(work,still_current=lambda:self.current(work),
                emit=record,elapsed=age,target_status=lambda:self.target_status(work),**options)

    def deliver_observed(self,epoch):
        """Only send persisted evidence; never probe authorities in the sender."""
        item=self.rpc({"op":"report-get","epoch":epoch})
        if any(v["status"]=="in-flight" for v in item["delivery"].values()):
            return "held-uncertain"
        observed=item.get("observations",{})
        if not observed:return "awaiting-observation"
        work=warm_reporting.recover(item)
        status=self.target_status(work)
        if status in ("superseded","changed"):
            stage="superseded" if status=="superseded" else "target_changed"
            if stage not in observed:
                age=(self.clock()-chat.parsed_time(work.receipt["operation"]["event_at"])).total_seconds()
                observed[stage]=self.rpc({"op":"report-observe","epoch":epoch,"stage":stage,
                                          "seconds":age,"operational":False})
            stages=[stage]
        elif status=="current":
            # Historical terminal stages take precedence over older success.
            stages=[x for x in ("superseded","target_changed") if x in observed]
            if not stages:stages=list(observed)
        else:return "held-unknown"
        for stage in stages:
            if item["delivery"].get(stage,{}).get("status")=="acknowledged":continue
            proof=observed[stage]
            result=self.switch.send(epoch,stage,proof["seconds"],proof["operational"])
            if result!="acknowledged":return result
        return "observed-delivered"

    def deliver_switch_page(self,after=0):
        epochs=self.switch.pending(after)
        for epoch in epochs:
            try:self.deliver_observed(epoch)
            except ERRORS:pass
        return epochs[-1] if epochs else 0

    def switch_one(self,epoch,**options):
        item=self.rpc({"op":"report-get","epoch":epoch})
        work=warm_reporting.recover(item)
        if any(v["status"]=="in-flight" for v in item["delivery"].values()):
            return "held-uncertain"
        status=self.target_status(work)
        age=(self.clock()-chat.parsed_time(work.receipt["operation"]["event_at"])).total_seconds()
        if status in ("superseded","changed"):
            stage="superseded" if status=="superseded" else "target_changed"
            return self.switch.send(epoch,stage,age)
        if status!="current":
            return "held-unknown"
        return self.switch.process(epoch,still_current=lambda:self.current(work),
             target_status=lambda:self.target_status(work),now=self.clock(),**options)

    def import_legacy_chat(self,github,*,incumbent_fenced):
        """Explicit migration only; never replay an old pending Chat artifact."""
        require(incumbent_fenced(),"Legacy Chat delivery must be independently fenced")
        saved,_=github.restore()
        if saved is None:
            return 0
        chat.validate_saved(saved)
        state=self.rpc({"op":"status"})
        count=0
        for event in saved["pending"]:
            require(incumbent_fenced(),"Legacy Chat fence changed")
            result=self.rpc({"op":"notification-import","epoch":state["epoch"],"control":state["observed"],
                "event_id":event["id"],"observed_at":int(chat.parsed_time(event["observed_at"]).timestamp()*1000),
                "message":event["message"]})
            require(result["imported"] is True,"Legacy notification import unconfirmed")
            count+=1
        return count

    def collect(self):
        result=self.rpc({"op":"checkpoint-get"})
        cp=result["checkpoint"]
        if cp is None or result["active"]:
            return 0
        r=self.rpc({"op":"notification-collect","epoch":result["epoch"],"control":result["control"],
                    "generation":cp["generation"]})
        return r["collected"]

    def notice(self,seq):
        item=self.rpc({"op":"notification-get","seq":seq})
        if item["status"]!="pending":
            return item["status"]
        if item["kind"]=="monthly" and not self.monthly_authorized():
            return "held-monthly-owner"
        message=notice_message(item)
        claim=self.rpc({"op":"notification-begin","seq":seq})
        if self.rpc({"op":"status"})["owner"]!=claim["actor"] or (item["kind"]=="monthly" and not self.monthly_authorized()):
            return "held-uncertain"
        if self.send_chat(message) is not True:
            return "held-uncertain"
        ack=self.rpc({"op":"notification-ack","seq":seq,"claim":claim["claim"]})
        require(ack["acknowledged"] is True,"Notification acknowledgement unconfirmed")
        return "acknowledged"

    def drain(self,after=0):
        """Bounded page, returning a cursor so held rows never starve later work."""
        items=self.rpc({"op":"notification-list","after":after})["items"]
        results=[]
        for item in items:
            try:
                results.append((item["seq"],self.notice(item["seq"])))
            except ERRORS:
                results.append((item["seq"],"held"))
        return (items[-1]["seq"] if items else 0),tuple(results)

    def scheduled(self,outcome):
        """Only the scheduler calls this; never a START/STOP webhook."""
        proof=outcome.cycle if outcome.status in VERIFIED else None
        if outcome.status in ("standby","busy","not-due"):
            return "skipped"
        status="verified" if proof else "held"
        proof=proof or {"epoch":None,"control":None,"generation":None,"saved_at":None}
        try:
            r=self.rpc({"op":"cycle-record","status":status,"duration_ms":round(outcome.elapsed*1000),**proof})
            if not r["heartbeat"]:
                return "no-heartbeat"
            # A fresh revision supersedes the completed scheduled cycle.
            state=self.rpc({"op":"status"})
            if (state["owner"]!=r["actor"] or state["epoch"]!=proof["epoch"] or state["active"] is not None or
                state["observed"]!=proof["control"] or state["applied"]!=proof["control"]
                or self.read_controls()!=proof["control"]):
                return "held-uncertain"
            if self.heartbeat() is not True:
                return "held-uncertain"
            ack=self.rpc({"op":"cycle-ack","minute":r["minute"],"claim":r["claim"]})
            return "acknowledged" if ack["acknowledged"] is True else "held-uncertain"
        except ERRORS:
            return "held"


def prepare_month(reporter,github,*,warm_from):
    """Combine pre-cutover legacy daily and post-cutover warm telemetry.

    Cutover boundary must be an explicitly verified UTC day boundary, not an
    inferred date. Retain the independent DNSSEC monitor's daily rollups.
    """
    now=reporter.clock()
    if now.day!=1 or not reporter.monthly_authorized():
        return "not-due-or-fenced"
    start,end=monthly_report.period(now)
    month=start.strftime("%Y-%m")
    if github.report_artifact("sam-dns-monthly-sent-"+month):
        return "legacy-already-acknowledged"
    legacy={d["day"]:d for d in monthly_report.read_month(github,start,end)}
    warm={d["day"]:d for d in reporter.rpc({"op":"notification-month","month":month})["days"]}
    from datetime import timedelta
    rows=[]; apex_days=0; dnssec_days=0; warm_days=0
    day=start
    while day<end:
        key=day.isoformat(); old=legacy.get(key); new=warm.get(key)
        row={"apex":monthly_report.run_stats({}),"dnssec":monthly_report.run_stats({}),
             "changes":{"A":[0,0],"AAAA":[0,0]},"changed_runs":0,"statuses":{}}
        if old:
            row.update(dnssec=old["dnssec"],statuses=old["statuses"]);dnssec_days+=1
        if day<warm_from and old:
            row.update(apex=old["apex"],changes=old["changes"],changed_runs=old["changed_runs"]);apex_days+=1
        elif day>=warm_from and new:
            row.update(apex={"runs":new["samples"],"ok":new["verified"],"errors":new["held"],
                        "in_progress":0,"duration_count":new["samples"],"total_ms":new["duration_ms"],
                        "max_ms":new.get("max_ms",0)},changes=new["changes"],changed_runs=new["changed_runs"])
            apex_days+=1;warm_days+=1
        if old or new and day>=warm_from:
            rows.append(row)
        day+=timedelta(days=1)
    message=monthly_report.format_report(now,start,end,rows).replace(
        "available daily GitHub Actions rollups","available legacy GitHub Actions and warm-controller daily rollups")
    message+=f"\nManaged apex coverage: {apex_days}/{(end-start).days} days ({warm_days} warm). DNSSEC coverage: {dnssec_days}/{(end-start).days} days."
    message+="\nWarm run totals are recorded scheduled samples only; missing samples are not successes. Warm changes count verified managed address-membership changes on each provider."
    if not reporter.monthly_authorized() or github.report_artifact("sam-dns-monthly-sent-"+month):
        return "held-monthly-owner"
    return reporter.rpc({"op":"notification-monthly","month":month,"message":message})["queued"]

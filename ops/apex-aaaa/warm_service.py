"""Long-running apex controller driver; draft only, no automatic enrollment.

A single control loop owns runtime execution. Authenticated webhooks only set
a coalesced wake hint; fresh issue reads remain authoritative. Separate bounded
threads handle heartbeat, switch publication and routine notifications.
No live route, credential or provider is enabled by importing this module.
"""
from collections import OrderedDict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from threading import BoundedSemaphore, Event, Lock, Thread
from time import monotonic
import re

import warm_shadow
import controller as dns
from warm_notifications import VERIFIED

WEBHOOK_PATH="/github-apex"
POLL=60.0
REPLAY_CAP=1024
EVENT_MAX_AGE=600.0
MAX_HTTP=4
HTTP_TIMEOUT=3.0
REPORT_INTERVAL=60.0
STOP_TIMEOUT=8.0
FRESH_SECONDS=90.0  # same deadline used by resident_shadow


class CycleHealth:
    """Process-local observations only. No RPC, secrets, authority or automatic restart."""
    def __init__(self,clock):
        self.clock=clock
        self.lock=Lock()
        self.started=self.verified=self.acknowledged=None
        self.ticket=0
        self.standby=False
        self.incident=None
        self.held_families=()

    def begin(self):
        with self.lock:
            self.ticket+=1
            self.started=self.clock()
            return self.ticket

    def invalidate(self,standby=False):
        with self.lock:
            self.ticket+=1
            self.standby=standby
            self.verified=self.acknowledged=None

    def finish(self,ticket,outcome):
        with self.lock:
            if ticket!=self.ticket:
                return
            self.standby=outcome.status=="standby"
            if outcome.status in VERIFIED and outcome.cycle:
                self.verified=self.started
                # Keep a safe, acknowledged inventory heartbeat distinct
                # from full DNS readiness. A repeated hold cannot recover it.
                self.held_families=outcome.held_families
                if self.held_families or self.incident is not None:
                    self.acknowledged=None
            else:
                self.verified=self.acknowledged=None

    def current(self,ticket):
        with self.lock:
            return ticket==self.ticket and 0<=self.clock()-self.started<POLL

    def receipt(self,ticket,result):
        with self.lock:
            if ticket!=self.ticket:
                return
            # A late response must not advance the evidence clock.
            if (result=="acknowledged" and not self.held_families and self.verified==self.started and
                    self.started is not None and 0<=self.clock()-self.started<POLL):
                self.acknowledged=self.started
            else:
                self.acknowledged=None

    def _status(self,now):
        if self.started is None:
            return "starting"
        if not 0<=now-self.started<=FRESH_SECONDS:
            return "scheduler-stale"
        if self.standby:
            return "standby"
        if self.verified is None or not 0<=now-self.verified<=FRESH_SECONDS:
            return "verification-pending"
        if self.held_families:
            return {("A",):"ipv4-held",("AAAA",):"ipv6-held"}.get(
                self.held_families,"dual-stack-held")
        if self.acknowledged is None or not 0<=now-self.acknowledged<=FRESH_SECONDS:
            return "heartbeat-pending"
        return "ready"

    def status(self):
        with self.lock:
            return self._status(self.clock())

    def transition(self):
        # Suppress transient dispatch jitter. Report a single incident and
        # only clear it on a fresh verified, acknowledged scheduled cycle.
        with self.lock:
            now=self.clock()
            status=self._status(now)
            if status in ("standby","starting"):
                self.incident=None
            elif status=="ready":
                if self.incident is not None:
                    reported=self.incident[1]
                    self.incident=None
                    if reported:
                        return "cycle-recovered"
            else:
                since,reported=self.incident or (now,False)
                if not reported and (status=="scheduler-stale" or now-since>=FRESH_SECONDS):
                    self.incident=(since,True)
                    return "cycle-"+status
                self.incident=(since,reported)


class Service:
    """All remote decisions remain in runtime/report/coordinator adapters.

    No in-memory state is a durability claim: an interrupted reservation or
    notification is settled independently by the shared coordinator.
    """
    def __init__(self, runtime, reporter, *, rpc, actor, secret, log=lambda _:None,
                 clock=monotonic, wall=lambda:datetime.now(timezone.utc),
                 poll=POLL, report_interval=REPORT_INTERVAL, notice_reporter=None, heartbeat_reporter=None, probes=None):
        if (actor not in ("actions","northflank") or not isinstance(secret,bytes)
                or len(secret)<32 or poll<=0 or report_interval<=0):
            raise ValueError("Invalid warm service configuration")
        self.runtime,self.reporter,self.rpc,self.actor=runtime,reporter,rpc,actor
        self.notice_reporter=notice_reporter if notice_reporter is not None else reporter
        self.heartbeat_reporter=heartbeat_reporter if heartbeat_reporter is not None else reporter
        self.secret,self.log,self.clock,self.wall=secret,log,clock,wall
        self.probes=probes
        self.poll_period,self.report_interval=poll,report_interval
        self.stop=Event()
        self.control_hint,self.switch_hint,self.notice_hint,self.beat_hint,self.switch_interrupt=(Event() for _ in range(5))
        self.lock=Lock()
        self.seen=OrderedDict()
        self.beat=None
        self.beat_busy=False
        self.cycles=CycleHealth(clock)
        self.threads=[]
        self.started=False

    def admit(self,headers,body):
        if self.stop.is_set():
            return 503
        status,evidence=warm_shadow.event_evidence(self.secret,headers,body,self.wall())
        if status!=204 or not evidence:
            return status
        if evidence["event_to_receiver_seconds"]>EVENT_MAX_AGE:
            # A missed/old delivery is reconciled by the regular issue read.
            return 204
        with self.lock:
            if evidence["delivery"] not in self.seen:
                self.seen[evidence["delivery"]]=None
                if len(self.seen)>REPLAY_CAP:
                    self.seen.popitem(last=False)
                if self.probes is not None:self.probes.wake()
                self.control_hint.set()
        return 204  # admission only, never a DNS completion receipt

    def emit(self,label):
        # Callers supply fixed labels. No request body, keys, URLs or tracebacks.
        try:
            self.log(label)
        except Exception:
            pass

    def own(self):
        state=self.rpc({"op":"status"})
        return state["owner"]==self.actor and state["active"] is None

    def start(self):
        if self.started or self.stop.is_set():
            raise RuntimeError("Service instance cannot be restarted")
        if self.actor=="northflank" and self.probes is not None:
            self.probes.ensure_hot()
        self.started=True
        for name,fn in (("control",self.control_loop),("heartbeat",self.heartbeat_loop),
                        ("monitor",self.monitor_loop),
                        ("switch",self.switch_loop),("notice",self.notice_loop)):
            t=Thread(target=self.protect,args=(name,fn),name="apex-"+name,daemon=True)
            self.threads.append(t);t.start()

    def protect(self,name,fn):
        try:
            fn()
        except Exception:
            # Unexpected loop death must not leave a deceptive health status.
            self.emit(name+"-loop-failed")
            self.request_stop()

    def request_stop(self):
        self.stop.set()
        if self.probes is not None:self.probes.close()
        for hint in (self.control_hint,self.switch_hint,self.notice_hint,self.beat_hint,self.switch_interrupt):
            hint.set()

    def close(self,timeout=STOP_TIMEOUT):
        self.request_stop()
        deadline=self.clock()+timeout
        for t in self.threads:
            t.join(max(0,deadline-self.clock()))
        # An uncompleted RPC/request is NOT canceled or rolled back by this.
        result=not any(t.is_alive() for t in self.threads)
        if not result:self.emit("shutdown-in-flight-held")
        return result

    def alive(self):
        return self.started and not self.stop.is_set() and all(t.is_alive() for t in self.threads)

    def ready(self):
        return (self.alive() and self.cycles.status()=="ready"
                and (self.actor!="northflank" or self.probes is None or self.probes.hot_ready()))

    def monitor_loop(self):
        while not self.stop.wait(5):
            if self.actor=="northflank" and self.probes is not None:
                self.probes.maintain_hot()
            label=self.cycles.transition()
            if label:
                self.emit(label)

    def control_loop(self):
        due=self.clock()
        while not self.stop.is_set():
            # Consume the hint BEFORE execution, so events received in-flight
            # survive as one new hint. No backlog or catch-up storms.
            self.control_hint.clear()
            now=self.clock()
            scheduled=now>=due
            if scheduled:
                ticket=self.cycles.begin()
                due=now+self.poll_period
            try:
                outcome=self.runtime.tick(scheduled=scheduled)
                if outcome.status in ("api-verified","api-verified-report-held"):
                    self.switch_hint.set();self.switch_interrupt.set();self.notice_hint.set()
                    # Continue with one fresh vector: one operation at a time,
                    # STOP priority, never assume the event requested a write.
                    self.control_hint.set()
                if outcome.status in ("superseded", "discovery-superseded"):
                    # Fresh vector evidence, not an untrusted webhook decision.
                    self.control_hint.set()
                if scheduled:
                    self.cycles.finish(ticket,outcome)
                    with self.lock:
                        self.beat=(ticket,outcome)
                        self.beat_hint.set()
                elif outcome.status!="idle":
                    self.cycles.invalidate(outcome.status=="standby")
                if outcome.status in {"held","held-unsettled","held-eligibility","superseded","discovery-superseded"}:
                    self.emit("control-"+outcome.status)
            except Exception:
                self.cycles.invalidate()
                self.emit("control-held")
            # A successful operation may have set another hint. A failed
            # operation is never automatically retried immediately.
            if scheduled and self.clock()>=due:
                due+=((self.clock()-due)//self.poll_period+1)*self.poll_period
            self.control_hint.wait(max(0,due-self.clock()))

    def heartbeat_loop(self):
        while not self.stop.is_set():
            self.beat_hint.wait(self.report_interval)
            with self.lock:
                self.beat_hint.clear();value=self.beat;self.beat=None
                self.beat_busy=value is not None
            if self.stop.is_set():break
            if value is not None:
                ticket,outcome=value
                result=None
                try:
                    if self.cycles.current(ticket):
                        result=self.heartbeat_reporter.scheduled(outcome)
                except Exception:
                    self.emit("heartbeat-held")
                finally:
                    self.cycles.receipt(ticket,result)
                    with self.lock:self.beat_busy=False
                    self.notice_hint.set()

    def switch_loop(self):
        cursor=0
        while not self.stop.is_set():
            self.switch_hint.clear()
            try:
                if self.own():
                    page=self.reporter.switch.pending(cursor)
                    for epoch in page:
                        if self.stop.is_set():break
                        cursor=epoch
                        try:
                            # A cooperative wait exits on shutdown. Durable
                            # stage claims/readbacks survive a process kill.
                            self.reporter.observe_switch(epoch,wait=self.publication_wait,on_stage=self.notice_hint.set)
                        except Exception:
                            self.emit("switch-report-held")
                    if not page:cursor=0
            except Exception:
                self.emit("switch-report-held")
            self.switch_hint.wait(self.report_interval)

    def publication_wait(self,seconds):
        self.switch_interrupt.wait(max(0,seconds))
        self.switch_interrupt.clear()
        if self.stop.is_set():
            raise dns.ControllerError("Publication observer stopped")

    def notice_loop(self):
        cursor,switch_cursor=0,0
        while not self.stop.is_set():
            signaled=self.notice_hint.is_set()
            self.notice_hint.clear()
            if signaled:switch_cursor=0
            try:
                if self.own():
                    # Prefer heartbeat admission before changing checkpoint
                    # generation. Remote CAS still protects a concurrent race.
                    with self.lock: collect=self.beat is None and not self.beat_busy
                    if collect:self.notice_reporter.collect()
                    switch_cursor=self.notice_reporter.deliver_switch_page(switch_cursor)
                    cursor,_=self.notice_reporter.drain(cursor)
            except Exception:
                self.emit("notice-held")
            self.notice_hint.wait(self.report_interval)


class Server(ThreadingMixIn,HTTPServer):
    """Bound concurrent HTTP handlers; excess sockets are refused, not queued."""
    daemon_threads=True
    block_on_close=False
    request_queue_size=8
    allow_reuse_address=True

    def __init__(self,address,service):
        self.service=service
        self.slots=BoundedSemaphore(MAX_HTTP)
        super().__init__(address,Handler)

    def get_request(self):
        sock,address=super().get_request()
        sock.settimeout(HTTP_TIMEOUT)
        return sock,address

    def process_request(self,request,client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self,request,client_address):
        try:
            super().process_request_thread(request,client_address)
        finally:
            self.slots.release()

    def handle_error(self,*_):
        self.service.emit("ingress-held")


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_):
        pass

    def finish_with(self,code):
        self.close_connection=True
        self.send_response(code)
        self.send_header("Content-Length","0")
        self.send_header("Cache-Control","no-store")
        self.end_headers()

    def do_GET(self):
        if self.path=="/ready" and self.server.server_address[0]=="127.0.0.1":
            svc=self.server.service
            self.finish_with(204 if svc.ready() else 503)
        elif self.path!="/health":
            self.finish_with(404)
        else:
            # Process liveness, NOT DNS eligibility or provider authority.
            self.finish_with(204 if self.server.service.alive() else 503)

    def do_POST(self):
        if self.path!=WEBHOOK_PATH:
            self.finish_with(404);return
        try:
            names=("Content-Length","X-Hub-Signature-256","X-GitHub-Event","X-GitHub-Delivery")
            if self.headers.get("Transfer-Encoding") is not None or any(
               len(self.headers.get_all(n,[]))!=1 for n in names):
                self.finish_with(400);return
            length=self.headers["Content-Length"]
            if not re.fullmatch(r"[0-9]{1,6}",length) or not 1<=int(length)<=warm_shadow.MAX_BODY:
                self.finish_with(413);return
            remaining=int(length);data=bytearray();deadline=monotonic()+HTTP_TIMEOUT
            while remaining:
                if monotonic()>=deadline:raise TimeoutError()
                part=self.rfile.read1(min(remaining,8192))
                if not part:raise ValueError()
                data.extend(part);remaining-=len(part)
            self.finish_with(self.server.service.admit(self.headers,bytes(data)))
        except (OSError,ValueError,TypeError,KeyError):
            self.finish_with(400)

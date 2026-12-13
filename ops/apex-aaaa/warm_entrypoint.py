"""Candidate Northflank process entry point, not a deployment or activation.

No credentials are inferred or retrieved. Starting requires an explicit
enrolled-service marker and dedicated credentials; the remote coordinator
must already have independently admitted exactly one writer. This code
never enrolls, seeds, recovers ambiguous provider effects or grants ownership.
Monthly sender migration remains a separately approved operation.
"""
import argparse
import os
import signal
import sys
from threading import Thread

import requests

import apex_switch
import apex_ipv4
import chat_notify
import controller as dns
import dual_controller
import ipv6_witness
import ordinary_state
import warm_admission
import warm_checkpoint
import warm_notifications
import warm_provider_adapters as adapters
import warm_routine
import warm_probe
import warm_runtime
import warm_service
from desec_bulk_transport import BulkTransport

MODE="SAM_APEX_WARM_MODE"
ENROLLED="northflank-enrolled"
NAMES=("SAM_APEX_ISSUE_READ_TOKEN","SAM_APEX_RECOVERY_TOKEN","SAM_APEX_CF_TOKEN",
       "SAM_APEX_DESEC_BULK_TOKEN","SAM_APEX_DESEC_READ_TOKEN","SAM_APEX_COORDINATOR_ORIGIN",
       "SAM_APEX_COORDINATOR_HMAC","SAM_APEX_WEBHOOK_SECRET","SAM_APEX_CHAT_WEBHOOK",
       "SAM_APEX_HEARTBEAT_URL")
# Production sender/workflow identity must not accidentally be borrowed.
LEGACY=("GITHUB_TOKEN","CLOUDFLARE_APEX_AAAA_TOKEN","DESEC_APEX_BULK_TOKEN",
        "DESEC_APEX_AAAA_TOKEN","GOOGLE_CHAT_WEBHOOK_URL")


def configuration(env):
    if (env.get(MODE)!=ENROLLED or env.get("GITHUB_ACTIONS")=="true" or
            env.get("APEX_DISTRIBUTED_STOP_PRIORITY")=="true" or
            any(env.get(k) for k in LEGACY)):
        raise dns.ControllerError("Explicit isolated Northflank enrollment required")
    values={k:env.get(k) for k in NAMES}
    if any(not isinstance(v,str) or not v or any(c in v for c in "\r\n") for v in values.values()):
        raise dns.ControllerError("Dedicated warm service configuration incomplete")
    # No shared issue-reader/recovery writer or deSEC read/write credential.
    if (values[NAMES[0]]==values[NAMES[1]] or values[NAMES[3]]==values[NAMES[4]]
            or len(values[NAMES[7]].encode())<32):
        raise dns.ControllerError("Dedicated scoped identities required")
    if not (env.get(ipv6_witness.ENABLE)=="true" and ipv6_witness.selected_profile(env)==
            (ipv6_witness.NF_PROVIDER,ipv6_witness.NF_INVOKER)):
        raise dns.ControllerError("Qualified Northflank IPv6 witness profile required")
    return values


def build(env, *, log=lambda _:None):
    """Construct exact real adapters, no network on construction."""
    v=configuration(env)
    issue,recovery,cf,bulk,dsread,origin,key,webhook,chat,beat=(v[k] for k in NAMES)
    rpc=warm_admission.WriterRPC(origin,actor="northflank",key=key)
    def states():
        return warm_admission.read_states(issue)
    def controls():
        return warm_admission.validated_vector(states())

    def providers():
        # Each executor owns its sessions. Store timing history is bounded
        # for a process that remains warm indefinitely.
        store=ordinary_state.Store(requests.Session(),recovery)
        from collections import deque
        store.timings_ms=deque(maxlen=128)
        return adapters.Providers(dual_controller.Cloudflare(cf,read_attempts=1),
                    BulkTransport(bulk,requests.Session(),requests.RequestException),store)

    probes=warm_probe.Supervisor(controls,env)
    writer=providers()
    durable=warm_checkpoint.Durable(rpc,providers=writer,read_controls=controls)
    def checkpoint():
        return durable.load(controls())["payload"]
    def history(number):
        saved=checkpoint()
        if number==4:
            return {ip for k in ("A","AAAA") for ip in (saved[k]["desec_managed"] or ())}
        if number==25:
            b=saved["bunny"]
            return set(b["published"])|{ip for group in b["reported_publication"].values() for ip in group}
        raise dns.ControllerError("Unknown managed history group")

    def discover(number, control):
        if number!=4:
            raise dns.ControllerError("Bunny must use the budgeted durable START route")
        saved=durable.load(control)["payload"]
        # Bounded configuration GETs remain with the credentialed parent.
        # The read-only child can be killed without touching a provider write.
        apex_switch.cloudflare_start_ready(cf)
        return probes.run("cf-start", {"checkpoint":{k:saved[k] for k in ("A","AAAA")}}, control=control)

    def minimum_ttl():
        with requests.Session() as session:
            return dns.DeSEC(dsread,session=session,read_attempts=1).minimum_ttl()
    planner=warm_routine.ManagedPlanner(providers=writer,read_states=states,
            load_checkpoints=checkpoint,source_ready=writer.cf.source_ready,minimum_ttl=minimum_ttl,
            verify_bunny_mirror=apex_ipv4.verify_publication,now=chat_notify.utcnow,
            durable=durable,start_token=cf,probes=probes)
    runtime=warm_runtime.Runtime(actor="northflank",rpc=rpc,read_states=states,
            reserved=adapters.Reserved(rpc,controls,writer),discover_managed=None,
            managed_history=history,managed_plan=planner,controlled_discover=discover)
    def reporter():
        return warm_notifications.Reporter(rpc,send_chat=warm_notifications.ChatOnce(chat),
              heartbeat=warm_notifications.HeartbeatOnce(beat),read_controls=controls,
              providers=providers())  # monthly_authorized remains false
    return warm_service.Service(runtime,reporter(),rpc=rpc,actor="northflank",
                secret=webhook.encode(),log=log,notice_reporter=reporter(),heartbeat_reporter=reporter(),probes=probes)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-config",action="store_true")
    parser.add_argument("--serve-enrolled",action="store_true")
    args=parser.parse_args(argv)
    if args.check_config==args.serve_enrolled:
        parser.error("Choose exactly one explicit mode")
    try:
        service=build(os.environ,log=lambda s:print(s,flush=True))
        port=int(os.environ.get("PORT","8080"))
        if not 1<=port<=65535:
            raise ValueError()
        if args.check_config:
            print("Warm configuration shape validated; no network or ownership check performed.")
            return 0
        server=warm_service.Server(("0.0.0.0",port),service)
    except Exception:
        print("Warm service configuration rejected",file=sys.stderr,flush=True)
        return 2
    def shutdown(*_):
        service.request_stop()
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,shutdown)
    serving=Thread(target=server.serve_forever,kwargs={"poll_interval":0.25},daemon=True)
    try:
        service.start();serving.start()
        service.stop.wait()
    finally:
        if serving.is_alive():server.shutdown()
        server.server_close()
        drained=service.close()
    return 0 if drained else 1


if __name__=="__main__":
    raise SystemExit(main())

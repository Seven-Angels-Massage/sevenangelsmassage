"""Prebuilt broker-runtime candidate, deliberately not enrolled.

Only explicit dependency injection is supported until a private production
broker and its caller identity are independently qualified. No direct writer
configuration, test credentials, network route or automatic enrollment.
"""
from dataclasses import dataclass
import sys
import re
from copy import deepcopy
from time import monotonic

from warm_admission import PrivateBrokerRPC, validated_vector
from warm_checkpoint import validated
from warm_provider_adapters import digest

from warm_broker import BrokerReserved, read_only
from warm_checkpoint import Durable
from warm_notifications import Reporter
from warm_routine import ManagedPlanner
from warm_runtime import Runtime
from warm_service import Service


@dataclass
class Components:
    durable: Durable
    planner: ManagedPlanner
    runner: BrokerReserved
    runtime: Runtime
    reporter: Reporter
    probes: object
    rpc: object
    actor: str

    def prewarm(self):
        """Explicit opt-in during resident startup, before serving requests."""
        if self.actor != "northflank":
            raise ValueError("Preloading is resident-only")
        self.probes.prewarm()

    def service(self, *, secret, **options):
        return Service(self.runtime, self.reporter, rpc=self.rpc,
                       actor=self.actor, secret=secret, probes=self.probes, **options)


def assemble(*, actor, rpc, providers, read_states, read_controls, probes,
             controlled_discover, managed_history, source_ready, minimum_ttl,
             verify_bunny_mirror, now, start_token, send_chat, heartbeat,
             witnesses=None, rc2_planner=None, publication_history=None, retirement_only=False):
    """Use authenticated broker RPC and read-only inventory for every component."""
    if actor not in ("actions", "northflank"):
        raise ValueError("Invalid broker actor")
    readers = read_only(providers)
    durable = Durable(rpc, providers=readers, read_controls=read_controls)
    if retirement_only and publication_history is None:
        raise ValueError("Background retirement needs signed publication history")
    if publication_history is not None:
        if witnesses is None or rc2_planner is not None:
            raise ValueError("Ambiguous RC2 publication reader")
        from rc2_history import planner as make_planner
        rc2_planner = make_planner(providers=readers, durable=durable, witnesses=witnesses,
                                  history=publication_history, background=retirement_only)
    if witnesses is None and rc2_planner is not None:
        raise ValueError("RC2 requires both witness and routine capabilities")
    if witnesses is not None:
        # Only a reviewed direct-source planner may supply RC2 proposals.
        # Do not pre-run the legacy foreground Globalping / IPv6 paths.
        from rc2_planner import DirectPlanner
        planner = (DirectPlanner(providers=readers, durable=durable, witnesses=witnesses)
                   if rc2_planner is None else rc2_planner)
    else:
        planner = ManagedPlanner(providers=readers, read_states=read_states,
            load_checkpoints=lambda:None, source_ready=source_ready, minimum_ttl=minimum_ttl,
            verify_bunny_mirror=verify_bunny_mirror, now=now, durable=durable,
            start_token=start_token, probes=probes)
    runner = BrokerReserved(rpc, read_controls, readers)
    runtime = Runtime(actor=actor, rpc=rpc, read_states=read_states, reserved=runner,
        discover_managed=None, controlled_discover=controlled_discover,
        managed_history=managed_history, managed_plan=planner, witnesses=witnesses)
    reporter = Reporter(rpc, send_chat=send_chat, heartbeat=heartbeat,
                        read_controls=read_controls)
    return Components(durable, planner, runner, runtime, reporter, probes, rpc, actor)


@dataclass(frozen=True)
class StartupReceipt:
    actor: str
    epoch: int
    generation: int
    ordinary_digest: str
    checkpoint_digest: str


def inspect_startup(rpc, *, actor, read_states, expected_epoch, expected_ordinary,
                    clock=monotonic):
    """Check one cold start, before opening a listener. Never seed, wake or dispatch."""
    def check(ok):
        if not ok:
            raise ValueError("Controller startup held")

    try:
        start = clock()
        check(actor in ("actions", "northflank") and type(expected_epoch) is int
              and expected_epoch > 0 and isinstance(expected_ordinary, str)
              and re.fullmatch("[a-f0-9]{64}", expected_ordinary) and expected_ordinary != "0"*64)
        before = deepcopy(rpc({"op": "status"}))
        check(type(before["version"]) is int and before["version"] == 1 and before["owner"] == actor
              and type(before["epoch"]) is int and before["epoch"] == expected_epoch
              and before["active"] is None
              and before["ordinaryCheckpoint"]["digest"] == expected_ordinary)
        controls = validated_vector(read_states())
        check(before["observed"] == before["applied"] == controls)
        state = deepcopy(rpc({"op": "checkpoint-get"}))
        cp = state["checkpoint"]
        check(state["active"] is False and type(state["epoch"]) is int
              and state["epoch"] == expected_epoch and state["control"] == controls
              and cp["control"] == controls and type(cp["generation"]) is int
              and cp["generation"] > 0 and type(cp["epoch"]) is int
              and 0 < cp["epoch"] <= expected_epoch)
        validated(cp["payload"])
        # This receipt only attests cold-start consistency. A cycle with fresh
        # signed evidence and an acknowledged heartbeat is still required.
        check(digest(state) == digest(rpc({"op": "checkpoint-get"})))
        check(digest(before) == digest(rpc({"op": "status"})))
        # Issue edits can precede the broker's next wake. A stable broker
        # alone does not rule out a newly requested STOP during boot.
        check(validated_vector(read_states()) == controls)
        check(0 <= clock() - start <= 30)
        return StartupReceipt(actor, expected_epoch, cp["generation"], expected_ordinary, digest(cp))
    except Exception:
        raise ValueError("Controller startup held") from None


def stage_private(*, origin, actor, admission_key, read_states, expected_epoch,
                  expected_ordinary, expected_checkpoint):
    """Trusted deployment adapter. No environment/HTTP selection of host or keys.

    Only a receipt escapes. Even a matching checkpoint cannot start a writer.
    The installer supplies the origin and pins independently of the broker.
    """
    if not isinstance(expected_checkpoint, str) or not re.fullmatch("[a-f0-9]{64}", expected_checkpoint):
        raise ValueError("Controller startup held")
    rpc = PrivateBrokerRPC(origin, actor=actor, key=admission_key)
    receipt = inspect_startup(rpc, actor=actor, read_states=read_states,
                              expected_epoch=expected_epoch, expected_ordinary=expected_ordinary)
    if receipt.checkpoint_digest != expected_checkpoint:
        raise ValueError("Controller startup held")
    return receipt


def assemble_rc2(*, actor, witness_config, **components):
    """Same authenticated path for a resident or Actions host, with no legacy fallback."""
    from rc2_host import Host
    witnesses = Host(actor=actor, **witness_config)
    return assemble(actor=actor, witnesses=witnesses, **components)


def main(argv=None):
    # The image has no production installer or activation path.
    print("Broker candidate not enrolled; live execution disabled.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

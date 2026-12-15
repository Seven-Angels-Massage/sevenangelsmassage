"""Prebuilt broker-runtime candidate, deliberately not enrolled.

Only explicit dependency injection is supported until a private production
broker and its caller identity are independently qualified. No direct writer
configuration, test credentials, network route or automatic enrollment.
"""
from dataclasses import dataclass
import sys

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
             verify_bunny_mirror, now, start_token, send_chat, heartbeat):
    """Use authenticated broker RPC and read-only inventory for every component."""
    if actor not in ("actions", "northflank"):
        raise ValueError("Invalid broker actor")
    readers = read_only(providers)
    durable = Durable(rpc, providers=readers, read_controls=read_controls)
    planner = ManagedPlanner(providers=readers, read_states=read_states,
        load_checkpoints=lambda:None, source_ready=source_ready, minimum_ttl=minimum_ttl,
        verify_bunny_mirror=verify_bunny_mirror, now=now, durable=durable,
        start_token=start_token, probes=probes)
    runner = BrokerReserved(rpc, read_controls, readers)
    runtime = Runtime(actor=actor, rpc=rpc, read_states=read_states, reserved=runner,
        discover_managed=None, controlled_discover=controlled_discover,
        managed_history=managed_history, managed_plan=planner)
    reporter = Reporter(rpc, send_chat=send_chat, heartbeat=heartbeat,
                        read_controls=read_controls)
    return Components(durable, planner, runner, runtime, reporter, probes, rpc, actor)


def main(argv=None):
    # Even old direct-writer credentials and --serve-enrolled cannot activate
    # this candidate. A later reviewed change must provide the qualified RPC.
    print("Broker candidate not enrolled; live execution disabled.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

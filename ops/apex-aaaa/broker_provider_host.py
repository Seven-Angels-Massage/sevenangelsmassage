"""Private provider process assembly. Never package in a controller image.

Only trusted host wiring supplies authority, discovery and issue readers.
The coordinator consumes one durable send permit at the last guard, even
on a no-op. A timeout after that point holds the claim for reconciliation.
No automatic replay, controller callbacks, public listener or environment.
"""
from copy import deepcopy

import requests
from broker_private_plan import PrivatePlanner
from broker_providers import bind, STAGES
from warm_admission import validated_vector
from warm_provider_adapters import require


def assemble(credentials, *, authority, attest, read_states, managed_history,
             controlled_discover, routine_plan, session_factory=requests.Session):
    """authority must be a private, authenticated coordinator capability.

    snapshot() returns state plus the enrolled grants atomically. consume()
    must check owner, control, exact active plan, stage, and grants in one
    transaction. acknowledge() records terminal API success before readback.
    """
    def snapshot():
        state, grants = deepcopy(authority.snapshot())
        require(type(state) is dict and state.get("owner") in ("actions", "northflank") and
                type(grants) is dict and set(grants) == set(STAGES), "No private enrollment")
        return state, grants

    _, pinned = snapshot()
    def enrolled():
        current = snapshot()[1]
        require(current == pinned, "Private grant bundle changed")
        return current

    def ack(claim, grant):
        return grant == pinned[claim["stage"]] and authority.acknowledge(claim, dict(pinned)) is True

    providers = bind(credentials, attest=attest, enrolled=enrolled,
                     acknowledge=ack, session_factory=session_factory)
    require(enrolled() == pinned, "Grant drift at startup")

    def controls():
        return validated_vector(read_states())

    def prepare(actor, request):
        proposal = deepcopy(request)
        state, grants = snapshot()
        require(grants == pinned and actor == state["owner"] and state["active"] is None and
                proposal["op"] == "reserve" and proposal["epoch"] == state["epoch"],
                "Reservation unavailable")
        states = read_states()
        vector = validated_vector(states)
        require(vector == proposal["control"] == state["observed"], "Unobserved controls")
        def status(cmd):
            require(cmd == {"op":"status"}, "Planner must be read only")
            return deepcopy(state)
        planner = PrivatePlanner(status, controls, providers)
        pending = {n for n in states if vector[str(n)] != state["applied"][str(n)]}
        if proposal["kind"] == "switch":
            number = {"4":4, "25":25, "32":32}.get(proposal["issue"])
            require(number in pending, "No matching switch")
            start = states[number].state == "open"
            require(not start or all(states[k].state == "open" for k in pending), "STOP pending")
            desired, history = None, ()
            if number in (4, 25):
                history = managed_history(number)
                if start:
                    desired = controlled_discover(number, deepcopy(vector))
                    require(type(desired) is dict and set(desired) == {"A","AAAA"} and
                            all(desired.values()), "Missing managed START evidence")
            plan = planner.switch(number, states[number], desired=desired, history=history)
        else:
            require(not pending, "Switch pending")
            if proposal["kind"] == "ordinary-normal":
                plan = planner.ordinary_normal()
            else:
                require(proposal["kind"] == "routine", "Unknown private plan")
                p = routine_plan(deepcopy(vector))
                require(p.durable is not None and p.epoch == state["epoch"], "Unverified routine")
                plan = planner.managed_normal(p.before, p.initial, p.plan, expected_control=vector,
                                              routine_checkpoint=p.durable, expected_epoch=p.epoch)
        require(plan.matches(proposal) and controls() == vector and snapshot() == (state, pinned),
                "Independent reservation mismatch")

        def execute(claim):
            # The plan removes its local action once. The authority must also
            # refuse a second permit across concurrent hosts and restarts.
            return plan.execute(deepcopy(claim), owner=actor, reservation=proposal,
                                guard=lambda c: authority.consume(c, dict(pinned), deepcopy(proposal)) is True)
        return execute
    return prepare

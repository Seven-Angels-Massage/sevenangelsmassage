"""Private process only. No public RPC, credentials or automatic enrollment."""
from threading import Lock
from warm_broker import Capture
from warm_provider_adapters import digest, require


class PrivatePlanner(Capture):
    """Rebuild from trusted broker inputs, never from caller-supplied callbacks."""
    def run(self, *, actions, source_ok, **inputs):
        proposal = super().run(**inputs)
        return PrivatePlan(proposal, actions, source_ok, self.providers, self.read_controls)


class PrivatePlan:
    def __init__(self, proposal, actions, source_ok, providers, controls):
        self._proposal = proposal
        self._actions = dict(actions)
        self._source_ok = source_ok
        self._providers = providers
        self._controls = controls
        self._lock = Lock()

    def matches(self, reservation):
        return digest(self._proposal) == digest(reservation)

    def execute(self, claim, *, owner, reservation, guard):
        """Only after durable admission; guard must check the live in-flight claim.
        The local lock supplements, never replaces, durable replay prevention.
        """
        claim = dict(claim)
        proposal = self._proposal
        require(owner in ('northflank', 'actions') and self.matches(reservation),
                'Independent plan mismatch')
        stage = claim['stage']
        plan = proposal['plan']
        require(stage in plan['targets'] and claim == dict(actor=owner, epoch=proposal['epoch'] + 1,
                stage=stage, source=plan['source'], target=plan['targets'][stage]),
                'Claim mismatch')
        with self._lock:
            action = self._actions.pop(stage, None)
        require(action is not None, 'Stage unavailable')
        def check():
            rows = self._providers.source()
            require(self._source_ok(rows), 'Cloudflare source changed')
            require(self._controls() == proposal['control'], 'Controls changed')
            require(guard(dict(claim)) is True, 'Claim no longer authorized')
            # Supply the exact inventory already checked to the batch adapter.
            return rows
        check.claim = dict(claim)
        actual = action(check)
        require(digest(actual) == claim['target'], 'Provider readback mismatch')
        return digest(actual)

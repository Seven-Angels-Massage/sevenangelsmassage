"""One-minute, coalescing draft scheduler. No timer or service starts here."""
from threading import Lock
from time import monotonic

import warm_runtime

PERIOD = 60.0


class Scheduler:
    """A driver calls poll; webhook wake-ups go through the same runtime lock.

    Skip missed intervals rather than multiplying DNS/API/Globalping traffic.
    A busy cycle does not cause a catch-up burst; a subsequent fresh issue
    webhook or the next normal poll reconciles current state.
    """
    def __init__(self, runtime, *, clock=monotonic, reporter=None):
        self.runtime, self.clock = runtime, clock
        self.reporter = reporter
        self._lock = Lock()
        self._next = clock()

    def poll(self):
        with self._lock:
            now = self.clock()
            if now < self._next:
                return warm_runtime.Outcome("not-due")
            self._next = now + PERIOD
        outcome = self.runtime.tick(scheduled=True)
        if self.reporter is not None:
            self.reporter.scheduled(outcome)
        return outcome

    def wake(self, secret, headers, body, received):
        return self.runtime.wake(secret, headers, body, received)

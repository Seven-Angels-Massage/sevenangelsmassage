"""Read-only publication timing and bounded delay notifications."""

from time import monotonic, sleep


def watch(probe, still_current, report, *, elapsed, clock=monotonic, wait=sleep, target_status=None, fast_until=None):
    """Observe up to the 300-second issue-event deadline and emit each stage once."""
    start = clock()
    warned = False
    pending = False
    operational = False

    def age():
        return max(0, elapsed + clock() - start)

    while True:
        if not still_current():
            report("superseded", age(), operational)
            return "superseded"
        observed = operational or probe(full=False)
        if observed and not operational:
            observed_at = age()
            if not still_current():
                report("superseded", age(), operational)
                return "superseded"
            operational = True
            report("operational", observed_at, operational)
        full = operational and probe(full=True)
        current_age = age()
        if not still_current():
            report("superseded", current_age, operational)
            return "superseded"
        if full:
            report("full", current_age, operational)
            return "full"
        # Only consult provider APIs before a pending/delay notification; the
        # healthy operational/full fast path still needs no extra queries.
        stage = ("escalated" if current_age >= 300 else
                 "warning" if current_age >= 60 and not warned else
                 "pending" if current_age < 60 and not operational and not pending else None)
        if stage is not None:
            if target_status is not None:
                status = target_status()
                current_age = age()
                if not still_current():
                    report("superseded", current_age, operational)
                    return "superseded"
                if status == "changed":
                    report("target_changed", current_age, operational)
                    return "target_changed"
                # A failed API check does not prove the old target was replaced.
            if current_age >= 300:
                report("escalated", current_age, operational)
                return "escalated"
            if current_age >= 60 and not warned:
                warned = True
                report("warning", current_age, operational)
            elif stage == "pending":
                pending = True
                report("pending", current_age, operational)
        deadline = 300 if warned else 60
        current_age = age()
        interval = 10
        if not operational and fast_until is not None:
            if current_age < 10:
                interval = min(1, 10 - current_age)
            elif current_age < fast_until:
                interval = min(2, fast_until - current_age)
        wait(max(0, min(interval, deadline - current_age)))

"""Bounded, read-only settlement after a possibly accepted provider write."""

from time import sleep


def readback_matches(read, matches, *, uncertain, read_error, wait=sleep, before_retry=None):
    if not uncertain:
        return matches(read())

    def check_intent():
        if before_retry is not None:
            before_retry()

    for delay in (0, 1, 2):
        # An ambiguous response is already exceptional. Yield even before the
        # first read if STOP is pending, and before accepting a matching read
        # if STOP arrived while that read was in flight. Never catch a priority
        # error as a transient provider read error.
        check_intent()
        if delay:
            wait(delay)
            check_intent()
        try:
            matched = matches(read())
        except read_error:
            continue
        if matched:
            check_intent()
            return True
    return False

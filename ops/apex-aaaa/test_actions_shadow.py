"""Exercise the shadow-only receiver offline with the local SQLite fixture."""
import unittest

import qualify_actions_shadow


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(
        qualify_actions_shadow.IntegratedActions(name) for name in ("wakes", "switches", "bunny_change")
    )

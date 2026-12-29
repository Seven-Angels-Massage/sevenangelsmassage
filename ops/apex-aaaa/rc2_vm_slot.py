"""Unix only. One short-lived, unprivileged Apex batch per shared VM.

Use a pre-provisioned stable private file in a protected directory common to
all Apex processes. The durable quota and replay claim remains mandatory.
No lock creation, blocking waits, system tuning, service changes or retries.
"""
from contextlib import contextmanager
import os
import stat
from time import monotonic

from parallel_witness import require


class Slot:
    def __init__(self, path, *, headroom, reserve):
        self.path, self.ready, self.reserve = path, headroom, reserve

    @contextmanager
    def acquire(self, v4, v6, deadline):
        import fcntl
        def check():
            require(monotonic() < deadline and self.ready() is True and monotonic() < deadline)
        check()
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                    info.st_uid == os.getuid() and info.st_mode & 0o077 == 0)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                require(False)
            check()
            require(os.path.samestat(info, os.stat(self.path, follow_symlinks=False)))
            with self.reserve(v4, v6, deadline) as allowed:
                require(allowed is True)
                check()
                yield True
                check()
        finally:
            os.close(fd)

    def measure(self, prepared, v4, v6, seconds, *, deployment, authorize, sign):
        return prepared.measure(v4, v6, seconds, deployment=deployment, authorize=authorize,
                                sign=sign, www_ready=self.ready, reserve=self.acquire)

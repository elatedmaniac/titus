"""Process-local, thread-safe admission budgets for verified principals."""

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field
import math
import threading
import time


class Limited(Exception):
    def __init__(self, retry_after=1):
        super().__init__("Service busy; retry later")
        self.retry_after = max(1, math.ceil(retry_after))


@dataclass
class _Budget:
    starts: deque = field(default_factory=deque)
    active: int = 0


class Admission:
    def __init__(
        self, *, total, per_user, starts, window=60, identities=4096, clock=time.monotonic
    ):
        if min(total, per_user, starts, window, identities) <= 0:
            raise ValueError("Admission limits must be positive")
        self.total, self.per_user, self.starts = total, per_user, starts
        self.window, self.identities, self.clock = window, identities, clock
        self._users = {}
        self._active = 0
        self._lock = threading.Lock()

    @contextmanager
    def admit(self, principal):
        if not isinstance(principal, str) or not principal or len(principal) > 320:
            raise ValueError("Verified principal required")
        with self._lock:
            now = self.clock()
            for key, row in list(self._users.items()):
                while row.starts and row.starts[0] <= now - self.window:
                    row.starts.popleft()
                if not row.active and not row.starts:
                    del self._users[key]
            row = self._users.get(principal)
            if self._active >= self.total or (row and row.active >= self.per_user):
                raise Limited()
            if row and len(row.starts) >= self.starts:
                raise Limited(row.starts[0] + self.window - now)
            if row is None:
                if len(self._users) >= self.identities:
                    raise Limited(self.window)
                row = self._users[principal] = _Budget()
            row.starts.append(now)
            row.active += 1
            self._active += 1
        try:
            yield
        finally:
            with self._lock:
                row.active -= 1
                self._active -= 1

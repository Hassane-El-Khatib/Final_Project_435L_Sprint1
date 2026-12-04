"""Circuit breaker for calls from a service to a component that may be down.

Professional enhancement: Circuit Breaker Pattern.
Developed by: Abdul Rahman Habbal

States
    CLOSED     calls go through; consecutive failures are counted.
    OPEN       after ``failure_threshold`` consecutive failures, calls are refused immediately
               (no network call, no waiting for a timeout) until ``recovery_timeout`` seconds pass.
    HALF_OPEN  after the recovery timeout, one trial call is let through. Success closes the circuit,
               failure opens it again for another recovery period.

Every transition is recorded with a timestamp so an operator can see what happened.
"""

import threading
import time
from collections import deque
from datetime import datetime

CLOSED = "CLOSED"
OPEN = "OPEN"
HALF_OPEN = "HALF_OPEN"


class CircuitOpenError(Exception):
    """Raised instead of calling the dependency while the circuit is open."""

    def __init__(self, name, retry_after):
        super().__init__(f"Circuit '{name}' is open; retry in {retry_after} seconds")
        self.retry_after = retry_after


class CircuitBreaker:
    """Thread-safe circuit breaker around one dependency."""

    def __init__(self, name, failure_threshold=3, recovery_timeout=30.0, clock=time.monotonic,
                 failure_exceptions=(Exception,)):
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.clock = clock
        self.failure_exceptions = failure_exceptions
        self.state = CLOSED
        self.failures = 0
        self.opened_at = None
        self.trial_in_progress = False
        self.counters = {"calls": 0, "successes": 0, "failures": 0, "rejected": 0}
        self.transitions = deque(maxlen=20)
        self.lock = threading.Lock()

    def _move(self, new_state, reason):
        """Change state and remember why (caller holds the lock)."""
        if new_state != self.state:
            self.transitions.append({"at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "from": self.state,
                                     "to": new_state, "reason": reason})
            self.state = new_state

    def _before_call(self):
        """Decide whether a call may go through; raise CircuitOpenError if not."""
        with self.lock:
            if self.state == OPEN:
                elapsed = self.clock() - self.opened_at
                if elapsed < self.recovery_timeout:
                    self.counters["rejected"] += 1
                    raise CircuitOpenError(self.name, max(1, int(self.recovery_timeout - elapsed + 0.999)))
                self._move(HALF_OPEN, f"recovery timeout of {self.recovery_timeout:g}s elapsed")
            if self.state == HALF_OPEN:
                if self.trial_in_progress:
                    self.counters["rejected"] += 1
                    raise CircuitOpenError(self.name, 1)
                self.trial_in_progress = True
            self.counters["calls"] += 1

    def _on_success(self):
        with self.lock:
            self.counters["successes"] += 1
            self.failures = 0
            self.trial_in_progress = False
            self._move(CLOSED, "trial call succeeded" if self.state == HALF_OPEN else "call succeeded")

    def _on_failure(self, exc):
        with self.lock:
            self.counters["failures"] += 1
            self.trial_in_progress = False
            if self.state == HALF_OPEN:
                self.opened_at = self.clock()
                self._move(OPEN, f"trial call failed ({exc.__class__.__name__})")
                return
            self.failures += 1
            if self.failures >= self.failure_threshold:
                self.opened_at = self.clock()
                self._move(OPEN, f"{self.failures} consecutive failures (last: {exc.__class__.__name__})")

    def call(self, function, *args, **kwargs):
        """Run ``function`` through the breaker; failures of ``failure_exceptions`` are counted."""
        self._before_call()
        try:
            result = function(*args, **kwargs)
        except self.failure_exceptions as exc:
            self._on_failure(exc)
            raise
        except Exception:
            with self.lock:
                self.trial_in_progress = False
            raise
        self._on_success()
        return result

    def current_state(self):
        """Return the state, moving OPEN to HALF_OPEN for display if the timeout already passed."""
        with self.lock:
            if self.state == OPEN and self.clock() - self.opened_at >= self.recovery_timeout:
                return HALF_OPEN
            return self.state

    def reset(self):
        """Close the circuit and clear the counters (used by tests and by an administrator)."""
        with self.lock:
            self._move(CLOSED, "manual reset")
            self.failures = 0
            self.opened_at = None
            self.trial_in_progress = False
            self.counters = {key: 0 for key in self.counters}

    def describe(self):
        """Return the state, configuration, counters and recent transitions."""
        state = self.current_state()
        with self.lock:
            retry_after = None
            if state == OPEN:
                retry_after = max(1, int(self.recovery_timeout - (self.clock() - self.opened_at) + 0.999))
            return {"name": self.name, "state": state, "consecutive_failures": self.failures,
                    "failure_threshold": self.failure_threshold, "recovery_timeout_seconds": self.recovery_timeout,
                    "retry_after_seconds": retry_after, "counters": dict(self.counters),
                    "transitions": list(self.transitions)}

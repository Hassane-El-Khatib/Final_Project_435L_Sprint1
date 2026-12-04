"""Unit tests of the circuit breaker state machine with a controllable clock.

Professional enhancement: Circuit Breaker Pattern.
Developed by: Abdul Rahman Habbal
"""

import pytest

from common.circuit_breaker import CLOSED, HALF_OPEN, OPEN, CircuitBreaker, CircuitOpenError


class TestCircuitBreakerUnit:
    """State machine with a controllable clock."""

    @pytest.fixture
    def breaker(self):
        self.now = [0.0]
        return CircuitBreaker("test", failure_threshold=2, recovery_timeout=10, clock=lambda: self.now[0],
                              failure_exceptions=(IOError,))

    @staticmethod
    def fail():
        raise IOError("down")

    def test_opens_after_threshold_and_rejects(self, breaker):
        for _ in range(2):
            with pytest.raises(IOError):
                breaker.call(self.fail)
        assert breaker.state == OPEN
        with pytest.raises(CircuitOpenError) as info:
            breaker.call(lambda: "never called")
        assert info.value.retry_after == 10

    def test_half_open_success_closes(self, breaker):
        for _ in range(2):
            with pytest.raises(IOError):
                breaker.call(self.fail)
        self.now[0] = 10.5
        assert breaker.current_state() == HALF_OPEN
        assert breaker.call(lambda: "ok") == "ok"
        assert breaker.state == CLOSED
        assert [t["to"] for t in breaker.describe()["transitions"]] == [OPEN, HALF_OPEN, CLOSED]

    def test_half_open_failure_reopens(self, breaker):
        for _ in range(2):
            with pytest.raises(IOError):
                breaker.call(self.fail)
        self.now[0] = 11
        with pytest.raises(IOError):
            breaker.call(self.fail)
        assert breaker.state == OPEN and breaker.describe()["retry_after_seconds"] == 10

    def test_success_resets_the_failure_count(self, breaker):
        with pytest.raises(IOError):
            breaker.call(self.fail)
        breaker.call(lambda: None)
        with pytest.raises(IOError):
            breaker.call(self.fail)
        assert breaker.state == CLOSED

    def test_unrelated_exceptions_do_not_count(self, breaker):
        for _ in range(3):
            with pytest.raises(KeyError):
                breaker.call(lambda: {}["missing"])
        assert breaker.state == CLOSED

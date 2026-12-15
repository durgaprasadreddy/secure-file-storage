import pytest

from sfss.errors import RateLimitedError
from sfss.ratelimit import LoginRateLimiter


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def limiter(tmp_path, clock):
    return LoginRateLimiter(tmp_path / "state" / "login.json", 3, 600, clock)


def test_allows_until_limit(limiter):
    for _ in range(2):
        limiter.record_failure()
        limiter.check()
    limiter.record_failure()
    with pytest.raises(RateLimitedError, match="Too many"):
        limiter.check()


def test_window_expires(limiter, clock):
    for _ in range(3):
        limiter.record_failure()
    clock.now += 601
    limiter.check()  # no error


def test_wait_time_reported(limiter, clock):
    for _ in range(3):
        limiter.record_failure()
    clock.now += 300
    with pytest.raises(RateLimitedError, match=r"5m 01s"):
        limiter.check()


def test_reset_on_success(limiter):
    for _ in range(3):
        limiter.record_failure()
    limiter.reset()
    limiter.check()


def test_persists_between_instances(tmp_path, clock):
    path = tmp_path / "login.json"
    for _ in range(3):
        LoginRateLimiter(path, 3, 600, clock).record_failure()
    with pytest.raises(RateLimitedError):
        LoginRateLimiter(path, 3, 600, clock).check()


def test_corrupt_state_does_not_lock_out(tmp_path, clock):
    path = tmp_path / "login.json"
    path.write_text("not json")
    LoginRateLimiter(path, 3, 600, clock).check()

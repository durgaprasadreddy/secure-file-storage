"""Rate limiting for login attempts (optional enhancement).

After ``max_failures`` failed logins within ``window_seconds`` further
attempts are refused until the oldest failure leaves the window. A successful
login clears the history. Default: 5 failures per 15 minutes.

The history is a small JSON file of failure timestamps in the SFSS home
folder (it holds no secrets).

Honest scope: GitHub itself protects the password and 2FA step, which happens
in the browser. This limiter stops the CLI from hammering GitHub's endpoints
and slows down scripted abuse of the login command on this machine. Because
it is client-side, someone with write access to the user's files could reset
it; a server-side limiter would be needed for stronger guarantees (listed
under future improvements in the README).
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable

from .errors import RateLimitedError

DEFAULT_MAX_FAILURES = 5
DEFAULT_WINDOW_SECONDS = 15 * 60


class LoginRateLimiter:
    def __init__(
        self,
        state_file: Path,
        max_failures: int = DEFAULT_MAX_FAILURES,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.state_file = state_file
        self.max_failures = max_failures
        self.window = window_seconds
        self._clock = clock

    def _recent_failures(self) -> list[float]:
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            stamps = [float(t) for t in data.get("failures", [])]
        except (OSError, ValueError, TypeError, AttributeError):
            # Missing or unreadable state: start fresh rather than lock the user out.
            stamps = []
        cutoff = self._clock() - self.window
        return [t for t in stamps if t > cutoff]

    def _write(self, stamps: list[float]) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps({"failures": stamps}), encoding="utf-8")

    def check(self) -> None:
        """Raise ``RateLimitedError`` if the user must wait before trying again."""
        failures = self._recent_failures()
        if len(failures) >= self.max_failures:
            wait = int(min(failures) + self.window - self._clock()) + 1
            minutes, seconds = divmod(max(wait, 1), 60)
            raise RateLimitedError(
                f"Too many failed login attempts. Try again in {minutes}m {seconds:02d}s."
            )

    def record_failure(self) -> None:
        failures = self._recent_failures()
        failures.append(self._clock())
        self._write(failures)

    def reset(self) -> None:
        self.state_file.unlink(missing_ok=True)

"""Rate limiting for failed login attempts."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable

from .errors import RateLimitedError

DEFAULT_MAX_FAILURES = 5
DEFAULT_WINDOW_SECONDS = 15 * 60


class LoginRateLimiter:
    """Refuse login after too many recent failures (client-side; see README limitations)."""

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

"""Logging configuration.

Two loggers matter:

* ``sfss.audit`` records security-relevant events (logins, logouts, failed
  attempts, uploads, downloads, deletions) as ``key=value`` lines, which are
  easy to grep and to ship to a SIEM later.
* ``sfss`` (and children) record diagnostics, including tracebacks of
  unexpected errors.

Both write to a rotating file in the SFSS log folder. Nothing is logged to
the console, so log output never mixes with CLI output.

A ``RedactingFilter`` masks anything that looks like a GitHub token or a
``Bearer`` header before it is written, as a safety net in case a token ever
ends up in a message or exception text by mistake.
"""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOG_FILE_NAME = "sfss.log"

# GitHub token formats: gho_/ghp_/ghu_/ghs_/ghr_ prefixes and fine-grained
# github_pat_ tokens. Also any "Bearer <value>" or "token <value>" header.
_TOKEN_PATTERNS = [
    re.compile(r"\b(gh[opusr]_)[A-Za-z0-9]{10,}"),
    re.compile(r"\b(github_pat_)[A-Za-z0-9_]{10,}"),
    re.compile(r"(?i)\b(bearer\s+|token\s+)[A-Za-z0-9_\-\.]{10,}"),
]


def redact(text: str) -> str:
    """Replace anything token-like in *text* with a masked placeholder."""
    for pattern in _TOKEN_PATTERNS:
        text = pattern.sub(lambda m: m.group(1) + "***REDACTED***", text)
    return text


class RedactingFilter(logging.Filter):
    """Logging filter that masks tokens in the final formatted message."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        if record.exc_info:
            # Pre-format the traceback so it can be redacted too.
            formatted = logging.Formatter().formatException(record.exc_info)
            record.exc_text = redact(formatted)
            record.exc_info = None
        return True


def setup_logging(log_dir: Path, level: int = logging.INFO) -> Path:
    """Send ``sfss`` logs to a rotating file in *log_dir*. Returns the file path."""
    log_dir.mkdir(parents=True, exist_ok=True)
    try:
        log_dir.chmod(0o700)  # owner-only on POSIX; best effort on Windows
    except OSError:
        pass
    log_path = log_dir / LOG_FILE_NAME

    handler = RotatingFileHandler(
        log_path, maxBytes=1_000_000, backupCount=5, encoding="utf-8"
    )
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    handler.addFilter(RedactingFilter())

    root = logging.getLogger("sfss")
    root.setLevel(level)
    for old in list(root.handlers):
        root.removeHandler(old)
        old.close()
    root.addHandler(handler)
    root.propagate = False
    return log_path


_audit_logger = logging.getLogger("sfss.audit")


def _fmt(value: object) -> str:
    text = str(value)
    if not text or any(c.isspace() or c in '"=' for c in text):
        text = '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return text


def audit(event: str, outcome: str, **fields: object) -> None:
    """Write one audit line, e.g. ``event=upload outcome=success user=octocat``."""
    parts = [f"event={event}", f"outcome={outcome}"]
    parts += [f"{key}={_fmt(val)}" for key, val in fields.items() if val is not None]
    level = logging.INFO if outcome == "success" else logging.WARNING
    _audit_logger.log(level, " ".join(parts))

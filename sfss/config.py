"""Runtime configuration.

Settings come from environment variables. For convenience a ``.env`` file in
the current directory is also read (values already in the environment win).
Only non-secret settings live here: the GitHub Client ID is public by design,
and the Device Flow needs no client secret. Tokens and encryption keys are
never configuration; they live in the OS keychain (see ``keystore.py``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .errors import ConfigError

DEFAULT_MAX_FILE_MB = 100


def load_dotenv(path: Path) -> None:
    """Load ``KEY=VALUE`` lines from *path* into ``os.environ``.

    A deliberately tiny parser (no extra dependency): blank lines and ``#``
    comments are skipped, surrounding quotes are stripped, and existing
    environment variables are never overwritten.
    """
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass(frozen=True)
class Settings:
    """Resolved settings for one run of the CLI."""

    home: Path
    github_client_id: str
    max_file_bytes: int

    @property
    def storage_dir(self) -> Path:
        return self.home / "storage"

    @property
    def log_dir(self) -> Path:
        return self.home / "logs"

    def require_client_id(self) -> str:
        """Return the Client ID or explain how to set it."""
        if not self.github_client_id:
            raise ConfigError(
                "GitHub Client ID is not set. Create a GitHub OAuth App with "
                "Device Flow enabled, then set SFSS_GITHUB_CLIENT_ID "
                "(see README: 'GitHub OAuth setup')."
            )
        return self.github_client_id


def load_settings(env_file: Path | None = None) -> Settings:
    """Build ``Settings`` from the environment (and an optional ``.env``)."""
    load_dotenv(env_file if env_file is not None else Path.cwd() / ".env")

    home = Path(os.environ.get("SFSS_HOME") or Path.home() / ".sfss").expanduser()

    raw_mb = os.environ.get("SFSS_MAX_FILE_MB", str(DEFAULT_MAX_FILE_MB))
    try:
        max_mb = int(raw_mb)
        if max_mb <= 0:
            raise ValueError
    except ValueError:
        raise ConfigError(
            f"SFSS_MAX_FILE_MB must be a positive whole number, got {raw_mb!r}."
        ) from None

    return Settings(
        home=home.resolve(),
        github_client_id=os.environ.get("SFSS_GITHUB_CLIENT_ID", "").strip(),
        max_file_bytes=max_mb * 1024 * 1024,
    )

"""Shared test fixtures.

Tests never touch the real OS keychain, the real GitHub API or the user's
home folder: every test gets a temporary SFSS_HOME and an in-memory keyring.
"""

from __future__ import annotations

import keyring
import pytest
from keyring.backend import KeyringBackend


class MemoryKeyring(KeyringBackend):
    """A throwaway keyring backend that keeps secrets in a dict."""

    priority = 1

    def __init__(self) -> None:
        super().__init__()
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        from keyring.errors import PasswordDeleteError

        if (service, username) not in self.store:
            raise PasswordDeleteError("not found")
        del self.store[(service, username)]


@pytest.fixture(autouse=True)
def memory_keyring():
    """Swap in an in-memory keyring for every test."""
    original = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    yield backend
    keyring.set_keyring(original)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Point SFSS at a temp home and clear SFSS_* variables."""
    for var in ("SFSS_HOME", "SFSS_GITHUB_CLIENT_ID", "SFSS_MAX_FILE_MB"):
        monkeypatch.delenv(var, raising=False)
    home = tmp_path / "sfss_home"
    monkeypatch.setenv("SFSS_HOME", str(home))
    monkeypatch.chdir(tmp_path)  # so a developer's real .env is never read
    return home


@pytest.fixture(autouse=True)
def reset_logging():
    """Undo setup_logging() after each test so tests don't depend on order."""
    import logging

    yield
    logger = logging.getLogger("sfss")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    logger.propagate = True
    logger.setLevel(logging.NOTSET)

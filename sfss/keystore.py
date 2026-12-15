"""OS keychain storage for the OAuth token and per-user master keys."""

from __future__ import annotations

import base64
import binascii

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

from .crypto import KEY_SIZE, generate_key
from .errors import KeystoreError
from .validation import validate_user_id

SERVICE = "sfss"
TOKEN_ENTRY = "github_token"

# Plain-text and no-op backends are refused so secrets are never stored unprotected.
_INSECURE_BACKEND_MODULES = ("keyring.backends.fail", "keyring.backends.null", "keyrings.alt")


def _backend():
    backend = keyring.get_keyring()
    module = type(backend).__module__
    if module.startswith(_INSECURE_BACKEND_MODULES):
        raise KeystoreError(
            "No secure OS keychain is available (found "
            f"{type(backend).__name__}). SFSS will not store secrets in plain "
            "text. Use a desktop session with Windows Credential Manager, macOS "
            "Keychain or a Secret Service provider."
        )
    return backend


def _get(entry: str) -> str | None:
    try:
        return _backend().get_password(SERVICE, entry)
    except KeyringError as exc:
        raise KeystoreError(f"Could not read from the OS keychain: {exc}") from None


def _set(entry: str, value: str) -> None:
    try:
        _backend().set_password(SERVICE, entry, value)
    except KeyringError as exc:
        raise KeystoreError(f"Could not write to the OS keychain: {exc}") from None


def _delete(entry: str) -> bool:
    try:
        _backend().delete_password(SERVICE, entry)
        return True
    except PasswordDeleteError:
        return False
    except KeyringError as exc:
        raise KeystoreError(f"Could not delete from the OS keychain: {exc}") from None


# -- OAuth token --------------------------------------------------------------

def save_token(token: str) -> None:
    _set(TOKEN_ENTRY, token)


def load_token() -> str | None:
    return _get(TOKEN_ENTRY)


def delete_token() -> bool:
    """Remove the stored token. Returns False if there was none."""
    return _delete(TOKEN_ENTRY)


# -- Master keys --------------------------------------------------------------

def _master_entry(user_id: str) -> str:
    return f"master_key:{validate_user_id(user_id)}"


def get_or_create_master_key(user_id: str) -> bytes:
    """Return the user's master key, creating one on first use."""
    entry = _master_entry(user_id)
    stored = _get(entry)
    if stored is None:
        key = generate_key()
        _set(entry, base64.b64encode(key).decode("ascii"))
        return key
    try:
        key = base64.b64decode(stored, validate=True)
    except (binascii.Error, ValueError):
        key = b""
    if len(key) != KEY_SIZE:
        raise KeystoreError(
            "The master key in the OS keychain is damaged. Your files cannot be "
            "decrypted without it."
        )
    return key


def has_master_key(user_id: str) -> bool:
    return _get(_master_entry(user_id)) is not None

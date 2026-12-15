"""AES-256-GCM encryption and per-file key wrapping."""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import IntegrityError

KEY_SIZE = 32  # bytes → AES-256
NONCE_SIZE = 12  # bytes → 96-bit GCM nonce
# Every encrypted object on disk: MAGIC | nonce | ciphertext + 16-byte GCM tag
MAGIC = b"SFS1"
_HEADER = len(MAGIC) + NONCE_SIZE
_TAG_SIZE = 16


def generate_key() -> bytes:
    """Return a new random 256-bit key from the OS CSPRNG."""
    return os.urandom(KEY_SIZE)


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise ValueError("Key must be 32 bytes (AES-256).")


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt *plaintext* with *key*; *aad* is authenticated but not encrypted."""
    _check_key(key)
    nonce = os.urandom(NONCE_SIZE)  # fresh per call; a nonce must never repeat under one key
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Decrypt a blob made by ``encrypt``. Raises ``IntegrityError`` on any problem."""
    _check_key(key)
    if len(blob) < _HEADER + _TAG_SIZE or not blob.startswith(MAGIC):
        raise IntegrityError("Encrypted data is malformed or truncated.")
    nonce = blob[len(MAGIC):_HEADER]
    try:
        return AESGCM(key).decrypt(nonce, blob[_HEADER:], aad)
    except InvalidTag:  # wrong key, wrong AAD, or any modified byte
        raise IntegrityError(
            "Decryption failed: the data was modified, corrupted, or belongs "
            "to someone else."
        ) from None


def wrap_key(master_key: bytes, file_key: bytes, aad: bytes) -> bytes:
    """Encrypt a per-file key with the user's master key."""
    _check_key(file_key)
    return encrypt(master_key, file_key, aad)


def unwrap_key(master_key: bytes, wrapped: bytes, aad: bytes) -> bytes:
    """Recover a per-file key wrapped by ``wrap_key``."""
    key = decrypt(master_key, wrapped, aad)
    _check_key(key)
    return key

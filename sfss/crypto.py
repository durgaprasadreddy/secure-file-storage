"""Encryption primitives (AES-256-GCM via the ``cryptography`` library).

Key hierarchy
-------------
::

    OS keychain
      └── master key (256-bit, random, one per GitHub user)
            ├── wraps → per-file key (256-bit, random, one per stored file)
            │              └── encrypts → file contents
            └── encrypts → the user's index (file names, sizes, wrapped keys)

Why AES-256-GCM: it is a standard authenticated cipher. Besides keeping data
secret it detects *any* modification of the ciphertext, so tampered or
corrupted files are refused instead of being returned as garbage.

Why per-file keys: a leaked file key exposes one file, not all of them, and
sharing a single file later only requires re-wrapping that file's key for the
recipient (see README, "Future improvements").

Every encryption uses a fresh random 96-bit nonce, which is the recommended
nonce size for GCM; with random nonces the safe limit is around 2^32
encryptions per key, far beyond what one file key or one user's index sees.

Associated data (AAD) binds each ciphertext to its context (purpose, user id,
file id). A blob copied to another user's folder, or swapped with another of
the same user's blobs, fails authentication.

On-disk format of every encrypted object::

    MAGIC (4 bytes "SFS1") | nonce (12 bytes) | ciphertext + 16-byte GCM tag
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import IntegrityError

KEY_SIZE = 32  # bytes → AES-256
NONCE_SIZE = 12  # bytes → 96-bit GCM nonce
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
    nonce = os.urandom(NONCE_SIZE)
    return MAGIC + nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Decrypt a blob made by ``encrypt``. Raises ``IntegrityError`` on any problem."""
    _check_key(key)
    if len(blob) < _HEADER + _TAG_SIZE or not blob.startswith(MAGIC):
        raise IntegrityError("Encrypted data is malformed or truncated.")
    nonce = blob[len(MAGIC):_HEADER]
    try:
        return AESGCM(key).decrypt(nonce, blob[_HEADER:], aad)
    except InvalidTag:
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

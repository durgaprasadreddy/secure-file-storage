"""Input validation.

Defence in depth against path traversal and other malicious input:

1. **Stored file names are never used as paths.** Encrypted blobs are saved
   under random UUIDs (see ``storage.py``); the user's chosen name only lives
   inside the encrypted index. So even a name that slipped past validation
   could not point the app at another file.
2. **Names are allow-listed anyway** (``validate_file_name``): letters,
   digits, space, ``. _ - ( )``; no separators, no ``..``, no Windows
   reserved names, no leading/trailing dots or spaces, length-limited.
3. **Every path the app builds is checked to stay inside its base folder**
   (``ensure_within``), after resolving symlinks and ``..``.
4. **Upload sources must be regular files within the size limit**
   (``validate_upload_source``).
"""

from __future__ import annotations

import re
from pathlib import Path

from .errors import ValidationError

MAX_NAME_LENGTH = 255

_ALLOWED_NAME = re.compile(r"^[A-Za-z0-9 ._()\-]+$")

# Device names that Windows treats specially regardless of extension.
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

_USER_ID = re.compile(r"^[0-9]{1,20}$")


def validate_file_name(name: str) -> str:
    """Return *name* if it is a safe stored-file name, else raise ``ValidationError``."""
    if not isinstance(name, str) or not name:
        raise ValidationError("File name must not be empty.")
    if len(name) > MAX_NAME_LENGTH:
        raise ValidationError(f"File name is longer than {MAX_NAME_LENGTH} characters.")
    if "/" in name or "\\" in name or "\x00" in name:
        raise ValidationError("File name must not contain path separators.")
    if ".." in name:
        raise ValidationError("File name must not contain '..'.")
    if not _ALLOWED_NAME.match(name):
        raise ValidationError(
            "File name may only contain letters, digits, spaces and . _ - ( )"
        )
    if name[0] in ". " or name[-1] in ". ":
        raise ValidationError("File name must not start or end with a dot or space.")
    if name.split(".")[0].upper() in _WINDOWS_RESERVED:
        raise ValidationError(f"'{name}' is a reserved device name.")
    return name


def validate_user_id(user_id: str) -> str:
    """GitHub user IDs are numeric. Anything else could be a traversal attempt."""
    if not isinstance(user_id, str) or not _USER_ID.match(user_id):
        raise ValidationError("Invalid user id.")
    return user_id


def ensure_within(base: Path, candidate: Path) -> Path:
    """Resolve *candidate* and make sure it is inside *base*.

    Returns the resolved path. Raises ``ValidationError`` if resolution
    (``..``, symlinks, absolute paths) would escape *base*.
    """
    base_resolved = base.resolve()
    resolved = (base_resolved / candidate).resolve()
    if resolved != base_resolved and not resolved.is_relative_to(base_resolved):
        raise ValidationError("Path escapes the storage folder.")
    return resolved


def validate_upload_source(path: Path, max_bytes: int) -> Path:
    """Check that *path* is an existing regular file no larger than *max_bytes*."""
    if not path.exists():
        raise ValidationError(f"File not found: {path}")
    if not path.is_file():
        raise ValidationError(f"Not a regular file: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ValidationError(
            f"File is {size / 1024 / 1024:.1f} MB; the limit is "
            f"{max_bytes / 1024 / 1024:.0f} MB."
        )
    return path

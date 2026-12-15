"""Encrypted, per-user file storage on the local file system.

Layout on disk (everything below ``storage/`` is encrypted or random)::

    <SFSS_HOME>/storage/users/<github_user_id>/
        index.bin              encrypted JSON: name -> {id, size, time, wrapped key}
        blobs/<uuid>.bin       one encrypted file each

Design notes
------------
* **Names never become paths.** Blobs are named with random UUIDs; the user's
  file name only exists inside the encrypted index. This removes the path
  traversal attack surface entirely and stops file names leaking to anyone
  who can browse the folder. (Names are still validated, see
  ``validation.py``.)
* **Isolation.** Each GitHub user has their own folder, master key and index.
  The user id is validated as numeric and the folder is checked to be inside
  the storage root.
* **Tamper evidence.** Each blob's associated data includes the user id and
  file id, so moving or swapping blobs is detected on download.
* **Crash safety.** Files are written to a temporary file and then moved into
  place with ``os.replace`` (atomic on the same volume). On upload the blob is
  written before the index; on delete the index is updated before the blob is
  removed, so the index never points at a missing blob.
* **No plaintext at rest in the store.** Decrypted data only exists in memory
  and at the destination path the user chose on download.

Limitation (documented in README): files are encrypted in memory, so the size
limit (default 100 MB) also bounds memory use. Concurrent runs of the CLI by
the same user are not locked against each other.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import crypto
from .errors import (
    AlreadyExistsError,
    FileNotFoundInStoreError,
    IntegrityError,
    ValidationError,
)
from .validation import (
    ensure_within,
    validate_file_name,
    validate_upload_source,
    validate_user_id,
)

INDEX_VERSION = 1


@dataclass(frozen=True)
class StoredFile:
    """Public metadata about one stored file."""

    name: str
    file_id: str
    size: int
    uploaded_at: str  # ISO-8601, UTC


def _make_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)  # owner-only on POSIX; Windows uses inherited ACLs
    except OSError:
        pass


def _atomic_write(path: Path, data: bytes) -> None:
    """Write *data* to *path* via a temp file + rename, so readers never see half a file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class UserStore:
    """All storage operations for one authenticated user."""

    def __init__(self, storage_root: Path, user_id: str, master_key: bytes) -> None:
        self.user_id = validate_user_id(user_id)
        self._master_key = master_key
        self.root = storage_root.resolve()
        self.user_dir = ensure_within(self.root, self.root / "users" / self.user_id)
        self.blob_dir = self.user_dir / "blobs"
        self.index_path = self.user_dir / "index.bin"

    # -- context strings bound into every ciphertext (AAD) -------------------

    def _aad_index(self) -> bytes:
        return f"sfss:index:{self.user_id}".encode()

    def _aad_file(self, file_id: str) -> bytes:
        return f"sfss:file:{self.user_id}:{file_id}".encode()

    def _aad_key(self, file_id: str) -> bytes:
        return f"sfss:filekey:{self.user_id}:{file_id}".encode()

    # -- index --------------------------------------------------------------

    @staticmethod
    def has_data(storage_root: Path, user_id: str) -> bool:
        """True if *user_id* already has stored data on disk (no key needed)."""
        root = storage_root.resolve()
        user_dir = ensure_within(root, root / "users" / validate_user_id(user_id))
        return (user_dir / "index.bin").exists()

    def _load_index(self) -> dict:
        if not self.index_path.exists():
            return {"version": INDEX_VERSION, "files": {}}
        plaintext = crypto.decrypt(
            self._master_key, self.index_path.read_bytes(), self._aad_index()
        )
        try:
            index = json.loads(plaintext)
        except ValueError:
            raise IntegrityError("The file index is corrupted.") from None
        if not isinstance(index, dict) or index.get("version") != INDEX_VERSION:
            raise IntegrityError("The file index has an unsupported format.")
        return index

    def _save_index(self, index: dict) -> None:
        _make_private_dir(self.user_dir)
        data = json.dumps(index, separators=(",", ":")).encode()
        _atomic_write(
            self.index_path, crypto.encrypt(self._master_key, data, self._aad_index())
        )

    def _blob_path(self, file_id: str) -> Path:
        # file_id comes from our own encrypted index, but check it anyway.
        if not (len(file_id) == 32 and all(c in "0123456789abcdef" for c in file_id)):
            raise IntegrityError("The file index contains an invalid file id.")
        return ensure_within(self.blob_dir, self.blob_dir / f"{file_id}.bin")

    @staticmethod
    def _to_stored(name: str, entry: dict) -> StoredFile:
        return StoredFile(
            name=name,
            file_id=entry["id"],
            size=entry["size"],
            uploaded_at=entry["uploaded_at"],
        )

    def _entry(self, index: dict, name: str) -> dict:
        entry = index["files"].get(validate_file_name(name))
        if entry is None:
            raise FileNotFoundInStoreError(f"No stored file named '{name}'.")
        return entry

    # -- operations ---------------------------------------------------------

    def upload(
        self,
        source: Path,
        max_bytes: int,
        name: str | None = None,
        overwrite: bool = False,
    ) -> StoredFile:
        """Encrypt *source* and store it as *name* (default: the source file name)."""
        name = validate_file_name(name if name is not None else source.name)
        validate_upload_source(source, max_bytes)

        index = self._load_index()
        old = index["files"].get(name)
        if old is not None and not overwrite:
            raise AlreadyExistsError(
                f"A file named '{name}' is already stored. Use --force to replace it."
            )

        data = source.read_bytes()
        if len(data) > max_bytes:  # file grew after the size check
            raise ValidationError("File exceeds the size limit.")

        file_id = uuid.uuid4().hex
        file_key = crypto.generate_key()
        _make_private_dir(self.blob_dir)
        _atomic_write(
            self._blob_path(file_id),
            crypto.encrypt(file_key, data, self._aad_file(file_id)),
        )
        wrapped = crypto.wrap_key(self._master_key, file_key, self._aad_key(file_id))

        entry = {
            "id": file_id,
            "size": len(data),
            "uploaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "key": wrapped.hex(),
        }
        index["files"][name] = entry
        self._save_index(index)

        if old is not None:  # replaced: remove the previous blob
            self._blob_path(old["id"]).unlink(missing_ok=True)
        return self._to_stored(name, entry)

    def download(self, name: str, dest: Path, overwrite: bool = False) -> tuple[StoredFile, Path]:
        """Decrypt stored file *name* to *dest* (a file path or an existing folder)."""
        index = self._load_index()
        entry = self._entry(index, name)  # validates the name

        target = dest / name if dest.is_dir() else dest
        target = target.resolve()
        if target == self.root or target.is_relative_to(self.root):
            raise ValidationError("Refusing to write decrypted data inside the storage folder.")
        if target.exists() and not overwrite:
            raise AlreadyExistsError(f"'{target}' already exists. Use --force to overwrite.")
        if not target.parent.is_dir():
            raise ValidationError(f"Folder does not exist: {target.parent}")

        blob_path = self._blob_path(entry["id"])
        if not blob_path.exists():
            raise IntegrityError(f"The encrypted data for '{name}' is missing.")
        file_key = crypto.unwrap_key(
            self._master_key, bytes.fromhex(entry["key"]), self._aad_key(entry["id"])
        )
        plaintext = crypto.decrypt(file_key, blob_path.read_bytes(), self._aad_file(entry["id"]))
        if len(plaintext) != entry["size"]:
            raise IntegrityError(f"Size mismatch for '{name}'.")

        if overwrite:
            _atomic_write(target, plaintext)
        else:
            with open(target, "xb") as fh:  # 'x' fails if it appeared meanwhile
                fh.write(plaintext)
        return self._to_stored(name, entry), target

    def list_files(self) -> list[StoredFile]:
        """All stored files, sorted by name (case-insensitive)."""
        index = self._load_index()
        return sorted(
            (self._to_stored(n, e) for n, e in index["files"].items()),
            key=lambda f: f.name.lower(),
        )

    def delete(self, name: str) -> StoredFile:
        """Remove stored file *name* (index first, then the blob)."""
        index = self._load_index()
        entry = self._entry(index, name)  # validates the name
        del index["files"][name]
        self._save_index(index)
        self._blob_path(entry["id"]).unlink(missing_ok=True)
        return self._to_stored(name, entry)

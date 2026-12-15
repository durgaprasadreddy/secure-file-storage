import pytest

from sfss import crypto
from sfss.errors import (
    AlreadyExistsError,
    FileNotFoundInStoreError,
    IntegrityError,
    ValidationError,
)
from sfss.storage import UserStore

MB = 1024 * 1024


@pytest.fixture
def root(tmp_path):
    return tmp_path / "storage"


@pytest.fixture
def store(root):
    return UserStore(root, "1001", crypto.generate_key())


@pytest.fixture
def src(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_bytes(b"top secret notes")
    return p


def test_upload_list_download_delete(store, src, tmp_path):
    info = store.upload(src, MB)
    assert info.name == "notes.txt" and info.size == 16
    assert [f.name for f in store.list_files()] == ["notes.txt"]

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    _, written = store.download("notes.txt", out_dir)
    assert written == (out_dir / "notes.txt").resolve()
    assert written.read_bytes() == b"top secret notes"

    store.delete("notes.txt")
    assert store.list_files() == []
    assert list(store.blob_dir.iterdir()) == []


def test_nothing_readable_on_disk(store, src, root):
    store.upload(src, MB)
    for path in root.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert b"top secret" not in data
            assert b"notes.txt" not in data
            assert "notes" not in path.name


def test_upload_with_custom_name(store, src):
    assert store.upload(src, MB, name="renamed.txt").name == "renamed.txt"


def test_upload_rejects_bad_name(store, src):
    with pytest.raises(ValidationError):
        store.upload(src, MB, name="../escape.txt")


def test_upload_respects_size_limit(store, src):
    with pytest.raises(ValidationError, match="limit"):
        store.upload(src, 5)


def test_duplicate_requires_force(store, src, tmp_path):
    store.upload(src, MB)
    with pytest.raises(AlreadyExistsError):
        store.upload(src, MB)
    src.write_bytes(b"new version")
    store.upload(src, MB, overwrite=True)
    assert len(list(store.blob_dir.iterdir())) == 1  # old blob removed
    _, out = store.download("notes.txt", tmp_path / "v2.txt")
    assert out.read_bytes() == b"new version"


def test_download_refuses_overwrite_without_force(store, src, tmp_path):
    store.upload(src, MB)
    target = tmp_path / "exists.txt"
    target.write_text("keep me")
    with pytest.raises(AlreadyExistsError):
        store.download("notes.txt", target)
    assert target.read_text() == "keep me"
    store.download("notes.txt", target, overwrite=True)
    assert target.read_bytes() == b"top secret notes"


def test_download_refuses_storage_folder(store, src, root):
    store.upload(src, MB)
    with pytest.raises(ValidationError, match="storage folder"):
        store.download("notes.txt", root / "leak.txt")


def test_download_missing_parent_folder(store, src, tmp_path):
    store.upload(src, MB)
    with pytest.raises(ValidationError, match="does not exist"):
        store.download("notes.txt", tmp_path / "nope" / "x.txt")


def test_missing_file(store, tmp_path):
    with pytest.raises(FileNotFoundInStoreError):
        store.download("ghost.txt", tmp_path)
    with pytest.raises(FileNotFoundInStoreError):
        store.delete("ghost.txt")


def test_tampered_blob_detected(store, src, tmp_path):
    info = store.upload(src, MB)
    blob = store.blob_dir / f"{info.file_id}.bin"
    data = bytearray(blob.read_bytes())
    data[-1] ^= 0xFF
    blob.write_bytes(bytes(data))
    with pytest.raises(IntegrityError):
        store.download("notes.txt", tmp_path / "out.txt")
    assert not (tmp_path / "out.txt").exists()


def test_swapped_blobs_detected(store, src, tmp_path):
    a = store.upload(src, MB, name="a.txt")
    b = store.upload(src, MB, name="b.txt")
    pa, pb = store.blob_dir / f"{a.file_id}.bin", store.blob_dir / f"{b.file_id}.bin"
    da, db = pa.read_bytes(), pb.read_bytes()
    pa.write_bytes(db)
    pb.write_bytes(da)
    with pytest.raises(IntegrityError):
        store.download("a.txt", tmp_path / "x.txt")


def test_missing_blob_detected(store, src, tmp_path):
    info = store.upload(src, MB)
    (store.blob_dir / f"{info.file_id}.bin").unlink()
    with pytest.raises(IntegrityError, match="missing"):
        store.download("notes.txt", tmp_path / "x.txt")


def test_users_are_isolated(root, src):
    alice = UserStore(root, "1", crypto.generate_key())
    bob = UserStore(root, "2", crypto.generate_key())
    alice.upload(src, MB)
    assert bob.list_files() == []
    with pytest.raises(FileNotFoundInStoreError):
        bob.delete("notes.txt")


def test_wrong_master_key_cannot_read_index(root, src):
    UserStore(root, "1", crypto.generate_key()).upload(src, MB)
    with pytest.raises(IntegrityError):
        UserStore(root, "1", crypto.generate_key()).list_files()


def test_copied_index_unusable_by_other_user(root, src):
    key = crypto.generate_key()
    alice = UserStore(root, "1", key)
    alice.upload(src, MB)
    mallory = UserStore(root, "2", key)  # even with the same key
    mallory.user_dir.mkdir(parents=True)
    mallory.index_path.write_bytes(alice.index_path.read_bytes())
    with pytest.raises(IntegrityError):
        mallory.list_files()


def test_invalid_user_id_rejected(root):
    with pytest.raises(ValidationError):
        UserStore(root, "../../etc", crypto.generate_key())


def test_empty_file(store, tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_bytes(b"")
    store.upload(empty, MB)
    _, out = store.download("empty.txt", tmp_path / "e2.txt")
    assert out.read_bytes() == b""


def test_has_data(root, src):
    assert not UserStore.has_data(root, "1")
    UserStore(root, "1", crypto.generate_key()).upload(src, MB)
    assert UserStore.has_data(root, "1")
    assert not UserStore.has_data(root, "2")
    with pytest.raises(ValidationError):
        UserStore.has_data(root, "../1")

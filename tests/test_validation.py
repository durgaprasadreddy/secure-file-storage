import pytest

from sfss.errors import ValidationError
from sfss.validation import (
    ensure_within,
    validate_file_name,
    validate_upload_source,
    validate_user_id,
)


@pytest.mark.parametrize(
    "name",
    ["report.pdf", "my file (1).txt", "a", "archive.tar.gz", "data_2026-12-15.csv"],
)
def test_valid_names(name):
    assert validate_file_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "../secret.txt",
        "..\\secret.txt",
        "..",
        ".",
        "a/b.txt",
        "a\\b.txt",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "C:evil",
        "file\x00.txt",
        ".hidden",
        "trailing.",
        "trailing ",
        " leading",
        "CON",
        "nul.txt",
        "com1.log",
        "semi;colon",
        "star*.txt",
        "a" * 256,
        "über.txt",
    ],
)
def test_invalid_names(name):
    with pytest.raises(ValidationError):
        validate_file_name(name)


def test_non_string_name():
    with pytest.raises(ValidationError):
        validate_file_name(None)  # type: ignore[arg-type]


@pytest.mark.parametrize("uid", ["1", "583231", "12345678901234567890"])
def test_valid_user_ids(uid):
    assert validate_user_id(uid) == uid


@pytest.mark.parametrize("uid", ["", "..", "../1", "1/2", "abc", "-1", "1" * 21])
def test_invalid_user_ids(uid):
    with pytest.raises(ValidationError):
        validate_user_id(uid)


def test_ensure_within_allows_children(tmp_path):
    assert ensure_within(tmp_path, tmp_path / "a" / "b") == (tmp_path / "a" / "b").resolve()


@pytest.mark.parametrize("escape", ["..", "../x", "a/../../x"])
def test_ensure_within_blocks_escape(tmp_path, escape):
    with pytest.raises(ValidationError):
        ensure_within(tmp_path / "base", tmp_path / "base" / escape)


def test_ensure_within_blocks_absolute(tmp_path):
    other = tmp_path.parent / "elsewhere"
    with pytest.raises(ValidationError):
        ensure_within(tmp_path, other)


def test_upload_source_checks(tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"x" * 10)
    assert validate_upload_source(f, 10) == f
    with pytest.raises(ValidationError, match="limit"):
        validate_upload_source(f, 9)
    with pytest.raises(ValidationError, match="not found"):
        validate_upload_source(tmp_path / "missing", 10)
    with pytest.raises(ValidationError, match="regular file"):
        validate_upload_source(tmp_path, 10)

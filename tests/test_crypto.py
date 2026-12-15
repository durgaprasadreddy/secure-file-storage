import pytest

from sfss import crypto
from sfss.errors import IntegrityError


def test_round_trip():
    key = crypto.generate_key()
    blob = crypto.encrypt(key, b"hello world", b"ctx")
    assert crypto.decrypt(key, blob, b"ctx") == b"hello world"


def test_empty_plaintext_round_trip():
    key = crypto.generate_key()
    assert crypto.decrypt(key, crypto.encrypt(key, b"", b"a"), b"a") == b""


def test_ciphertext_hides_plaintext_and_is_randomised():
    key = crypto.generate_key()
    a = crypto.encrypt(key, b"secret data secret data", b"x")
    b = crypto.encrypt(key, b"secret data secret data", b"x")
    assert b"secret" not in a
    assert a != b  # fresh nonce every time


def test_keys_are_random_and_256_bit():
    k1, k2 = crypto.generate_key(), crypto.generate_key()
    assert len(k1) == 32 and k1 != k2


def test_wrong_key_rejected():
    blob = crypto.encrypt(crypto.generate_key(), b"data", b"x")
    with pytest.raises(IntegrityError):
        crypto.decrypt(crypto.generate_key(), blob, b"x")


def test_wrong_aad_rejected():
    key = crypto.generate_key()
    blob = crypto.encrypt(key, b"data", b"user:1")
    with pytest.raises(IntegrityError):
        crypto.decrypt(key, blob, b"user:2")


@pytest.mark.parametrize("position", [0, 5, 16, -1])
def test_any_bit_flip_detected(position):
    key = crypto.generate_key()
    blob = bytearray(crypto.encrypt(key, b"important bytes", b"x"))
    blob[position] ^= 0x01
    with pytest.raises(IntegrityError):
        crypto.decrypt(key, bytes(blob), b"x")


def test_truncated_blob_rejected():
    key = crypto.generate_key()
    blob = crypto.encrypt(key, b"data", b"x")
    with pytest.raises(IntegrityError):
        crypto.decrypt(key, blob[:10], b"x")


def test_bad_key_length_rejected():
    with pytest.raises(ValueError):
        crypto.encrypt(b"short", b"data", b"x")


def test_wrap_unwrap():
    master, file_key = crypto.generate_key(), crypto.generate_key()
    wrapped = crypto.wrap_key(master, file_key, b"file:abc")
    assert file_key not in wrapped
    assert crypto.unwrap_key(master, wrapped, b"file:abc") == file_key
    with pytest.raises(IntegrityError):
        crypto.unwrap_key(master, wrapped, b"file:other")

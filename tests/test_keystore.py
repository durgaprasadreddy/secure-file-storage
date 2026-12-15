import keyring
import pytest
from keyring.backends import fail
from keyring.errors import KeyringError

from sfss import keystore
from sfss.errors import KeystoreError, ValidationError


def test_token_round_trip(memory_keyring):
    assert keystore.load_token() is None
    keystore.save_token("gho_example")
    assert keystore.load_token() == "gho_example"
    assert memory_keyring.store[("sfss", "github_token")] == "gho_example"
    assert keystore.delete_token() is True
    assert keystore.load_token() is None
    assert keystore.delete_token() is False


def test_master_key_created_once_and_reused():
    assert not keystore.has_master_key("42")
    k1 = keystore.get_or_create_master_key("42")
    k2 = keystore.get_or_create_master_key("42")
    assert k1 == k2 and len(k1) == 32
    assert keystore.has_master_key("42")


def test_master_keys_differ_per_user():
    assert keystore.get_or_create_master_key("1") != keystore.get_or_create_master_key("2")


def test_damaged_master_key_detected(memory_keyring):
    memory_keyring.store[("sfss", "master_key:7")] = "not-base64!!"
    with pytest.raises(KeystoreError, match="damaged"):
        keystore.get_or_create_master_key("7")


def test_user_id_validated():
    with pytest.raises(ValidationError):
        keystore.get_or_create_master_key("../x")


def test_insecure_backend_refused():
    keyring.set_keyring(fail.Keyring())
    with pytest.raises(KeystoreError, match="No secure OS keychain"):
        keystore.load_token()


def test_backend_errors_wrapped(memory_keyring, monkeypatch):
    def boom(*_args):
        raise KeyringError("locked")

    monkeypatch.setattr(memory_keyring, "get_password", boom)
    with pytest.raises(KeystoreError, match="locked"):
        keystore.load_token()

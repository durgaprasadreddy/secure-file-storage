import pytest

from sfss.config import load_settings
from sfss.errors import ConfigError


def test_defaults(isolated_env):
    s = load_settings()
    assert s.home == isolated_env.resolve()
    assert s.storage_dir == s.home / "storage"
    assert s.log_dir == s.home / "logs"
    assert s.max_file_bytes == 100 * 1024 * 1024
    assert s.github_client_id == ""


def test_missing_client_id_explains_fix():
    with pytest.raises(ConfigError, match="SFSS_GITHUB_CLIENT_ID"):
        load_settings().require_client_id()


def test_dotenv_is_read_but_env_wins(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(
        '# comment\nSFSS_GITHUB_CLIENT_ID="Iv1.abc"\nSFSS_MAX_FILE_MB=5\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("SFSS_MAX_FILE_MB", "7")
    s = load_settings(env)
    assert s.github_client_id == "Iv1.abc"
    assert s.max_file_bytes == 7 * 1024 * 1024


@pytest.mark.parametrize("bad", ["0", "-1", "abc", "1.5"])
def test_bad_max_size_rejected(monkeypatch, bad):
    monkeypatch.setenv("SFSS_MAX_FILE_MB", bad)
    with pytest.raises(ConfigError):
        load_settings()

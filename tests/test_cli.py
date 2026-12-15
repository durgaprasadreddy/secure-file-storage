"""End-to-end tests of the CLI with a fake GitHub client."""

import pytest

from sfss import keystore
from sfss.auth import DeviceCode, GitHubUser
from sfss.cli import main
from sfss.errors import AuthError, NotAuthenticatedError


class FakeGitHub:
    """Stands in for GitHubClient: approves logins and knows one user."""

    def __init__(self, approve=True, user=GitHubUser("583231", "octocat")):
        self.client_id = "Iv1.test"
        self.approve = approve
        self.user = user
        self.revoked = False

    def request_device_code(self):
        return DeviceCode("dev", "ABCD-1234", "https://github.com/login/device", 900, 5)

    def poll_for_token(self, code):
        if not self.approve:
            raise AuthError("Login was cancelled on GitHub.")
        return "gho_faketoken1234567890"

    def get_user(self, token):
        if self.revoked:
            raise NotAuthenticatedError("Your GitHub login has expired or was revoked. Run 'sfss login'.")
        return self.user


@pytest.fixture
def gh():
    return FakeGitHub()


@pytest.fixture
def run(gh):
    def _run(*argv):
        return main(list(argv), client=gh)
    return _run


@pytest.fixture
def logged_in(run):
    assert run("login", "--no-browser") == 0


@pytest.fixture
def sample(tmp_path):
    p = tmp_path / "report.txt"
    p.write_text("quarterly numbers")
    return p


def read_log(home):
    return (home / "logs" / "sfss.log").read_text(encoding="utf-8")


def test_every_file_command_requires_login(run, sample, capsys):
    for argv in (["upload", str(sample)], ["download", "x.txt"], ["list"], ["delete", "x.txt", "--yes"], ["whoami"]):
        assert run(*argv) == 3, argv
    assert "Run 'sfss login' first" in capsys.readouterr().err


def test_login_shows_code_and_stores_token(run, capsys, isolated_env):
    assert run("login", "--no-browser") == 0
    out = capsys.readouterr().out
    assert "ABCD-1234" in out and "Logged in as octocat" in out
    assert keystore.load_token() == "gho_faketoken1234567890"
    assert keystore.has_master_key("583231")
    log = read_log(isolated_env)
    assert "event=login outcome=success user=octocat" in log
    assert "faketoken" not in log


def test_login_when_already_logged_in(run, logged_in, capsys):
    assert run("login", "--no-browser") == 0
    assert "Already logged in" in capsys.readouterr().out


def test_full_workflow(run, logged_in, sample, tmp_path, capsys, isolated_env):
    assert run("upload", str(sample)) == 0
    assert run("list") == 0
    out = capsys.readouterr().out
    assert "report.txt" in out and "1 file(s)" in out

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    assert run("download", "report.txt", "-o", str(out_dir)) == 0
    assert (out_dir / "report.txt").read_text() == "quarterly numbers"

    assert run("delete", "report.txt", "--yes") == 0
    assert run("list") == 0
    assert "No files stored yet" in capsys.readouterr().out

    log = read_log(isolated_env)
    for event in ("upload", "list", "download", "delete"):
        assert f"event={event} outcome=success user=octocat" in log


def test_upload_duplicate_needs_force(run, logged_in, sample, capsys):
    assert run("upload", str(sample)) == 0
    assert run("upload", str(sample)) == 6
    assert "--force" in capsys.readouterr().err
    assert run("upload", str(sample), "--force") == 0


def test_path_traversal_rejected_and_audited(run, logged_in, sample, capsys, isolated_env):
    assert run("upload", str(sample), "--name", "../../evil.txt") == 2
    assert run("download", "../../etc/passwd") == 2
    assert run("delete", "..\\boot.ini", "--yes") == 2
    assert "event=upload outcome=failure" in read_log(isolated_env)


def test_download_missing_file(run, logged_in, capsys):
    assert run("download", "nope.txt") == 5
    assert "No stored file named 'nope.txt'" in capsys.readouterr().err


def test_delete_needs_confirmation_when_not_interactive(run, logged_in, sample, monkeypatch):
    run("upload", str(sample))
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert run("delete", "report.txt") == 2


def test_delete_prompt(run, logged_in, sample, monkeypatch, capsys):
    run("upload", str(sample))
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert run("delete", "report.txt") == 0
    assert "Cancelled" in capsys.readouterr().out
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    assert run("delete", "report.txt") == 0


def test_revoked_token_blocks_and_is_cleared(run, logged_in, gh, capsys):
    gh.revoked = True
    assert run("list") == 3
    assert "revoked" in capsys.readouterr().err
    assert keystore.load_token() is None


def test_logout(run, logged_in, capsys, isolated_env):
    assert run("logout") == 0
    assert keystore.load_token() is None
    assert run("list") == 3
    assert run("logout") == 0
    assert "not logged in" in capsys.readouterr().out
    assert "event=logout outcome=success" in read_log(isolated_env)


def test_whoami(run, logged_in, capsys):
    assert run("whoami") == 0
    assert "octocat (GitHub id 583231)" in capsys.readouterr().out


def test_failed_logins_are_rate_limited(gh, capsys, isolated_env):
    gh.approve = False
    for _ in range(5):
        assert main(["login", "--no-browser"], client=gh) == 3
    assert main(["login", "--no-browser"], client=gh) == 4
    assert "Too many failed login attempts" in capsys.readouterr().err
    assert "event=login outcome=failure" in read_log(isolated_env)


def test_missing_client_id_message(capsys):
    gh = FakeGitHub()
    gh.client_id = None
    assert main(["login"], client=gh) == 2
    assert "SFSS_GITHUB_CLIENT_ID" in capsys.readouterr().err


def test_missing_master_key_with_existing_files(run, logged_in, sample, memory_keyring, capsys):
    run("upload", str(sample))
    del memory_keyring.store[("sfss", "master_key:583231")]
    assert run("list") == 8
    assert "master key is missing" in capsys.readouterr().err
    assert not keystore.has_master_key("583231")  # no replacement key was created


def test_other_user_cannot_see_files(gh, run, logged_in, sample, capsys):
    run("upload", str(sample))
    gh.user = GitHubUser("999", "mallory")
    assert run("list") == 0
    assert "No files stored yet" in capsys.readouterr().out
    assert run("download", "report.txt") == 5


def test_unexpected_error_is_logged_not_shown(run, logged_in, monkeypatch, capsys, isolated_env):
    def boom(*_a, **_k):
        raise RuntimeError("internal detail gho_shouldnotleak123456")

    monkeypatch.setattr("sfss.storage.UserStore.list_files", boom)
    assert run("list") == 1
    err = capsys.readouterr().err
    assert "unexpected" in err and "internal detail" not in err
    log = read_log(isolated_env)
    assert "RuntimeError" in log and "shouldnotleak" not in log


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "upload" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "sfss 1.0.0" in capsys.readouterr().out

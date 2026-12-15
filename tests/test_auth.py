"""Auth tests: the GitHub API is replaced by a scripted fake session."""

import pytest
import requests

from sfss import auth, keystore
from sfss.auth import DeviceCode, GitHubClient
from sfss.errors import AuthError, NotAuthenticatedError


class FakeResponse:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class FakeSession:
    """Returns queued responses; records every request."""

    def __init__(self, posts=(), gets=()):
        self.posts = list(posts)
        self.gets = list(gets)
        self.calls = []

    def _next(self, queue, method, url, kwargs):
        self.calls.append((method, url, kwargs))
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def post(self, url, **kwargs):
        return self._next(self.posts, "POST", url, kwargs)

    def get(self, url, **kwargs):
        return self._next(self.gets, "GET", url, kwargs)


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


DEVICE_BODY = {
    "device_code": "dev123",
    "user_code": "ABCD-1234",
    "verification_uri": "https://github.com/login/device",
    "expires_in": 900,
    "interval": 5,
}
USER_OK = FakeResponse(200, {"id": 583231, "login": "octocat"})


def make_client(posts=(), gets=()):
    clock = FakeClock()
    session = FakeSession(posts, gets)
    client = GitHubClient("Iv1.test", session=session, sleep=clock.sleep, clock=clock.time)
    return client, session, clock


def test_full_login_flow_stores_token():
    client, session, clock = make_client(
        posts=[
            FakeResponse(200, DEVICE_BODY),
            FakeResponse(200, {"error": "authorization_pending"}),
            FakeResponse(200, {"error": "slow_down", "interval": 10}),
            FakeResponse(200, {"access_token": "gho_newtoken", "token_type": "bearer"}),
        ],
        gets=[USER_OK],
    )
    shown = []
    user = auth.login(client, shown.append)

    assert user.id == "583231" and user.login == "octocat"
    assert shown[0].user_code == "ABCD-1234"
    assert keystore.load_token() == "gho_newtoken"
    assert clock.sleeps == [5, 5, 10]  # honoured slow_down
    # no client secret and no scopes are ever sent
    device_req = session.calls[0][2]["data"]
    assert device_req == {"client_id": "Iv1.test", "scope": ""}
    assert all("client_secret" not in c[2].get("data", {}) for c in session.calls)
    # token sent only as a header, over HTTPS
    method, url, kwargs = session.calls[-1]
    assert url.startswith("https://") and kwargs["headers"]["Authorization"] == "Bearer gho_newtoken"


@pytest.mark.parametrize(
    "error, message",
    [
        ("access_denied", "cancelled"),
        ("expired_token", "expired"),
        ("device_flow_disabled", "Enable Device Flow"),
        ("something_new", "something_new"),
    ],
)
def test_poll_errors(error, message):
    client, _, _ = make_client(posts=[FakeResponse(200, {"error": error})])
    with pytest.raises(AuthError, match=message):
        client.poll_for_token(DeviceCode("d", "u", "https://x", 900, 5))


def test_poll_times_out():
    pending = [FakeResponse(200, {"error": "authorization_pending"}) for _ in range(10)]
    client, _, clock = make_client(posts=pending)
    with pytest.raises(AuthError, match="expired"):
        client.poll_for_token(DeviceCode("d", "u", "https://x", 12, 5))
    assert clock.now >= 12


def test_failed_login_not_stored_and_audited(caplog):
    client, _, _ = make_client(
        posts=[FakeResponse(200, DEVICE_BODY), FakeResponse(200, {"error": "access_denied"})]
    )
    with caplog.at_level("WARNING", logger="sfss.audit"):
        with pytest.raises(AuthError):
            auth.login(client, lambda c: None)
    assert keystore.load_token() is None
    assert "event=login outcome=failure" in caplog.text


def test_bad_client_id_404():
    client, _, _ = make_client(posts=[FakeResponse(404, None)])
    with pytest.raises(AuthError, match="Client ID"):
        client.request_device_code()


def test_missing_client_id():
    with pytest.raises(AuthError, match="Client ID"):
        GitHubClient(None, session=FakeSession()).request_device_code()


def test_network_error_is_friendly():
    client, _, _ = make_client(posts=[requests.ConnectionError("dns")])
    with pytest.raises(AuthError, match="Could not reach GitHub"):
        client.request_device_code()


def test_malformed_device_response():
    client, _, _ = make_client(posts=[FakeResponse(200, {"user_code": "x"})])
    with pytest.raises(AuthError, match="Unexpected"):
        client.request_device_code()


def test_current_user_requires_login():
    client, _, _ = make_client()
    with pytest.raises(NotAuthenticatedError, match="sfss login"):
        auth.current_user(client)


def test_current_user_valid_token():
    keystore.save_token("gho_valid")
    client, _, _ = make_client(gets=[USER_OK])
    assert auth.current_user(client).login == "octocat"


def test_revoked_token_is_removed():
    keystore.save_token("gho_revoked")
    client, _, _ = make_client(gets=[FakeResponse(401, {"message": "Bad credentials"})])
    with pytest.raises(NotAuthenticatedError, match="expired or was revoked"):
        auth.current_user(client)
    assert keystore.load_token() is None


@pytest.mark.parametrize(
    "body", [{"login": "x"}, {"id": "1", "login": "x"}, {"id": -5, "login": "x"}, {"id": True, "login": "x"}]
)
def test_get_user_rejects_bad_identity(body):
    client, _, _ = make_client(gets=[FakeResponse(200, body)])
    with pytest.raises(AuthError):
        client.get_user("gho_x")


def test_get_user_server_error():
    client, _, _ = make_client(gets=[FakeResponse(502, None)])
    with pytest.raises(AuthError, match="502"):
        client.get_user("gho_x")


def test_logout():
    keystore.save_token("gho_x")
    assert auth.logout() is True
    assert keystore.load_token() is None
    assert auth.logout() is False

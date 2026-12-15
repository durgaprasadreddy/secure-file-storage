"""GitHub OAuth authentication using the Device Authorization Flow.

Why the Device Flow
-------------------
It is GitHub's recommended OAuth flow for command-line tools:

1. The CLI asks GitHub for a one-time *user code* (``POST /login/device/code``).
2. The user opens https://github.com/login/device in a browser, signs in to
   GitHub there (with their password, 2FA, passkey...) and enters the code.
3. Meanwhile the CLI polls ``POST /login/oauth/access_token`` until GitHub
   hands out an access token.

The CLI never sees the user's GitHub password, needs no local web server or
redirect URL, and needs **no client secret** (only the public Client ID), so
there is no secret to leak from the source code or the user's machine.

Least privilege: no OAuth scopes are requested. The token can only read the
user's public profile, which is all SFSS needs to identify them.

Identity: after login (and before every command) the token is checked with
``GET /user``. The numeric GitHub user id, which never changes, selects the
user's storage folder and master key; the login name is only for display.

All calls use HTTPS with certificate verification (the ``requests``
default) and a timeout. Tokens are kept only in the OS keychain
(``keystore.py``) and are masked in logs (``logging_setup.py``).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

import requests

from . import keystore
from .errors import AuthError, NotAuthenticatedError
from .logging_setup import audit

DEVICE_CODE_URL = "https://github.com/login/device/code"
TOKEN_URL = "https://github.com/login/oauth/access_token"
USER_URL = "https://api.github.com/user"
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
TIMEOUT_SECONDS = 15
USER_AGENT = "sfss-cli"

# Friendly messages for the error codes GitHub returns during the flow.
_ERROR_MESSAGES = {
    "expired_token": "The login code expired. Please run 'sfss login' again.",
    "access_denied": "Login was cancelled on GitHub.",
    "device_flow_disabled": (
        "Device Flow is not enabled for this GitHub OAuth App. Tick "
        "'Enable Device Flow' in the app's settings on GitHub."
    ),
    "incorrect_client_credentials": (
        "GitHub does not recognise the Client ID. Check SFSS_GITHUB_CLIENT_ID."
    ),
    "unsupported_grant_type": "GitHub rejected the login request (unsupported grant type).",
    "incorrect_device_code": "GitHub rejected the login code. Please try again.",
}


@dataclass(frozen=True)
class DeviceCode:
    device_code: str
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int


@dataclass(frozen=True)
class GitHubUser:
    id: str  # numeric id as a string, e.g. "583231"
    login: str  # display name, e.g. "octocat"


class GitHubClient:
    """Thin wrapper around the three GitHub endpoints SFSS uses.

    ``session``, ``sleep`` and ``clock`` are injectable so tests can run the
    whole flow without network access or real waiting.
    """

    def __init__(
        self,
        client_id: str | None = None,
        session: Any | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.client_id = client_id
        self.session = session if session is not None else requests.Session()
        self._sleep = sleep
        self._clock = clock

    # -- helpers --------------------------------------------------------------

    def _post_form(self, url: str, data: dict) -> dict:
        try:
            resp = self.session.post(
                url,
                data=data,
                headers={"Accept": "application/json", "User-Agent": USER_AGENT},
                timeout=TIMEOUT_SECONDS,
            )
        except requests.RequestException:
            raise AuthError("Could not reach GitHub. Check your internet connection.") from None
        try:
            body = resp.json()
        except ValueError:
            body = {}
        if resp.status_code == 404:
            raise AuthError(_ERROR_MESSAGES["incorrect_client_credentials"])
        if resp.status_code >= 400 and "error" not in body:
            raise AuthError(f"GitHub returned HTTP {resp.status_code}.")
        return body if isinstance(body, dict) else {}

    @staticmethod
    def _raise_for_error(body: dict) -> None:
        code = body.get("error")
        if code:
            raise AuthError(
                _ERROR_MESSAGES.get(code)
                or f"GitHub login failed: {body.get('error_description') or code}"
            )

    def _require_client_id(self) -> str:
        if not self.client_id:
            raise AuthError("No GitHub Client ID configured.")
        return self.client_id

    # -- Device Flow ----------------------------------------------------------

    def request_device_code(self) -> DeviceCode:
        """Step 1: ask GitHub for a user code to show to the user."""
        body = self._post_form(
            DEVICE_CODE_URL, {"client_id": self._require_client_id(), "scope": ""}
        )
        self._raise_for_error(body)
        try:
            return DeviceCode(
                device_code=str(body["device_code"]),
                user_code=str(body["user_code"]),
                verification_uri=str(body["verification_uri"]),
                expires_in=int(body.get("expires_in", 900)),
                interval=max(int(body.get("interval", 5)), 1),
            )
        except (KeyError, TypeError, ValueError):
            raise AuthError("Unexpected response from GitHub.") from None

    def poll_for_token(self, code: DeviceCode) -> str:
        """Step 3: poll until the user approves (or the code expires)."""
        interval = code.interval
        deadline = self._clock() + code.expires_in
        while self._clock() < deadline:
            self._sleep(interval)
            body = self._post_form(
                TOKEN_URL,
                {
                    "client_id": self._require_client_id(),
                    "device_code": code.device_code,
                    "grant_type": DEVICE_GRANT_TYPE,
                },
            )
            token = body.get("access_token")
            if token:
                return str(token)
            error = body.get("error")
            if error == "authorization_pending":
                continue
            if error == "slow_down":
                # GitHub asks us to back off; it sends the new interval.
                interval = int(body.get("interval", interval + 5))
                continue
            self._raise_for_error(body)
            raise AuthError("Unexpected response from GitHub.")
        raise AuthError(_ERROR_MESSAGES["expired_token"])

    # -- Identity -------------------------------------------------------------

    def get_user(self, token: str) -> GitHubUser:
        """Return the user the token belongs to. Raises if the token is invalid."""
        try:
            resp = self.session.get(
                USER_URL,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "User-Agent": USER_AGENT,
                },
                timeout=TIMEOUT_SECONDS,
            )
        except requests.RequestException:
            raise AuthError("Could not reach GitHub. Check your internet connection.") from None
        if resp.status_code == 401:
            raise NotAuthenticatedError(
                "Your GitHub login has expired or was revoked. Run 'sfss login'."
            )
        if resp.status_code != 200:
            raise AuthError(f"GitHub returned HTTP {resp.status_code} while checking your login.")
        try:
            body = resp.json()
            user_id = body["id"]
            login = body["login"]
            if not isinstance(user_id, int) or isinstance(user_id, bool) or user_id <= 0:
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise AuthError("Unexpected response from GitHub.") from None
        return GitHubUser(id=str(user_id), login=str(login))


# -- Session helpers used by the CLI ------------------------------------------

def login(client: GitHubClient, show_code: Callable[[DeviceCode], None]) -> GitHubUser:
    """Run the full Device Flow, store the token and return the user.

    *show_code* is called with the user code so the caller can display it.
    Failures are audited and re-raised.
    """
    try:
        code = client.request_device_code()
        show_code(code)
        token = client.poll_for_token(code)
        user = client.get_user(token)
    except (AuthError, NotAuthenticatedError) as exc:
        audit("login", "failure", reason=exc.message)
        raise
    keystore.save_token(token)
    audit("login", "success", user=user.login, user_id=user.id)
    return user


def current_user(client: GitHubClient) -> GitHubUser:
    """Return the logged-in user, verifying the stored token with GitHub.

    Called before every file operation, so a token revoked on GitHub stops
    working immediately. A rejected token is removed from the keychain.
    """
    token = keystore.load_token()
    if not token:
        audit("auth_check", "denied", reason="not logged in")
        raise NotAuthenticatedError("You are not logged in. Run 'sfss login' first.")
    try:
        return client.get_user(token)
    except NotAuthenticatedError:
        keystore.delete_token()
        audit("auth_check", "denied", reason="token rejected by GitHub")
        raise


def logout() -> bool:
    """Forget the stored token. Returns False if nobody was logged in.

    Note: revoking the token on GitHub's side requires the OAuth App's client
    secret, which a CLI must not hold. The token is deleted locally; users can
    also revoke the app at https://github.com/settings/applications.
    """
    removed = keystore.delete_token()
    audit("logout", "success" if removed else "noop")
    return removed

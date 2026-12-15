"""Exception types used across SFSS.

Every error the user can trigger is an ``SfssError``. The CLI catches these,
prints the message (which never contains secrets) and exits with the error's
``exit_code``. Anything else is treated as an unexpected bug: the full
traceback goes to the log file and the user sees a generic message.
"""


class SfssError(Exception):
    """Base class for all expected, user-facing errors."""

    exit_code = 1

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ConfigError(SfssError):
    """Missing or invalid configuration (e.g. no GitHub Client ID)."""

    exit_code = 2


class ValidationError(SfssError):
    """User input failed validation (bad file name, path traversal, too big...)."""

    exit_code = 2


class NotAuthenticatedError(SfssError):
    """No valid login. The user must run ``sfss login``."""

    exit_code = 3


class AuthError(SfssError):
    """The GitHub login flow failed (denied, expired, network problem...)."""

    exit_code = 3


class RateLimitedError(SfssError):
    """Too many failed login attempts in the current window."""

    exit_code = 4


class FileNotFoundInStoreError(SfssError):
    """The requested file is not in the user's store."""

    exit_code = 5


class AlreadyExistsError(SfssError):
    """Target already exists and ``--force`` was not given."""

    exit_code = 6


class IntegrityError(SfssError):
    """Decryption failed: data was tampered with, corrupted, or the key is wrong."""

    exit_code = 7


class KeystoreError(SfssError):
    """The OS keychain is unavailable or refused the operation."""

    exit_code = 8

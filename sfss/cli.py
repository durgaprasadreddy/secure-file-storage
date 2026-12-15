"""Command-line interface.

    sfss login | logout | whoami
    sfss upload <path> [--name NAME] [--force]
    sfss download <name> [-o PATH] [--force]
    sfss list
    sfss delete <name> [--yes]

Every file command first verifies the login with GitHub (``auth.current_user``),
so nothing works without a valid, unrevoked token. Expected problems are
shown as one friendly line on stderr with a specific exit code (see
``errors.py``); unexpected ones are logged with a traceback and reported
generically, so internals never leak to the terminal.
"""

from __future__ import annotations

import argparse
import logging
import sys
import webbrowser
from pathlib import Path
from typing import Sequence

from . import __version__, auth, keystore
from .auth import DeviceCode, GitHubClient, GitHubUser
from .config import Settings, load_settings
from .errors import KeystoreError, SfssError, ValidationError
from .logging_setup import audit, setup_logging
from .ratelimit import LoginRateLimiter
from .storage import UserStore

log = logging.getLogger("sfss.cli")


# -- helpers ------------------------------------------------------------------

def _human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"  # pragma: no cover


def _open_store(settings: Settings, user: GitHubUser) -> UserStore:
    """Open the user's store with their master key from the keychain.

    If files exist on disk but the key is gone (keychain wiped, different
    machine), refuse instead of creating a new key that cannot read them.
    """
    store_probe = UserStore(settings.storage_dir, user.id, b"\0" * 32)
    if store_probe.exists() and not keystore.has_master_key(user.id):
        raise KeystoreError(
            "Your encrypted files exist but their master key is missing from the "
            "OS keychain, so they cannot be decrypted."
        )
    return UserStore(settings.storage_dir, user.id, keystore.get_or_create_master_key(user.id))


def _print_code(code: DeviceCode, open_browser: bool) -> None:
    print(f"\nTo log in, open:  {code.verification_uri}")
    print(f"and enter code:   {code.user_code}\n")
    if open_browser:
        try:
            webbrowser.open(code.verification_uri)
        except Exception:  # a missing browser must not break login
            pass
    print("Waiting for you to approve in the browser... (Ctrl+C to cancel)")


# -- commands -----------------------------------------------------------------

def cmd_login(args, settings: Settings, client: GitHubClient) -> int:
    limiter = LoginRateLimiter(settings.home / "state" / "login_attempts.json")
    limiter.check()
    client.client_id = client.client_id or settings.require_client_id()

    if keystore.load_token():
        try:
            user = auth.current_user(client)
            print(f"Already logged in as {user.login}. Run 'sfss logout' to switch accounts.")
            return 0
        except SfssError:
            pass  # stale token was cleared; continue with a fresh login

    try:
        user = auth.login(client, lambda c: _print_code(c, not args.no_browser))
    except SfssError:
        limiter.record_failure()
        raise
    limiter.reset()
    keystore.get_or_create_master_key(user.id)
    print(f"Logged in as {user.login}.")
    return 0


def cmd_logout(args, settings: Settings, client: GitHubClient) -> int:
    if auth.logout():
        print("Logged out. Your login token was removed from this computer.")
        print("To revoke it on GitHub as well: https://github.com/settings/applications")
    else:
        print("You were not logged in.")
    return 0


def cmd_whoami(args, settings: Settings, client: GitHubClient) -> int:
    user = auth.current_user(client)
    print(f"{user.login} (GitHub id {user.id})")
    return 0


def cmd_upload(args, settings: Settings, client: GitHubClient) -> int:
    user = auth.current_user(client)
    source = Path(args.path).expanduser()
    try:
        info = _open_store(settings, user).upload(
            source, settings.max_file_bytes, name=args.name, overwrite=args.force
        )
    except SfssError as exc:
        audit("upload", "failure", user=user.login, file=args.name or source.name, reason=exc.message)
        raise
    audit("upload", "success", user=user.login, file=info.name, size=info.size, replaced=args.force or None)
    print(f"Uploaded '{info.name}' ({_human_size(info.size)}), encrypted.")
    return 0


def cmd_download(args, settings: Settings, client: GitHubClient) -> int:
    user = auth.current_user(client)
    dest = Path(args.output).expanduser() if args.output else Path.cwd()
    try:
        info, target = _open_store(settings, user).download(args.name, dest, overwrite=args.force)
    except SfssError as exc:
        audit("download", "failure", user=user.login, file=args.name, reason=exc.message)
        raise
    audit("download", "success", user=user.login, file=info.name, size=info.size)
    print(f"Downloaded '{info.name}' to {target}")
    return 0


def cmd_list(args, settings: Settings, client: GitHubClient) -> int:
    user = auth.current_user(client)
    files = _open_store(settings, user).list_files()
    audit("list", "success", user=user.login, count=len(files))
    if not files:
        print("No files stored yet. Add one with: sfss upload <path>")
        return 0
    width = max(len("NAME"), *(len(f.name) for f in files))
    print(f"{'NAME':<{width}}  {'SIZE':>10}  UPLOADED (UTC)")
    for f in files:
        print(f"{f.name:<{width}}  {_human_size(f.size):>10}  {f.uploaded_at.replace('T', ' ')[:19]}")
    print(f"\n{len(files)} file(s)")
    return 0


def cmd_delete(args, settings: Settings, client: GitHubClient) -> int:
    user = auth.current_user(client)
    if not args.yes:
        if not sys.stdin.isatty():
            raise ValidationError("Refusing to delete without confirmation. Add --yes.")
        answer = input(f"Delete '{args.name}' permanently? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Cancelled.")
            return 0
    try:
        info = _open_store(settings, user).delete(args.name)
    except SfssError as exc:
        audit("delete", "failure", user=user.login, file=args.name, reason=exc.message)
        raise
    audit("delete", "success", user=user.login, file=info.name)
    print(f"Deleted '{info.name}'.")
    return 0


# -- argument parsing ---------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sfss",
        description="Secure File Storage System: encrypted local file storage with GitHub login.",
        epilog="Run 'sfss <command> --help' for details on a command.",
    )
    parser.add_argument("--version", action="version", version=f"sfss {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="<command>")

    p = sub.add_parser("login", help="log in with your GitHub account")
    p.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    p.set_defaults(func=cmd_login)

    p = sub.add_parser("logout", help="remove your login from this computer")
    p.set_defaults(func=cmd_logout)

    p = sub.add_parser("whoami", help="show who is logged in")
    p.set_defaults(func=cmd_whoami)

    p = sub.add_parser("upload", help="encrypt and store a file")
    p.add_argument("path", help="file to upload")
    p.add_argument("--name", help="store under a different name")
    p.add_argument("-f", "--force", action="store_true", help="replace a stored file with the same name")
    p.set_defaults(func=cmd_upload)

    p = sub.add_parser("download", help="decrypt a stored file to disk")
    p.add_argument("name", help="stored file name (see 'sfss list')")
    p.add_argument("-o", "--output", help="destination file or folder (default: current folder)")
    p.add_argument("-f", "--force", action="store_true", help="overwrite the destination if it exists")
    p.set_defaults(func=cmd_download)

    p = sub.add_parser("list", help="list your stored files")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("delete", help="permanently delete a stored file")
    p.add_argument("name", help="stored file name")
    p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    p.set_defaults(func=cmd_delete)

    return parser


def main(argv: Sequence[str] | None = None, client: GitHubClient | None = None) -> int:
    """Entry point. Returns the process exit code. *client* is injectable for tests."""
    args = build_parser().parse_args(argv)
    log_path = None
    try:
        settings = load_settings()
        log_path = setup_logging(settings.log_dir)
        if client is None:
            client = GitHubClient(settings.github_client_id or None)
        return args.func(args, settings, client)
    except SfssError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    except Exception:
        log.exception("Unexpected error running %r", args.command)
        where = f" Details were written to {log_path}." if log_path else ""
        print(f"Error: something unexpected went wrong.{where}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

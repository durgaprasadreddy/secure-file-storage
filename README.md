# Secure File Storage System (SFSS)

A command-line tool for storing files securely on your local disk. You log in with
your GitHub account, and every file is encrypted with AES-256-GCM before it is saved.
Only you, logged in on your own machine, can read your files back.

```text
$ sfss login
To log in, open:  https://github.com/login/device
and enter code:   ABCD-1234
Waiting for you to approve in the browser... (Ctrl+C to cancel)
Logged in as octocat.

$ sfss upload ./report.pdf
Uploaded 'report.pdf' (2.3 MB), encrypted.

$ sfss list
NAME              SIZE  UPLOADED (UTC)
report.pdf      2.3 MB  2026-12-15 10:02:11

1 file(s)

$ sfss download report.pdf -o ~/Desktop
Downloaded 'report.pdf' to C:\Users\me\Desktop\report.pdf

$ sfss delete report.pdf
Delete 'report.pdf' permanently? [y/N] y
Deleted 'report.pdf'.
```

---

## Contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Setup](#setup)
4. [GitHub OAuth setup](#github-oauth-setup)
5. [Usage](#usage)
6. [Security measures](#security-measures)
7. [Logging](#logging)
8. [Testing](#testing)
9. [Project structure](#project-structure)
10. [Assumptions](#assumptions)
11. [Trade-offs and known limitations](#trade-offs-and-known-limitations)
12. [Future improvements](#future-improvements)

For a deeper explanation of the design decisions see **[DESIGN.md](DESIGN.md)**.

---

## Features

| Requirement | How SFSS meets it |
|---|---|
| Upload, download, list, delete | `sfss upload / download / list / delete` |
| GitHub OAuth authentication | OAuth **Device Flow**; every command verifies the login with GitHub first |
| Encryption before saving | **AES-256-GCM**, a random key per file, wrapped by a per-user master key |
| Input validation / path traversal | Allow-listed names, contained paths, and stored files named by random UUID |
| Secure token and secret handling | Token and keys live only in the **OS keychain**; tokens masked in logs; no client secret at all |
| Logging | Audit log of logins, logouts, failed attempts, uploads, downloads, deletions |
| Unit tests | 138 tests, ~95% coverage, no network or real keychain needed |
| *Optional:* auth rate limiting | 5 failed logins per 15 minutes, then a cool-down |
| *Optional:* file sharing | Designed for (per-file keys), not implemented; see [Future improvements](#future-improvements) |

## Architecture

```text
                       ┌──────────────────────────────────────────┐
  you ── terminal ───▶ │  cli.py   argument parsing, messages,    │
                       │           exit codes, audit events       │
                       └───┬──────────────┬───────────────┬───────┘
                           │              │               │
                 ┌─────────▼───┐   ┌──────▼──────┐  ┌─────▼──────────┐
                 │  auth.py    │   │ storage.py  │  │ ratelimit.py   │
                 │ Device Flow │   │ per-user    │  │ failed-login   │
                 │ GET /user   │   │ encrypted   │  │ throttling     │
                 └──┬───────┬──┘   │ store       │  └────────────────┘
        HTTPS       │       │      └──┬───────┬──┘
   ┌────────────────▼┐   ┌──▼─────────▼─┐   ┌─▼────────────┐
   │ GitHub          │   │ keystore.py  │   │ crypto.py    │
   │ github.com      │   │ OS keychain: │   │ AES-256-GCM  │
   │ api.github.com  │   │ token,       │   │ key wrapping │
   └─────────────────┘   │ master keys  │   └──────────────┘
                         └──────────────┘
                 validation.py  ·  config.py  ·  logging_setup.py  ·  errors.py
```

**What happens on `sfss upload report.pdf`:**

1. `auth.current_user` loads the token from the keychain and calls GitHub `GET /user`.
   No token, or a token GitHub rejects, means the command stops here.
2. The user's 256-bit master key is fetched from the keychain.
3. The file name is validated and the file size is checked against the limit.
4. A fresh random 256-bit key encrypts the file (AES-256-GCM). The result is
   written atomically to `storage/users/<github-id>/blobs/<random-uuid>.bin`.
5. The file key is encrypted with the master key and saved, together with the
   name and size, in the user's **encrypted** index.
6. An audit line is written: `event=upload outcome=success user=octocat file=report.pdf size=…`.

**On disk:**

```text
~/.sfss/                          (override with SFSS_HOME)
├── storage/users/583231/         one folder per GitHub user id
│   ├── index.bin                 encrypted: names, sizes, wrapped file keys
│   └── blobs/
│       └── 9f1c…e2.bin           encrypted file contents, random names
├── logs/sfss.log                 audit + diagnostic log (rotating)
└── state/login_attempts.json     failed-login timestamps (no secrets)
```

Nothing under `storage/` reveals file names or contents.

## Setup

**Requirements:** Python 3.10+, Git, a GitHub account, and a desktop session with an
OS keychain (Windows Credential Manager, macOS Keychain, or a Linux Secret Service
such as GNOME Keyring).

```bash
git clone https://github.com/durgaprasadreddy/secure-file-storage.git
cd secure-file-storage

python -m venv .venv
# Windows (PowerShell):   .venv\Scripts\Activate.ps1
# Windows (cmd):          .venv\Scripts\activate.bat
# macOS / Linux:          source .venv/bin/activate

pip install -e .            # installs the `sfss` command
# or: pip install -r requirements.txt   and run it as `python -m sfss`
```

Then configure your GitHub Client ID (next section):

```bash
cp .env.example .env        # Windows: copy .env.example .env
# edit .env and set SFSS_GITHUB_CLIENT_ID=<your Client ID>
```

`.env` is read from the folder you run `sfss` in. Alternatively set the variable in
your shell (`$env:SFSS_GITHUB_CLIENT_ID="..."` in PowerShell,
`export SFSS_GITHUB_CLIENT_ID=...` in bash).

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `SFSS_GITHUB_CLIENT_ID` | yes, for `login` | – | Client ID of your GitHub OAuth App |
| `SFSS_HOME` | no | `~/.sfss` | Where encrypted files, logs and state are kept |
| `SFSS_MAX_FILE_MB` | no | `100` | Upload size limit in MB |

## GitHub OAuth setup

SFSS uses GitHub's **Device Flow**, the OAuth flow GitHub recommends for CLI tools.
You need an OAuth App once, for its **Client ID**. You do **not** need a client
secret, and you never paste a token anywhere: `sfss login` obtains it for you.

1. Go to **GitHub → Settings → Developer settings → OAuth Apps → New OAuth App**
   (direct link: <https://github.com/settings/applications/new>).
2. Fill in:
   - **Application name:** `SFSS CLI` (any name)
   - **Homepage URL:** your repository URL, e.g. `https://github.com/<you>/secure-file-storage`
   - **Authorization callback URL:** `http://127.0.0.1` (required by the form, not used by the Device Flow)
3. Click **Register application**.
4. On the app page tick **Enable Device Flow** and click **Update application**.
5. Copy the **Client ID** into `.env` as `SFSS_GITHUB_CLIENT_ID`.
   The Client ID is public information. Do **not** generate or share a client secret; SFSS doesn't use one.

Then run `sfss login`, open the link shown, enter the code and approve. The access
token is stored in your OS keychain, not in any file.

> SFSS requests **no OAuth scopes**. The token can only read your public GitHub
> profile, which is all that's needed to know who you are.

## Usage

```text
sfss login [--no-browser]                 log in with GitHub (opens your browser)
sfss whoami                               show who is logged in
sfss upload <path> [--name NAME] [-f]     encrypt and store a file
sfss download <name> [-o PATH] [-f]       decrypt a stored file (default: current folder)
sfss list                                 list your stored files
sfss delete <name> [-y]                   delete a stored file (asks to confirm)
sfss logout                               remove your login from this computer
sfss --help | sfss <command> --help
```

* **Uploading a name that already exists** is refused; add `--force` to replace it.
* **Downloading over an existing file** is refused; add `--force` to overwrite.
* **Deleting** asks for confirmation; `--yes` skips it (required in scripts).
* File names may contain letters, digits, spaces and `. _ - ( )`.

**Exit codes** (useful for scripting):

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Unexpected error (details in the log) |
| 2 | Invalid input or configuration |
| 3 | Not logged in / login failed |
| 4 | Too many failed login attempts |
| 5 | Stored file not found |
| 6 | Target already exists (use `--force`) |
| 7 | Integrity check failed (data tampered or corrupted) |
| 8 | OS keychain unavailable or master key missing |
| 130 | Cancelled with Ctrl+C |

## Security measures

**Authentication**
- GitHub OAuth Device Flow: SFSS never sees your GitHub password or 2FA codes, and
  needs no client secret, so there's no secret to leak from the code or the machine.
- No OAuth scopes requested (least privilege).
- **Every command re-verifies the token with GitHub** (`GET /user`). A token revoked on
  GitHub stops working immediately and is deleted from the keychain.
- Users are identified by their immutable numeric GitHub id, not their (changeable) username.
- **Rate limiting:** after 5 failed logins in 15 minutes, login is refused until the window passes.

**Secrets**
- The OAuth token and every master key are stored **only in the OS keychain**
  (Windows Credential Manager / macOS Keychain / Secret Service), never in files,
  environment variables, command-line arguments or logs.
- SFSS **refuses to run** if only an insecure keyring backend (plain-text or null) is available.
- The token is sent only in an `Authorization` header over HTTPS with certificate
  verification and timeouts.
- `.env` holds only non-secret settings and is git-ignored; `.env.example` has no values.

**Encryption at rest**
- **AES-256-GCM** (authenticated encryption) from the `cryptography` library.
- A **random 256-bit key per file**, wrapped by a random 256-bit **per-user master key**.
- A fresh random 96-bit nonce for every encryption.
- **Associated data** binds each ciphertext to its user and file, so swapping, copying
  or moving encrypted files between users or entries is detected.
- Any modification of stored data is detected and the download is refused (exit code 7).
- File names, sizes and keys live in an **encrypted index**; blobs have random names.
  Nothing on disk reveals what you stored.
- Decrypted data is never written inside the storage folder.

**Input validation**
- Stored names are allow-listed; `/`, `\`, `..`, NUL, Windows reserved names
  (`CON`, `NUL`, `COM1`…), and leading/trailing dots or spaces are rejected.
- **User-supplied names are never used as file-system paths**: blobs are stored under UUIDs.
- Every path SFSS builds is resolved and checked to stay inside its base folder.
- GitHub user ids must be numeric before they are used in a path.
- Uploads must be regular files under the size limit (default 100 MB).

**Safe failure**
- Expected errors are one friendly line; unexpected errors show a generic message and
  the details (with tokens masked) go to the log.
- Writes are atomic (temp file + rename), so a crash can't leave a half-written file or index.
- Storage and log folders are created owner-only (`0700`) on POSIX; on Windows they
  inherit your user-profile permissions.

## Logging

Logs are written to `~/.sfss/logs/sfss.log` (rotated at 1 MB, 5 backups). Audit
events are single `key=value` lines:

```text
2026-12-15 10:01:58 INFO sfss.audit event=login outcome=success user=octocat user_id=583231
2026-12-15 10:02:11 INFO sfss.audit event=upload outcome=success user=octocat file=report.pdf size=2411724
2026-12-15 10:03:40 WARNING sfss.audit event=download outcome=failure user=octocat file=../x reason="File name must not contain path separators."
2026-12-15 10:05:02 WARNING sfss.audit event=auth_check outcome=denied reason="token rejected by GitHub"
2026-12-15 10:06:15 INFO sfss.audit event=logout outcome=success
```

Logged events: login success/failure, logout, denied access (not logged in or token
revoked), upload, download, list and delete, each with success or failure and a reason.
**Never logged:** tokens (a filter masks anything token-shaped as a safety net), keys or
file contents.

## Testing

```bash
pip install -r requirements-dev.txt
pytest                                   # 138 tests
pytest --cov=sfss --cov-report=term-missing
```

The tests never touch the network, your real keychain or your home folder: GitHub
is replaced by a scripted fake, the keychain by an in-memory backend, and
`SFSS_HOME` by a temp folder. They cover:

- **crypto:** round trips, bit-flip and truncation detection, wrong key or context, key wrapping
- **validation:** around 40 malicious and edge-case names and paths
- **storage:** full lifecycle, nothing readable on disk, tamper, swap and missing-blob
  detection, user isolation, overwrite rules
- **auth:** complete Device Flow including `slow_down` and expiry, every GitHub error,
  revoked tokens, malformed responses, no client secret ever sent
- **CLI:** every command end to end, login enforcement, audit lines, rate limiting,
  that secrets don't leak into logs, exit codes

GitHub Actions runs the suite on Windows, macOS and Linux for every push (see
`.github/workflows/tests.yml`).

## Project structure

```text
secure-file-storage/
├── sfss/
│   ├── cli.py            command-line interface
│   ├── auth.py           GitHub Device Flow, token verification, logout
│   ├── crypto.py         AES-256-GCM encryption and key wrapping
│   ├── storage.py        encrypted per-user store
│   ├── keystore.py       OS keychain access
│   ├── validation.py     input and path validation
│   ├── ratelimit.py      failed-login rate limiting
│   ├── logging_setup.py  audit logging and token redaction
│   ├── config.py         settings from env / .env
│   └── errors.py         error types and exit codes
├── tests/                unit and CLI tests
├── DESIGN.md             design decisions in detail
├── .env.example          configuration template
├── pyproject.toml        packaging, `sfss` entry point
├── requirements.txt      runtime dependencies
└── requirements-dev.txt  test dependencies
```

## Assumptions

1. **"Local file system"** means a storage folder owned by SFSS (`SFSS_HOME`) on the
   user's own machine, not arbitrary locations.
2. **Any GitHub account may log in.** Each user only ever sees their own files.
   Restricting access to an allow-list of users or an organisation is a small addition.
3. **An OS keychain is available** (a normal desktop session). Headless servers without
   a Secret Service are not supported by design, rather than falling back to plain text.
4. **One machine.** Keys are in this machine's keychain, so files can't be read on
   another machine (see future improvements for key export).
5. **Losing the keychain entry means losing the files.** There is deliberately no
   backdoor or recovery key.
6. **The OS account is trusted.** SFSS protects data at rest against anyone who gets
   the storage folder (backups, copied disks, other tools), not against malware
   running as the same logged-in user, which could also read the keychain.
7. TLS for data in transit was relaxed by the brief; the only network traffic is to
   GitHub over HTTPS anyway.

## Trade-offs and known limitations

Choices made to fit the 8-hour scope:

- **Whole-file encryption in memory.** Simple and correct; the 100 MB limit (configurable)
  bounds memory. Very large files would need chunked streaming encryption.
- **Network call on every command.** Re-checking the token with GitHub costs about 200 ms
  but means revocation takes effect immediately. A short-lived cache could reduce this.
- **Logout can't revoke the token on GitHub.** GitHub's revoke API needs the client
  secret, which a CLI must not hold. SFSS deletes the token locally and links you to
  <https://github.com/settings/applications> to revoke it there.
- **The login rate limiter is client-side.** It stops accidental or scripted hammering
  from this machine, but a user with write access to `~/.sfss/state` could reset it.
  GitHub enforces its own limits server-side.
- **No locking between concurrent `sfss` processes** for the same user. Atomic writes
  prevent corruption, but two simultaneous uploads could lose one index update.
- **File names appear in the local audit log** (which sits next to the store in the same
  protected folder), because an audit trail without names isn't very useful.
- **File sharing** (optional) was designed for but not built, to keep the core solid and tested.
- **Docker** (optional) was skipped: OS keychains aren't available inside containers, so
  a container build would need a different secret store.

## Future improvements

- **Secure file sharing between users.** The per-file key design makes this direct:
  each user gets an X25519 key pair (private key in their keychain, public key published),
  and sharing a file means wrapping *that file's key* for the recipient's public key.
  Nothing else is exposed, and access is revoked by re-encrypting the file with a new key.
- **Chunked/streaming encryption** for files larger than memory.
- **Key backup and export** (e.g. a passphrase-protected recovery file) to move to a new machine.
- **Key rotation**: re-wrap file keys under a new master key.
- **Organisation or allow-list restriction** of which GitHub users may log in.
- **Malware scanning** of uploads (e.g. ClamAV) before storing.
- **Pluggable storage backend** (S3 / Azure Blob / GCS) behind the same interface; data is
  already encrypted client-side.
- **File locking** for concurrent use, and a short-lived token verification cache.
- **Server-side rate limiting and central audit logs** in a multi-user deployment.
- **Docker image** with an alternative secret store (e.g. a mounted secrets volume).

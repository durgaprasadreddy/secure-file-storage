# SFSS Design Notes

This document explains *why* SFSS is built the way it is. The code carries the same
explanations as module docstrings: `auth.py`, `crypto.py`, `storage.py`,
`validation.py`, `keystore.py`.

## 1. Goals and threat model

**Protect:** the contents and names of stored files, and the user's GitHub credentials.

**Against:**

| Threat | Mitigation |
|---|---|
| Someone gets a copy of the storage folder (backup, stolen disk, another tool) | Everything is AES-256-GCM encrypted; keys aren't in the folder |
| Someone modifies, swaps or moves stored files | GCM authentication plus associated data bound to user and file id |
| Malicious file names (`../../x`, `C:\…`, `CON`) | Allow-list validation, names never used as paths, path containment checks |
| Another local user, or another GitHub account on the same machine | Per-user folders, per-user master keys, numeric-id checks |
| Token leakage (files, logs, shell history, source code) | Token only in the OS keychain, never on the command line; log redaction; no client secret exists |
| Use after the token is revoked on GitHub | Token re-verified with GitHub before every command |
| Repeated login attempts | Client-side rate limiter |

**Out of scope:** malware running as the same OS user (it can read the keychain too),
and attacks on GitHub itself.

## 2. Authentication: GitHub OAuth Device Flow

Options considered:

| Option | Why not chosen / chosen |
|---|---|
| Ask the user to paste a Personal Access Token | Easy, but trains users to handle raw tokens and puts them in shell history |
| Authorization-code flow with a localhost redirect | Needs the **client secret** in the CLI (it can't be kept secret in distributed code) and a local web server |
| **Device Flow** ✅ | GitHub's recommended flow for CLIs: no secret, no server, the browser handles password and 2FA |

Flow: `POST /login/device/code` → show code → user approves at github.com/login/device →
poll `POST /login/oauth/access_token` (honouring `interval` and `slow_down`) →
`GET /user` → store the token in the keychain.

**Authorisation on every command:** `auth.current_user()` loads the token and calls
`GET /user`. Only a 200 response with a positive integer id is accepted. A 401
deletes the token locally. The numeric id (immutable) selects the storage folder and
master key; the login name is only for display and logs.

## 3. Key management

```text
OS keychain (service "sfss")
├── github_token                    OAuth access token
└── master_key:<github_id>          256-bit random, base64
        │  wraps (AES-256-GCM, AAD = "sfss:filekey:<uid>:<fid>")
        ▼
    per-file key, 256-bit random     stored wrapped inside the encrypted index
        │  encrypts (AES-256-GCM, AAD = "sfss:file:<uid>:<fid>")
        ▼
    file blob
```

* **Why a keychain rather than a password-derived key?** The brief asks for GitHub as
  the authentication; GitHub doesn't give us a stable secret to derive a key from, and
  adding a separate passphrase would be a second login. The OS keychain is protected by
  the OS login (DPAPI on Windows), which is the standard place for CLI credentials.
* **Why per-file keys?** They limit the blast radius of a leaked key, and they make
  sharing possible: re-wrap one file key for another user without exposing anything else.
* **Missing key safety:** if encrypted data exists but its master key is gone, SFSS
  refuses to continue rather than silently generating a new key.

## 4. Encryption

* **AES-256-GCM** (AEAD) via `cryptography`'s `AESGCM`: confidentiality and integrity
  in one well-reviewed primitive, so no hand-rolled MAC or padding.
* **Nonce:** 96 random bits per encryption. Each file key encrypts exactly one blob;
  the master key encrypts one index version plus one wrap per file, far below the
  ~2^32 random-nonce limit.
* **Associated data** ties each ciphertext to its purpose, user and file id, which
  defeats cut-and-paste attacks between files and users.
* **Format:** `b"SFS1" | nonce(12) | ciphertext | tag(16)`. The magic prefix allows a
  future format version.

## 5. Storage

```text
storage/users/<github_id>/index.bin        AES-GCM(master, JSON index)
storage/users/<github_id>/blobs/<uuid>.bin AES-GCM(file key, contents)
```

* The index maps `name → {id, size, uploaded_at, wrapped key}`. Because it is
  encrypted, the folder reveals only the number and rough sizes of files.
* **Path traversal is impossible by construction:** the only path components derived
  from input are the numeric user id (validated) and a UUID the app generated. Names
  are still allow-listed for defence in depth and display safety.
* **Atomicity:** temp file + `fsync` + `os.replace`. Upload writes the blob then the
  index; delete updates the index then removes the blob. A crash can leave at worst an
  orphaned encrypted blob, never a dangling index entry.
* **Download destination** is user-chosen, but may not be inside the storage root, and
  existing files are only overwritten with `--force` (exclusive create otherwise).

## 6. Validation rules

* Names: 1–255 chars of `[A-Za-z0-9 ._()-]`; no `/ \ NUL`, no `..`; no leading/trailing
  dot or space; not a Windows reserved device name.
* User id: 1–20 digits.
* Every constructed path: `resolve()` and then `is_relative_to(base)`.
* Upload source: exists, is a regular file, and is ≤ `SFSS_MAX_FILE_MB` (checked again after reading).

## 7. Logging and errors

* `sfss.audit` writes `event=… outcome=… user=… file=… reason=…` lines for every auth
  and file event, successful or not.
* `RedactingFilter` masks GitHub token formats and `Bearer`/`token` headers in messages
  **and tracebacks**, as a safety net.
* `SfssError` subclasses carry user-safe messages and exit codes; any other exception
  is logged with its traceback and shown to the user only as a generic message.

## 8. Testing strategy

Unit tests per module, plus CLI tests that drive whole workflows. External systems are
replaced at their boundaries (a fake `requests` session for GitHub, an in-memory
`keyring` backend, a temp `SFSS_HOME`), so tests are fast, deterministic and safe to run
on any machine or in CI.

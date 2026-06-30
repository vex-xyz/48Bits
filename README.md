# 48Bits

A terminal-based, temporary, encrypted message system. Everything runs locally
on the command line — there is no server, no network call, and no cloud
storage. All data lives in a local `data/` folder next to wherever you run it.

48Bits has two modes:

- **Universal Mode** — no password. Messages are protected by an
  auto-rotating master key that destroys itself every 12 hours.
- **Private Mode** — password-protected, with a configurable expiration
  time and a configurable decryption limit.

---

## Project structure

```
48Bits/
├── bits48/
│   ├── __init__.py      App name/version
│   ├── crypto.py        AES-256-GCM + Argon2id primitives (no plaintext ever touches disk)
│   ├── utils.py         IDs, timestamps, password generator, menu options
│   ├── storage.py       Local JSON file storage (data/messages, data/keys)
│   ├── universal.py     Universal Mode: master-key rotation + envelope encryption
│   ├── private.py       Private Mode: password (Argon2id) envelope encryption
│   ├── lifecycle.py     Expiration, decryption limits, read receipts, revoke
│   └── cli.py           Command-line interface (all 48bits commands)
├── run.py               Run directly with `python run.py <command>` (no install needed)
├── setup.py             Installs the `48bits` command system-wide
├── requirements.txt
└── README.md
```

Data is written to:

```
data/messages/<message_id>.json   one file per message (ciphertext + metadata only)
data/keys/master_keys.json        Universal Mode master-key registry
```

**No plaintext message and no plaintext password is ever written to disk.**
Only ciphertext, nonces, salts, and metadata (timestamps, view counts,
status) are stored. See **Security** below for the details.

---

## Setup

Requires Python 3.8+.

### Option A — run directly, no install

```bash
cd 48Bits
pip install -r requirements.txt
python run.py create
```

### Option B — install the `48bits` command

```bash
cd 48Bits
pip install .
48bits create
```

(On some systems use `pip install --user .` or a virtual environment:
`python -m venv venv && source venv/bin/activate && pip install .`)

Works identically on Windows, macOS, and Linux — all cryptography comes
from the pure-Python-interface `cryptography` and `argon2-cffi` packages,
which ship prebuilt wheels for all three platforms.

---

## Commands

Just run `48bits` (or `python run.py`) with **no arguments** to open an
interactive main menu that gives you access to every feature by number —
no need to memorize flags or message IDs ahead of time.

```
48Bits v1.0.0 — temporary encrypted messages

Main Menu:
  1) Create a new message
  2) Decrypt a message
  3) List all messages
  4) View message status
  5) Destroy a message
  6) Force master-key rotation (Universal Mode)
  7) Generate a secure password
  8) Cleanup expired messages
  9) Exit
Choice:
```

Direct subcommands still work too, for scripting or quick one-off use:

| Command                  | Description                                      |
|---------------------------|---------------------------------------------------|
| `48bits` / `48bits menu`   | Open the interactive main menu                     |
| `48bits create`            | Create a new encrypted message (interactive)       |
| `48bits decrypt <id>`      | Decrypt a message (shows a screenshot warning first) |
| `48bits list`              | List all messages and their status                 |
| `48bits status <id>`       | Show detailed info about one message               |
| `48bits destroy <id>`      | Permanently delete a message (emergency revoke)     |
| `48bits rotate`            | Force a Universal Mode master-key rotation          |
| `48bits generate-password` | Generate a secure random password                  |
| `48bits cleanup`           | Delete all expired / limit-reached messages         |

**Private Mode passwords are always auto-generated** (e.g. `X5p-0$A-25P-%Nb`)
— there's no manual-entry option, so you never end up with a weak,
reused, or guessable password protecting a message.

---

## Example session

```text
$ python run.py
48Bits v1.0.0 — temporary encrypted messages

Main Menu:
  1) Create a new message
  2) Decrypt a message
  3) List all messages
  4) View message status
  5) Destroy a message
  6) Force master-key rotation (Universal Mode)
  7) Generate a secure password
  8) Cleanup expired messages
  9) Exit
Choice: 1

Select mode:
  1) Universal Mode (no password, temporary)
  2) Private Mode (password-protected)
Choice: 2
Enter your message. Finish with an empty line:
Meet me at the usual place, 9pm.

Generated password: X5p-0$A-25P-%Nb
Save this now — it will NOT be shown or stored again.

Expiration:
  1) 1 minute
  2) 5 minutes
  3) 30 minutes
  4) 1 hour
  5) 12 hours
  6) 1 day
  7) 3 days
  8) 7 days
Choice: 4

Decryption limit:
  1) 1 decryption
  2) 3 decryptions
  3) 5 decryptions
  4) 10 decryptions
  5) Custom number
  6) Unlimited
Choice: 1

✔ Message created.
  ID:     a1b2c3d4e5
  Mode:   private
  Expires: 2026-06-30T15:00:00+00:00
  Decryption limit: 1

Share the message ID with the recipient and the password
(out-of-band, never with the ID).

Press Enter to return to the main menu...

Choice: 2
Message ID to decrypt: a1b2c3d4e5

  ⚠  WARNING: Anything decrypted can be copied, screenshotted,
     photographed, or saved by the recipient. 48Bits cannot
     control what happens to a message once it is decrypted.

Proceed with decryption? [y/N]: y
Password: ********

--------------------------------------------------
Meet me at the usual place, 9pm.
--------------------------------------------------

Read receipt: Expired
This message has now been permanently destroyed (limit/expiry reached).
```

Once a message hits its expiration time, its decryption limit, or is
manually destroyed, **its file is permanently deleted from disk** — not
just stripped of its contents. `48bits list` / `48bits status` will
report the ID as not found, with no trace left behind.

---

## Security

**Encryption — AES-256-GCM.** Every message is encrypted with a fresh,
random, one-time 256-bit AES key using AES-GCM, an authenticated cipher:
it provides both confidentiality (the ciphertext is unreadable) and
integrity (any tampering with the ciphertext is detected and decryption
fails loudly, via `InvalidTag`). AES-GCM is hardware-accelerated on
virtually every modern CPU (AES-NI), is implemented by the well-audited
`cryptography` library, and is consistently reliable cross-platform —
which is why it was chosen over XChaCha20-Poly1305 for this build (both
are acceptable modern AEAD ciphers per the design goals; AES-GCM avoids
pulling in a libsodium dependency that can be finicky to install on some
Windows setups).

**Envelope encryption.** Messages are never encrypted directly with a
master key or a password-derived key. Instead, each message gets its own
random one-time "message key" that does the actual encrypting; that
message key is then itself encrypted ("wrapped") under either the active
master key (Universal Mode) or a password-derived key (Private Mode).
This means destroying *only* the wrapping key (a tiny piece of data) is
enough to make the message permanently unrecoverable — there's no need
to find and shred every copy of the ciphertext.

**Password derivation — Argon2id.** When you use Private Mode, your
password is never used directly as an encryption key, and it is never
stored anywhere — not even hashed. Instead, Argon2id (winner of the
Password Hashing Competition, and the current best-practice KDF) combines
your password with a unique random salt to derive a 256-bit key. Argon2id
is deliberately slow and memory-hard (here: ~64 MiB of memory and several
hundred milliseconds per attempt), which makes brute-forcing a password
dramatically more expensive than with older KDFs like PBKDF2. Only the
random salt and the Argon2 parameters are stored — never the password,
never a verifier hash of it. A wrong password simply fails to decrypt;
there is nothing on disk an attacker can offline-crack to "check" guesses
faster than retrying full Argon2id derivations.

**Randomness.** All keys, nonces, salts, and generated passwords come
from Python's `secrets` module, which is backed by the operating system's
cryptographically secure random number generator (`os.urandom` /
`CryptGenRandom` / `getrandom()`, depending on platform) — never the
non-cryptographic `random` module.

**Self-destruction mechanisms.**
- *Universal Mode:* the master key that wraps message keys rotates every
  12 hours. The old key is deleted, not archived. Any message wrapped
  under that key becomes permanently undecryptable — there is no backup
  copy, by design.
- *Private Mode:* each message carries its own expiration timestamp and
  decryption-limit counter. The moment either is reached, the message's
  JSON file is **permanently deleted from disk** — not just stripped of
  its ciphertext — leaving no trace.
- *Emergency revoke (`48bits destroy <id>`):* same permanent file
  deletion, triggered manually and immediately, for both modes.

**No plaintext at rest, anywhere.** `storage.py` only ever receives
already-encrypted dictionaries (nonce + ciphertext, both base64). The
plaintext message and the plaintext password exist only in process
memory for the brief window needed to encrypt/derive, and are never
logged, written to a file, or sent anywhere.

**Local-only.** 48Bits makes no network requests. Everything — keys,
ciphertext, metadata — stays on the machine it runs on, under `data/`.

---

## Notes & limitations

- Because Universal Mode keeps no password, **anyone with the message ID
  and access to the same `data/` folder before the master key rotates
  can run `48bits decrypt`.** It is not meant for secrecy from other
  users of the same machine — it's meant for *temporariness* (auto-expiry
  on a schedule, no password to manage). Use Private Mode when you need
  secrecy enforced by something only the recipient knows.
- Master-key rotation and message expiration are checked lazily (on each
  command run), not via a background daemon. Running `48bits cleanup`
  periodically (e.g., via a cron job / Scheduled Task) will proactively
  scrub anything that has expired since you last touched 48Bits.
- This is a local single-user tool: there is no built-in mechanism to
  transmit the message ID or password to a recipient. Share those
  through separate channels (e.g., the ID over chat, the password over a
  phone call), as you would with any shared-secret system.

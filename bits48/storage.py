"""
storage.py - Local, file-based storage for 48Bits.

Layout (relative to the directory 48bits is run from, or BITS48_DATA_DIR
if set):

    data/messages/<message_id>.json   one file per message
    data/keys/master_keys.json        Universal Mode master-key registry

Every record stored here contains ONLY ciphertext, nonces, salts, and
metadata (timestamps, view counts, status). Plaintext messages and
plaintext passwords are never written by this module -- the callers in
universal.py / private.py only ever pass in already-encrypted blobs.

Writes are atomic (write to a .tmp file, then os.replace) so a crash or
power loss mid-write can't corrupt a message record.
"""

import os
import json
import glob

DATA_DIR = os.environ.get("BITS48_DATA_DIR", os.path.join(os.getcwd(), "data"))
MESSAGES_DIR = os.path.join(DATA_DIR, "messages")
KEYS_DIR = os.path.join(DATA_DIR, "keys")
MASTER_KEYS_FILE = os.path.join(KEYS_DIR, "master_keys.json")


def ensure_dirs() -> None:
    os.makedirs(MESSAGES_DIR, exist_ok=True)
    os.makedirs(KEYS_DIR, exist_ok=True)


def _atomic_write_json(path: str, data: dict) -> None:
    ensure_dirs()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def message_path(message_id: str) -> str:
    return os.path.join(MESSAGES_DIR, f"{message_id}.json")


def save_message(record: dict) -> None:
    _atomic_write_json(message_path(record["id"]), record)


def delete_message(message_id: str) -> bool:
    """Permanently remove a message's file from disk. Returns True if a file was deleted."""
    path = message_path(message_id)
    if os.path.exists(path):
        os.remove(path)
        return True
    return False


def load_message(message_id: str):
    path = message_path(message_id)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def list_messages() -> list:
    ensure_dirs()
    records = []
    for path in sorted(glob.glob(os.path.join(MESSAGES_DIR, "*.json"))):
        try:
            with open(path, "r", encoding="utf-8") as f:
                records.append(json.load(f))
        except (json.JSONDecodeError, OSError):
            continue
    return records


def load_master_keys() -> dict:
    ensure_dirs()
    if not os.path.exists(MASTER_KEYS_FILE):
        return {"active_key_id": None, "keys": {}}
    with open(MASTER_KEYS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_master_keys(data: dict) -> None:
    _atomic_write_json(MASTER_KEYS_FILE, data)

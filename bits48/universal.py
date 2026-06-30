"""
universal.py - Universal Mode: passwordless, master-key based temporary
messages.

How it works:

  1. A "master key" (random 256-bit AES key) is generated the first
     time it's needed, and rotates automatically every 12 hours.
  2. Every message gets its own one-time random "message key", which
     is what actually encrypts the message (AES-256-GCM).
  3. The message key is then encrypted ("wrapped") under the CURRENT
     active master key, and that wrapped key is what gets stored.
  4. When 12 hours pass, the active master key is destroyed (its raw
     key bytes are deleted from disk/memory) and a new one takes its
     place. Any message whose message-key was wrapped under the
     destroyed master key can never be unwrapped again -- the message
     becomes permanently undecryptable. This is the intended
     self-destruct mechanism of Universal Mode, and it requires no
     password or extra bookkeeping.

Master-key rotation is checked lazily: every time the active key is
requested, its expiry is checked first, and a new key is minted if
needed (or generated for the very first time).
"""

import uuid
from datetime import timedelta
from . import crypto, storage, utils

MASTER_KEY_LIFETIME = timedelta(hours=12)


def _new_master_key_entry():
    key_id = uuid.uuid4().hex
    key = crypto.generate_key()
    now = utils.now_utc()
    return key_id, {
        "key": crypto.b64e(key),
        "created_at": utils.iso(now),
        "expires_at": utils.iso(now + MASTER_KEY_LIFETIME),
        "destroyed": False,
    }


def get_active_master_key(force_rotate: bool = False):
    """
    Returns (key_id, raw_key_bytes) for the currently active master
    key, rotating it first if it has expired (or if force_rotate is
    True, or if none exists yet). Rotation destroys the previous key.
    """
    data = storage.load_master_keys()
    now = utils.now_utc()
    active_id = data.get("active_key_id")
    active = data["keys"].get(active_id) if active_id else None

    needs_rotation = force_rotate or active is None or active.get("destroyed")
    if not needs_rotation and active is not None:
        if now >= utils.parse_iso(active["expires_at"]):
            needs_rotation = True

    if needs_rotation:
        if active_id and active_id in data["keys"]:
            data["keys"][active_id]["key"] = None        # destroy raw key
            data["keys"][active_id]["destroyed"] = True

        new_id, new_entry = _new_master_key_entry()
        data["keys"][new_id] = new_entry
        data["active_key_id"] = new_id
        storage.save_master_keys(data)
        active_id, active = new_id, new_entry

    return active_id, crypto.b64d(active["key"])


def get_master_key_by_id(key_id: str):
    """
    Raw key bytes for a given master key id, or None if it has been
    destroyed, doesn't exist, or has expired.
    """
    data = storage.load_master_keys()
    entry = data["keys"].get(key_id)
    if not entry or entry.get("destroyed") or entry.get("key") is None:
        return None
    if utils.now_utc() >= utils.parse_iso(entry["expires_at"]):
        return None
    return crypto.b64d(entry["key"])


def rotate_now():
    """Force an immediate key rotation. Used by `48bits rotate`."""
    return get_active_master_key(force_rotate=True)


def active_key_info():
    """Read-only info about the active master key, for `48bits status`."""
    data = storage.load_master_keys()
    active_id = data.get("active_key_id")
    if not active_id:
        return None
    entry = data["keys"][active_id]
    return {
        "key_id": active_id,
        "created_at": entry["created_at"],
        "expires_at": entry["expires_at"],
    }


def create_message(plaintext: str, decryption_limit) -> dict:
    """
    Encrypt `plaintext` for Universal Mode and persist the record.
    decryption_limit: int or None (unlimited).
    """
    key_id, master_key = get_active_master_key()
    message_key = crypto.generate_key()

    msg_blob = crypto.aes_encrypt(message_key, plaintext.encode("utf-8"))
    key_blob = crypto.aes_encrypt(master_key, message_key)

    message_id = utils.new_message_id()
    now = utils.now_utc()
    record = {
        "id": message_id,
        "mode": "universal",
        "created_at": utils.iso(now),
        # Universal Mode messages aren't bound to a fixed expiry time --
        # they expire implicitly when their master key rotates out --
        # but we still record which key they depend on for status checks.
        "expires_at": None,
        "master_key_id": key_id,
        "message_blob": msg_blob,
        "encrypted_message_key": key_blob,
        "decryption_limit": decryption_limit,
        "view_count": 0,
        "status": "not_viewed",
    }
    storage.save_message(record)
    return record


def decrypt_message(record: dict) -> str:
    """
    Decrypt a Universal Mode message record.
    Raises ValueError if the master key has since been destroyed/rotated
    out, in which case the message is permanently unrecoverable.
    """
    master_key = get_master_key_by_id(record["master_key_id"])
    if master_key is None:
        raise ValueError(
            "The master key for this message has been rotated out and "
            "destroyed. This message is permanently undecryptable."
        )
    message_key = crypto.aes_decrypt(master_key, record["encrypted_message_key"])
    plaintext = crypto.aes_decrypt(message_key, record["message_blob"])
    return plaintext.decode("utf-8")

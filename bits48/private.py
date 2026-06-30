"""
private.py - Private Mode: password-protected temporary messages.

Each message gets a random one-time message key, which encrypts the
message itself (AES-256-GCM). That message key is then encrypted
("wrapped") under a key derived from the user's password via Argon2id
with a unique random salt.

The password is NEVER stored, hashed-for-verification, or logged --
only the random salt and the Argon2 parameters used are persisted,
since those (plus the correct password) are required to re-derive the
exact same wrapping key on decryption. There's no way to check a
password is "right" except by trying to decrypt with it; a wrong
password simply produces an authentication failure (InvalidTag).
"""

from . import crypto, storage, utils


def create_message(plaintext: str, password: str, expires_in, decryption_limit) -> dict:
    """
    expires_in: a datetime.timedelta (required for Private Mode).
    decryption_limit: int or None (unlimited).
    """
    salt = crypto.random_bytes(crypto.SALT_LEN)
    kek = crypto.derive_key_from_password(password, salt)

    message_key = crypto.generate_key()
    msg_blob = crypto.aes_encrypt(message_key, plaintext.encode("utf-8"))
    key_blob = crypto.aes_encrypt(kek, message_key)

    message_id = utils.new_message_id()
    now = utils.now_utc()
    expires_at = now + expires_in

    record = {
        "id": message_id,
        "mode": "private",
        "created_at": utils.iso(now),
        "expires_at": utils.iso(expires_at),
        "kdf": {
            "algorithm": "argon2id",
            "salt": crypto.b64e(salt),
            "time_cost": crypto.ARGON2_TIME_COST,
            "memory_cost": crypto.ARGON2_MEMORY_COST,
            "parallelism": crypto.ARGON2_PARALLELISM,
        },
        "message_blob": msg_blob,
        "encrypted_message_key": key_blob,
        "decryption_limit": decryption_limit,
        "view_count": 0,
        "status": "not_viewed",
    }
    storage.save_message(record)
    return record


def decrypt_message(record: dict, password: str) -> str:
    """
    Decrypt a Private Mode message record with the given password.
    Raises cryptography.exceptions.InvalidTag if the password is wrong
    (or the data was tampered with).
    """
    kdf = record["kdf"]
    salt = crypto.b64d(kdf["salt"])
    kek = crypto.derive_key_from_password(
        password, salt,
        time_cost=kdf["time_cost"],
        memory_cost=kdf["memory_cost"],
        parallelism=kdf["parallelism"],
    )
    message_key = crypto.aes_decrypt(kek, record["encrypted_message_key"])
    plaintext = crypto.aes_decrypt(message_key, record["message_blob"])
    return plaintext.decode("utf-8")

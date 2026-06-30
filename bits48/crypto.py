"""
crypto.py

Design decisions (see README.md)
"""

import secrets
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag  # re-exported for callers
from argon2.low_level import hash_secret_raw, Type

AES_KEY_LEN = 32            # 256-bit AES key
NONCE_LEN = 12               # 96-bit nonce, the standard/recommended size for AES-GCM
SALT_LEN = 16                # 128-bit salt for Argon2id


ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536   # KiB = 64 MiB
ARGON2_PARALLELISM = 4

__all__ = [
    "InvalidTag", "AES_KEY_LEN", "NONCE_LEN", "SALT_LEN",
    "ARGON2_TIME_COST", "ARGON2_MEMORY_COST", "ARGON2_PARALLELISM",
    "random_bytes", "generate_key", "b64e", "b64d",
    "aes_encrypt", "aes_decrypt", "derive_key_from_password", "secure_zero",
]


def random_bytes(n: int) -> bytes:
    """Cryptographically secure random bytes (CSPRNG, OS-backed)."""
    return secrets.token_bytes(n)


def generate_key() -> bytes:
    """Generate a random 256-bit AES key."""
    return random_bytes(AES_KEY_LEN)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> dict:
    """
    Encrypt plaintext with AES-256-GCM.

    Returns a JSON-serializable dict: {"nonce": b64, "ciphertext": b64}
    (the GCM authentication tag is appended to the ciphertext by the
    `cryptography` library automatically).
    """
    nonce = random_bytes(NONCE_LEN)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, aad)
    return {"nonce": b64e(nonce), "ciphertext": b64e(ct)}


def aes_decrypt(key: bytes, blob: dict, aad: bytes = b"") -> bytes:
    """
    Decrypt a blob produced by aes_encrypt.
    Raises cryptography.exceptions.InvalidTag if the key is wrong or
    the data has been tampered with.
    """
    nonce = b64d(blob["nonce"])
    ct = b64d(blob["ciphertext"])
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, aad)


def derive_key_from_password(password: str, salt: bytes,
                              time_cost: int = ARGON2_TIME_COST,
                              memory_cost: int = ARGON2_MEMORY_COST,
                              parallelism: int = ARGON2_PARALLELISM) -> bytes:
    """
    Derive a 256-bit symmetric key from a password + salt using Argon2id.
    The password itself is never returned, stored, or logged.
    """
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=AES_KEY_LEN,
        type=Type.ID,
    )


def secure_zero(data: bytearray) -> None:
    """Best-effort in-place overwrite of sensitive bytes held in memory."""
    for i in range(len(data)):
        data[i] = 0

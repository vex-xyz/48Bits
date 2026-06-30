"""
lifecycle.py - Shared lifecycle logic for ALL messages (both modes):
expiration, decryption-limit enforcement, read-receipt status, and
permanent destruction (emergency revoke + automatic cleanup).

A message's JSON file is PERMANENTLY DELETED from disk -- not just
stripped of its ciphertext -- the moment EITHER of these is true:

    * its expiration time has passed, OR
    * its decryption limit has been reached

whichever happens first, or when it is explicitly revoked via
`48bits destroy <id>`. Once deleted there is no trace of the message
left anywhere on disk; `48bits list` / `48bits status` will simply
report that the ID no longer exists.

For Universal Mode messages (which have no fixed expires_at of their
own), "expiration" instead means their master key has been rotated out
and destroyed.
"""

from . import storage, utils, universal


def is_time_expired(record: dict) -> bool:
    if record.get("expires_at"):
        if utils.now_utc() >= utils.parse_iso(record["expires_at"]):
            return True
    if record["mode"] == "universal":
        # Universal messages expire implicitly when their master key
        # is rotated out, even though they have no expires_at value.
        if universal.get_master_key_by_id(record["master_key_id"]) is None:
            return True
    return False


def is_limit_reached(record: dict) -> bool:
    limit = record.get("decryption_limit")
    if limit is None:
        return False
    return record.get("view_count", 0) >= limit


def _destroy_record(record: dict, reason: str) -> dict:
    """
    Permanently delete the message's file from disk. The in-memory
    `record` dict passed in is updated in place (status set, ciphertext
    fields cleared) purely so the CALLER can still print a final
    confirmation message -- nothing further is ever written to disk
    for this message again.
    """
    storage.delete_message(record["id"])
    record["message_blob"] = None
    record["encrypted_message_key"] = None
    record["status"] = reason
    record["_deleted"] = True
    return record


def refresh_status(record: dict) -> dict:
    """
    Re-evaluate a record against current time / limits and permanently
    delete its file if needed. Returns the (possibly updated) record.
    Idempotent and safe to call before every read.
    """
    if record["status"] in ("revoked", "expired") or record.get("_deleted"):
        return record
    if is_time_expired(record) or is_limit_reached(record):
        return _destroy_record(record, "expired")
    return record


def receipt_label(record: dict) -> str:
    """Human-readable read-receipt status, per the spec's taxonomy."""
    status = record["status"]
    if status == "revoked":
        return "Revoked"
    if status == "expired":
        return "Expired"
    views = record.get("view_count", 0)
    if views == 0:
        return "Not Viewed"
    if views == 1:
        return "Viewed 1 Time"
    return f"Viewed {views} Times"


def destroy(message_id: str) -> bool:
    """Emergency revoke: `48bits destroy <id>`. Returns False if not found."""
    record = storage.load_message(message_id)
    if not record:
        return False
    if record["status"] not in ("revoked", "expired"):
        _destroy_record(record, "revoked")
    else:
        storage.delete_message(message_id)
    return True


def cleanup() -> int:
    """Permanently delete all newly-expired/limit-reached messages. Returns count cleaned."""
    count = 0
    for record in storage.list_messages():
        if record["status"] in ("revoked", "expired"):
            continue
        if is_time_expired(record) or is_limit_reached(record):
            _destroy_record(record, "expired")
            count += 1
    return count

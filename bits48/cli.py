"""
cli.py - Command-line interface for 48Bits.

"""

import argparse
import getpass
import os
import sys

from cryptography.exceptions import InvalidTag

from . import storage, lifecycle, universal, private, utils
from . import __app_name__, __version__

SCREENSHOT_WARNING = (
    "\n"
    "     WARNING: Anything decrypted can be copied, screenshotted,\n"
    "     photographed, or saved by the recipient. 48Bits cannot\n"
    "     control what happens to a message once it is decrypted.\n"
)

BANNER = f"{__app_name__} v{__version__} — temporary encrypted messages\n"


# ---------------------------------------------------------------------------
# Small interactive helpers
# ---------------------------------------------------------------------------

def _prompt_menu(title: str, options: list) -> int:
    """Prints a numbered menu of string options, returns the chosen index."""
    print(title)
    for i, label in enumerate(options, start=1):
        print(f"  {i}) {label}")
    while True:
        choice = input("Choice: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            return int(choice) - 1
        print(f"Please enter a number from 1 to {len(options)}.")


def _read_multiline_message() -> str:
    print("Enter your message. Finish with an empty line:")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line == "":
            break
        lines.append(line)
    return "\n".join(lines)


def _prompt_decryption_limit():
    """Returns int or None (unlimited)."""
    labels = [f"{n} decryptions" if n > 1 else "1 decryption"
              for n in utils.DECRYPTION_LIMIT_OPTIONS]
    labels += ["Custom number", "Unlimited"]
    idx = _prompt_menu("\nDecryption limit:", labels)
    if idx < len(utils.DECRYPTION_LIMIT_OPTIONS):
        return utils.DECRYPTION_LIMIT_OPTIONS[idx]
    if labels[idx] == "Custom number":
        while True:
            raw = input("Enter custom decryption limit (positive integer): ").strip()
            if raw.isdigit() and int(raw) > 0:
                return int(raw)
            print("Please enter a positive whole number.")
    return None  # Unlimited


def _prompt_expiration():
    """Returns a timedelta (Private Mode requires an expiration)."""
    labels = [label for label, _ in utils.EXPIRATION_OPTIONS]
    idx = _prompt_menu("\nExpiration:", labels)
    return utils.EXPIRATION_OPTIONS[idx][1]


def _generate_and_show_password() -> str:
    pw = utils.generate_password()
    print(f"\nGenerated password: {pw}")
    print("Save this now — it will NOT be shown or stored again.\n")
    return pw


def _read_password(prompt: str = "Password: ") -> str:
    """
    Read a password from the terminal. Tries hidden (non-echoing) input
    first; falls back to plain visible input if the terminal doesn't
    support it (some Windows consoles / IDE terminals silently refuse
    keystrokes with getpass). This guarantees password entry always
    works, even if it isn't always hidden.
    """
    try:
        pw = getpass.getpass(prompt)
        if pw:
            return pw
    except Exception:
        pass
    print("(Hidden input isn't supported in this terminal — your password will be visible as you type.)")
    return input(prompt)


def _confirm(prompt: str) -> bool:
    return input(f"{prompt} [y/N]: ").strip().lower() in ("y", "yes")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_create(args):
    print(BANNER)
    mode_idx = _prompt_menu("Select mode:", ["Universal Mode (no password, temporary)",
                                               "Private Mode (password-protected)"])
    message = _read_multiline_message()
    if not message.strip():
        print("Empty message, aborted.")
        return

    if mode_idx == 0:
        limit = _prompt_decryption_limit()
        record = universal.create_message(message, limit)
    else:
        password = _generate_and_show_password()
        expires_in = _prompt_expiration()
        limit = _prompt_decryption_limit()
        record = private.create_message(message, password, expires_in, limit)

    print(f"\n✔ Message created.")
    print(f"  ID:     {record['id']}")
    print(f"  Mode:   {record['mode']}")
    if record["mode"] == "private":
        print(f"  Expires: {record['expires_at']}")
    limit_label = "unlimited" if record["decryption_limit"] is None else record["decryption_limit"]
    print(f"  Decryption limit: {limit_label}")
    print(f"\nShare the message ID with the recipient"
          + (" and the password (out-of-band, never with the ID)." if record["mode"] == "private" else "."))


def cmd_decrypt(args):
    record = storage.load_message(args.id)
    if not record:
        print(f"No message found with ID '{args.id}'.")
        return
    record = lifecycle.refresh_status(record)

    if record["status"] == "revoked":
        print(f"Message '{args.id}' was revoked and is permanently unavailable.")
        return
    if record["status"] == "expired":
        print(f"Message '{args.id}' has expired and is permanently unavailable.")
        return

    print(SCREENSHOT_WARNING)
    if not _confirm("Proceed with decryption?"):
        print("Cancelled.")
        return

    try:
        if record["mode"] == "universal":
            plaintext = universal.decrypt_message(record)
        else:
            password = _read_password("Password: ")
            plaintext = private.decrypt_message(record, password)
    except InvalidTag:
        print("Decryption failed: incorrect password (or the data has been tampered with).")
        return
    except ValueError as e:
        print(f"Decryption failed: {e}")
        lifecycle.refresh_status(record)
        return

    # Successful decryption: count the view, then re-check limits/expiry.
    record["view_count"] = record.get("view_count", 0) + 1
    record["status"] = "viewed"
    storage.save_message(record)
    record = lifecycle.refresh_status(record)

    print("\n" + "-" * 50)
    print(plaintext)
    print("-" * 50)
    print(f"\nRead receipt: {lifecycle.receipt_label(record)}")
    if record["status"] == "expired":
        print("This message has now been permanently destroyed (limit/expiry reached).")


def cmd_list(args):
    records = storage.list_messages()
    if not records:
        print("No messages found.")
        return
    records = [lifecycle.refresh_status(r) for r in records]
    print(f"{'ID':<12} {'MODE':<10} {'STATUS':<18} {'CREATED':<26} {'VIEWS':<10}")
    print("-" * 80)
    for r in records:
        limit = r.get("decryption_limit")
        limit_str = "∞" if limit is None else str(limit)
        views_str = f"{r.get('view_count', 0)}/{limit_str}"
        print(f"{r['id']:<12} {r['mode']:<10} {lifecycle.receipt_label(r):<18} "
              f"{r['created_at']:<26} {views_str:<10}")


def cmd_status(args):
    record = storage.load_message(args.id)
    if not record:
        print(f"No message found with ID '{args.id}'.")
        return
    record = lifecycle.refresh_status(record)

    print(f"Message ID:        {record['id']}")
    print(f"Mode:               {record['mode']}")
    print(f"Created:            {record['created_at']}")
    if record["mode"] == "private":
        print(f"Expires:            {record['expires_at']}")
        if record["status"] not in ("expired", "revoked"):
            print(f"Time remaining:     {utils.human_delta(utils.parse_iso(record['expires_at']))}")
    else:
        info = universal.active_key_info()
        bound_to_active = info and info["key_id"] == record["master_key_id"]
        print(f"Bound to master key: {record['master_key_id']}"
              + (" (active)" if bound_to_active else " (rotated out)"))
    limit = record.get("decryption_limit")
    print(f"Decryption limit:   {'Unlimited' if limit is None else limit}")
    print(f"Times viewed:       {record.get('view_count', 0)}")
    print(f"Read receipt:       {lifecycle.receipt_label(record)}")


def cmd_destroy(args):
    if not _confirm(f"Permanently destroy message '{args.id}'? This cannot be undone."):
        print("Cancelled.")
        return
    if lifecycle.destroy(args.id):
        print(f"✔ Message '{args.id}' permanently destroyed (revoked).")
    else:
        print(f"No message found with ID '{args.id}'.")


def cmd_rotate(args):
    key_id, _ = universal.rotate_now()
    print("✔ Master key rotated.")
    print(f"  New active key ID: {key_id}")
    print("  All Universal Mode messages tied to the previous master key "
          "are now permanently undecryptable.")


def cmd_generate_password(args):
    print(utils.generate_password())


def cmd_cleanup(args):
    count = lifecycle.cleanup()
    print(f"✔ Cleanup complete. {count} message(s) expired and were permanently deleted.")


def _clear_screen():
    """Clear the terminal so the main menu always redraws on a clean
    screen, regardless of platform (cls on Windows, clear on Unix)."""
    os.system("cls" if os.name == "nt" else "clear")


def cmd_menu(args=None):
    """Interactive main menu — lets the user access every command without
    memorizing CLI flags. Launched automatically when `48bits` is run
    with no subcommand, or explicitly via `48bits menu`."""
    actions = [
        ("Create a new message", cmd_create),
        ("Decrypt a message", _menu_decrypt),
        ("List all messages", cmd_list),
        ("View message status", _menu_status),
        ("Destroy a message", _menu_destroy),
        ("Force master-key rotation (Universal Mode)", cmd_rotate),
        ("Generate a secure password", cmd_generate_password),
        ("Cleanup expired messages", cmd_cleanup),
        ("Exit", None),
    ]
    while True:
        _clear_screen()
        print(BANNER)
        print("Main Menu:")
        for i, (label, _) in enumerate(actions, start=1):
            print(f"  {i}) {label}")
        choice = input("Choice: ").strip()
        if not choice.isdigit() or not (1 <= int(choice) <= len(actions)):
            input(f"Please enter a number from 1 to {len(actions)}. Press Enter to try again...")
            continue
        idx = int(choice) - 1
        label, func = actions[idx]
        if func is None:
            _clear_screen()
            print("Goodbye.")
            return
        _clear_screen()
        print(f"{BANNER}\n--- {label} ---\n")
        try:
            func(None)
        except KeyboardInterrupt:
            print("\nCancelled.")
        input("\nPress Enter to return to the main menu...")


def _menu_decrypt(args=None):
    message_id = input("Message ID to decrypt: ").strip()
    if message_id:
        cmd_decrypt(argparse.Namespace(id=message_id))


def _menu_status(args=None):
    message_id = input("Message ID to view: ").strip()
    if message_id:
        cmd_status(argparse.Namespace(id=message_id))


def _menu_destroy(args=None):
    message_id = input("Message ID to destroy: ").strip()
    if message_id:
        cmd_destroy(argparse.Namespace(id=message_id))


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="48bits", description=BANNER.strip())
    sub = parser.add_subparsers(dest="command", required=False)

    sub.add_parser("menu", help="Open the interactive main menu").set_defaults(func=cmd_menu)

    sub.add_parser("create", help="Create a new encrypted message").set_defaults(func=cmd_create)

    p = sub.add_parser("decrypt", help="Decrypt a message")
    p.add_argument("id", help="Message ID")
    p.set_defaults(func=cmd_decrypt)

    sub.add_parser("list", help="List all messages and status").set_defaults(func=cmd_list)

    p = sub.add_parser("status", help="Display message information")
    p.add_argument("id", help="Message ID")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("destroy", help="Permanently delete a message")
    p.add_argument("id", help="Message ID")
    p.set_defaults(func=cmd_destroy)

    sub.add_parser("rotate", help="Force master-key rotation (Universal Mode)").set_defaults(func=cmd_rotate)

    sub.add_parser("generate-password", help="Generate a secure password").set_defaults(func=cmd_generate_password)

    sub.add_parser("cleanup", help="Delete expired messages").set_defaults(func=cmd_cleanup)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        # No subcommand given launch the interactive main menu.
        try:
            cmd_menu()
        except KeyboardInterrupt:
            print("\nCancelled.")
        return
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("\nCancelled.")
        sys.exit(130)


if __name__ == "__main__":
    main()

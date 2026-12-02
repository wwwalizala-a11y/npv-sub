#!/usr/bin/env python3
"""Interactive helper to generate a Telethon StringSession for GitHub Actions."""

import os
import sys

try:
    from telethon.sync import TelegramClient
    from telethon.sessions import StringSession
except ImportError:
    print("Telethon is not installed. Run: pip install -r requirements.txt", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    print("=== Telegram StringSession Generator (برای GitHub Secrets) ===")
    print("Get your API ID & API Hash from: https://my.telegram.org/apps\n")

    raw_id = os.environ.get("TG_API_ID", "").strip()
    if not raw_id:
        raw_id = input("Enter TG_API_ID (عدد API ID را وارد کنید): ").strip()
    try:
        api_id = int(raw_id)
    except ValueError:
        print("Invalid API ID (must be an integer).", file=sys.stderr)
        sys.exit(1)

    api_hash = os.environ.get("TG_API_HASH", "").strip()
    if not api_hash:
        api_hash = input("Enter TG_API_HASH (رشته API Hash را وارد کنید): ").strip()
    if not api_hash:
        print("API Hash cannot be empty.", file=sys.stderr)
        sys.exit(1)

    print("\nLogging in with Telethon (phone, verification code, and optional 2FA password)...")
    with TelegramClient(StringSession(), api_id, api_hash) as client:
        session_str = client.session.save()

    print("\n" + "=" * 64)
    print("SUCCESS! Copy the values below into your GitHub repository Secrets:")
    print("(Settings -> Secrets and variables -> Actions -> New repository secret)\n")
    print(f"TG_API_ID   = {api_id}")
    print(f"TG_API_HASH = {api_hash}")
    print(f"TG_SESSION  = {session_str}")
    print("=" * 64)
    print("\nموفق بود! هر سه مقدار بالا را در بخش Secrets مخزن گیت‌هاب خود ذخیره کنید.")
    print("توجه: هرگز TG_SESSION را در کد یا فایل config.json قرار ندهید.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Fetch .npvt/.npvs config files from configured Telegram channels and groups via Telethon."""

import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

PASSWORD_PATTERNS = [
    re.compile(
        r"(?:password|pass|pw|پسورد|رمز(?:\s*عبور)?|کلید)\s*[:：=\-]\s*[`\"']?([^\s\r\n`\"']{1,64})",
        re.IGNORECASE,
    ),
]

DIRECT_URI_RE = re.compile(
    r"(?:vless|vmess|trojan|ss)://[^\s\"'<>`]+",
    re.IGNORECASE,
)

SEEN_RETENTION_SEC = 14 * 24 * 3600


def extract_passwords_from_text(text: str) -> list[str]:
    """Extract candidate passwords from a Telegram message caption or text."""
    if not text:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for pat in PASSWORD_PATTERNS:
        for match in pat.finditer(text):
            pw = match.group(1).strip().strip(".,;)")
            if pw and pw not in seen:
                seen.add(pw)
                found.append(pw)
    return found


def sanitize_filename(name: str) -> str:
    base = os.path.basename(name or "config.npvt")
    safe = re.sub(r"[^A-Za-z0-9._\-\u0600-\u06FF]+", "_", base).strip("._")
    return safe or "config.npvt"


def parse_sources(config_sources: list[str], env_override: str) -> list[str]:
    if env_override.strip():
        raw_items = re.split(r"[\r\n,]+", env_override)
    else:
        raw_items = config_sources
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        s = item.strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def normalize_entity_ref(source: str) -> int | str:
    s = source.strip()
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    m = re.match(r"^(?:https?://)?(?:t\.me|telegram\.me)/([^/?#]+)", s, re.IGNORECASE)
    if m and not s.startswith("@"):
        part = m.group(1)
        if not part.startswith("+"):
            return "@" + part.lstrip("@")
    return s


def load_seen(path: Path, now_ts: float) -> dict[str, float]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        cutoff = now_ts - SEEN_RETENTION_SEC
        return {
            str(k): float(v)
            for k, v in data.items()
            if isinstance(v, (int, float)) and float(v) >= cutoff
        }
    except Exception:
        return {}


def get_document_filename(msg: Any) -> str:
    doc = getattr(msg, "document", None)
    if doc is None:
        return ""
    file_obj = getattr(msg, "file", None)
    if file_obj and getattr(file_obj, "name", None):
        return str(file_obj.name)
    for attr in getattr(doc, "attributes", []) or []:
        fn = getattr(attr, "file_name", None)
        if fn:
            return str(fn)
    return ""


async def fetch_all(config_path: Path) -> None:
    try:
        from telethon import TelegramClient
        from telethon.errors import FloodWaitError
        from telethon.sessions import StringSession
    except ImportError:
        print("Telethon is not installed. Run: pip install -r requirements.txt", file=sys.stderr)
        sys.exit(1)

    cfg = json.loads(config_path.read_text(encoding="utf-8"))

    raw_api_id = os.environ.get("TG_API_ID", "").strip()
    api_hash = os.environ.get("TG_API_HASH", "").strip()
    session_str = os.environ.get("TG_SESSION", "").strip()
    if not raw_api_id or not api_hash or not session_str:
        print(
            "Missing Telegram credentials. Set TG_API_ID, TG_API_HASH, and TG_SESSION "
            "in environment / GitHub Secrets.",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        api_id = int(raw_api_id)
    except ValueError:
        print("Invalid TG_API_ID: must be an integer.", file=sys.stderr)
        sys.exit(1)

    sources = parse_sources(cfg.get("sources", []), os.environ.get("TG_SOURCES", ""))
    if not sources or all(s.startswith("@example_channel_") for s in sources):
        print(
            "No real Telegram channels/groups configured. Update config.json 'sources' "
            "or set TG_SOURCES variable.",
            file=sys.stderr,
        )
        sys.exit(1)

    extensions = tuple(e.lower() for e in cfg.get("extensions", [".npvt", ".npvs"]))
    max_messages = int(cfg.get("max_messages_per_source", 40))
    max_bytes = int(float(cfg.get("max_file_size_mb", 5)) * 1024 * 1024)
    collect_direct = bool(cfg.get("also_collect_direct_links", False))

    work_dir = Path("work")
    raw_dir = work_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    docs_dir = Path("docs")
    docs_dir.mkdir(parents=True, exist_ok=True)

    seen_path = docs_dir / "seen_files.json"
    now_ts = time.time()
    seen_files = load_seen(seen_path, now_ts)

    passwords_map: dict[str, list[str]] = {}
    sources_meta: dict[str, dict[str, Any]] = {}
    direct_entries: list[dict[str, str]] = []
    direct_seen: set[str] = set()

    downloaded_count = 0
    ok_sources = 0
    text_doc_exts = (".txt", ".conf", ".sub")

    async with TelegramClient(StringSession(session_str), api_id, api_hash) as client:
        for src in sources:
            ref = normalize_entity_ref(src)
            print(f"[fetch] Scanning source: {src}")
            src_msgs = 0
            src_files = 0
            src_skipped_seen = 0
            src_direct = 0
            try:
                entity = await client.get_entity(ref)
                chat_id = getattr(entity, "id", None) or abs(hash(src))

                async for msg in client.iter_messages(entity, limit=max_messages):
                    src_msgs += 1
                    msg_text = getattr(msg, "message", "") or ""
                    if collect_direct and msg_text:
                        for match in DIRECT_URI_RE.finditer(msg_text):
                            uri = match.group(0).rstrip(".,;)]}\"'`")
                            base_uri = uri.split("#", 1)[0]
                            if uri and base_uri and base_uri not in direct_seen:
                                direct_seen.add(base_uri)
                                direct_entries.append({"uri": uri, "source": src})
                                src_direct += 1

                    doc = getattr(msg, "document", None)
                    if doc is None:
                        continue

                    orig_name = get_document_filename(msg)
                    if not orig_name:
                        continue

                    doc_size = int(getattr(doc, "size", 0) or 0)
                    if collect_direct and orig_name.lower().endswith(text_doc_exts):
                        if 0 < doc_size <= 256 * 1024:
                            try:
                                raw_bytes = await client.download_media(msg, file=bytes)
                                if isinstance(raw_bytes, (bytes, bytearray)):
                                    doc_text = bytes(raw_bytes).decode("utf-8", errors="replace")
                                    for match in DIRECT_URI_RE.finditer(doc_text):
                                        uri = match.group(0).rstrip(".,;)]}\"'`")
                                        base_uri = uri.split("#", 1)[0]
                                        if uri and base_uri and base_uri not in direct_seen:
                                            direct_seen.add(base_uri)
                                            direct_entries.append({"uri": uri, "source": src})
                                            src_direct += 1
                            except Exception as exc:
                                print(f"[fetch] Warning: failed reading text attachment {orig_name}: {exc}", file=sys.stderr)
                        continue

                    if not orig_name.lower().endswith(extensions):
                        continue

                    if doc_size <= 0 or doc_size > max_bytes:
                        print(f"[fetch] Skipping oversized/empty {orig_name} ({doc_size} bytes)")
                        continue

                    key = f"{chat_id}:{msg.id}"
                    if key in seen_files:
                        src_skipped_seen += 1
                        continue

                    safe_name = sanitize_filename(orig_name)
                    local_name = f"{chat_id}_{msg.id}_{safe_name}"
                    dest_path = raw_dir / local_name

                    try:
                        await client.download_media(msg, file=str(dest_path))
                    except FloodWaitError as fw:
                        wait_s = min(int(getattr(fw, "seconds", 5)) + 1, 60)
                        print(f"[fetch] FloodWait {wait_s}s while downloading {orig_name}")
                        await asyncio.sleep(wait_s)
                        await client.download_media(msg, file=str(dest_path))

                    seen_files[key] = now_ts
                    downloaded_count += 1
                    src_files += 1

                    pw_list = extract_passwords_from_text(msg_text)
                    if pw_list:
                        passwords_map[local_name] = pw_list

                    msg_date = getattr(msg, "date", None)
                    sources_meta[local_name] = {
                        "source": src,
                        "chat_id": chat_id,
                        "msg_id": msg.id,
                        "orig_name": orig_name,
                        "date": msg_date.isoformat() if msg_date else "",
                    }
                    print(f"[fetch] Downloaded {local_name} from {src}")
                    await asyncio.sleep(0.5)

                ok_sources += 1
                print(
                    f"[fetch] {src}: msgs={src_msgs} new_files={src_files} "
                    f"seen_files={src_skipped_seen} direct_links={src_direct}"
                )

            except FloodWaitError as fw:
                wait_s = min(int(getattr(fw, "seconds", 10)) + 1, 60)
                print(f"[fetch] FloodWait on {src}, sleeping {wait_s}s", file=sys.stderr)
                await asyncio.sleep(wait_s)
            except Exception as exc:
                print(f"[fetch] Warning: failed to scan {src}: {exc}", file=sys.stderr)

    seen_path.write_text(json.dumps(seen_files, indent=2, ensure_ascii=False), encoding="utf-8")
    (work_dir / "passwords.json").write_text(
        json.dumps(passwords_map, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (work_dir / "sources_meta.json").write_text(
        json.dumps(sources_meta, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    if direct_entries:
        (work_dir / "direct_links.json").write_text(
            json.dumps(direct_entries, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        unique_uris = list(dict.fromkeys(e["uri"] for e in direct_entries))
        (work_dir / "direct_links.txt").write_text("\n".join(unique_uris) + "\n", encoding="utf-8")

    print(
        f"[fetch] Done ({ok_sources}/{len(sources)} sources OK). "
        f"Downloaded {downloaded_count} new file(s), {len(direct_entries)} direct link(s)."
    )


def main() -> None:
    cfg_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("config.json")
    asyncio.run(fetch_all(cfg_path))


if __name__ == "__main__":
    main()

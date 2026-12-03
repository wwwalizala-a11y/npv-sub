#!/usr/bin/env python3
"""1-click Windows Iran ISP tester: probes candidates from Iran and publishes docs/iran_sub.txt."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import extract_and_test as core  # noqa: E402

DEFAULT_SOURCE_URL = "https://netpulse-sub.pages.dev/candidates.txt"
DEFAULT_FALLBACK_URL = "https://netpulse-sub.pages.dev/sub_plain.txt"
XRAY_FALLBACK_ZIP = "https://github.com/XTLS/Xray-core/releases/download/v25.3.6/Xray-windows-64.zip"


def curl_get(url: str, timeout: int = 20, headers: list[str] | None = None) -> str:
    cmd = [
        "curl.exe",
        "-fsSL",
        "--retry",
        "3",
        "--retry-all-errors",
        "--connect-timeout",
        "8",
        "--max-time",
        str(timeout),
    ]
    for h in headers or []:
        cmd.extend(["-H", h])
    cmd.append(url)
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        raise RuntimeError(f"curl failed ({res.returncode}) for {url}: {res.stderr.strip()}")
    return res.stdout


def ensure_xray(root: Path) -> Path:
    local_xray = root / "tools" / "xray" / "xray.exe"
    if local_xray.is_file():
        return local_xray
    found = shutil.which("xray")
    if found:
        return Path(found)

    print("[setup] Downloading Xray-core for Windows...")
    zip_url = XRAY_FALLBACK_ZIP
    try:
        rel_json = curl_get(
            "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
            timeout=20,
            headers=["Accept: application/vnd.github+json"],
        )
        data = json.loads(rel_json)
        for asset in data.get("assets", []):
            if asset.get("name") == "Xray-windows-64.zip" and asset.get("browser_download_url"):
                zip_url = str(asset["browser_download_url"])
                break
    except Exception as exc:
        print(f"[setup] Release lookup fallback ({exc}); using {XRAY_FALLBACK_ZIP}")

    xray_dir = root / "tools" / "xray"
    xray_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tf:
        tmp_zip = Path(tf.name)
    try:
        res = subprocess.run(
            [
                "curl.exe",
                "-fsSL",
                "-L",
                "--retry",
                "4",
                "--retry-all-errors",
                "--connect-timeout",
                "10",
                "--max-time",
                "90",
                "-o",
                str(tmp_zip),
                zip_url,
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed downloading Xray zip: {res.stderr.strip()}")
        with zipfile.ZipFile(tmp_zip, "r") as zf:
            for member in zf.namelist():
                base = Path(member).name
                if base.lower() in ("xray.exe", "geoip.dat", "geosite.dat"):
                    target = xray_dir / base
                    with zf.open(member) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        if not local_xray.is_file():
            raise RuntimeError("xray.exe not found inside downloaded archive")
    finally:
        tmp_zip.unlink(missing_ok=True)

    print(f"[setup] Xray ready at {local_xray}")
    return local_xray


def load_env_local(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.is_file():
        return env
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            env[k] = v
    return env


def upload_file_github(repo: str, token: str, remote_path: str, content_bytes: bytes, msg: str) -> str:
    url = f"https://api.github.com/repos/{repo}/contents/{remote_path}"
    sha = ""
    get_res = subprocess.run(
        [
            "curl.exe",
            "-sS",
            "--retry",
            "3",
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
            "-H",
            f"Authorization: Bearer {token}",
            "-H",
            "Accept: application/vnd.github+json",
            f"{url}?ref=main",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if get_res.returncode == 0 and get_res.stdout.strip().startswith("{"):
        try:
            sha = str(json.loads(get_res.stdout).get("sha", "") or "")
        except json.JSONDecodeError:
            sha = ""

    payload: dict[str, Any] = {
        "message": msg,
        "content": core.b64_encode_str(content_bytes.decode("utf-8")),
        "branch": "main",
    }
    if sha:
        payload["sha"] = sha

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as tf:
        json.dump(payload, tf, ensure_ascii=False)
        tmp_payload = Path(tf.name)
    try:
        put_res = subprocess.run(
            [
                "curl.exe",
                "-fsSL",
                "--retry",
                "4",
                "--retry-all-errors",
                "--connect-timeout",
                "8",
                "--max-time",
                "30",
                "-X",
                "PUT",
                "-H",
                f"Authorization: Bearer {token}",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                f"@{tmp_payload}",
                url,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if put_res.returncode != 0:
            raise RuntimeError(f"GitHub PUT failed for {remote_path}: {put_res.stderr.strip()}")
        commit_sha = str(json.loads(put_res.stdout).get("commit", {}).get("sha", ""))[:7]
        return commit_sha
    finally:
        tmp_payload.unlink(missing_ok=True)


def extract_source_from_uri(uri: str) -> str:
    try:
        frag = unquote(urlparse(uri).fragment or "")
    except Exception:
        return ""
    if "|" in frag:
        return frag.split("|", 1)[-1].strip()
    return ""


def fetch_candidate_uris(source_url: str, fallback_url: str) -> list[str]:
    text = ""
    try:
        text = curl_get(source_url, timeout=20)
    except Exception as exc:
        print(f"[fetch] Primary source unavailable ({exc}), trying fallback...")
    uris = core.extract_uris_from_text(text)
    if not uris and fallback_url:
        text = curl_get(fallback_url, timeout=20)
        uris = core.extract_uris_from_text(text)
    return uris


def copy_to_clipboard(text: str) -> bool:
    if not text or os.name != "nt":
        return False
    try:
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "[Console]::InputEncoding=[System.Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())",
            ],
            input=text.encode("utf-8"),
            capture_output=True,
            timeout=10,
        )
        if res.returncode == 0:
            return True
    except Exception:
        pass
    try:
        res2 = subprocess.run(["clip.exe"], input=text.encode("utf-16-le"), capture_output=True, timeout=10)
        return res2.returncode == 0
    except Exception:
        return False


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="Test candidate configs from your Iran ISP & publish iran_sub.")
    parser.add_argument("--source-url", default=DEFAULT_SOURCE_URL)
    parser.add_argument("--fallback-url", default=DEFAULT_FALLBACK_URL)
    parser.add_argument("--min-speed", type=float, default=3.0)
    parser.add_argument("--max-stage2", type=int, default=40)
    parser.add_argument("--max-output", type=int, default=40)
    parser.add_argument("--no-upload", action="store_true")
    parser.add_argument("--no-clipboard", action="store_true")
    args = parser.parse_args()

    xray_bin = ensure_xray(ROOT)

    print(f"[fetch] Fetching candidates from {args.source_url} ...")
    raw_uris = fetch_candidate_uris(args.source_url, args.fallback_url)
    if not raw_uris:
        print("[error] No candidate URIs retrieved.")
        sys.exit(1)

    by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    for u in raw_uris:
        conv = core.uri_to_xray_outbound(u, iran_mode=True)
        if not conv:
            continue
        if conv["key"] in by_key:
            continue
        by_key[conv["key"]] = {
            "uri": conv["uri"],
            "source": extract_source_from_uri(u),
            "outbound": conv["outbound"],
            "protocol": conv["outbound"]["protocol"],
            "host": conv["host"],
            "port": conv["port"],
            "net": conv["net"],
            "cred_norm": conv["cred_norm"],
            "pbk": conv["pbk"],
            "key": conv["key"],
            "transport_bucket": conv.get("transport_bucket", "tunnel"),
            "proto_label": conv["proto_label"],
            "tier": 0,
            "prev_speed": 0.0,
            "added_at": 0.0,
        }

    ordered = core.interleave_by_bucket(list(by_key.values()))
    candidates, dedup_stats = core.resolve_and_dedup_candidates(ordered, max_per_ip_port=1)
    print(
        f"[dedup] fetched={len(raw_uris)} parsed={len(by_key)} "
        f"ready={len(candidates)} dead_dns={dedup_stats['dead_dns_dropped']}"
    )
    if not candidates:
        print("[error] No valid candidates remaining after DNS dedup.")
        sys.exit(1)

    stage1_probe = lambda port: core.probe_socks_dual_204(
        port,
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
        timeout_sec=4,
        max_latency_ms=2500,
    )
    stage1_winners: list[tuple[dict[str, Any], int]] = []
    batch_sz = 30
    total_b1 = (len(candidates) + batch_sz - 1) // batch_sz
    for idx_b, i in enumerate(range(0, len(candidates), batch_sz), start=1):
        batch = candidates[i : i + batch_sz]
        results = core.test_xray_batch(batch, str(xray_bin), 25, stage1_probe)
        passed = 0
        for item, lat in results:
            if isinstance(lat, int):
                stage1_winners.append((item, lat))
                passed += 1
        print(f"[iran-ping] batch {idx_b}/{total_b1} ({len(batch)}) -> opened={passed}")

    if not stage1_winners:
        print("[result] 0 configs responded on this network (Iran firewall/DNS may have blocked them all).")
        sys.exit(2)

    stage1_winners.sort(key=lambda pair: pair[1])
    to_speed_test = stage1_winners[: max(1, args.max_stage2)]
    print(f"[iran-speed] Testing top {len(to_speed_test)} open configs sequentially (4 MB each, no contention)...")

    stage2_probe = lambda port: core.probe_socks_speed_and_geo(
        port,
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://speed.cloudflare.com/__down?bytes=4000000",
        1_000_000,
        8,
        0.5,
        {"IR", "CN"},
    )
    verified: list[dict[str, Any]] = []
    chunk_sz = 5
    for idx_b, i in enumerate(range(0, len(to_speed_test), chunk_sz), start=1):
        sub_pairs = to_speed_test[i : i + chunk_sz]
        sub_items = [p[0] for p in sub_pairs]
        lats = [p[1] for p in sub_pairs]
        res_list = core.test_xray_batch(sub_items, str(xray_bin), 1, stage2_probe)
        ok_chunk = 0
        for idx, (item, info) in enumerate(res_list):
            if isinstance(info, dict):
                verified.append(
                    {
                        "item": item,
                        "latency_ms": lats[idx],
                        "speed_mbps": float(info["speed_mbps"]),
                        "country": str(info["country"]),
                        "exit_ip": str(info["exit_ip"]),
                    }
                )
                ok_chunk += 1
        print(f"[iran-speed] chunk {idx_b}/{(len(to_speed_test) + chunk_sz - 1) // chunk_sz} -> speed_ok={ok_chunk}")

    if not verified:
        print("[result] Configs answered ping but none passed 1MB+ real download test.")
        sys.exit(3)

    above_min = [r for r in verified if r["speed_mbps"] >= args.min_speed]
    ranked_pool = above_min if above_min else verified
    ranked_pool.sort(key=lambda r: (-r["speed_mbps"], r["latency_ms"]))

    selected: list[dict[str, Any]] = []
    seen_hosts: set[str] = set()
    seen_rips: set[str] = set()
    seen_eips: set[str] = set()
    for row in ranked_pool:
        if len(selected) >= args.max_output:
            break
        item = row["item"]
        h = item["host"]
        rip = str(item.get("resolved_ip", "") or "")
        eip = row["exit_ip"]
        if h in seen_hosts or (rip and rip in seen_rips) or (eip and eip in seen_eips):
            continue
        seen_hosts.add(h)
        if rip:
            seen_rips.add(rip)
        if eip:
            seen_eips.add(eip)
        selected.append(row)

    final_uris: list[str] = []
    proto_counts = {"vless": 0, "vmess": 0, "trojan": 0, "ss": 0}
    country_counts: dict[str, int] = {}
    print("\n=== IRAN REAL SPEED RESULTS ===")
    print(f"{'#':<3} {'Speed':>9} {'Ping':>7} {'CC':<4} {'Proto':<16} {'Source'}")
    print("-" * 62)
    for idx, row in enumerate(selected, start=1):
        item = row["item"]
        cc = row["country"]
        flag = core.country_flag(cc)
        spd = row["speed_mbps"]
        lat = row["latency_ms"]
        src = item["source"]
        base_tag = f"{flag}{cc} ⚡{spd:.1f}Mbps · {lat}ms · {item['proto_label']}"
        remark = f"{base_tag} | {src}" if src else base_tag
        final_uris.append(core.tag_uri_remark(item["uri"], remark))

        p = "ss" if item["protocol"] == "shadowsocks" else item["protocol"]
        if p in proto_counts:
            proto_counts[p] += 1
        country_counts[cc] = country_counts.get(cc, 0) + 1
        print(f"{idx:<3} {spd:>6.1f}Mbps {lat:>5}ms  {cc:<4} {item['proto_label']:<16} {src or '-'}")

    plain_text = "\n".join(final_uris) + "\n"
    b64_text = core.b64_encode_str("\n".join(final_uris))

    plain_out = ROOT / "iran_fast_sub_plain.txt"
    b64_out = ROOT / "iran_fast_sub.txt"
    plain_out.write_text(plain_text, encoding="utf-8")
    b64_out.write_text(b64_text, encoding="utf-8")
    print(f"\n[saved] {plain_out}")
    print(f"[saved] {b64_out}")

    if not args.no_clipboard and copy_to_clipboard(plain_text):
        print(f"[clipboard] Copied {len(final_uris)} Iran-verified configs to Windows clipboard.")

    env_local = load_env_local(ROOT / ".env.local")
    token = os.environ.get("GH_TOKEN") or env_local.get("GH_TOKEN", "")
    repo = os.environ.get("GH_REPO") or env_local.get("GH_REPO", "")
    if not args.no_upload and token and repo:
        speeds = [r["speed_mbps"] for r in selected]
        lats = [r["latency_ms"] for r in selected]
        stats_obj = {
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tested_candidates": len(candidates),
            "stage1_open_in_iran": len(stage1_winners),
            "working_count": len(selected),
            "min_speed_mbps": args.min_speed,
            "avg_speed_mbps": round(sum(speeds) / len(speeds), 1) if speeds else 0.0,
            "avg_latency_ms": int(round(sum(lats) / len(lats))) if lats else 0,
            "protocols": proto_counts,
            "countries": dict(sorted(country_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "top_speeds_mbps": [round(s, 1) for s in sorted(speeds, reverse=True)[:10]],
        }
        try:
            c1 = upload_file_github(repo, token, "docs/iran_sub_plain.txt", plain_text.encode("utf-8"), "chore: update iran-verified plain sub")
            c2 = upload_file_github(repo, token, "docs/iran_sub.txt", b64_text.encode("utf-8"), "chore: update iran-verified b64 sub")
            c3 = upload_file_github(
                repo,
                token,
                "docs/iran_stats.json",
                json.dumps(stats_obj, indent=2, ensure_ascii=False).encode("utf-8"),
                "chore: update iran-verified stats",
            )
            print(f"[upload] Published to GitHub ({c1}, {c2}, {c3}) -> https://netpulse-sub.pages.dev/iran_sub.txt")
        except Exception as exc:
            print(f"[upload] Warning: upload failed ({exc}); local files are still saved.")


if __name__ == "__main__":
    main()

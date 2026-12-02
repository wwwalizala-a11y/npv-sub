#!/usr/bin/env python3
"""Extract proxy URIs from decrypted configs, test real delay via Xray-core, and build subscription files."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlunparse

SHARE_URI_RE = re.compile(
    r"(?:vless|vmess|trojan|ss)://[^\s\"'<>`]+",
    re.IGNORECASE,
)

BATCH_SIZE = 20


def b64_decode_padded(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad))


def b64_encode_str(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def clean_uri(raw: str) -> str:
    return raw.strip().rstrip(".,;)]}\"'")


def extract_json_objects_with_outbounds(text: str) -> list[dict[str, Any]]:
    """Find JSON objects inside text that contain an 'outbounds' array."""
    found: list[dict[str, Any]] = []
    decoder = json.JSONDecoder()
    idx = 0
    n = len(text)
    while idx < n:
        pos = text.find("{", idx)
        if pos < 0:
            break
        try:
            obj, end = decoder.raw_decode(text, pos)
            if isinstance(obj, dict) and isinstance(obj.get("outbounds"), list):
                found.append(obj)
            idx = end
        except Exception:
            idx = pos + 1
    return found


def outbound_to_uri(ob: dict[str, Any]) -> str | None:
    """Convert an Xray/V2Ray JSON outbound object into a standard share URI."""
    proto = str(ob.get("protocol", "")).lower().strip()
    settings = ob.get("settings") or {}
    stream = ob.get("streamSettings") or {}
    tag = str(ob.get("tag", "")).strip()

    net = str(stream.get("network", "tcp") or "tcp").lower()
    sec = str(stream.get("security", "none") or "none").lower()

    params: dict[str, str] = {"type": net}
    if sec in ("tls", "reality"):
        params["security"] = sec

    if sec == "tls":
        tls = stream.get("tlsSettings") or {}
        if tls.get("serverName"):
            params["sni"] = str(tls["serverName"])
        if tls.get("fingerprint"):
            params["fp"] = str(tls["fingerprint"])
        alpn = tls.get("alpn")
        if isinstance(alpn, list) and alpn:
            params["alpn"] = ",".join(str(x) for x in alpn)
        if tls.get("allowInsecure"):
            params["allowInsecure"] = "1"
    elif sec == "reality":
        rel = stream.get("realitySettings") or {}
        if rel.get("serverName"):
            params["sni"] = str(rel["serverName"])
        if rel.get("publicKey"):
            params["pbk"] = str(rel["publicKey"])
        if rel.get("shortId"):
            params["sid"] = str(rel["shortId"])
        if rel.get("fingerprint"):
            params["fp"] = str(rel["fingerprint"])
        if rel.get("spiderX"):
            params["spx"] = str(rel["spiderX"])

    if net == "ws":
        ws = stream.get("wsSettings") or {}
        if ws.get("path"):
            params["path"] = str(ws["path"])
        headers = ws.get("headers") or {}
        host = ws.get("host") or headers.get("Host") or headers.get("host")
        if host:
            params["host"] = str(host)
    elif net == "grpc":
        grpc = stream.get("grpcSettings") or {}
        if grpc.get("serviceName"):
            params["serviceName"] = str(grpc["serviceName"])
        if grpc.get("multiMode"):
            params["mode"] = "multi"
    elif net in ("httpupgrade", "xhttp", "splithttp"):
        sub = stream.get(f"{net}Settings") or stream.get("httpupgradeSettings") or {}
        if sub.get("path"):
            params["path"] = str(sub["path"])
        if sub.get("host"):
            params["host"] = str(sub["host"])

    if proto == "vless":
        vnext = settings.get("vnext") or []
        if not vnext:
            return None
        srv = vnext[0]
        users = srv.get("users") or []
        if not users:
            return None
        user = users[0]
        uid = str(user.get("id", "")).strip()
        host = str(srv.get("address", "")).strip()
        port = int(srv.get("port", 0) or 0)
        if not uid or not host or not (1 <= port <= 65535):
            return None
        params["encryption"] = str(user.get("encryption", "none") or "none")
        if user.get("flow"):
            params["flow"] = str(user["flow"])
        qs = urlencode(params)
        frag = f"#{quote(tag)}" if tag else ""
        host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
        return f"vless://{uid}@{host_fmt}:{port}?{qs}{frag}"

    if proto == "vmess":
        vnext = settings.get("vnext") or []
        if not vnext:
            return None
        srv = vnext[0]
        users = srv.get("users") or []
        if not users:
            return None
        user = users[0]
        uid = str(user.get("id", "")).strip()
        host = str(srv.get("address", "")).strip()
        port = int(srv.get("port", 0) or 0)
        if not uid or not host or not (1 <= port <= 65535):
            return None
        payload = {
            "v": "2",
            "ps": tag or f"{host}:{port}",
            "add": host,
            "port": str(port),
            "id": uid,
            "aid": str(user.get("alterId", 0) or 0),
            "scy": str(user.get("security", "auto") or "auto"),
            "net": net,
            "type": "none",
            "host": params.get("host", ""),
            "path": params.get("path", params.get("serviceName", "")),
            "tls": "tls" if sec == "tls" else "",
            "sni": params.get("sni", ""),
            "alpn": params.get("alpn", ""),
            "fp": params.get("fp", ""),
        }
        return "vmess://" + b64_encode_str(json.dumps(payload, separators=(",", ":")))

    if proto == "trojan":
        servers = settings.get("servers") or []
        if not servers:
            return None
        srv = servers[0]
        pw = str(srv.get("password", "")).strip()
        host = str(srv.get("address", "")).strip()
        port = int(srv.get("port", 0) or 0)
        if not pw or not host or not (1 <= port <= 65535):
            return None
        qs = urlencode(params)
        frag = f"#{quote(tag)}" if tag else ""
        host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
        return f"trojan://{quote(pw, safe='')}@{host_fmt}:{port}?{qs}{frag}"

    if proto == "shadowsocks":
        servers = settings.get("servers") or []
        if not servers:
            return None
        srv = servers[0]
        method = str(srv.get("method", "")).strip()
        pw = str(srv.get("password", "")).strip()
        host = str(srv.get("address", "")).strip()
        port = int(srv.get("port", 0) or 0)
        if not method or not host or not (1 <= port <= 65535):
            return None
        userinfo = b64_encode_str(f"{method}:{pw}").rstrip("=")
        frag = f"#{quote(tag)}" if tag else ""
        host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
        return f"ss://{userinfo}@{host_fmt}:{port}{frag}"

    return None


def extract_uris_from_text(text: str) -> list[str]:
    """Extract share URIs directly and from embedded V2Ray/Xray JSON outbounds."""
    uris: list[str] = []
    for match in SHARE_URI_RE.finditer(text):
        u = clean_uri(match.group(0))
        if u:
            uris.append(u)

    if '"outbounds"' in text:
        for obj in extract_json_objects_with_outbounds(text):
            for ob in obj.get("outbounds") or []:
                if isinstance(ob, dict):
                    converted = outbound_to_uri(ob)
                    if converted:
                        uris.append(converted)
    return uris


def parse_ss_uri(uri: str) -> dict[str, Any] | None:
    if not uri.lower().startswith("ss://"):
        return None
    rest = uri[5:]
    remark = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        remark = unquote(frag)
    if "?" in rest:
        rest, _query = rest.split("?", 1)

    if "@" in rest:
        user_part, host_part = rest.rsplit("@", 1)
        if ":" in user_part and not re.fullmatch(r"[A-Za-z0-9+/=_-]+", user_part):
            creds = unquote(user_part)
        else:
            try:
                creds = b64_decode_padded(user_part).decode("utf-8")
            except Exception:
                return None
    else:
        try:
            decoded = b64_decode_padded(rest).decode("utf-8")
        except Exception:
            return None
        if "@" not in decoded:
            return None
        creds, host_part = decoded.rsplit("@", 1)

    if ":" not in creds:
        return None
    method, password = creds.split(":", 1)
    if not method:
        return None

    parsed_hp = urlparse(f"//{host_part}")
    host = parsed_hp.hostname or ""
    try:
        port = parsed_hp.port or 0
    except ValueError:
        return None
    if not host or not (1 <= port <= 65535):
        return None

    return {
        "protocol": "ss",
        "host": host,
        "port": port,
        "method": method,
        "password": password,
        "remark": remark,
    }


def parse_vmess_uri(uri: str) -> dict[str, Any] | None:
    if not uri.lower().startswith("vmess://"):
        return None
    raw_b64 = uri[8:].split("#", 1)[0].strip()
    try:
        data = json.loads(b64_decode_padded(raw_b64).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    host = str(data.get("add", "")).strip()
    try:
        port = int(data.get("port", 0) or 0)
    except (TypeError, ValueError):
        return None
    uid = str(data.get("id", "")).strip()
    if not host or not uid or not (1 <= port <= 65535):
        return None
    return {"protocol": "vmess", "host": host, "port": port, "data": data}


def build_stream_settings(
    net: str,
    sec: str,
    params: dict[str, str],
) -> dict[str, Any]:
    stream: dict[str, Any] = {"network": net}
    if sec == "tls":
        tls_cfg: dict[str, Any] = {}
        if params.get("sni"):
            tls_cfg["serverName"] = params["sni"]
        elif params.get("host"):
            tls_cfg["serverName"] = params["host"]
        if params.get("fp"):
            tls_cfg["fingerprint"] = params["fp"]
        if params.get("alpn"):
            tls_cfg["alpn"] = [x.strip() for x in params["alpn"].split(",") if x.strip()]
        if params.get("allowInsecure") in ("1", "true", "True"):
            tls_cfg["allowInsecure"] = True
        stream["security"] = "tls"
        stream["tlsSettings"] = tls_cfg
    elif sec == "reality":
        rel_cfg: dict[str, Any] = {}
        if params.get("sni"):
            rel_cfg["serverName"] = params["sni"]
        if params.get("pbk"):
            rel_cfg["publicKey"] = params["pbk"]
        if params.get("sid"):
            rel_cfg["shortId"] = params["sid"]
        if params.get("fp"):
            rel_cfg["fingerprint"] = params["fp"]
        else:
            rel_cfg["fingerprint"] = "chrome"
        if params.get("spx"):
            rel_cfg["spiderX"] = params["spx"]
        stream["security"] = "reality"
        stream["realitySettings"] = rel_cfg
    else:
        stream["security"] = "none"

    if net == "ws":
        ws_cfg: dict[str, Any] = {"path": params.get("path") or "/"}
        if params.get("host"):
            ws_cfg["headers"] = {"Host": params["host"]}
        stream["wsSettings"] = ws_cfg
    elif net == "grpc":
        grpc_cfg: dict[str, Any] = {"serviceName": params.get("serviceName", "")}
        if params.get("mode") == "multi":
            grpc_cfg["multiMode"] = True
        stream["grpcSettings"] = grpc_cfg
    elif net == "httpupgrade":
        hu_cfg: dict[str, Any] = {"path": params.get("path") or "/"}
        if params.get("host"):
            hu_cfg["host"] = params["host"]
        stream["httpupgradeSettings"] = hu_cfg
    elif net in ("xhttp", "splithttp"):
        xh_cfg: dict[str, Any] = {"path": params.get("path") or "/"}
        if params.get("host"):
            xh_cfg["host"] = params["host"]
        stream["xhttpSettings"] = xh_cfg
    elif net in ("h2", "http"):
        h2_cfg: dict[str, Any] = {"path": params.get("path") or "/"}
        if params.get("host"):
            h2_cfg["host"] = [x.strip() for x in params["host"].split(",") if x.strip()]
        stream["httpSettings"] = h2_cfg

    return stream


def uri_to_xray_outbound(uri: str, tag: str = "proxy") -> tuple[dict[str, Any], tuple[Any, ...]] | None:
    """Convert a share URI into (xray_outbound_dict, canonical_dedup_key), or None if invalid."""
    low = uri.lower()
    if low.startswith("vmess://"):
        parsed = parse_vmess_uri(uri)
        if not parsed:
            return None
        d = parsed["data"]
        host = parsed["host"]
        port = parsed["port"]
        uid = str(d.get("id", "")).strip()
        net = str(d.get("net", "tcp") or "tcp").lower()
        tls_flag = str(d.get("tls", "") or "").lower()
        sec = "tls" if tls_flag == "tls" else "none"
        params = {
            "host": str(d.get("host", "") or ""),
            "path": str(d.get("path", "") or ""),
            "serviceName": str(d.get("path", "") or "") if net == "grpc" else "",
            "sni": str(d.get("sni", "") or ""),
            "alpn": str(d.get("alpn", "") or ""),
            "fp": str(d.get("fp", "") or ""),
        }
        try:
            aid = int(d.get("aid", 0) or 0)
        except (TypeError, ValueError):
            aid = 0
        outbound = {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": host,
                        "port": port,
                        "users": [
                            {
                                "id": uid,
                                "alterId": aid,
                                "security": str(d.get("scy", "auto") or "auto"),
                            }
                        ],
                    }
                ]
            },
            "streamSettings": build_stream_settings(net, sec, params),
        }
        dedup_key = ("vmess", host.lower(), port, uid, net, params["path"], params["sni"], "")
        return outbound, dedup_key

    if low.startswith("ss://"):
        ss = parse_ss_uri(uri)
        if not ss:
            return None
        outbound = {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": ss["host"],
                        "port": ss["port"],
                        "method": ss["method"],
                        "password": ss["password"],
                    }
                ]
            },
        }
        dedup_key = (
            "ss",
            ss["host"].lower(),
            ss["port"],
            f"{ss['method']}:{ss['password']}",
            "tcp",
            "",
            "",
            "",
        )
        return outbound, dedup_key

    if low.startswith(("vless://", "trojan://")):
        try:
            u = urlparse(uri)
        except Exception:
            return None
        proto = u.scheme.lower()
        host = u.hostname or ""
        try:
            port = u.port or 0
        except ValueError:
            return None
        cred = unquote(u.username or "")
        if not host or not cred or not (1 <= port <= 65535):
            return None
        raw_qs = parse_qs(u.query, keep_blank_values=True)
        params = {k: v[0] for k, v in raw_qs.items() if v}
        net = params.get("type", "tcp").lower() or "tcp"
        sec = params.get("security", "none").lower() or "none"
        stream = build_stream_settings(net, sec, params)

        if proto == "vless":
            user_obj: dict[str, Any] = {
                "id": cred,
                "encryption": params.get("encryption") or "none",
            }
            if params.get("flow"):
                user_obj["flow"] = params["flow"]
            outbound = {
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]},
                "streamSettings": stream,
            }
        else:
            outbound = {
                "tag": tag,
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": port, "password": cred}]},
                "streamSettings": stream,
            }

        path_key = params.get("serviceName", "") if net == "grpc" else params.get("path", "")
        dedup_key = (
            proto,
            host.lower(),
            port,
            cred,
            net,
            path_key,
            params.get("sni", ""),
            params.get("pbk", ""),
        )
        return outbound, dedup_key

    return None


def tag_uri_remark(uri: str, remark: str) -> str:
    """Apply a clean remark (#...) or ps field to a share URI."""
    if uri.lower().startswith("vmess://"):
        parsed = parse_vmess_uri(uri)
        if not parsed:
            return uri
        data = dict(parsed["data"])
        data["ps"] = remark
        return "vmess://" + b64_encode_str(json.dumps(data, ensure_ascii=False, separators=(",", ":")))

    u = urlparse(uri)
    return urlunparse((u.scheme, u.netloc, u.path, u.params, u.query, quote(remark, safe="")))


def alloc_free_ports(count: int) -> list[int]:
    """Allocate `count` distinct ephemeral localhost TCP ports."""
    sockets: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            s.close()
    return ports


def probe_socks_port(port: int, test_url: str, timeout_sec: int, max_latency_ms: int) -> int | None:
    """Run curl through local SOCKS5 port and return latency in ms if healthy."""
    cmd = [
        "curl",
        "-s",
        "-o",
        os.devnull,
        "--socks5-hostname",
        f"127.0.0.1:{port}",
        "--connect-timeout",
        str(timeout_sec),
        "--max-time",
        str(timeout_sec),
        "-w",
        "%{http_code} %{time_total}",
        test_url,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 2)
        if proc.returncode != 0:
            return None
        parts = proc.stdout.strip().split()
        if len(parts) < 2:
            return None
        code = int(parts[0])
        elapsed_ms = max(1, int(round(float(parts[1]) * 1000)))
        if code in (200, 204) and elapsed_ms <= max_latency_ms:
            return elapsed_ms
    except Exception:
        return None
    return None


def test_xray_batch(
    items: list[dict[str, Any]],
    xray_bin: str,
    test_url: str,
    timeout_sec: int,
    concurrency: int,
    max_latency_ms: int,
    allow_split: bool = True,
) -> list[tuple[dict[str, Any], int | None]]:
    """Spin up one Xray-core instance for a batch of outbounds and measure real delay via curl."""
    if not items:
        return []

    ports = alloc_free_ports(len(items))
    inbounds = []
    outbounds = []
    rules = []

    for idx, (item, port) in enumerate(zip(items, ports)):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        ob = dict(item["outbound"])
        ob["tag"] = out_tag
        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        )
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})

    xray_cfg = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(xray_cfg, tf)
        cfg_path = tf.name

    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            [xray_bin, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(0.6)
        if proc.poll() is not None:
            if allow_split and len(items) > 1:
                results: list[tuple[dict[str, Any], int | None]] = []
                for single in items:
                    results.extend(
                        test_xray_batch(
                            [single],
                            xray_bin,
                            test_url,
                            timeout_sec,
                            1,
                            max_latency_ms,
                            allow_split=False,
                        )
                    )
                return results
            return [(item, None) for item in items]

        latencies: dict[int, int | None] = {}
        workers = max(1, min(concurrency, len(items)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {
                pool.submit(probe_socks_port, port, test_url, timeout_sec, max_latency_ms): idx
                for idx, port in enumerate(ports)
            }
            for fut in as_completed(futs):
                idx = futs[fut]
                latencies[idx] = fut.result()

        return [(items[idx], latencies.get(idx)) for idx in range(len(items))]
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        try:
            os.unlink(cfg_path)
        except OSError:
            pass


def load_json_file(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def run_pipeline(
    config_path: Path,
    decrypted_dir: Path,
    direct_links_path: Path,
    sources_meta_path: Path,
    docs_dir: Path,
    xray_bin: str = "xray",
    skip_ping: bool = False,
) -> dict[str, Any]:
    cfg = load_json_file(config_path, {})
    max_configs = int(cfg.get("max_configs_in_sub", 150))
    timeout_sec = int(cfg.get("ping_timeout_sec", 6))
    concurrency = int(cfg.get("ping_concurrency", 20))
    max_latency_ms = int(cfg.get("max_latency_ms", 2500))
    test_url = str(cfg.get("test_url", "https://www.gstatic.com/generate_204"))
    sub_title = str(cfg.get("sub_title", "NPV Auto Sub"))
    keep_hours = float(cfg.get("keep_history_hours", 48))

    sources_meta: dict[str, dict[str, Any]] = load_json_file(sources_meta_path, {})
    stem_to_source: dict[str, str] = {}
    for fname, meta in sources_meta.items():
        if isinstance(meta, dict):
            stem_to_source[Path(fname).stem] = str(meta.get("source", ""))

    now_ts = time.time()
    cutoff_ts = now_ts - (keep_hours * 3600)

    candidates_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}

    # 1. Load fresh pool entries from previous runs
    pool_path = docs_dir / "pool.json"
    old_pool = load_json_file(pool_path, [])
    if isinstance(old_pool, list):
        for entry in old_pool:
            if not isinstance(entry, dict):
                continue
            added_at = float(entry.get("added_at", 0) or 0)
            uri = str(entry.get("uri", "")).strip()
            if added_at < cutoff_ts or not uri:
                continue
            conv = uri_to_xray_outbound(uri)
            if not conv:
                continue
            outbound, key = conv
            candidates_by_key[key] = {
                "uri": uri,
                "source": str(entry.get("source", "")),
                "added_at": added_at,
                "outbound": outbound,
                "protocol": outbound["protocol"],
                "key_str": "|".join(str(x) for x in key),
            }

    # 2. Extract newly decrypted files (newer entries overwrite same dedup key)
    if decrypted_dir.is_dir():
        for txt_path in sorted(decrypted_dir.glob("*.txt")):
            text = txt_path.read_text(encoding="utf-8", errors="replace")
            src_label = stem_to_source.get(txt_path.stem, "")
            for uri in extract_uris_from_text(text):
                conv = uri_to_xray_outbound(uri)
                if not conv:
                    continue
                outbound, key = conv
                candidates_by_key[key] = {
                    "uri": uri,
                    "source": src_label,
                    "added_at": now_ts,
                    "outbound": outbound,
                    "protocol": outbound["protocol"],
                    "key_str": "|".join(str(x) for x in key),
                }

    # 3. Extract optional direct links
    if direct_links_path.is_file():
        dtext = direct_links_path.read_text(encoding="utf-8", errors="replace")
        for uri in extract_uris_from_text(dtext):
            conv = uri_to_xray_outbound(uri)
            if not conv:
                continue
            outbound, key = conv
            candidates_by_key[key] = {
                "uri": uri,
                "source": "direct",
                "added_at": now_ts,
                "outbound": outbound,
                "protocol": outbound["protocol"],
                "key_str": "|".join(str(x) for x in key),
            }

    all_candidates = list(candidates_by_key.values())
    working: list[tuple[dict[str, Any], int]] = []

    if skip_ping:
        for item in all_candidates:
            working.append((item, 0))
    elif all_candidates:
        resolved_xray = shutil.which(xray_bin) or xray_bin
        if not shutil.which(resolved_xray) and not Path(resolved_xray).is_file():
            raise FileNotFoundError(f"Xray binary not found: {xray_bin}")
        for i in range(0, len(all_candidates), BATCH_SIZE):
            batch = all_candidates[i : i + BATCH_SIZE]
            for item, latency in test_xray_batch(
                batch,
                resolved_xray,
                test_url,
                timeout_sec,
                concurrency,
                max_latency_ms,
            ):
                if latency is not None:
                    working.append((item, latency))

    working.sort(key=lambda pair: (pair[1], -pair[0]["added_at"]))
    selected = working[:max_configs]

    final_uris: list[str] = []
    proto_counts = {"vless": 0, "vmess": 0, "trojan": 0, "ss": 0}
    pool_out: list[dict[str, Any]] = []

    for item, latency in selected:
        src = item["source"]
        remark = f"⚡{latency}ms | {src}" if src else f"⚡{latency}ms"
        tagged = tag_uri_remark(item["uri"], remark)
        final_uris.append(tagged)

        p = item["protocol"]
        if p == "shadowsocks":
            proto_counts["ss"] += 1
        elif p in proto_counts:
            proto_counts[p] += 1

    # Keep all working items in pool (up to 2x max_configs)
    for item, latency in working[: max(max_configs * 2, 300)]:
        pool_out.append(
            {
                "uri": item["uri"],
                "source": item["source"],
                "added_at": item["added_at"],
                "latency_ms": latency,
                "protocol": item["protocol"],
            }
        )

    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / ".nojekyll").write_text("", encoding="utf-8")

    plain_text = "\n".join(final_uris) + ("\n" if final_uris else "")
    b64_text = b64_encode_str("\n".join(final_uris)) if final_uris else ""

    (docs_dir / "sub_plain.txt").write_text(plain_text, encoding="utf-8")
    (docs_dir / "sub.txt").write_text(b64_text, encoding="utf-8")
    (docs_dir / "pool.json").write_text(
        json.dumps(pool_out, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    latencies_list = [lat for _, lat in selected]
    avg_latency = int(round(sum(latencies_list) / len(latencies_list))) if latencies_list else 0
    stats = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sub_title": sub_title,
        "sources_count": len(cfg.get("sources", [])),
        "tested_count": len(all_candidates),
        "working_count": len(selected),
        "avg_latency_ms": avg_latency,
        "protocols": proto_counts,
        "top_latencies_ms": latencies_list[:10],
    }
    (docs_dir / "stats.json").write_text(
        json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(
        f"[sub] tested={stats['tested_count']} working={stats['working_count']} "
        f"avg_ms={stats['avg_latency_ms']}"
    )
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract URIs, ping-test with Xray, and build subscription.")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--decrypted-dir", default="work/decrypted")
    parser.add_argument("--direct-links", default="work/direct_links.txt")
    parser.add_argument("--sources-meta", default="work/sources_meta.json")
    parser.add_argument("--docs-dir", default="docs")
    parser.add_argument("--xray-bin", default="xray")
    parser.add_argument("--skip-ping", action="store_true")
    args = parser.parse_args()

    run_pipeline(
        config_path=Path(args.config),
        decrypted_dir=Path(args.decrypted_dir),
        direct_links_path=Path(args.direct_links),
        sources_meta_path=Path(args.sources_meta),
        docs_dir=Path(args.docs_dir),
        xray_bin=args.xray_bin,
        skip_ping=args.skip_ping,
    )


if __name__ == "__main__":
    main()

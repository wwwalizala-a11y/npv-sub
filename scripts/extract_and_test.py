#!/usr/bin/env python3
"""Extract proxy URIs, enforce Iran DPI-resistant filtering, verify dual-204 + 10MB sustained speed + exit geo, and build sub files."""

from __future__ import annotations

import argparse
import base64
import ipaddress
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
from typing import Any, Callable
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlparse, urlunparse

SHARE_URI_RE = re.compile(
    r"(?:vless|vmess|trojan|ss)://[^\s\"'<>`]+",
    re.IGNORECASE,
)

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

VALID_SS_METHODS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-poly1305",
    "xchacha20-ietf-poly1305",
    "none",
    "plain",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}

VALID_NETWORKS = {
    "tcp",
    "raw",
    "ws",
    "grpc",
    "httpupgrade",
    "xhttp",
    "splithttp",
    "h2",
    "http",
}

STANDARD_HTTPS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}

PRIVATE_V4_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

RUSSIAN_SNI_SUFFIXES = (".ru", ".su", ".xn--p1ai", ".yandex.net")
RUSSIAN_SNI_EXACT = {"fuck.rkn", "yandex.net", "vk.com", "ok.ru", "mail.ru", "rutube.ru"}

BATCH_SIZE = 50
SPEED_BATCH_SIZE = 16


def is_russian_sni(val: str) -> bool:
    v = (val or "").strip().lower().rstrip(".")
    if not v:
        return False
    return v in RUSSIAN_SNI_EXACT or v.endswith(RUSSIAN_SNI_SUFFIXES) or ".rkn" in v


def interleave_by_bucket(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Round-robin across cdn, tunnel, and reality within each source tier to prevent protocol monopoly."""
    by_tier: dict[int, list[dict[str, Any]]] = {}
    for c in candidates:
        by_tier.setdefault(int(c.get("tier", 2)), []).append(c)

    out: list[dict[str, Any]] = []
    for tier_val in sorted(by_tier.keys()):
        buckets: dict[str, list[dict[str, Any]]] = {"cdn": [], "tunnel": [], "reality": []}
        other: list[dict[str, Any]] = []
        for c in by_tier[tier_val]:
            b = str(c.get("transport_bucket", "tunnel") or "tunnel")
            if b in buckets:
                buckets[b].append(c)
            else:
                other.append(c)
        queues: list[list[dict[str, Any]]] = []
        for key in ("cdn", "tunnel", "reality"):
            if buckets[key]:
                buckets[key].sort(key=lambda c: (-c["prev_speed"], -c["added_at"]))
                queues.append(buckets[key])
        if other:
            other.sort(key=lambda c: (-c["prev_speed"], -c["added_at"]))
            queues.append(other)

        idx = 0
        while True:
            added = False
            for q in queues:
                if idx < len(q):
                    out.append(q[idx])
                    added = True
            if not added:
                break
            idx += 1
    return out


def b64_decode_padded(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad))


def b64_encode_str(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def clean_uri(raw: str) -> str:
    return raw.strip().rstrip(".,;)]}\"'`")


def country_flag(code: str) -> str:
    c = (code or "").strip().upper()
    if len(c) == 2 and c.isalpha() and c.isascii():
        return chr(0x1F1E6 + ord(c[0]) - ord("A")) + chr(0x1F1E6 + ord(c[1]) - ord("A"))
    return "🌐"


def is_valid_remote_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if not h or h == "localhost" or h.endswith((".localhost", ".local", ".internal")):
        return False
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return False
        if isinstance(ip, ipaddress.IPv4Address):
            return not any(ip in net for net in PRIVATE_V4_NETS)
        return int(ip) >> 121 != 0x7E
    except ValueError:
        return "." in h and not any(c.isspace() for c in h)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address((ip_str or "").strip().strip("[]"))
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_private:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return not any(ip in net for net in PRIVATE_V4_NETS)
    return int(ip) >> 121 != 0x7E


def _resolve_host_public_ip(host: str) -> str | None:
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return None
    try:
        ip = ipaddress.ip_address(h)
        return str(ip) if _is_public_ip(str(ip)) else None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None, type=socket.SOCK_STREAM)
    except OSError:
        return None
    v4: list[str] = []
    v6: list[str] = []
    for info in infos:
        addr = str(info[4][0]).split("%", 1)[0]
        if not _is_public_ip(addr):
            continue
        try:
            parsed = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if isinstance(parsed, ipaddress.IPv4Address):
            v4.append(str(parsed))
        else:
            v6.append(str(parsed))
    if v4:
        return sorted(set(v4))[0]
    if v6:
        return sorted(set(v6))[0]
    return None


def resolve_and_dedup_candidates(
    candidates: list[dict[str, Any]],
    max_per_ip_port: int = 2,
    skip_dns: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Resolve candidate hostnames to IPs before testing, drop dead/private DNS, and collapse duplicates."""
    if skip_dns:
        out: list[dict[str, Any]] = []
        for c in candidates:
            copy_c = dict(c)
            copy_c["resolved_ip"] = copy_c.get("host", "")
            out.append(copy_c)
        return out, {
            "unique_pre_test": len(out),
            "ip_dups_removed": 0,
            "dead_dns_dropped": 0,
        }

    unique_hosts = sorted({str(c.get("host", "")).lower() for c in candidates if c.get("host")})
    dns_map: dict[str, str | None] = {}
    if unique_hosts:
        with ThreadPoolExecutor(max_workers=min(40, len(unique_hosts))) as ex:
            future_to_host = {ex.submit(_resolve_host_public_ip, h): h for h in unique_hosts}
            for fut in as_completed(future_to_host):
                h = future_to_host[fut]
                try:
                    dns_map[h] = fut.result()
                except Exception:
                    dns_map[h] = None

    deduped: list[dict[str, Any]] = []
    seen_ip_keys: set[tuple[Any, ...]] = set()
    ip_port_counts: dict[tuple[str, int], int] = {}
    dead_dns_dropped = 0
    ip_dups_removed = 0

    for c in candidates:
        h = str(c.get("host", "")).lower()
        rip = dns_map.get(h)
        if not rip:
            dead_dns_dropped += 1
            continue

        port = int(c.get("port", 0) or 0)
        proto_key = c["key"][0] if c.get("key") else str(c.get("protocol", ""))
        ip_key = (
            proto_key,
            rip,
            port,
            c.get("cred_norm", ""),
            c.get("net", ""),
            c.get("pbk", ""),
        )
        if ip_key in seen_ip_keys:
            ip_dups_removed += 1
            continue
        if max_per_ip_port > 0 and ip_port_counts.get((rip, port), 0) >= max_per_ip_port:
            ip_dups_removed += 1
            continue

        seen_ip_keys.add(ip_key)
        ip_port_counts[(rip, port)] = ip_port_counts.get((rip, port), 0) + 1
        copy_c = dict(c)
        copy_c["resolved_ip"] = rip
        deduped.append(copy_c)

    return deduped, {
        "unique_pre_test": len(deduped),
        "ip_dups_removed": ip_dups_removed,
        "dead_dns_dropped": dead_dns_dropped,
    }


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
        rest, query = rest.split("?", 1)
        qs = dict(parse_qsl(query, keep_blank_values=True))
        if qs.get("plugin"):
            return None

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
    if not method or method.lower() not in VALID_SS_METHODS:
        return None

    parsed_hp = urlparse(f"//{host_part}")
    host = parsed_hp.hostname or ""
    try:
        port = parsed_hp.port or 0
    except ValueError:
        return None
    if not is_valid_remote_host(host) or not (1 <= port <= 65535):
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
    if not is_valid_remote_host(host) or not UUID_RE.match(uid) or not (1 <= port <= 65535):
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
        tls_cfg["fingerprint"] = params.get("fp") or "chrome"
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
        rel_cfg["fingerprint"] = params.get("fp") or "chrome"
        if params.get("spx"):
            rel_cfg["spiderX"] = params["spx"]
        stream["security"] = "reality"
        stream["realitySettings"] = rel_cfg
    else:
        stream["security"] = "none"

    if net in ("tcp", "raw") and params.get("headerType", "").lower() == "http":
        host_hdr = [x.strip() for x in (params.get("host") or "").split(",") if x.strip()]
        path_val = params.get("path") or "/"
        req_obj: dict[str, Any] = {"path": [path_val]}
        if host_hdr:
            req_obj["headers"] = {"Host": host_hdr}
        stream["tcpSettings"] = {"header": {"type": "http", "request": req_obj}}
    elif net == "ws":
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


def uri_to_xray_outbound(
    uri: str,
    tag: str = "proxy",
    iran_mode: bool = True,
) -> dict[str, Any] | None:
    """Validate, harden (uTLS fp=chrome), and convert a share URI into metadata + Xray outbound."""
    low = uri.lower()
    if low.startswith("vmess://"):
        parsed = parse_vmess_uri(uri)
        if not parsed:
            return None
        d = dict(parsed["data"])
        host = parsed["host"]
        port = parsed["port"]
        uid = str(d.get("id", "")).strip()
        net = str(d.get("net", "tcp") or "tcp").lower()
        if net not in VALID_NETWORKS:
            return None
        tls_flag = str(d.get("tls", "") or "").lower()
        sec = "tls" if tls_flag == "tls" else "none"
        sni_val = str(d.get("sni", "") or "")
        host_hdr = str(d.get("host", "") or "")
        if is_russian_sni(host) or is_russian_sni(sni_val) or is_russian_sni(host_hdr):
            return None

        fp = str(d.get("fp", "") or "").strip()
        if sec == "tls" and not fp:
            fp = "chrome"
            d["fp"] = "chrome"
        norm_uri = "vmess://" + b64_encode_str(json.dumps(d, ensure_ascii=False, separators=(",", ":")))

        params = {
            "host": host_hdr,
            "path": str(d.get("path", "") or ""),
            "serviceName": str(d.get("path", "") or "") if net == "grpc" else "",
            "sni": sni_val,
            "alpn": str(d.get("alpn", "") or ""),
            "fp": fp,
            "headerType": str(d.get("type", "") or "").lower(),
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
        cred_norm = uid.lower()
        dedup_key = ("vmess", host.lower(), port, cred_norm, net, "")
        bucket = "cdn" if net in ("ws", "grpc", "httpupgrade", "xhttp", "splithttp", "h2") else "tunnel"
        return {
            "outbound": outbound,
            "key": dedup_key,
            "host": host.lower(),
            "port": port,
            "net": net,
            "cred_norm": cred_norm,
            "pbk": "",
            "uri": norm_uri,
            "proto_tier": 0,
            "transport_bucket": bucket,
            "proto_label": "VMess-TLS" if sec == "tls" else "VMess",
        }

    if low.startswith("ss://"):
        ss = parse_ss_uri(uri)
        if not ss:
            return None
        if ss["method"].lower() in ("none", "plain") or is_russian_sni(ss["host"]):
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
        cred_norm = f"{ss['method']}:{ss['password']}"
        dedup_key = ("ss", ss["host"].lower(), ss["port"], cred_norm, "tcp", "")
        return {
            "outbound": outbound,
            "key": dedup_key,
            "host": ss["host"].lower(),
            "port": ss["port"],
            "net": "tcp",
            "cred_norm": cred_norm,
            "pbk": "",
            "uri": uri,
            "proto_tier": 0,
            "transport_bucket": "tunnel",
            "proto_label": "SS",
        }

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
        if not is_valid_remote_host(host) or not cred or not (1 <= port <= 65535):
            return None

        qs_pairs = parse_qsl(u.query, keep_blank_values=True)
        params = {k: v for k, v in qs_pairs if v != ""}
        net = (params.get("type", "tcp") or "tcp").lower()
        if net not in VALID_NETWORKS:
            return None
        sec = (params.get("security", "none") or "none").lower()
        if sec not in ("none", "tls", "reality"):
            return None
        if sec == "reality" and not params.get("pbk"):
            return None
        if proto == "vless" and ((params.get("encryption") or "none").lower() != "none" or "pqv" in params):
            return None
        if is_russian_sni(host) or is_russian_sni(params.get("sni", "")):
            return None

        # Strip Telegram channel-spam `host=/?Telegram---...` parameters on plain TCP
        need_rewrite = False
        raw_host_param = params.get("host", "")
        if net in ("tcp", "raw") and params.get("headerType", "").lower() in ("", "none"):
            if raw_host_param and (raw_host_param.startswith("/") or "telegram---" in raw_host_param.lower()):
                params.pop("host", None)
                qs_pairs = [(k, v) for k, v in qs_pairs if k != "host"]
                need_rewrite = True

        # Auto-harden uTLS fingerprint for TLS/Reality so clients don't leak raw Go TLS
        if sec in ("tls", "reality") and not params.get("fp"):
            params["fp"] = "chrome"
            qs_pairs = [(k, v) for k, v in qs_pairs if k != "fp"]
            qs_pairs.append(("fp", "chrome"))
            need_rewrite = True

        norm_uri = (
            urlunparse((u.scheme, u.netloc, u.path, u.params, urlencode(qs_pairs), u.fragment))
            if need_rewrite
            else uri
        )

        stream = build_stream_settings(net, sec, params)

        if proto == "vless":
            if not UUID_RE.match(cred):
                return None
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

        sec_label = "Reality" if sec == "reality" else ("TLS" if sec == "tls" else "Plain")
        proto_label = f"{'VLESS' if proto == 'vless' else 'Trojan'}-{sec_label}"
        bucket = (
            "reality"
            if sec == "reality"
            else ("cdn" if net in ("ws", "grpc", "httpupgrade", "xhttp", "splithttp", "h2") else "tunnel")
        )

        cred_norm = cred.lower() if proto == "vless" else cred
        pbk_val = params.get("pbk", "") or ""
        dedup_key = (proto, host.lower(), port, cred_norm, net, pbk_val)
        return {
            "outbound": outbound,
            "key": dedup_key,
            "host": host.lower(),
            "port": port,
            "net": net,
            "cred_norm": cred_norm,
            "pbk": pbk_val,
            "uri": norm_uri,
            "proto_tier": 0,
            "transport_bucket": bucket,
            "proto_label": proto_label,
        }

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


def _run_curl_204(port: int, url: str, timeout_sec: int) -> int | None:
    """Require an exact HTTP 204 with 0-byte body via SOCKS5 and return total latency in ms."""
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
        "%{http_code} %{size_download} %{time_starttransfer} %{time_total}",
        url,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 2)
        if proc.returncode != 0:
            return None
        parts = proc.stdout.strip().split()
        if len(parts) < 4:
            return None
        code = int(parts[0])
        size_dl = int(float(parts[1]))
        total_s = float(parts[3])
        if code != 204 or size_dl != 0:
            return None
        return max(1, int(round(total_s * 1000)))
    except Exception:
        return None


def probe_socks_dual_204(
    port: int,
    test_url: str,
    secondary_url: str,
    timeout_sec: int,
    max_latency_ms: int,
) -> int | None:
    """Verify real HTTPS connectivity against two independent endpoints returning exact HTTP 204."""
    ms_a = _run_curl_204(port, secondary_url, timeout_sec)
    if ms_a is None:
        return None
    if secondary_url != test_url:
        ms_b = _run_curl_204(port, test_url, timeout_sec)
        if ms_b is None:
            return None
        avg_ms = int(round((ms_a + ms_b) / 2))
    else:
        avg_ms = ms_a
    if avg_ms <= max_latency_ms:
        return avg_ms
    return None


def probe_socks_speed_and_geo(
    port: int,
    trace_url: str,
    speed_test_url: str,
    speed_min_bytes: int,
    speed_timeout_sec: int,
    min_speed_mbps: float,
    blocked_countries: set[str],
) -> dict[str, Any] | None:
    """Verify exit IP/country via cdn-cgi/trace, then download 10 MB and enforce >= min_speed_mbps overall."""
    trace_cmd = [
        "curl",
        "-fsS",
        "--socks5-hostname",
        f"127.0.0.1:{port}",
        "--connect-timeout",
        "3",
        "--max-time",
        "3",
        trace_url,
    ]
    try:
        tproc = subprocess.run(trace_cmd, capture_output=True, text=True, timeout=5)
        if tproc.returncode != 0:
            return None
        kv: dict[str, str] = {}
        for line in tproc.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        exit_ip = kv.get("ip", "")
        country = kv.get("loc", "").upper()
        if not exit_ip or not country or country in blocked_countries:
            return None
    except Exception:
        return None

    spd_cmd = [
        "curl",
        "-s",
        "-o",
        os.devnull,
        "--socks5-hostname",
        f"127.0.0.1:{port}",
        "--connect-timeout",
        "3",
        "--max-time",
        str(speed_timeout_sec),
        "-w",
        "%{http_code} %{size_download} %{time_starttransfer} %{time_total}",
        speed_test_url,
    ]
    try:
        sproc = subprocess.run(spd_cmd, capture_output=True, text=True, timeout=speed_timeout_sec + 3)
        if sproc.returncode not in (0, 28):
            return None
        parts = sproc.stdout.strip().split()
        if len(parts) < 4:
            return None
        code = int(parts[0])
        size_dl = int(float(parts[1]))
        total_s = float(parts[3])
        if code != 200 or size_dl < speed_min_bytes:
            return None
        overall_mbps = (size_dl * 8.0) / (max(0.05, total_s) * 1_000_000.0)
        if overall_mbps >= min_speed_mbps:
            return {
                "speed_mbps": round(overall_mbps, 1),
                "country": country,
                "exit_ip": exit_ip,
            }
    except Exception:
        return None
    return None


def test_xray_batch(
    items: list[dict[str, Any]],
    xray_bin: str,
    concurrency: int,
    probe_fn: Callable[[int], Any],
) -> list[tuple[dict[str, Any], Any]]:
    """Spin up one Xray-core instance for a batch of outbounds and run `probe_fn(port)` concurrently.
    Uses binary-split fallback in O(log N) if a malformed outbound prevents Xray startup.
    """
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
        time.sleep(0.35)
        if proc.poll() is not None:
            if len(items) > 1:
                mid = len(items) // 2
                left = test_xray_batch(items[:mid], xray_bin, concurrency, probe_fn)
                right = test_xray_batch(items[mid:], xray_bin, concurrency, probe_fn)
                return left + right
            return [(items[0], None)]

        results_map: dict[int, Any] = {}
        workers = max(1, min(concurrency, len(items)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {pool.submit(probe_fn, port): idx for idx, port in enumerate(ports)}
            for fut in as_completed(futs):
                idx = futs[fut]
                results_map[idx] = fut.result()

        return [(items[idx], results_map.get(idx)) for idx in range(len(items))]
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
    direct_links_json_path: Path | None = None,
) -> dict[str, Any]:
    cfg = load_json_file(config_path, {})
    iran_mode = bool(cfg.get("iran_mode", True))
    max_configs = int(cfg.get("max_configs_in_sub", 80))
    max_candidates = int(cfg.get("max_candidates_to_test", 300))
    max_per_host = int(cfg.get("max_per_host", 2))
    max_per_exit_ip = int(cfg.get("max_per_exit_ip", 2))
    timeout_sec = int(cfg.get("ping_timeout_sec", 4))
    concurrency = int(cfg.get("ping_concurrency", 40))
    max_latency_ms = int(cfg.get("max_latency_ms", 2000))
    test_url = str(cfg.get("test_url", "https://www.gstatic.com/generate_204"))
    secondary_url = str(cfg.get("test_url_secondary", "https://cp.cloudflare.com/generate_204"))
    min_speed_mbps = float(cfg.get("min_speed_mbps", 20))
    speed_test_bytes = int(cfg.get("speed_test_bytes", 10_000_000))
    speed_min_bytes = int(cfg.get("speed_min_bytes", min(5_000_000, max(1, speed_test_bytes // 2))))
    speed_timeout_sec = int(cfg.get("speed_timeout_sec", 6))
    speed_concurrency = int(cfg.get("speed_concurrency", 4))
    speed_test_url = str(cfg.get("speed_test_url", "https://speed.cloudflare.com/__down?bytes=10000000"))
    trace_url = str(cfg.get("trace_url", "https://www.cloudflare.com/cdn-cgi/trace"))
    blocked_countries = {str(x).strip().upper() for x in cfg.get("blocked_exit_countries", ["IR", "CN"]) if x}
    preferred_countries = {
        str(x).strip().upper()
        for x in cfg.get(
            "preferred_countries",
            ["DE", "NL", "FI", "FR", "GB", "AT", "CH", "SE", "TR", "AE", "PL", "IT", "NO", "DK"],
        )
        if x
    }
    sub_title = str(cfg.get("sub_title", "Iran Fast Sub"))
    keep_hours = float(cfg.get("keep_history_hours", 24))
    max_fail_streak = int(cfg.get("max_fail_streak", 1))

    if direct_links_json_path is None:
        direct_links_json_path = direct_links_path.with_suffix(".json")

    sources_meta: dict[str, dict[str, Any]] = load_json_file(sources_meta_path, {})
    stem_to_source: dict[str, str] = {}
    for fname, meta in sources_meta.items():
        if isinstance(meta, dict):
            stem_to_source[Path(fname).stem] = str(meta.get("source", ""))

    now_ts = time.time()
    cutoff_ts = now_ts - (keep_hours * 3600)

    candidates_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    raw_extracted = 0

    # 1. Load fresh pool entries from previous runs (tier 1)
    pool_path = docs_dir / "pool.json"
    old_pool = load_json_file(pool_path, [])
    if isinstance(old_pool, list):
        for entry in old_pool:
            if not isinstance(entry, dict):
                continue
            added_at = float(entry.get("added_at", 0) or 0)
            uri = str(entry.get("uri", "")).strip()
            fail_streak = int(entry.get("fail_streak", 0) or 0)
            if added_at < cutoff_ts or not uri or fail_streak >= max_fail_streak:
                continue
            conv = uri_to_xray_outbound(uri, iran_mode=iran_mode)
            if not conv:
                continue
            raw_extracted += 1
            candidates_by_key[conv["key"]] = {
                "uri": conv["uri"],
                "source": str(entry.get("source", "")),
                "added_at": added_at,
                "outbound": conv["outbound"],
                "protocol": conv["outbound"]["protocol"],
                "host": conv["host"],
                "port": conv["port"],
                "net": conv["net"],
                "cred_norm": conv["cred_norm"],
                "pbk": conv["pbk"],
                "key": conv["key"],
                "proto_tier": conv["proto_tier"],
                "transport_bucket": conv.get("transport_bucket", "tunnel"),
                "proto_label": conv["proto_label"],
                "tier": 1,
                "prev_speed": float(entry.get("speed_mbps", 0.0) or 0.0),
                "fail_streak": fail_streak,
                "from_pool": True,
            }

    # 2. Extract newly decrypted files (tier 0 - highest priority)
    if decrypted_dir.is_dir():
        for txt_path in sorted(decrypted_dir.glob("*.txt")):
            text = txt_path.read_text(encoding="utf-8", errors="replace")
            src_label = stem_to_source.get(txt_path.stem, "")
            for uri in extract_uris_from_text(text):
                conv = uri_to_xray_outbound(uri, iran_mode=iran_mode)
                if not conv:
                    continue
                raw_extracted += 1
                candidates_by_key[conv["key"]] = {
                    "uri": conv["uri"],
                    "source": src_label,
                    "added_at": now_ts,
                    "outbound": conv["outbound"],
                    "protocol": conv["outbound"]["protocol"],
                    "host": conv["host"],
                    "port": conv["port"],
                    "net": conv["net"],
                    "cred_norm": conv["cred_norm"],
                    "pbk": conv["pbk"],
                    "key": conv["key"],
                    "proto_tier": conv["proto_tier"],
                    "transport_bucket": conv.get("transport_bucket", "tunnel"),
                    "proto_label": conv["proto_label"],
                    "tier": 0,
                    "prev_speed": 0.0,
                    "fail_streak": 0,
                    "from_pool": False,
                }

    # 3. Extract optional direct links (JSON preferred for real channel source, fallback to .txt)
    direct_items: list[tuple[str, str]] = []
    if direct_links_json_path.is_file():
        loaded = load_json_file(direct_links_json_path, [])
        if isinstance(loaded, list):
            for entry in loaded:
                if isinstance(entry, dict) and entry.get("uri"):
                    direct_items.append((str(entry["uri"]), str(entry.get("source", "direct"))))
    elif direct_links_path.is_file():
        dtext = direct_links_path.read_text(encoding="utf-8", errors="replace")
        for uri in extract_uris_from_text(dtext):
            direct_items.append((uri, "direct"))

    for uri, src_label in direct_items:
        conv = uri_to_xray_outbound(uri, iran_mode=iran_mode)
        if not conv:
            continue
        raw_extracted += 1
        existing = candidates_by_key.get(conv["key"])
        if existing and existing["tier"] <= 1:
            continue
        candidates_by_key[conv["key"]] = {
            "uri": conv["uri"],
            "source": src_label,
            "added_at": now_ts,
            "outbound": conv["outbound"],
            "protocol": conv["outbound"]["protocol"],
            "host": conv["host"],
            "port": conv["port"],
            "net": conv["net"],
            "cred_norm": conv["cred_norm"],
            "pbk": conv["pbk"],
            "key": conv["key"],
            "proto_tier": conv["proto_tier"],
            "transport_bucket": conv.get("transport_bucket", "tunnel"),
            "proto_label": conv["proto_label"],
            "tier": 2,
            "prev_speed": 0.0,
            "fail_streak": 0,
            "from_pool": False,
        }

    # Interleave CDN/WS, Iran-tunnels, and Reality within each source tier so no protocol monopolizes Stage 1
    ordered_candidates = interleave_by_bucket(list(candidates_by_key.values()))
    deduped_candidates, dedup_stats = resolve_and_dedup_candidates(
        ordered_candidates,
        max_per_ip_port=2,
        skip_dns=skip_ping,
    )
    pre_dns_dups = raw_extracted - len(candidates_by_key)
    duplicates_removed_pretest = pre_dns_dups + dedup_stats["ip_dups_removed"]
    dead_dns_dropped = dedup_stats["dead_dns_dropped"]
    print(
        f"[dedup] extracted={raw_extracted} unique_pre_dns={len(candidates_by_key)} "
        f"unique_pre_test={dedup_stats['unique_pre_test']} dups_removed={duplicates_removed_pretest} "
        f"dead_dns={dead_dns_dropped}",
        flush=True,
    )
    to_test = deduped_candidates[:max_candidates]

    stage1_winners: list[tuple[dict[str, Any], int]] = []
    working: list[dict[str, Any]] = []
    grace_pool: list[dict[str, Any]] = []

    if skip_ping:
        for item in to_test:
            stage1_winners.append((item, 0))
            working.append(
                {
                    "item": item,
                    "latency_ms": 0,
                    "speed_mbps": 99.0,
                    "country": "DE",
                    "exit_ip": item["host"],
                    "region_tier": 0,
                }
            )
    elif to_test:
        resolved_xray = shutil.which(xray_bin) or xray_bin
        if not shutil.which(resolved_xray) and not Path(resolved_xray).is_file():
            raise FileNotFoundError(f"Xray binary not found: {xray_bin}")

        # Stage 1: Dual-destination exact-204 connectivity verification
        total_b1 = (len(to_test) + BATCH_SIZE - 1) // BATCH_SIZE
        stage1_probe = lambda port: probe_socks_dual_204(
            port, test_url, secondary_url, timeout_sec, max_latency_ms
        )
        for b_idx, i in enumerate(range(0, len(to_test), BATCH_SIZE), start=1):
            batch = to_test[i : i + BATCH_SIZE]
            res_list = test_xray_batch(batch, resolved_xray, concurrency, stage1_probe)
            passed_batch = 0
            for item, latency in res_list:
                if latency is not None:
                    stage1_winners.append((item, int(latency)))
                    passed_batch += 1
                elif item["from_pool"]:
                    new_streak = item["fail_streak"] + 1
                    if new_streak < max_fail_streak:
                        grace_pool.append(
                            {
                                "uri": item["uri"],
                                "source": item["source"],
                                "added_at": item["added_at"],
                                "speed_mbps": item["prev_speed"],
                                "protocol": item["protocol"],
                                "fail_streak": new_streak,
                            }
                        )
            print(
                f"[ping] stage1 batch {b_idx}/{total_b1} ({len(batch)} configs) -> passed={passed_batch}",
                flush=True,
            )

        # Stage 2: Exit geo/IP check + 10 MB real sustained download speed filter
        if stage1_winners:
            total_b2 = (len(stage1_winners) + SPEED_BATCH_SIZE - 1) // SPEED_BATCH_SIZE
            stage2_probe = lambda port: probe_socks_speed_and_geo(
                port,
                trace_url,
                speed_test_url,
                speed_min_bytes,
                speed_timeout_sec,
                min_speed_mbps,
                blocked_countries,
            )
            for b_idx, i in enumerate(range(0, len(stage1_winners), SPEED_BATCH_SIZE), start=1):
                sub_pairs = stage1_winners[i : i + SPEED_BATCH_SIZE]
                sub_items = [pair[0] for pair in sub_pairs]
                lat_by_idx = {idx: pair[1] for idx, pair in enumerate(sub_pairs)}
                res_list = test_xray_batch(sub_items, resolved_xray, speed_concurrency, stage2_probe)
                passed_speed = 0
                for idx, (item, info) in enumerate(res_list):
                    if isinstance(info, dict):
                        country = info["country"]
                        working.append(
                            {
                                "item": item,
                                "latency_ms": lat_by_idx[idx],
                                "speed_mbps": float(info["speed_mbps"]),
                                "country": country,
                                "exit_ip": info["exit_ip"],
                                "region_tier": 0 if country in preferred_countries else 1,
                            }
                        )
                        passed_speed += 1
                    elif item["from_pool"]:
                        new_streak = item["fail_streak"] + 1
                        if new_streak < max_fail_streak:
                            grace_pool.append(
                                {
                                    "uri": item["uri"],
                                    "source": item["source"],
                                    "added_at": item["added_at"],
                                    "speed_mbps": item["prev_speed"],
                                    "protocol": item["protocol"],
                                    "fail_streak": new_streak,
                                }
                            )
                print(
                    f"[speed] stage2 batch {b_idx}/{total_b2} ({len(sub_items)} configs) -> passed={passed_speed} (>= {min_speed_mbps} Mbps)",
                    flush=True,
                )

    # Rank strictly by Iran real-world quality (Europe/ME first, highest Mbps first, lower latency tie-break; NO Reality bias)
    working.sort(
        key=lambda row: (
            row["region_tier"],
            -row["speed_mbps"],
            row["latency_ms"],
            -row["item"]["added_at"],
        )
    )

    selected: list[dict[str, Any]] = []
    host_counts: dict[str, int] = {}
    resolved_ip_counts: dict[str, int] = {}
    exit_ip_counts: dict[str, int] = {}
    for row in working:
        if len(selected) >= max_configs:
            break
        item = row["item"]
        h = item["host"]
        rip = str(item.get("resolved_ip", "") or "")
        eip = row["exit_ip"]
        if max_per_host > 0 and host_counts.get(h, 0) >= max_per_host:
            continue
        if max_per_host > 0 and rip and resolved_ip_counts.get(rip, 0) >= max_per_host:
            continue
        if max_per_exit_ip > 0 and eip and exit_ip_counts.get(eip, 0) >= max_per_exit_ip:
            continue
        host_counts[h] = host_counts.get(h, 0) + 1
        if rip:
            resolved_ip_counts[rip] = resolved_ip_counts.get(rip, 0) + 1
        if eip:
            exit_ip_counts[eip] = exit_ip_counts.get(eip, 0) + 1
        selected.append(row)

    final_uris: list[str] = []
    by_proto_uris: dict[str, list[str]] = {"vless": [], "vmess": [], "trojan": [], "ss": []}
    proto_counts = {"vless": 0, "vmess": 0, "trojan": 0, "ss": 0}
    country_counts: dict[str, int] = {}
    preferred_region_count = 0
    pool_out: list[dict[str, Any]] = []

    for row in selected:
        item = row["item"]
        src = item["source"]
        cc = row["country"]
        flag = country_flag(cc)
        speed_label = f"{int(round(row['speed_mbps']))}Mbps"
        base_tag = f"{flag}{cc} 🚀{speed_label} · {item['proto_label']}"
        remark = f"{base_tag} | {src}" if src else base_tag
        tagged = tag_uri_remark(item["uri"], remark)
        final_uris.append(tagged)

        country_counts[cc] = country_counts.get(cc, 0) + 1
        if row["region_tier"] == 0:
            preferred_region_count += 1

        p = "ss" if item["protocol"] == "shadowsocks" else item["protocol"]
        if p in proto_counts:
            proto_counts[p] += 1
            by_proto_uris[p].append(tagged)

    # Store only tested working configs (plus grace retries if max_fail_streak > 1)
    for row in working[: max(max_configs * 2, 200)]:
        item = row["item"]
        pool_out.append(
            {
                "uri": item["uri"],
                "source": item["source"],
                "added_at": item["added_at"],
                "latency_ms": row["latency_ms"],
                "speed_mbps": row["speed_mbps"],
                "country": row["country"],
                "exit_ip": row["exit_ip"],
                "protocol": item["protocol"],
                "fail_streak": 0,
            }
        )
    for g in grace_pool:
        if len(pool_out) >= max(max_configs * 2, 200):
            break
        pool_out.append(g)

    candidates_out: list[str] = []
    cand_hosts: set[str] = set()
    cand_rips: set[str] = set()
    for item, _lat in sorted(stage1_winners, key=lambda p: (p[1], -p[0]["added_at"])):
        if len(candidates_out) >= 200:
            break
        h = item["host"]
        rip = str(item.get("resolved_ip", "") or "")
        if h in cand_hosts:
            continue
        if rip and rip in cand_rips:
            continue
        cand_hosts.add(h)
        if rip:
            cand_rips.add(rip)
        src = item["source"]
        remark = f"{item['proto_label']} | {src}" if src else item["proto_label"]
        candidates_out.append(tag_uri_remark(item["uri"], remark))

    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / ".nojekyll").write_text("", encoding="utf-8")

    existing_sub = docs_dir / "sub.txt"
    has_existing_sub = existing_sub.is_file() and bool(existing_sub.read_text(encoding="utf-8").strip())
    preserved_previous = False

    outage = (not skip_ping) and len(to_test) > 0 and len(stage1_winners) == 0
    if outage and has_existing_sub:
        preserved_previous = True
    else:
        plain_text = "\n".join(final_uris) + ("\n" if final_uris else "")
        b64_text = b64_encode_str("\n".join(final_uris)) if final_uris else ""
        (docs_dir / "sub_plain.txt").write_text(plain_text, encoding="utf-8")
        existing_sub.write_text(b64_text, encoding="utf-8")
        (docs_dir / "candidates.txt").write_text(
            "\n".join(candidates_out) + ("\n" if candidates_out else ""),
            encoding="utf-8",
        )
        for pname, plist in by_proto_uris.items():
            pb64 = b64_encode_str("\n".join(plist)) if plist else ""
            (docs_dir / f"{pname}.txt").write_text(pb64, encoding="utf-8")

    (docs_dir / "pool.json").write_text(
        json.dumps(pool_out, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    latencies_list = [r["latency_ms"] for r in selected]
    speeds_list = [r["speed_mbps"] for r in selected]
    avg_latency = int(round(sum(latencies_list) / len(latencies_list))) if latencies_list else 0
    avg_speed = round(sum(speeds_list) / len(speeds_list), 1) if speeds_list else 0.0
    sorted_countries = dict(sorted(country_counts.items(), key=lambda kv: (-kv[1], kv[0])))

    stats = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sub_title": sub_title,
        "iran_mode": iran_mode,
        "sources_count": len(cfg.get("sources", [])),
        "raw_extracted": raw_extracted,
        "duplicates_removed_pretest": duplicates_removed_pretest,
        "dead_dns_dropped": dead_dns_dropped,
        "tested_count": len(to_test),
        "stage1_passed": len(stage1_winners),
        "candidates_count": len(candidates_out),
        "working_count": len(selected),
        "preferred_region_count": preferred_region_count,
        "min_speed_mbps": min_speed_mbps,
        "avg_latency_ms": avg_latency,
        "avg_speed_mbps": avg_speed,
        "preserved_previous": preserved_previous,
        "protocols": proto_counts,
        "countries": sorted_countries,
        "top_speeds_mbps": sorted(speeds_list, reverse=True)[:10],
    }
    (docs_dir / "stats.json").write_text(
        json.dumps(stats, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(
        f"[sub] iran_mode={iran_mode} tested={stats['tested_count']} stage1={stats['stage1_passed']} "
        f"working={stats['working_count']} eu_me={preferred_region_count} "
        f"avg_mbps={stats['avg_speed_mbps']} preserved={preserved_previous}",
        flush=True,
    )
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract URIs, test for Iran DPI/speed/geo, and build subscription.")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--decrypted-dir", default="work/decrypted")
    parser.add_argument("--direct-links", default="work/direct_links.txt")
    parser.add_argument("--direct-links-json", default="work/direct_links.json")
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
        direct_links_json_path=Path(args.direct_links_json),
    )


if __name__ == "__main__":
    main()

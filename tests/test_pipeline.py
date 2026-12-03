import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import fetch_telegram  # noqa: E402
import extract_and_test  # noqa: E402


NPVO1_SAMPLE = (
    "NPVO1\n"
    + json.dumps(
        {
            "configs": [
                {
                    "name": "Demo",
                    "address": "demo.example:443",
                    "v2rayProfile": {
                        "configType": 5,
                        "remarks": "npvs1:RGVtbyIs",
                        "server": "npvs1:ZGVtby5leGFtcGxl",
                        "serverPort": "npvs1:NDQz",
                        "password": "npvs1:MDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAw",
                        "method": "npvs1:bm9uZQ==",
                        "network": "npvs1:d3M=",
                        "host": "npvs1:ZGVtby5leGFtcGxl",
                        "path": "npvs1:L3dz",
                        "security": "npvs1:dGxz",
                        "sni": "npvs1:ZGVtby5leGFtcGxl",
                        "alpn": "npvs1:aHR0cC8xLjE=",
                        "fingerPrint": "npvs1:Y2hyb21l",
                        "insecure": False,
                        "tlsAllowInsecure": False,
                    },
                }
            ]
        }
    )
)


class TestTelegramHelpers(unittest.TestCase):
    def test_extract_passwords_from_caption(self):
        text = "فایل جدید!\nرمز عبور: mySecret123\nPass = `second_pw`\nپسورد: ثالث"
        pws = fetch_telegram.extract_passwords_from_text(text)
        self.assertEqual(pws, ["mySecret123", "second_pw", "ثالث"])

    def test_normalize_entity_ref(self):
        self.assertEqual(fetch_telegram.normalize_entity_ref("-1001234567890"), -1001234567890)
        self.assertEqual(fetch_telegram.normalize_entity_ref("https://t.me/some_chan"), "@some_chan")
        self.assertEqual(fetch_telegram.normalize_entity_ref("@direct_chan"), "@direct_chan")


class TestProbes(unittest.TestCase):
    def test_dual_204_probe_strictness(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="200 0 0.05 0.10")):
            self.assertIsNone(
                extract_and_test.probe_socks_dual_204(
                    1080, "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204", 4, 2000
                )
            )

        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout="204 128 0.05 0.10")):
            self.assertIsNone(
                extract_and_test.probe_socks_dual_204(
                    1080, "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204", 4, 2000
                )
            )

        side_fx = [
            mock.Mock(returncode=0, stdout="204 0 0.05 0.100"),
            mock.Mock(returncode=28, stdout="000 0 0.00 4.000"),
        ]
        with mock.patch("subprocess.run", side_effect=side_fx):
            self.assertIsNone(
                extract_and_test.probe_socks_dual_204(
                    1080, "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204", 4, 2000
                )
            )

        side_ok = [
            mock.Mock(returncode=0, stdout="204 0 0.05 0.100"),
            mock.Mock(returncode=0, stdout="204 0 0.10 0.200"),
        ]
        with mock.patch("subprocess.run", side_effect=side_ok):
            ms = extract_and_test.probe_socks_dual_204(
                1080, "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204", 4, 2000
            )
            self.assertEqual(ms, 150)

    def test_speed_and_geo_probe_filtering(self):
        trace_de = mock.Mock(returncode=0, stdout="ip=1.2.3.4\nloc=DE\n")
        trace_ir = mock.Mock(returncode=0, stdout="ip=5.6.7.8\nloc=IR\n")
        spd_fast = mock.Mock(returncode=0, stdout="200 10000000 0.20 2.00")  # 40.0 Mbps overall
        spd_slow = mock.Mock(returncode=0, stdout="200 10000000 0.20 5.00")  # 16.0 Mbps overall < 20
        spd_tiny = mock.Mock(returncode=0, stdout="200 2000000 0.05 0.20")   # < 5 MB min bytes

        # Valid DE + 40 Mbps
        with mock.patch("subprocess.run", side_effect=[trace_de, spd_fast]):
            res = extract_and_test.probe_socks_speed_and_geo(
                1080, "https://www.cloudflare.com/cdn-cgi/trace", "https://speed.cloudflare.com/__down?bytes=10000000",
                5_000_000, 6, 20.0, {"IR", "CN"}
            )
            self.assertEqual(res, {"speed_mbps": 40.0, "country": "DE", "exit_ip": "1.2.3.4"})

        # Blocked exit country IR -> rejected without downloading
        with mock.patch("subprocess.run", side_effect=[trace_ir]):
            self.assertIsNone(
                extract_and_test.probe_socks_speed_and_geo(
                    1080, "https://www.cloudflare.com/cdn-cgi/trace", "https://speed.cloudflare.com/__down?bytes=10000000",
                    5_000_000, 6, 20.0, {"IR", "CN"}
                )
            )

        # Slow overall < 20 Mbps -> rejected
        with mock.patch("subprocess.run", side_effect=[trace_de, spd_slow]):
            self.assertIsNone(
                extract_and_test.probe_socks_speed_and_geo(
                    1080, "https://www.cloudflare.com/cdn-cgi/trace", "https://speed.cloudflare.com/__down?bytes=10000000",
                    5_000_000, 6, 20.0, {"IR", "CN"}
                )
            )

        # Too few bytes (< 5 MB) -> rejected
        with mock.patch("subprocess.run", side_effect=[trace_de, spd_tiny]):
            self.assertIsNone(
                extract_and_test.probe_socks_speed_and_geo(
                    1080, "https://www.cloudflare.com/cdn-cgi/trace", "https://speed.cloudflare.com/__down?bytes=10000000",
                    5_000_000, 6, 20.0, {"IR", "CN"}
                )
            )


class TestIranModeAndRanking(unittest.TestCase):
    def test_iran_mode_filters_ss_and_plaintext_and_injects_fp(self):
        ss_aead = "ss://" + base64.b64encode(b"aes-256-gcm:pw").decode().rstrip("=") + "@1.2.3.4:8388#SS"
        ss_plain = "ss://" + base64.b64encode(b"plain:pw").decode().rstrip("=") + "@1.2.3.4:8388#SSPlain"
        vless_plain = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:80?type=tcp&security=none#Plain"
        vmess_plain_obj = {
            "v": "2", "ps": "VPlain", "add": "vm.example.com", "port": "80",
            "id": "22222222-2222-2222-2222-222222222222", "net": "tcp", "tls": "",
        }
        vmess_plain = "vmess://" + base64.b64encode(json.dumps(vmess_plain_obj).encode()).decode()

        # AEAD SS and non-TLS Iran-tunnel VLESS/VMess are allowed; plain SS is rejected
        self.assertIsNotNone(extract_and_test.uri_to_xray_outbound(ss_aead, iran_mode=True))
        self.assertIsNone(extract_and_test.uri_to_xray_outbound(ss_plain, iran_mode=True))
        self.assertIsNotNone(extract_and_test.uri_to_xray_outbound(vless_plain, iran_mode=True))
        self.assertIsNotNone(extract_and_test.uri_to_xray_outbound(vmess_plain, iran_mode=True))

        # mlkem768 / pqv and Russian SNIs (fuck.rkn / *.ru / yandex.net) are rejected
        vless_pq = (
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443"
            "?encryption=mlkem768x25519plus.native.0rtt.abc&security=reality&sni=example.com&pbk=PUB&pqv=XYZ#PQ"
        )
        vless_rkn = (
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443"
            "?security=reality&sni=fuck.rkn&pbk=PUB#RKN"
        )
        vless_ru = (
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443"
            "?security=reality&sni=storage.yandex.net&pbk=PUB#RU"
        )
        self.assertIsNone(extract_and_test.uri_to_xray_outbound(vless_pq, iran_mode=True))
        self.assertIsNone(extract_and_test.uri_to_xray_outbound(vless_rkn, iran_mode=True))
        self.assertIsNone(extract_and_test.uri_to_xray_outbound(vless_ru, iran_mode=True))

        # Garbage Telegram ad host=/?Telegram---PLANB_NET is stripped on TCP while fp=chrome is injected
        vless_ad_host = (
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443"
            "?type=tcp&security=reality&sni=example.com&pbk=PUBKEY123&host=%2F%3FTelegram---PLANB_NET#Rel"
        )
        conv = extract_and_test.uri_to_xray_outbound(vless_ad_host, iran_mode=True)
        self.assertIsNotNone(conv)
        self.assertEqual(conv["outbound"]["streamSettings"]["realitySettings"]["fingerprint"], "chrome")
        self.assertIn("fp=chrome", conv["uri"])
        self.assertNotIn("Telegram---PLANB_NET", conv["uri"])
        self.assertEqual(conv["proto_label"], "VLESS-Reality")
        self.assertEqual(conv["proto_tier"], 0)

        # VMess TLS without fp gets fp=chrome auto-injected
        vmess_tls_obj = {
            "v": "2", "ps": "VTLS", "add": "vm.example.com", "port": "443",
            "id": "22222222-2222-2222-2222-222222222222", "net": "ws", "tls": "tls", "sni": "vm.example.com",
        }
        vmess_tls = "vmess://" + base64.b64encode(json.dumps(vmess_tls_obj).encode()).decode()
        vconv = extract_and_test.uri_to_xray_outbound(vmess_tls, iran_mode=True)
        self.assertIsNotNone(vconv)
        self.assertEqual(vconv["outbound"]["streamSettings"]["tlsSettings"]["fingerprint"], "chrome")
        dec_vm = extract_and_test.parse_vmess_uri(vconv["uri"])
        self.assertEqual(dec_vm["data"]["fp"], "chrome")

    def test_europe_ranking_and_exit_ip_dedup(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            docs_dir = tmp / "docs"
            dec_dir = tmp / "decrypted"
            dec_dir.mkdir()
            cfg_path = tmp / "config.json"
            cfg_path.write_text(
                json.dumps({
                    "iran_mode": True,
                    "max_per_host": 5,
                    "max_per_exit_ip": 2,
                    "preferred_countries": ["DE", "NL"],
                    "max_configs_in_sub": 50,
                }),
                encoding="utf-8",
            )
            # 4 distinct hostnames, 3 sharing exit IP 9.9.9.9 in DE, 1 in US with super low US ping
            uris = [
                "vless://11111111-1111-1111-1111-111111111111@us1.example.com:443?type=tcp&security=reality&pbk=K1#US",
                "vless://22222222-2222-2222-2222-222222222222@de1.example.com:443?type=tcp&security=reality&pbk=K2#DE1",
                "vless://33333333-3333-3333-3333-333333333333@de2.example.com:443?type=tcp&security=reality&pbk=K3#DE2",
                "vless://44444444-4444-4444-4444-444444444444@de3.example.com:443?type=tcp&security=reality&pbk=K4#DE3",
            ]
            (dec_dir / "1_1_cfg.txt").write_text("\n".join(uris), encoding="utf-8")

            def fake_batch(items, xray_bin, concurrency, probe_fn):
                out = []
                # Distinguish Stage 1 (returns int) vs Stage 2 (returns dict) by item order/host
                # We return stage1 latencies (US=20ms, DEs=250ms) and stage2 geo+speeds
                if not hasattr(fake_batch, "calls"):
                    fake_batch.calls = 0
                fake_batch.calls += 1
                if fake_batch.calls == 1:
                    # Stage 1: US has lowest US ping (20ms), DEs have 250ms
                    for it in items:
                        out.append((it, 20 if "us1" in it["host"] else 250))
                else:
                    # Stage 2: DE1=80Mbps, DE2=50Mbps, DE3=30Mbps (all exit 9.9.9.9), US=90Mbps
                    for it in items:
                        if "us1" in it["host"]:
                            out.append((it, {"speed_mbps": 90.0, "country": "US", "exit_ip": "8.8.4.4"}))
                        elif "de1" in it["host"]:
                            out.append((it, {"speed_mbps": 80.0, "country": "DE", "exit_ip": "9.9.9.9"}))
                        elif "de2" in it["host"]:
                            out.append((it, {"speed_mbps": 50.0, "country": "DE", "exit_ip": "9.9.9.9"}))
                        else:
                            out.append((it, {"speed_mbps": 30.0, "country": "DE", "exit_ip": "9.9.9.9"}))
                return out

            dns_table = {
                "us1.example.com": "1.1.1.1",
                "de1.example.com": "8.8.8.8",
                "de2.example.com": "9.9.9.9",
                "de3.example.com": "149.112.112.112",
            }

            def fake_getaddrinfo(host, port, *args, **kwargs):
                ip = dns_table.get(str(host).lower())
                if not ip:
                    raise socket.gaierror(f"nxdomain: {host}")
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

            with mock.patch("shutil.which", return_value="/usr/bin/xray"), mock.patch.object(
                extract_and_test, "test_xray_batch", side_effect=fake_batch
            ), mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
                stats = extract_and_test.run_pipeline(
                    config_path=cfg_path,
                    decrypted_dir=dec_dir,
                    direct_links_path=tmp / "direct.txt",
                    sources_meta_path=tmp / "meta.json",
                    docs_dir=docs_dir,
                    xray_bin="/usr/bin/xray",
                )

            # DE3 dropped by max_per_exit_ip=2 -> 3 configs left (DE1 80Mbps, DE2 50Mbps, US 90Mbps)
            self.assertEqual(stats["working_count"], 3)
            self.assertEqual(stats["preferred_region_count"], 2)
            plain_lines = (docs_dir / "sub_plain.txt").read_text(encoding="utf-8").splitlines()
            # Ranked DE1 (80Mbps) first, DE2 (50Mbps) second, US (90Mbps) third (Europe prioritized!)
            self.assertIn("de1.example.com", plain_lines[0])
            self.assertIn("de2.example.com", plain_lines[1])
            self.assertIn("us1.example.com", plain_lines[2])
            self.assertIn("80Mbps", plain_lines[0])

    def test_strict_eviction_removes_dead_pool(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            docs_dir = tmp / "docs"
            docs_dir.mkdir()
            cfg_path = tmp / "config.json"
            cfg_path.write_text(
                json.dumps({"iran_mode": True, "max_fail_streak": 1, "keep_history_hours": 24}),
                encoding="utf-8",
            )
            now = time.time()
            u_old = "vless://11111111-1111-1111-1111-111111111111@dead.example.com:443?type=tcp&security=tls#D"
            (docs_dir / "pool.json").write_text(
                json.dumps(
                    [{"uri": u_old, "source": "@c1", "added_at": now, "speed_mbps": 40.0, "protocol": "vless", "fail_streak": 0}]
                ),
                encoding="utf-8",
            )
            with mock.patch("shutil.which", return_value="/usr/bin/xray"), mock.patch.object(
                extract_and_test,
                "test_xray_batch",
                side_effect=lambda batch, *args, **kwargs: [(item, None) for item in batch],
            ), mock.patch(
                "socket.getaddrinfo",
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 0))],
            ):
                stats = extract_and_test.run_pipeline(
                    config_path=cfg_path,
                    decrypted_dir=tmp / "decrypted",
                    direct_links_path=tmp / "direct.txt",
                    sources_meta_path=tmp / "meta.json",
                    docs_dir=docs_dir,
                    xray_bin="/usr/bin/xray",
                )
            self.assertEqual(stats["working_count"], 0)
            self.assertEqual(json.loads((docs_dir / "pool.json").read_text(encoding="utf-8")), [])

    def test_end_to_end_npvdec_to_subscription(self):
        exe = ROOT / "bin" / ("npvdec.exe" if os.name == "nt" else "npvdec")
        if not exe.is_file():
            self.skipTest(f"Binary not built at {exe}")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            raw_dir = tmp / "raw"
            dec_dir = tmp / "decrypted"
            docs_dir = tmp / "docs"
            raw_dir.mkdir()
            (raw_dir / "999_12_sample.npvs").write_text(NPVO1_SAMPLE, encoding="utf-8")

            meta_path = tmp / "sources_meta.json"
            meta_path.write_text(
                json.dumps({"999_12_sample.npvs": {"source": "@test_chan"}}),
                encoding="utf-8",
            )
            pw_path = tmp / "passwords.json"
            pw_path.write_text("{}", encoding="utf-8")
            rep_path = tmp / "report.json"

            proc = subprocess.run(
                [
                    str(exe),
                    "-input",
                    str(raw_dir),
                    "-output",
                    str(dec_dir),
                    "-passwords",
                    str(pw_path),
                    "-report",
                    str(rep_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            rep = json.loads(rep_path.read_text(encoding="utf-8"))
            self.assertEqual(rep["succeeded"], 1, proc.stdout + proc.stderr)

            stats = extract_and_test.run_pipeline(
                config_path=ROOT / "config.json",
                decrypted_dir=dec_dir,
                direct_links_path=tmp / "direct_links.txt",
                sources_meta_path=meta_path,
                docs_dir=docs_dir,
                skip_ping=True,
            )
            self.assertEqual(stats["working_count"], 1)

            sub_b64 = (docs_dir / "sub.txt").read_text(encoding="utf-8").strip()
            decoded = base64.b64decode(sub_b64).decode("utf-8")
            self.assertIn("vless://00000000-0000-0000-0000-000000000000@demo.example:443", decoded)
            self.assertIn("%40test_chan", decoded)
            self.assertIn("99Mbps", decoded)

    def test_pretest_dns_dedup_and_path_spam(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            docs_dir = tmp / "docs"
            dec_dir = tmp / "decrypted"
            docs_dir.mkdir()
            dec_dir.mkdir()
            cfg_path = tmp / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "sources": ["@a", "@b"],
                        "iran_mode": True,
                        "min_speed_mbps": 20,
                        "max_per_host": 1,
                        "max_per_exit_ip": 1,
                        "preferred_countries": ["DE"],
                        "max_configs_in_sub": 50,
                    }
                ),
                encoding="utf-8",
            )
            direct_json = tmp / "direct.json"
            direct_json.write_text(
                json.dumps(
                    [
                        # Wildcard subdomains + raw IP sharing same IP (94.140.14.14) and same UUID
                        {
                            "uri": "vless://AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA@leviko1.shoping.example:443?type=tcp&security=reality&pbk=K1&path=%2F%3FTelegram---PLANB#R1",
                            "source": "@planB_net",
                        },
                        {
                            "uri": "vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@leviko2.shoping.example:443?type=tcp&security=reality&pbk=K1&path=%2F%3FTelegram---CIA#R2",
                            "source": "@CiaConfig",
                        },
                        {
                            "uri": "vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@94.140.14.14:443?type=tcp&security=reality&pbk=K1#R3",
                            "source": "@Leviko_V2ray",
                        },
                        # Same hostname + path query spam
                        {
                            "uri": "vless://bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb@clean2.example.com:443?type=ws&security=tls&path=%2F%3FTelegram---A#C1",
                            "source": "@free_vpn9",
                        },
                        {
                            "uri": "vless://bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb@clean2.example.com:443?type=ws&security=tls&path=%2F%3FTelegram---B#C2",
                            "source": "@NormanConfig",
                        },
                        # Dead DNS and private IP DNS poisoning -> must drop BEFORE Stage 1
                        {
                            "uri": "vless://cccccccc-cccc-cccc-cccc-cccccccccccc@nxdomain.example.invalid:443?type=tcp&security=tls#Dead",
                            "source": "@ProxyShady",
                        },
                        {
                            "uri": "vless://dddddddd-dddd-dddd-dddd-dddddddddddd@loopback-spoof.example.com:443?type=tcp&security=tls#Priv",
                            "source": "@iproxy_Meli",
                        },
                    ]
                ),
                encoding="utf-8",
            )

            dns_table = {
                "leviko1.shoping.example": "94.140.14.14",
                "leviko2.shoping.example": "94.140.14.14",
                "clean2.example.com": "77.88.8.8",
                "loopback-spoof.example.com": "127.0.0.1",
            }

            def fake_getaddrinfo(host, port, *args, **kwargs):
                ip = dns_table.get(str(host).lower())
                if not ip:
                    raise socket.gaierror(f"nxdomain: {host}")
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

            seen_stage1_hosts: list[str] = []

            def fake_batch(items, xray_bin, concurrency, probe_fn):
                if not hasattr(fake_batch, "stage"):
                    fake_batch.stage = 0
                fake_batch.stage += 1
                if fake_batch.stage == 1:
                    seen_stage1_hosts.extend(it["host"] for it in items)
                    return [(it, 120) for it in items]
                return [
                    (
                        it,
                        {
                            "speed_mbps": 45.0,
                            "country": "DE",
                            "exit_ip": "94.140.14.14" if it["resolved_ip"] == "94.140.14.14" else "77.88.8.8",
                        },
                    )
                    for it in items
                ]

            with mock.patch("shutil.which", return_value="/usr/bin/xray"), mock.patch.object(
                extract_and_test, "test_xray_batch", side_effect=fake_batch
            ), mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
                stats = extract_and_test.run_pipeline(
                    config_path=cfg_path,
                    decrypted_dir=dec_dir,
                    direct_links_path=tmp / "direct.txt",
                    direct_links_json_path=direct_json,
                    sources_meta_path=tmp / "meta.json",
                    docs_dir=docs_dir,
                    xray_bin="/usr/bin/xray",
                )

            # Only 2 unique endpoints should ever reach Stage 1!
            self.assertEqual(stats["raw_extracted"], 7)
            self.assertEqual(stats["tested_count"], 2)
            self.assertEqual(len(seen_stage1_hosts), 2)
            self.assertEqual(stats["dead_dns_dropped"], 2)
            self.assertEqual(stats["duplicates_removed_pretest"], 3)
            self.assertEqual(stats["working_count"], 2)

    def test_fetch_telegram_base_uri_ignores_remark_and_source(self):
        uris = [
            ("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls#ChanA", "@ChanA"),
            ("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls#ChanB_Copy", "@ChanB"),
            ("vless://22222222-2222-2222-2222-222222222222@5.6.7.8:443?security=tls#Unique", "@ChanB"),
        ]
        direct_seen: set[str] = set()
        kept: list[dict[str, str]] = []
        for raw, src in uris:
            uri = raw.rstrip(".,;)]}\"'`")
            base_uri = uri.split("#", 1)[0]
            if uri and base_uri and base_uri not in direct_seen:
                direct_seen.add(base_uri)
                kept.append({"uri": uri, "source": src})
        self.assertEqual(len(kept), 2)
        self.assertEqual(kept[0]["source"], "@ChanA")
        self.assertEqual(kept[1]["source"], "@ChanB")

    def test_no_reality_bias_and_candidates_txt(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            docs_dir = tmp / "docs"
            dec_dir = tmp / "decrypted"
            docs_dir.mkdir()
            dec_dir.mkdir()
            cfg_path = tmp / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "sources": ["@a"],
                        "iran_mode": True,
                        "min_speed_mbps": 20,
                        "max_per_host": 1,
                        "max_per_exit_ip": 1,
                        "preferred_countries": ["DE"],
                        "max_configs_in_sub": 50,
                    }
                ),
                encoding="utf-8",
            )
            vmess_ws_tls = "vmess://" + base64.b64encode(
                json.dumps(
                    {
                        "v": "2",
                        "ps": "FastVM",
                        "add": "vm-fast.example.com",
                        "port": "443",
                        "id": "11111111-1111-1111-1111-111111111111",
                        "net": "ws",
                        "tls": "tls",
                        "sni": "vm-fast.example.com",
                    }
                ).encode()
            ).decode()
            vless_reality = (
                "vless://22222222-2222-2222-2222-222222222222@rel-slow.example.com:443"
                "?type=tcp&security=reality&sni=example.com&pbk=PUB#SlowRel"
            )
            (dec_dir / "1_1_c.txt").write_text(f"{vless_reality}\n{vmess_ws_tls}\n", encoding="utf-8")

            dns_table = {"vm-fast.example.com": "1.1.1.1", "rel-slow.example.com": "8.8.8.8"}

            def fake_getaddrinfo(host, port, *args, **kwargs):
                ip = dns_table.get(str(host).lower())
                if not ip:
                    raise socket.gaierror(host)
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

            def fake_batch(items, xray_bin, concurrency, probe_fn):
                if not hasattr(fake_batch, "stage"):
                    fake_batch.stage = 0
                fake_batch.stage += 1
                if fake_batch.stage == 1:
                    return [(it, 90) for it in items]
                out = []
                for it in items:
                    if it["host"] == "vm-fast.example.com":
                        out.append((it, {"speed_mbps": 85.0, "country": "DE", "exit_ip": "1.1.1.1"}))
                    else:
                        out.append((it, {"speed_mbps": 30.0, "country": "DE", "exit_ip": "8.8.8.8"}))
                return out

            with mock.patch("shutil.which", return_value="/usr/bin/xray"), mock.patch.object(
                extract_and_test, "test_xray_batch", side_effect=fake_batch
            ), mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
                stats = extract_and_test.run_pipeline(
                    config_path=cfg_path,
                    decrypted_dir=dec_dir,
                    direct_links_path=tmp / "direct.txt",
                    sources_meta_path=tmp / "meta.json",
                    docs_dir=docs_dir,
                    xray_bin="/usr/bin/xray",
                )

            plain_lines = (docs_dir / "sub_plain.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(plain_lines), 2)
            self.assertTrue(plain_lines[0].startswith("vmess://"))
            self.assertTrue(plain_lines[1].startswith("vless://"))
            cands = (docs_dir / "candidates.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(cands), 2)
            self.assertEqual(stats["candidates_count"], 2)


if __name__ == "__main__":
    unittest.main()

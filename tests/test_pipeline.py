import base64
import json
import os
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


class TestExtractAndConvert(unittest.TestCase):
    def test_uri_extraction_and_xray_conversion(self):
        vless_uri = (
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443"
            "?type=tcp&security=reality&sni=example.com&pbk=PUBKEY123&sid=ab12&fp=chrome&flow=xtls-rprx-vision#Node1"
        )
        vmess_obj = {
            "v": "2",
            "ps": "VM",
            "add": "vm.example.com",
            "port": "443",
            "id": "22222222-2222-2222-2222-222222222222",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "type": "none",
            "host": "vm.example.com",
            "path": "/ws",
            "tls": "tls",
            "sni": "vm.example.com",
        }
        vmess_uri = "vmess://" + base64.b64encode(json.dumps(vmess_obj).encode()).decode()
        trojan_uri = "trojan://secretpass@tr.example.com:443?type=grpc&security=tls&serviceName=grpcSvc&sni=tr.example.com#TR"
        ss_sip002 = "ss://" + base64.b64encode(b"aes-256-gcm:sspass").decode().rstrip("=") + "@ss1.example.com:8388#SS1"
        ss_legacy = "ss://" + base64.b64encode(b"chacha20-ietf-poly1305:pw2@ss2.example.com:8389").decode() + "#SS2"

        blob = "\n".join([vless_uri, vmess_uri, trojan_uri, ss_sip002, ss_legacy])
        extracted = extract_and_test.extract_uris_from_text(blob)
        self.assertEqual(len(extracted), 5)

        outbounds = []
        keys = set()
        for u in extracted:
            conv = extract_and_test.uri_to_xray_outbound(u)
            self.assertIsNotNone(conv, f"Failed to convert {u}")
            ob, key, _host = conv
            outbounds.append(ob)
            keys.add(key)

        self.assertEqual(len(keys), 5)
        self.assertEqual(outbounds[0]["protocol"], "vless")
        self.assertEqual(outbounds[0]["streamSettings"]["security"], "reality")
        self.assertEqual(outbounds[0]["streamSettings"]["realitySettings"]["publicKey"], "PUBKEY123")
        self.assertEqual(outbounds[1]["protocol"], "vmess")
        self.assertEqual(outbounds[1]["streamSettings"]["wsSettings"]["path"], "/ws")
        self.assertEqual(outbounds[2]["protocol"], "trojan")
        self.assertEqual(outbounds[2]["streamSettings"]["grpcSettings"]["serviceName"], "grpcSvc")
        self.assertEqual(outbounds[3]["protocol"], "shadowsocks")
        self.assertEqual(outbounds[4]["protocol"], "shadowsocks")

    def test_prevalidation_rejects_bad_configs(self):
        bad_uris = [
            # Invalid SS cipher
            "ss://" + base64.b64encode(b"rc4-md5:pw").decode().rstrip("=") + "@1.2.3.4:8388#badCipher",
            # Unsupported SS plugin
            "ss://" + base64.b64encode(b"aes-256-gcm:pw").decode().rstrip("=") + "@1.2.3.4:8388?plugin=obfs-local#plugin",
            # Private / loopback IP
            "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?type=tcp&security=none#loopback",
            "trojan://secret@192.168.1.10:443?type=tcp&security=tls#private",
            # Reality missing pbk
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp&security=reality&sni=example.com#noPbk",
            # Invalid UUID
            "vless://not-a-uuid@1.2.3.4:443?type=tcp&security=none#badUuid",
        ]
        for u in bad_uris:
            self.assertIsNone(extract_and_test.uri_to_xray_outbound(u), f"Should have rejected {u}")

    def test_tcp_http_header_conversion(self):
        u = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:80?type=tcp&headerType=http&host=cdn.example.com&path=/api#httpObfs"
        conv = extract_and_test.uri_to_xray_outbound(u)
        self.assertIsNotNone(conv)
        ob, _, _ = conv
        tcp_hdr = ob["streamSettings"]["tcpSettings"]["header"]
        self.assertEqual(tcp_hdr["type"], "http")
        self.assertEqual(tcp_hdr["request"]["path"], ["/api"])
        self.assertEqual(tcp_hdr["request"]["headers"]["Host"], ["cdn.example.com"])

    def test_v2ray_json_outbounds_conversion(self):
        v2ray_json = json.dumps(
            {
                "outbounds": [
                    {
                        "tag": "JsonNode",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": "json.example.org",
                                    "port": 8443,
                                    "users": [{"id": "33333333-3333-3333-3333-333333333333", "encryption": "none"}],
                                }
                            ]
                        },
                        "streamSettings": {
                            "network": "ws",
                            "security": "tls",
                            "tlsSettings": {"serverName": "json.example.org"},
                            "wsSettings": {"path": "/vless", "headers": {"Host": "json.example.org"}},
                        },
                    }
                ]
            }
        )
        uris = extract_and_test.extract_uris_from_text("// header\n" + v2ray_json)
        self.assertEqual(len(uris), 1)
        self.assertTrue(uris[0].startswith("vless://33333333-3333-3333-3333-333333333333@json.example.org:8443"))

    def test_deduplication_keeps_unique_endpoints(self):
        u1 = "vless://11111111-1111-1111-1111-111111111111@dup.example.com:443?type=tcp&security=none#A"
        u2 = "vless://11111111-1111-1111-1111-111111111111@DUP.EXAMPLE.COM:443?type=tcp&security=none#B"
        _, k1, _ = extract_and_test.uri_to_xray_outbound(u1)
        _, k2, _ = extract_and_test.uri_to_xray_outbound(u2)
        self.assertEqual(k1, k2)

    def test_fail_streak_grace_and_eviction(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            docs_dir = tmp / "docs"
            docs_dir.mkdir()
            cfg_path = tmp / "config.json"
            cfg_path.write_text(
                json.dumps({"max_fail_streak": 2, "keep_history_hours": 48, "max_per_host": 5}),
                encoding="utf-8",
            )
            now = time.time()
            u_grace = "vless://11111111-1111-1111-1111-111111111111@grace.example.com:443?type=tcp&security=none#G"
            u_evict = "vless://22222222-2222-2222-2222-222222222222@evict.example.com:443?type=tcp&security=none#E"
            (docs_dir / "pool.json").write_text(
                json.dumps(
                    [
                        {"uri": u_grace, "source": "@c1", "added_at": now, "latency_ms": 100, "protocol": "vless", "fail_streak": 0},
                        {"uri": u_evict, "source": "@c2", "added_at": now, "latency_ms": 120, "protocol": "vless", "fail_streak": 1},
                    ]
                ),
                encoding="utf-8",
            )
            with mock.patch("shutil.which", return_value="/usr/bin/xray"), mock.patch.object(
                extract_and_test,
                "test_xray_batch",
                side_effect=lambda batch, *args, **kwargs: [(item, None) for item in batch],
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
            pool_after = json.loads((docs_dir / "pool.json").read_text(encoding="utf-8"))
            self.assertEqual(len(pool_after), 1)
            self.assertIn("grace.example.com", pool_after[0]["uri"])
            self.assertEqual(pool_after[0]["fail_streak"], 1)

    def test_host_diversity_cap_and_per_protocol_and_direct_json(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            docs_dir = tmp / "docs"
            dec_dir = tmp / "decrypted"
            dec_dir.mkdir()
            cfg_path = tmp / "config.json"
            cfg_path.write_text(
                json.dumps({"max_per_host": 2, "max_configs_in_sub": 50}),
                encoding="utf-8",
            )
            # 3 configs on same host -> capped to 2
            lines = [
                f"vless://{i}1111111-1111-1111-1111-111111111111@same.example.com:44{i}?type=tcp&security=none#S{i}"
                for i in (1, 2, 3)
            ]
            (dec_dir / "1_1_cfg.txt").write_text("\n".join(lines), encoding="utf-8")

            tr_uri = "trojan://pw@tr.example.com:443?type=tcp&security=tls#T"
            direct_json = tmp / "direct_links.json"
            direct_json.write_text(
                json.dumps([{"uri": tr_uri, "source": "@best_internet_iran"}]),
                encoding="utf-8",
            )

            stats = extract_and_test.run_pipeline(
                config_path=cfg_path,
                decrypted_dir=dec_dir,
                direct_links_path=tmp / "direct_links.txt",
                sources_meta_path=tmp / "meta.json",
                docs_dir=docs_dir,
                skip_ping=True,
                direct_links_json_path=direct_json,
            )
            self.assertEqual(stats["working_count"], 3)
            self.assertEqual(stats["protocols"]["vless"], 2)
            self.assertEqual(stats["protocols"]["trojan"], 1)

            vless_dec = base64.b64decode((docs_dir / "vless.txt").read_text(encoding="utf-8")).decode("utf-8")
            self.assertEqual(len(vless_dec.splitlines()), 2)
            trojan_dec = base64.b64decode((docs_dir / "trojan.txt").read_text(encoding="utf-8")).decode("utf-8")
            self.assertIn("%40best_internet_iran", trojan_dec)
            self.assertEqual((docs_dir / "ss.txt").read_text(encoding="utf-8"), "")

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


if __name__ == "__main__":
    unittest.main()

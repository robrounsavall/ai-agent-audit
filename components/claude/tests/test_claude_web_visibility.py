"""Synthetic claude.ai storage and Sift host fixtures."""
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path

import bootstrap
import web_visibility as wv

Z = bytes([0])
O = bytes([1])


def vi(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def ls_key(origin, name):
    return b"_" + origin.encode() + Z + O + O + name.encode()


def log_file(records):
    batch = Z * 8 + struct.pack("<I", len(records))
    for key, value in records:
        batch += O + vi(len(key)) + key + vi(len(value)) + value
    return struct.pack("<IHB", 0, len(batch), 1) + batch


def table_file(records):
    blk = bytearray()
    for key, value in records:
        ik = key + O + Z * 7
        blk += vi(0) + vi(len(ik)) + vi(len(value)) + ik + value
    blk += struct.pack("<I", 0)
    data = bytearray(bytes(blk) + Z + Z * 4)
    handle = vi(0) + vi(len(blk))
    ib = vi(0) + vi(1) + vi(len(handle)) + b"z" + handle
    ib += struct.pack("<I", 0)
    ioff = len(data)
    data += ib + Z + Z * 4
    footer = vi(0) + vi(0) + vi(ioff) + vi(len(ib))
    footer += Z * (40 - len(footer))
    footer += struct.pack("<Q", 0xDB4775248B80FB57)
    return bytes(data + footer)


class WebVisibility(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "fixture-user"
        self.data = self.home / ".config" / "Claude"
        self.env = {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home / ".config")}

    def write_ls(self, base, filename, content):
        folder = base / "Local Storage" / "leveldb"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / filename).write_bytes(content)

    def scan(self, browsers=False):
        return wv.scan_web_visibility(platform="linux", env=self.env, home=self.home,
                                      include_browsers=browsers)

    def test_log_keys_names_only(self):
        secret = "synthetic-account-value-do-not-report"
        self.write_ls(self.data, "000003.log", log_file([
            (ls_key("https://claude.ai", "spa:cai_glistening_summit.next"), O + secret.encode()),
            (ls_key("https://claude.ai", "spa:cai_spicy_forest"), O + b"on"),
            (ls_key("https://example.com", "cai_glistening_summit.next"), O + b"x"),
        ]))
        summary, findings = self.scan()
        origin = summary["desktop"][0]["local_storage"]["origins"]["https://claude.ai"]
        keys = [k["key"] for k in origin["glistening_summit_keys"]]
        self.assertEqual(keys, ["cai_glistening_summit.next"])
        flags = [k["key"] for k in origin["feature_flag_keys"]]
        self.assertIn("cai_spicy_forest", flags)
        self.assertNotIn("https://example.com", summary["desktop"][0]["local_storage"]["origins"])
        self.assertNotIn(secret, json.dumps(summary) + json.dumps(findings))
        self.assertIn("claude.web_visibility.glistening_summit_storage", [f["id"] for f in findings])

    def test_table_prefix_compressed_keys(self):
        self.write_ls(self.data, "000004.ldb", table_file([
            (ls_key("https://claude.ai", "spa:cai_glistening_galaxy"), O + b"a"),
            (ls_key("https://claude.ai", "theme"), O + b"dark"),
        ]))
        summary, findings = self.scan()
        origin = summary["desktop"][0]["local_storage"]["origins"]["https://claude.ai"]
        self.assertEqual(origin["key_count"], 2)
        self.assertEqual(origin["glistening_summit_keys"], [])
        self.assertIn("cai_glistening_galaxy", [k["key"] for k in origin["feature_flag_keys"]])
        self.assertEqual(findings, [])

    def test_network_state_host(self):
        net = self.data / "Network"
        net.mkdir(parents=True)
        (net / "Network Persistent State").write_text(json.dumps({
            "net": {"http_server_properties": {"servers": [
                {"server": "https://claude.ai"}, {"server": "https://s-cdn.anthropic.com"}]}}}),
            encoding="utf-8")
        summary, findings = self.scan()
        self.assertTrue(summary["desktop"][0]["network_state"]["s_cdn_listed"])
        self.assertIn("claude.web_visibility.sift_host", [f["id"] for f in findings])

    def test_cache_marker_counts_without_query(self):
        cache = self.data / "Cache" / "Cache_Data"
        cache.mkdir(parents=True)
        (cache / "f_000001").write_bytes(
            b"1/0/https://s-cdn.anthropic.com/images/123.gif?ui=synthetic-id&t=synthetic-title HTTP/1.1")
        summary, _ = self.scan()
        c = summary["desktop"][0]["cache"]
        self.assertEqual(c["s_cdn_files"], 1)
        self.assertEqual(c["s_cdn_beacon_files"], 1)
        self.assertNotIn("synthetic-id", json.dumps(summary))
        self.assertNotIn("synthetic-title", json.dumps(summary))

    def test_browsers_opt_in(self):
        profile = self.home / ".config" / "google-chrome" / "Default"
        self.write_ls(profile, "000005.log", log_file([
            (ls_key("https://claude.ai", "cai_glistening_summit.next"), O + b"v"),
        ]))
        summary, findings = self.scan(browsers=False)
        self.assertFalse(summary["browsers"]["checked"])
        self.assertEqual(summary["browsers"]["profiles"], [])
        self.assertEqual(findings, [])
        summary, findings = self.scan(browsers=True)
        self.assertTrue(summary["browsers"]["checked"])
        self.assertEqual(summary["browsers"]["profiles"][0]["browser"], "chrome")
        self.assertIn("claude.web_visibility.browser_glistening_summit_storage", [f["id"] for f in findings])

    def test_missing_data(self):
        summary, findings = self.scan()
        self.assertEqual(summary["desktop"], [])
        self.assertEqual(findings, [])

    def test_locked_copy_cleanup(self):
        reader = wv._Reader()
        missing = self.home / "missing"
        self.assertEqual(reader.read(missing), (None, "locked_or_unreadable"))
        reader.close()
        leftovers = [p for p in Path(tempfile.gettempdir()).glob("aiscan-web-visibility-*")]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()

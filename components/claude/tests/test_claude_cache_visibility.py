"""Synthetic Chromium cache fixtures for Claude web visibility."""
import builtins
import gzip
import hashlib
import json
import shutil
import sqlite3
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

import bootstrap
import web_visibility as wv

SECRET = "synthetic-private-parameter-value"


def headers(status=200, encoding="", date="Wed, 30 Dec 2026 15:16:23 GMT"):
    parts = [f"HTTP/1.1 {status} Test"]
    if date:
        parts.append(f"date: {date}")
    if encoding:
        parts.append(f"content-encoding: {encoding}")
    return b"\x00".join(p.encode() for p in parts) + b"\x00"


class ClaudeCache(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "fixture-user"
        self.data = self.home / ".config" / "Claude"
        self.cache = self.data / "Cache" / "Cache_Data"
        self.cache.mkdir(parents=True)
        self.db = self.cache / "sqldb0"
        self.env = {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home / ".config")}

    def create(self, entries):
        con = sqlite3.connect(self.db)
        try:
            con.executescript(
                "CREATE TABLE resources (res_id INTEGER PRIMARY KEY, last_used INTEGER,"
                " cache_key TEXT, head BLOB);"
                "CREATE TABLE blobs (blob_id INTEGER PRIMARY KEY, res_id INTEGER,"
                " start INTEGER, blob BLOB);")
            for i, (url, head, body) in enumerate(entries, 1):
                con.execute("INSERT INTO resources VALUES (?, ?, ?, ?)", (i, 0, "1/0/" + url, head))
                mid = len(body) // 2
                # Insert chunks out of order to verify that start offsets are respected.
                con.execute("INSERT INTO blobs (res_id, start, blob) VALUES (?, ?, ?)",
                            (i, mid, body[mid:]))
                con.execute("INSERT INTO blobs (res_id, start, blob) VALUES (?, ?, ?)",
                            (i, 0, body[:mid]))
            con.commit()
        finally:
            con.close()

    def scan(self):
        summary, findings = wv.scan_web_visibility(platform="linux", env=self.env, home=self.home)
        cache = summary["desktop"][0]["cache"]
        return cache, json.dumps(summary) + json.dumps(findings), findings

    def test_gzip_body_marker(self):
        self.create([
            ("https://assets.example.com/app.js", headers(encoding="gzip"),
             gzip.compress(b'const flag = "cai_glistening_summit";')),
        ])
        original = self.db.read_bytes()
        cache, _, findings = self.scan()
        self.assertEqual(cache["status"], "ok")
        self.assertEqual(cache["markers"], {
            "cai_glistening_summit": 1, "device_check_token": 0, "browser_report": 0})
        self.assertEqual(cache["marker_entries"][0]["date"], "2026-12-30T15:16:23Z")
        self.assertIn("claude.web_visibility.cache_markers", [f["id"] for f in findings])
        self.assertEqual(self.db.read_bytes(), original)

    def test_sift_beacon_and_versioned_scripts(self):
        self.create([
            (f"https://s-cdn.anthropic.com/images/fake.gif?alpha={SECRET}&beta=&gamma={SECRET}",
             headers(), b"GIF"),
            ("https://s-cdn.anthropic.com/js/s-122.js", headers(304), b""),
            ("https://s-cdn.anthropic.com/js/another-script.js", headers(), b""),
            ("https://s-cdn.anthropic.com/other/file", headers(404), b""),
            ("https://s-cdn.anthropic.com.example.com/images/fake.gif?alpha=1", headers(), b""),
            ("https://example.com/?next=https://s-cdn.anthropic.com/images/fake.gif", headers(), b""),
        ])
        cache, output, _ = self.scan()
        self.assertEqual((cache["s_cdn_beacons"], cache["s_cdn_scripts"], cache["s_cdn_other"]),
                         (1, 2, 1))
        beacon = [e for e in cache["s_cdn_entries"] if e["kind"] == "beacon"][0]
        self.assertEqual(beacon, {
            "kind": "beacon", "date": "2026-12-30T15:16:23Z", "date_source": "response Date",
            "host": "s-cdn.anthropic.com", "path": "/images/*.gif",
            "http_status": 200, "parameter_name_count": 3, "body_status": "inspected"})
        scripts = [e for e in cache["s_cdn_entries"] if e["kind"] == "script"]
        self.assertEqual(sorted(e["http_status"] for e in scripts), [200, 304])
        self.assertTrue(all(e["parameter_name_count"] == 0 for e in scripts))
        for value in (SECRET, "fake.gif", "s-122.js", "alpha", "gamma"):
            self.assertNotIn(value, output)

    def test_locked_cache(self):
        self.create([("https://s-cdn.anthropic.com/images/fake.gif?alpha=1", headers(), b"GIF")])
        real_open = builtins.open

        def locked_open(file, *args, **kwargs):
            if isinstance(file, (str, Path)) and Path(file) == self.db:
                raise PermissionError(13, "synthetic sharing violation")
            return real_open(file, *args, **kwargs)

        before = set(Path(tempfile.gettempdir()).glob("aiscan-web-visibility-*"))
        with mock.patch("builtins.open", side_effect=locked_open), \
                mock.patch.object(wv, "open", side_effect=locked_open, create=True):
            cache, _, findings = self.scan()
        self.assertEqual(cache["status"], "unreadable (locked)")
        self.assertEqual(cache["unreadable"], 1)
        self.assertEqual(cache["entries_checked"], 0)
        self.assertIn("claude.web_visibility.cache_locked", [f["id"] for f in findings])
        after = set(Path(tempfile.gettempdir()).glob("aiscan-web-visibility-*"))
        self.assertEqual(after, before)

    def test_deflate_and_exact_marker_names(self):
        raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        raw_body = raw.compress(b"browser_report") + raw.flush()
        self.create([
            ("https://example.com/one", headers(encoding="deflate"), zlib.compress(b"device_check_token")),
            ("https://example.com/two", headers(encoding="deflate"), raw_body),
            ("https://example.com/three", headers(encoding="gzip"), gzip.compress(
                b"cai_glistening_galaxy my_cai_glistening_summit device_check_tokens "
                b"BROWSER_REPORT prebrowser_report")),
        ])
        cache, _, _ = self.scan()
        self.assertEqual(cache["markers"], {
            "cai_glistening_summit": 0, "device_check_token": 1, "browser_report": 1})

    def test_brotli_optional(self):
        fake = mock.Mock()
        fake.decompress.return_value = b'"cai_glistening_summit"'
        self.create([("https://example.com/app.js", headers(encoding="br"), b"synthetic-brotli")])
        with mock.patch.dict(sys.modules, {"brotli": fake}):
            cache, _, _ = self.scan()
        self.assertGreaterEqual(fake.decompress.call_count, 1)
        fake.decompress.assert_called_with(b"synthetic-brotli")
        self.assertEqual(cache["markers"]["cai_glistening_summit"], 1)
        with mock.patch.dict(sys.modules, {"brotli": None}):
            cache, _, _ = self.scan()
        self.assertEqual(cache["status"], "partial")
        self.assertEqual(cache["not_inspected"], 1)
        self.assertEqual(cache["not_inspected_entries"][0]["status"],
                         "compressed (brotli), not inspected")
        self.assertEqual(cache["markers"]["cai_glistening_summit"], 0)

    def test_sqlite_wal_entries_and_cleanup(self):
        self.create([])
        con = sqlite3.connect(self.db)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            con.execute("INSERT INTO resources VALUES (1, ?, ?, ?)", (
                13442340983000000, "1/0/_dk_https://claude.ai https://claude.ai "
                "https://s-cdn.anthropic.com/images/fake.gif?alpha=" + SECRET,
                headers(date="")))
            con.execute("INSERT INTO blobs (res_id, start, blob) VALUES (1, 0, ?)",
                        (gzip.compress(b"device_check_token"),))
            con.commit()
            # Copy the live snapshot into a separate fixture directory.
            snapshot = self.home / "snapshot"
            snapshot.mkdir()
            shutil.copyfile(self.db, snapshot / "sqldb0")
            shutil.copyfile(str(self.db) + "-wal", snapshot / "sqldb0-wal")
        finally:
            con.close()
        before = {p.name: p.read_bytes() for p in snapshot.iterdir()}
        cache = wv.cache_markers(snapshot)
        self.assertEqual(cache["status"], "ok")
        self.assertEqual(cache["s_cdn_beacons"], 1)
        self.assertEqual(cache["markers"]["device_check_token"], 1)
        self.assertEqual(cache["s_cdn_entries"][0]["date_source"], "entry last_used")
        self.assertEqual(before, {p.name: p.read_bytes() for p in snapshot.iterdir()})
        self.assertNotIn(SECRET, json.dumps(cache))

    def test_simple_cache_gzip(self):
        key = b"1/0/https://s-cdn.anthropic.com/js/s-123.js"
        body = gzip.compress(b"device_check_token")
        data = struct.pack("<QIIII", 0xFCFB6D1BA7725C30, 5, len(key), 0, 0) + key
        data += body + struct.pack("<QIIQ", 0xF4FA6F45970D41D8, 1, 0, 0)
        data += headers(encoding="gzip")
        data += struct.pack("<QIIQ", 0xF4FA6F45970D41D8, 1, 0, 0)
        (self.cache / "synthetic_0").write_bytes(data)
        cache, _, _ = self.scan()
        self.assertEqual(cache["s_cdn_scripts"], 1)
        self.assertEqual(cache["markers"]["device_check_token"], 1)

    def test_locked_wal_and_corrupt_database(self):
        self.create([])
        wal = Path(str(self.db) + "-wal")
        wal.write_bytes(b"")
        real_open = builtins.open

        def locked_wal(file, *args, **kwargs):
            if isinstance(file, (str, Path)) and Path(file) == wal:
                raise PermissionError(13, "synthetic sharing violation")
            return real_open(file, *args, **kwargs)

        with mock.patch.object(wv, "open", side_effect=locked_wal, create=True):
            cache, _, _ = self.scan()
        self.assertEqual(cache["status"], "unreadable (locked)")
        wal.unlink()
        self.db.write_bytes(b"not a database")
        cache, _, _ = self.scan()
        self.assertEqual(cache["status"], "unreadable")

    def test_corrupt_compression(self):
        self.create([("https://example.com/app.js", headers(encoding="gzip"), b"invalid")])
        cache, _, _ = self.scan()
        self.assertEqual(cache["status"], "partial")
        self.assertIn("decompression failed", cache["not_inspected_entries"][0]["status"])


    @unittest.skipUnless(sys.version_info >= (3, 14), "requires Python 3.14 zstd")
    def test_zstd_body(self):
        from compression import zstd
        self.create([("https://example.com/app.js", headers(encoding="zstd"),
                      zstd.compress(b"browser_report"))])
        cache, _, _ = self.scan()
        self.assertEqual(cache["markers"]["browser_report"], 1)


    def test_timeline_metadata(self):
        self.create([
            (f"https://assets.example.com/private-id.js?alpha={SECRET}",
             headers(encoding="gzip"), gzip.compress(b"cai_glistening_summit")),
            ("https://example.com/a", headers(encoding="dcz"), b"synthetic"),
        ])
        cache, output, _ = self.scan()
        self.assertEqual(cache["marker_entries"][0]["host"], "assets.example.com")
        self.assertEqual(cache["dcz"]["inspected"], 1)
        self.assertNotIn(SECRET, output)
        self.assertNotIn("private-id", output)

        with mock.patch.object(wv, "_sqlite_cache", side_effect=wv._CacheError(wv.LOCKED)):
            cache, _, _ = self.scan()
        self.assertEqual(cache["locked_files"], 1)



    @unittest.skipUnless(sys.version_info >= (3, 14), "requires Python 3.14 zstd")
    def test_dcz_with_dictionary(self):
        from compression import zstd
        dictionary = b"function syntheticDictionary(){return 'claude';}\n" * 20
        plain = b'const flag = "cai_glistening_summit";\n' + dictionary
        params = zstd.CompressionParameter
        cctx = zstd.ZstdCompressor(zstd_dict=zstd.ZstdDict(dictionary, is_raw=True))
        frame = cctx.compress(plain, mode=zstd.ZstdCompressor.FLUSH_FRAME)
        body = bytes.fromhex("5e2a4d1820000000") + hashlib.sha256(dictionary).digest() + frame
        self.create([
            ("https://assets.example.com/dict.js", headers(), dictionary),
            ("https://assets.example.com/app.js", headers(encoding="dcz"), body),
        ])
        cache, output, _ = self.scan()
        self.assertEqual(cache["dcz"]["inspected"], 1)
        self.assertEqual(cache["dcz"]["dictionary_missing"], 0)
        self.assertEqual(cache["markers"]["cai_glistening_summit"], 1)
        self.assertEqual(cache["marker_entries"][0]["host"], "assets.example.com")
        self.assertNotIn(SECRET, output)

    @unittest.skipUnless(sys.version_info >= (3, 14), "requires Python 3.14 zstd")
    def test_dcz_dictionary_missing_and_shared_store(self):
        from compression import zstd
        dictionary = b"synthetic shared dictionary content\n" * 30
        plain = b"device_check_token"
        frame = zstd.ZstdCompressor(zstd_dict=zstd.ZstdDict(dictionary, is_raw=True)).compress(plain, mode=zstd.ZstdCompressor.FLUSH_FRAME)
        body = bytes.fromhex("5e2a4d1820000000") + hashlib.sha256(dictionary).digest() + frame
        self.create([("https://assets.example.com/app.js", headers(encoding="dcz"), body)])
        cache, _, _ = self.scan()
        self.assertEqual(cache["dcz"]["dictionary_missing"], 1)
        self.assertEqual(cache["dcz"]["inspected"], 0)
        self.assertEqual(cache["not_inspected_entries"][0]["status"],
                         "compressed (dcz), dictionary not found")

        shared = self.data / "Shared Dictionary" / "cache"
        shared.mkdir(parents=True)
        key = b"synthetic-dictionary"
        stored = struct.pack("<QIIII", 0xFCFB6D1BA7725C30, 5, len(key), 0, 0) + key
        stored += dictionary + struct.pack("<QIIQ", 0xF4FA6F45970D41D8, 1, 0, 0)
        stored += headers()
        stored += struct.pack("<QIIQ", 0xF4FA6F45970D41D8, 1, 0, 0)
        (shared / "synthetic_0").write_bytes(stored)
        cache, _, _ = self.scan()
        self.assertEqual(cache["dcz"]["inspected"], 1)
        self.assertEqual(cache["markers"]["device_check_token"], 1)

    @unittest.skipUnless(sys.version_info >= (3, 14), "requires Python 3.14 zstd")
    def test_dcz_stored_as_plain_zstd(self):
        from compression import zstd
        body = zstd.compress(b"browser_report")
        self.create([("https://assets.example.com/app.js", headers(encoding="dcz"), body)])
        cache, _, _ = self.scan()
        self.assertEqual(cache["dcz"]["inspected"], 1)
        self.assertEqual(cache["markers"]["browser_report"], 1)


if __name__ == "__main__":
    unittest.main()

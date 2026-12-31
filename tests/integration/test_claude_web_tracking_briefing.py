"""Synthetic Claude web tracking timeline rendered through the full briefing."""
import copy
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "report"))
spec = importlib.util.spec_from_file_location("timeline_briefing", ROOT / "report/build-briefing.py")
briefing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(briefing)


def fixture():
    return {
        "desktop": [{
            "path": r"D:\Profiles\privateperson\Claude",
            "cache": {
                "status": "partial",
                "s_cdn_entries": [
                    {"kind": "script", "date": "2026-12-29T22:43:40Z", "date_source": "response Date",
                     "http_status": 200, "parameter_name_count": 0,
                     "host": "s-cdn.anthropic.com", "path": "/js/s-122.js"},
                    {"kind": "beacon", "date": "2026-12-24T02:10:00Z", "date_source": "response Date",
                     "http_status": 200, "parameter_name_count": 3,
                     "host": "s-cdn.anthropic.com", "path": "/images/*.gif",
                     "url": "https://s-cdn.anthropic.com/images/x.gif?ui=synthetic-secret-value"},
                ],
                "marker_entries": [
                    {"markers": ["cai_glistening_summit", "device_check_token", "browser_report"],
                     "date": "2026-12-26T12:00:00Z", "date_source": "response Date",
                     "http_status": 200, "host": "assets.example.com"},
                ],
                "not_inspected": 5,
                "not_inspected_entries": [
                    {"status": "compressed (unsupported encoding), not inspected", "encoding": "dcz"},
                    {"status": "compressed (unsupported encoding), not inspected", "encoding": "dcz"},
                    {"status": "compressed (brotli), not inspected"},
                    {"status": "compressed (brotli), not inspected"},
                    {"status": "compressed (gzip), not inspected (decompression failed)"},
                ],
            },
            "network_state": {"s_cdn_listed": True, "mtime": "2026-12-31T14:00:00Z"},
        }],
        "browsers": {"checked": False, "profiles": []},
    }


class TimelineBriefing(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {"AISCAN_REDACT": ""})
        env.start()
        self.addCleanup(env.stop)

    def render(self, web=None, lang="en", **options):
        summary = {"claude_device_check": {
            "status": "not_detected", "installs": [{"version": "20.10192.1.0"}]}}
        if web is not None:
            summary["claude_web_visibility"] = web
        env = dict(collector="claude", version="1.0.0", summary=summary,
                   platform_detected=True, findings=[], rules=[])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            (root / "evidence/claude.json").write_text(json.dumps(env), encoding="utf-8")
            return briefing.build_html(root, customer="Example", operator="Test", lang=lang, **options)

    def section(self, web=None, **options):
        page = self.render(fixture() if web is None else web, **options)
        self.assertIn('id="claude-web-tracking-timeline"', page)
        return page.split('id="claude-web-tracking-timeline"', 1)[1].split("</section>", 1)[0]

    def test_hidden_without_data(self):
        self.assertNotIn("claude-web-tracking-timeline", self.render())
        empty = {"desktop": [{"cache": {"present": True, "status": "ok"},
                              "network_state": {"s_cdn_listed": False,
                                                "mtime": "2026-12-31T14:00:00Z"}}]}
        self.assertNotIn("claude-web-tracking-timeline", self.render(empty))

    def test_order_content_and_coverage(self):
        section = self.section()
        positions = [section.index(text) for text in (
            "Sift beacon sent", "assets.example.com", "Sift script downloaded", "Sift host listed")]
        self.assertEqual(positions, sorted(positions))
        for text in ("20.10192.1.0", "HTTP status:</span> 200", "Parameter count:</span> 3",
                     "cai_glistening_summit", "device_check_token", "browser_report",
                     "Cache dates are download or request times.",
                     "does not show that it ran", "The cache keeps only some requests",
                     "This cache check is partial.",
                     "Entries not inspected (dictionary compression):</span> <strong>2",
                     "Entries not inspected (Brotli module missing):</span> <strong>2",
                     "Entries not inspected (other reasons):</span> <strong>1",
                     "Locked cache files:</span> <strong>0"):
            self.assertIn(text, section)
        self.assertNotIn("synthetic-secret-value", section)

    @unittest.skipUnless(hasattr(time, "tzset"), "requires POSIX time zone switching")
    def test_local_timezone_and_dst(self):
        old = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "America/New_York"
            time.tzset()
            web = fixture()
            web["desktop"][0]["cache"]["s_cdn_entries"].append(
                {"kind": "beacon", "date": "2026-07-01T16:00:00Z", "http_status": 200,
                 "parameter_name_count": 1})
            section = self.section(web)
            self.assertIn("2026-12-23 21:10:00 -0500", section)
            self.assertIn("2026-07-01 12:00:00 -0400", section)
        finally:
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            time.tzset()

    def test_spanish(self):
        section = self.section(lang="es")
        for text in ("Cronología del seguimiento web de Claude", "Envío de señal de seguimiento de Sift",
                     "Descarga del script de Sift", "Servidor de Sift registrado",
                     "Esta revisión de la caché es parcial.",
                     "Versión instalada de Claude Desktop:", "Hora local"):
            self.assertIn(text, section)
        for text in ("Claude web tracking timeline", "Sift beacon sent", "Parameter count",
                     "This cache check is partial."):
            self.assertNotIn(text, section)

    def test_redaction(self):
        self.assertIn("privateperson", self.section())
        self.assertNotIn("privateperson", self.section(mask_secrets=True))
        with mock.patch.dict(os.environ, {"AISCAN_REDACT": "1"}):
            section = self.section()
        self.assertNotIn("privateperson", section)
        self.assertIn("&lt;path#", section)

    def test_locked_only(self):
        web = {"desktop": [{"cache": {
            "status": "unreadable (locked)", "unreadable": 2, "locked_files": 2}}]}
        section = self.section(web)
        self.assertIn("Locked cache files:</span> <strong>2", section)
        self.assertIn("The number of entries in locked cache files is unknown.", section)
        self.assertNotIn("Entries not inspected (other reasons)", section)

    def test_safe_rendering_and_bad_types(self):
        web = copy.deepcopy(fixture())
        cache = web["desktop"][0]["cache"]
        cache["marker_entries"][0]["host"] = "<script>bad()</script>"
        cache["marker_entries"][0]["markers"].append("synthetic-private-marker")
        cache["s_cdn_entries"][0]["path"] = "/js/a.js?token=synthetic-private-token"
        cache["s_cdn_entries"][0]["date"] = "<invalid>"
        section = self.section(web)
        for text in ("<script>", "synthetic-private-marker", "synthetic-private-token", "<invalid>"):
            self.assertNotIn(text, section)
        self.assertIn("Time unknown", section)
        self.assertNotIn("claude-web-tracking-timeline",
                         self.render({"desktop": [None, {"cache": [], "network_state": 1}],
                                      "browsers": []}))

    def test_browser_and_complete_cache(self):
        web = fixture()
        cache = web["desktop"][0]["cache"]
        cache.update(status="ok", not_inspected=0, not_inspected_entries=[])
        web = {"desktop": [], "browsers": {"profiles": [{"browser": "chrome", "cache": cache}]}}
        section = self.section(web)
        self.assertIn("Chrome", section)
        self.assertNotIn("This cache check is partial.", section)

    def test_compression_hints(self):
        web = fixture()
        cache = web["desktop"][0]["cache"]
        cache["not_inspected_entries"] = [
            {"status": "compressed (brotli), not inspected"},
            {"status": "compressed (dcz), not inspected", "encoding": "dcz"},
            {"status": "compressed (zstd), not inspected"},
        ]
        cache["not_inspected"] = 3
        en = self.section(web)
        self.assertEqual(en.count("python -m pip install --user brotli"), 1)
        self.assertEqual(en.count("upgrade to Python 3.14 or newer."), 1)
        es = self.section(web, lang="es")
        self.assertIn("Para leer las entradas de caché comprimidas con Brotli, ejecute", es)
        self.assertIn("actualice a Python 3.14 o posterior.", es)
        self.assertIn("python -m pip install --user brotli", es)

        cache["not_inspected_entries"] = [
            {"status": "compressed (dcz), dictionary not found", "encoding": "dcz"},
            {"status": "compressed (gzip), not inspected (decompression failed)"},
        ]
        cache["not_inspected"] = 2
        other = self.section(web)
        self.assertNotIn("pip install --user brotli", other)
        self.assertNotIn("upgrade to Python 3.14", other)


if __name__ == "__main__":
    unittest.main()

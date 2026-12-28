"""Render synthetic Claude evidence through the full briefing."""
import importlib.util
import json
import os
from unittest import mock
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "report"))
spec = importlib.util.spec_from_file_location("device_briefing", ROOT / "report/build-briefing.py")
briefing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(briefing)


class DeviceBriefing(unittest.TestCase):
    def render(self, status=None, lang="en", check=None, **options):
        summary = {}
        if status:
            summary["claude_device_check"] = {
                "status": status,
                "installs": [{"umber_finch_files": [{"name": "<script>bad()</script>", "path": "~/x<svg>"}]}]
                if status == "detected" else [],
            }
        if status == "not_detected":
            summary["claude_device_check"].update(
                installs=[dict(path="~/Claude", version="20.3155.2")],
                active_scanner=dict(status=status, artifacts=[]),
                leftover_remnants=dict(status="present", log_hits=[
                    dict(name="main.log", path="~/logs/main.log", markers=["umber-finch"], matches=7)
                ]),
            )
        if check is not None:
            summary["claude_device_check"] = check
        env = dict(collector="claude", version="1.0.0", summary=summary, platform_detected=True, findings=[], rules=[])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            (root / "evidence/claude.json").write_text(json.dumps(env), encoding="utf-8")
            return briefing.build_html(root, customer="Example", operator="Test", lang=lang, **options)

    def test_languages(self):
        for lang, title, label in (
            ("en", "Claude Desktop Device-Check Scanner", "DETECTED"),
            ("es", "Escáner de verificación de dispositivo de Claude Desktop", "DETECTADO"),
        ):
            page = self.render("detected", lang)
            section = page.split('id="claude-device-check"', 1)[1].split("</section>", 1)[0]
            access = page.split('id="access-map"', 1)[1].split("</section>", 1)[0]
            for block in (section, access):
                self.assertIn(title, block)
                self.assertIn(label, block)
            self.assertLess(page.index('id="claude-device-check"'), page.index('id="findings"'))
            self.assertIn("&lt;svg&gt;", section)
            self.assertIn("&lt;script&gt;", section)
            self.assertNotIn("<script>bad()", page)

    def test_legacy_and_status(self):
        self.assertNotIn("claude-device-check", self.render())
        for status in ("not_detected", "not_installed", "unreadable"):
            self.assertIn(status.upper().replace("_", " "), self.render(status))

    def test_post_update(self):
        for lang, version, active, absent, traces, present, only in (
            ("en", "Installed Claude Desktop version:", "Active scanner code", "NOT DETECTED",
             "Leftover remnants", "PRESENT", "leftover remnants only"),
            ("es", "Versión instalada de Claude Desktop:", "Código activo del escáner", "NO DETECTADO",
             "Rastros residuales", "PRESENTES", "solo rastros residuales"),
        ):
            page = self.render("not_detected", lang)
            for name in ("claude-device-check", "access-map"):
                section = page.split(f'id="{name}"', 1)[1].split("</section>", 1)[0]
                for text in (active, absent, traces, present):
                    self.assertIn(text, section)
                if name == "claude-device-check":
                    for text in (version, "20.3155.2", only, "main.log", ">7<"):
                        self.assertIn(text, section)

    def test_shareable(self):
        path = r"D:\Profiles\privateperson\Claude"
        check = dict(status="not_detected", installs=[
            dict(path=path, version="2.0"),
            dict(path=path, version="1.0", state="superseded", artifacts=["umber-finch"])],
            leftover_remnants=dict(status="present", hardware_keys=dict(files=[dict(path=path)])))
        plain = self.render(check=check)
        self.assertIn("privateperson", plain)
        self.assertIn("Older install folders still on disk", plain)
        self.assertNotIn("privateperson", self.render(check=check, mask_secrets=True))
        with mock.patch.dict(os.environ, AISCAN_REDACT="1"):
            self.assertNotIn("privateperson", self.render(check=check))

    def test_bad_types(self):
        for leftover in (1, dict(status=[], log_hits=[None, dict(markers=1, matches=None)],
                                 hardware_keys=dict(files=[False, dict(name=None, path=None)]))):
            page = self.render(check=dict(status="unreadable", leftover_remnants=leftover,
                               installs=[1, dict(path=None, version=None, asar=[], umber_finch_files=42)]))
            section = page.split('id="claude-device-check"', 1)[1].split("</section>", 1)[0]
            self.assertNotIn("None", section)

    def test_uninstalled(self):
        for lang, absent, note in (("en", "NOT INSTALLED", "leftover remnants only"),
                                   ("es", "NO INSTALADO", "solo rastros residuales")):
            for state in ("none", "present"):
                page = self.render(lang=lang, check=dict(status="not_installed",
                                   leftover_remnants=dict(status=state)))
                section = page.split('id="claude-device-check"', 1)[1].split("</section>", 1)[0]
                self.assertIn(absent, section)
                self.assertEqual(note in section, state == "present")

    def test_spanish_guidance_and_unreadable_traces(self):
        from i18n import translate_html
        from remediation import guidance_for
        for suffix, expected in (("present", "componente de verificación"),
                                 ("leftover_remnants", "carpetas de versiones anteriores")):
            guide = guidance_for({"id": "claude.device_check." + suffix})
            self.assertIn(expected, translate_html(f'<p>{guide["risk"]}</p>', "es"))
        page = self.render(lang="es", check=dict(status="not_detected",
                           leftover_remnants=dict(status="unreadable")))
        for name in ("claude-device-check", "access-map"):
            section = page.split(f'id="{name}"', 1)[1].split("</section>", 1)[0]
            self.assertIn("NO SE PUEDE LEER", section)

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


class WorkerOnlyBriefing(unittest.TestCase):
    def test_worker_only_archive_is_not_detected(self):
        import struct
        sys.path.insert(0, str(ROOT / "components/claude"))
        import device_check as dc

        def asar(files, content=b""):
            raw = json.dumps({"files": files}).encode()
            padded = raw + b"\0" * (-len(raw) % 4)
            return struct.pack("<4I", 4, len(padded) + 8, len(padded) + 4, len(raw)) + padded + content

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            root = home / "Claude_20.3155.2.0_x64__pub"
            folder = root / "app/resources"
            folder.mkdir(parents=True)
            (folder / "app.asar").write_bytes(asar(
                {"src": {"files": {"heavyWorkWorker.js": {}}}}, b"heavyWorkWorker"))
            check, findings = dc.scan_device_check(home=home, env={}, install_roots=[root],
                                                   data_roots=[home / "data"])
            self.assertTrue(check["installs"][0]["asar"]["readable"])
            self.assertTrue(check["installs"][0]["asar"]["indicators"]["heavyWorkWorker"])
            self.assertEqual(check["status"], "not_detected")
            self.assertEqual(check["active_scanner"], dict(status="not_detected", artifacts=[]))
            self.assertEqual(check["artifacts_found"], [])
            self.assertEqual([f["id"] for f in findings], [])
            env = dict(collector="claude", version="1.0.0", platform_detected=True, rules=[],
                       summary=dict(claude_device_check=check), findings=findings)
            scan = Path(tmp) / "scan"
            (scan / "evidence").mkdir(parents=True)
            (scan / "evidence/claude.json").write_text(json.dumps(env), encoding="utf-8")
            for lang, absent, detected, version in (
                ("en", "NOT DETECTED", "DETECTED", "Installed Claude Desktop version:"),
                ("es", "NO DETECTADO", "DETECTADO", "Versión instalada de Claude Desktop:"),
            ):
                page = briefing.build_html(scan, customer="Example", operator="Test", lang=lang)
                section = page.split('id="claude-device-check"', 1)[1].split("</section>", 1)[0]
                self.assertIn(version, section)
                self.assertIn("20.3155.2", section)
                self.assertIn(absent, section)
                self.assertNotIn(">" + detected + "<", section)
                self.assertNotIn("app.asar", section)
                self.assertNotIn("heavyWorkWorker", section)


class BriefingWording(unittest.TestCase):
    """app.asar stays out of clean sections and never reads as a finding of its own."""

    archive_path = r"C:\Claude\app-20.3155.1\resources\app.asar"

    def section(self, check, lang):
        env = dict(collector="claude", version="1.0.0", platform_detected=True, rules=[],
                   summary=dict(claude_device_check=check), findings=[])
        with tempfile.TemporaryDirectory() as tmp:
            scan = Path(tmp)
            (scan / "evidence").mkdir()
            (scan / "evidence/claude.json").write_text(json.dumps(env), encoding="utf-8")
            page = briefing.build_html(scan, customer="Example", operator="Test", lang=lang)
        return page.split('id="claude-device-check"', 1)[1].split("</section>", 1)[0]

    def archive(self, worker=False, finch=False, token=False):
        return dict(path=self.archive_path, readable=True,
                    indicators={"heavyWorkWorker": worker, "umber-finch": finch, "device_check_token": token})

    def test_clean_runs_never_show_app_asar(self):
        clean = [
            dict(status="not_detected", installs=[dict(path="~/Claude/app-20.3155.2", version="20.3155.2",
                 umber_finch_files=[], asar=self.archive(worker=True))]),
            dict(status="not_installed", installs=[]),
            dict(status="unreadable", installs=[dict(path="~/Claude", version="20.3155.2", state="undetermined",
                 asar=dict(path="~/Claude/resources/app.asar", readable=False, indicators={}))],
                 leftover_remnants=dict(status="unreadable")),
            dict(status="not_detected", installs=[
                dict(path="~/Claude/app-20.3155.2", version="20.3155.2"),
                dict(path="~/Claude/app-20.3155.1", version="20.3155.1", state="superseded",
                     artifacts=["app.asar:umber-finch"])],
                 leftover_remnants=dict(status="present", log_hits=[
                     dict(name="main.log", path="~/logs/main.log", markers=["umber-finch"], matches=2)])),
        ]
        for lang in ("en", "es"):
            for check in clean:
                section = self.section(check, lang)
                self.assertNotIn("app.asar", section)
                self.assertNotIn("heavyWorkWorker", section)
                self.assertNotIn("Artifact checked", section)
                self.assertNotIn("Elemento revisado", section)

    def test_detected_runs_frame_hits_around_markers(self):
        both = dict(status="detected", installs=[dict(
            path="~/Claude/app-20.3155.1", version="20.3155.1",
            umber_finch_files=[dict(name="umber-finch.bin", path="~/Claude/app-20.3155.1/resources/umber-finch.bin")],
            asar=self.archive(worker=True, finch=True, token=True))])
        marker_only = dict(status="detected", installs=[dict(
            path="~/Claude/app-20.3155.1", version="20.3155.1", umber_finch_files=[],
            asar=self.archive(worker=True, finch=True))])
        for lang, phrase in (
            ("en", "found inside Claude Desktop's app bundle"),
            ("es", "encontrado dentro del paquete de la aplicación de Claude Desktop"),
        ):
            section = self.section(both, lang)
            for name in ("umber-finch.bin", "device_check_token"):
                self.assertIn(f"<code>{name}</code> <span>{phrase}</span>", section)
            marker = self.section(marker_only, lang)
            self.assertIn(f"<code>umber-finch</code> <span>{phrase}</span>", marker)
            self.assertIn("app.asar", marker)
            for rendered in (section, marker):
                self.assertNotIn("(app.asar)", rendered)
                self.assertNotIn("heavyWorkWorker", rendered)
                # The bundle path is secondary detail in the location column only.
                rows = rendered.split("<tr>")
                for row in rows:
                    cells = row.split("<td")
                    if len(cells) > 1 and "app.asar" in cells[1]:
                        self.fail("app.asar appears in the artifact label: " + cells[1])

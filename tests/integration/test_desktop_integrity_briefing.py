"""Render synthetic Claude evidence through both briefing languages."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "components/claude"))
sys.path.insert(0, str(ROOT / "core"))
import desktop_integrity


class DesktopBriefing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "evidence").mkdir()
        self.path = self.root / "evidence/claude.json"
        self.envelope = json.loads((ROOT / "samples/synthetic-demo/evidence/claude.json").read_text(encoding="utf-8"))

    def render(self, lang, *options):
        raw = json.dumps(self.envelope)
        self.assertNotIn("hidden-fixture", raw)
        self.path.write_text(raw, encoding="utf-8")
        out = self.root / "report.html"
        subprocess.run([sys.executable, str(ROOT / "report/build-briefing.py"),
                        "--evidence-root", str(self.root), "--lang", lang, "--out", str(out), *options],
                       check=True, capture_output=True)
        doc = out.read_text(encoding="utf-8")
        self.assertNotIn("hidden-fixture", doc)
        return doc

    def test_languages(self):
        data = self.root / "LiteLoaderCC"
        plugin = data / "plugins/plugin"
        (plugin / "logs").mkdir(parents=True)
        (plugin / "plugin.json").write_text('{"id":"network-inspector","main":"start.cjs"}', encoding="utf-8")
        (plugin / "logs/events.jsonl").write_text("hidden-fixture", encoding="utf-8")
        (plugin / "anti-check-key.json").write_text("hidden-fixture", encoding="utf-8")
        (data / "settings.json").write_text('{"proxy":"http://user:hidden-fixture@localhost"}', encoding="utf-8")
        (self.root / "app/resources/loader").mkdir(parents=True)
        summary, findings = desktop_integrity.scan(home=self.root, env={}, data_root=data,
            platform="linux", temp=self.root, backup=self.root / "backup", installs=[self.root / "app"])
        self.envelope["summary"]["desktop_integrity"] = summary
        self.envelope["findings"] = findings
        for lang, title, loader, privilege in (
            ("en", "Desktop Agent Integrity", "Plugin loader detected", "Main process (full Node.js)"),
            ("es", "Integridad del agente de escritorio", "Cargador de complementos detectado",
             "Proceso principal (Node.js completo)")):
            doc = self.render(lang)
            self.assertIn(f"<h2>{title}</h2>", doc)
            self.assertIn(privilege, doc)
            self.assertIn(loader, doc.split('<section id="access-map"', 1)[1])
            self.assertIn("AntiCheck", doc)
            self.assertIn("NetworkInspector", doc)
            if lang == "es":
                self.assertNotIn("Plugin loader detected", doc)

    def test_legacy_and_clean(self):
        self.assertNotIn("Desktop Agent Integrity", self.render("en"))
        self.envelope["summary"]["desktop_integrity"] = {"status": "clean"}
        self.assertIn('class="pill ok">Clean', self.render("en"))

    def test_escape_and_mask(self):
        payload = "<script>alert(42)</script>"
        secret = "sk-ant-" + "testvalue123"
        profile = "alice@" + "corp.com"
        data = dict(status="unreadable",
                    installs=[dict(path=payload, asar_main=payload, signature_indicators=[secret, None])],
                    plugins=[dict(id=payload, version=payload, classification=secret)],
                    settings_side_effects=dict(variables=[secret, 2], plugin_home=f"C:\\Users\\{profile}\\plugins"))
        self.envelope["summary"]["desktop_integrity"] = data
        doc = self.render("en")
        self.assertNotIn(payload, doc)
        self.assertGreaterEqual(doc.count("&lt;script&gt;alert(42)&lt;/script&gt;"), 4)
        self.assertIn("desktop-integrity--medium\"", doc)
        self.assertNotIn("Electron fuse 4", doc)
        self.assertIn(profile, doc)
        data["anticheck_artifacts"] = [{}]
        masked = self.render("en", "--mask-secrets")
        self.assertNotIn(profile, masked)
        self.assertNotIn(secret, masked)
        self.assertIn("desktop-integrity--critical\"", masked)

    def test_all_spanish_labels_and_remediations(self):
        locale = ROOT / "report/locales"
        es = json.loads((locale / "es.json").read_text(encoding="utf-8"))
        en = json.loads((locale / "en.json").read_text(encoding="utf-8"))
        self.envelope["findings"] = [
            desktop_integrity.make_finding(fid, severity, "Desktop Agent Integrity", title)
            for fid, severity, title in desktop_integrity.FINDINGS.values()
        ]
        data = dict(status="tampered", liteloader_data_present=True,
                    installs=[dict(redirected=True, loader_present=True, hash_match=False,
                                   signature_indicators=["example"],
                                   integrity_switch={"fuse4": False, "__asar_integrity": True}),
                              dict(readable=True, loader_present=False)],
                    plugins=[dict(main="main.js", privilege="main"), dict(privilege="renderer")],
                    device_check_artifacts=[dict(path=None, marker="umber-finch.bin")],
                    settings_side_effects=dict(proxy_configured=True, telemetry_with_loader=True))
        self.envelope["summary"]["desktop_integrity"] = data
        doc = self.render("es")
        self.assertIn("<code>__asar_integrity</code>", doc)
        self.assertIn("<code>umber-finch.bin</code>", doc)
        self.assertIn('<span class="tag">Integridad del agente de escritorio</span>', doc)
        for status in ("clean", "modified", "not_installed"):
            data["status"] = status
            self.assertIn(es["desktop." + status], self.render("es"))
        for key in en:
            if key.startswith("desktop.") and key not in {"desktop.clean", "desktop.modified", "desktop.not_installed"}:
                with self.subTest(key=key):
                    self.assertTrue(es[key] in doc, es[key])

    def test_empty_banner(self):
        self.envelope["summary"]["desktop_integrity"] = dict(status="not_installed",
                                                            settings_side_effects=dict(variables=[]))
        self.assertNotIn("desktop-integrity", self.render("en"))

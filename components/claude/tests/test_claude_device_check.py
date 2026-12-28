"""Synthetic Desktop installs and user data."""
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import bootstrap
import claude
import device_check as dc


def asar(files, content=b""):
    raw = json.dumps({"files": files}).encode()
    padded = raw + b"\0" * (-len(raw) % 4)
    return struct.pack("<4I", 4, len(padded) + 8, len(padded) + 4, len(raw)) + padded + content


class DeviceCheck(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "private-user"
        self.root = self.home / "Claude"
        self.resources = self.root / "resources"
        self.data = self.home / "data"
        self.archive = self.resources / "app.asar"

    def scan(self):
        return dc.scan_device_check(home=self.home, env={}, install_roots=[self.root],
                                    data_roots=[self.data])

    def test_archive(self):
        self.assertEqual(self.scan()[0]["status"], "not_installed")
        self.resources.mkdir(parents=True)
        self.archive.write_bytes(asar({"index.js": {}}))
        self.assertEqual(self.scan()[0]["status"], "not_detected")
        self.archive.write_bytes(asar({"src": {"files": {"heavyWorkWorker.js": {}}}},
                                      b"x" * (dc.CHUNK - 4) + b"device_check_token umber-finch"))
        summary, findings = self.scan()
        self.assertEqual(summary["status"], "detected")
        self.assertNotIn("private-user", json.dumps(summary))
        archive = summary["installs"][0]["asar"]
        self.assertTrue(all(archive["indicators"].values()))
        self.assertEqual(archive["matched_entries"][0]["entry"], "heavyWorkWorker.js")
        self.assertIn("device_check_token", archive["content_matches"])
        self.assertEqual([f["id"] for f in findings], ["claude.device_check.present"])

    def test_metadata_only(self):
        self.data.mkdir(parents=True)
        key = self.data / "Claude-HwKey-device-registry-1"
        key.write_bytes(b"private")
        self.resources.mkdir(parents=True)
        (self.resources / "umber-finch.bin").write_bytes(b"binary")
        with mock.patch("builtins.open", side_effect=AssertionError), \
             mock.patch.object(Path, "open", side_effect=AssertionError), \
             mock.patch.object(Path, "read_bytes", side_effect=AssertionError):
            summary, _ = self.scan()
        self.assertEqual(summary["hardware_keys"]["count"], 1)
        self.assertEqual(summary["installs"][0]["umber_finch_files"][0]["size"], 6)
        self.assertNotIn("private-user", json.dumps(summary))

    def test_invalid(self):
        self.resources.mkdir(parents=True)
        for raw in (b"", b"bad", asar({})[:-3], asar({}).replace(b"files", b"xxxxx"),
                    asar({}).replace(b"{", b"!"), struct.pack("<4I", 4, 2**30, 2**30-4, 2**30-8)):
            self.archive.write_bytes(raw)
            self.assertEqual(self.scan()[0]["status"], "unreadable")
        with mock.patch.object(os, "scandir", side_effect=PermissionError):
            self.assertEqual(self.scan()[0]["status"], "unreadable")

    def test_reject_paths_and_links(self):
        unsafe = [r"\\server\share", "//server/share", "/bad\0path"]
        with mock.patch.object(Path, "lstat", side_effect=AssertionError):
            summary, _ = dc.scan_device_check(env={}, install_roots=unsafe, data_roots=unsafe)
        self.assertEqual(summary["status"], "not_installed")
        self.resources.mkdir(parents=True)
        (self.root / "other").write_bytes(asar({}, b"umber-finch"))
        try:
            self.archive.symlink_to(self.root / "other")
            self.data.symlink_to(self.resources, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(str(exc))
        self.assertEqual(self.scan()[0]["status"], "not_detected")

    def test_bounded_scan_and_unreadable_archive(self):
        self.resources.mkdir(parents=True)
        self.archive.write_bytes(asar({}, b"x" * 128 + b"device_check_token"))
        with mock.patch.object(dc, "MAX_SCAN", 100):
            self.assertEqual(self.scan()[0]["status"], "unreadable")
        with mock.patch.object(Path, "open", side_effect=PermissionError):
            self.assertEqual(self.scan()[0]["status"], "unreadable")
            (self.resources / "nested").mkdir()
            (self.resources / "nested/umber-finch-v2.bin").touch()
            self.assertEqual(self.scan()[0]["status"], "detected")

    def test_windows_version(self):
        folder = self.home / "AnthropicClaude/app-1.2.3/resources"
        folder.mkdir(parents=True)
        (folder / "umber-finch.bin").touch()
        with mock.patch.object(dc, "winreg", None):
            summary, _ = dc.scan_device_check(platform="win32", home=self.home,
                                               env={"LOCALAPPDATA": str(self.home)})
        self.assertEqual(summary["status"], "detected")
        self.assertNotIn("private-user", json.dumps(summary))

    def test_appx(self):
        folder = self.root / "app/resources"
        folder.mkdir(parents=True)
        (folder / "umber-finch.bin").touch()
        registry = mock.MagicMock()
        registry.EnumKey.side_effect = ["Other", "Claude_123", OSError(), OSError()]
        registry.QueryValueEx.return_value = (str(self.root), 1)
        with mock.patch.object(dc, "winreg", registry):
            summary, _ = dc.scan_device_check(platform="win32", env={}, home=self.home)
        self.assertEqual(summary["status"], "detected")
        self.assertEqual(registry.OpenKey.call_count, 3)

    def test_native_layouts(self):
        for platform, install, data in (
            ("darwin", "Applications/Claude.app/Contents/Resources", "Library/Application Support/Claude"),
            ("linux", ".local/share/claude-desktop/resources", ".config/Claude"),
        ):
            folder = self.home / install
            folder.mkdir(parents=True)
            (folder / "app.asar").write_bytes(asar({}, b"heavyWorkWorker"))
            (self.home / data).mkdir(parents=True)
            (self.home / data / "Claude-HwKey-device-registry-test").touch()
            # Keep global install paths out of the filesystem calls.
            check_dir = dc._directory
            with mock.patch.object(dc, "_directory", lambda p: p.is_relative_to(self.home) and check_dir(p)):
                summary, _ = dc.scan_device_check(platform=platform, env={}, home=self.home)
            self.assertEqual(summary["hardware_keys"]["count"], 1)
            self.assertTrue(summary["installs"][0]["asar"]["indicators"]["heavyWorkWorker"])
            self.assertEqual(summary["status"], "not_detected")
            self.assertEqual(summary["artifacts_found"], [])

    def test_scope(self):
        tp = SimpleNamespace(claude_home=self.home / "missing")
        self.data.mkdir(parents=True)
        (self.data / "Claude-HwKey-device-registry-test").touch()
        with mock.patch.object(claude, "desktop_config_path", return_value=self.home / "missing.json"), \
             mock.patch.object(dc, "_roots", return_value=([self.root], [self.data], {}, False)) as scan:
            legacy = claude.collect("workspace", tp, repo_roots=[])
            scan.assert_not_called()
            self.assertNotIn("claude_device_check", legacy["summary"])
            env = claude.collect("user", tp, repo_roots=[])
            self.assertEqual(env["summary"]["claude_device_check"]["status"], "not_installed")
            self.assertEqual(len(env["findings"]), 1)

    def test_update(self):
        self.resources.mkdir(parents=True)
        resource = self.resources / "umber-finch.bin"
        resource.touch()
        manifest = self.root / "AppxManifest.xml"
        manifest.write_text('<Package><Identity Version="20.3155.1"/></Package>')
        self.archive.write_bytes(asar({}, b"heavyWorkWorker"))
        before, _ = self.scan()
        self.assertEqual(before["installs"][0]["version"], "20.3155.1")
        self.assertEqual(before["active_scanner"]["status"], "detected")
        resource.unlink()
        manifest.write_text('<Package><Identity Version="20.3155.2"/></Package>')
        self.archive.write_bytes(asar({}))
        self.assertEqual(self.scan()[0]["leftover_remnants"]["status"], "none")
        logs = self.data / "logs"
        logs.mkdir(parents=True)
        (logs / "main.log").write_bytes(b"x" * (dc.CHUNK - 3) + b"umber-finch SECRET device_check_token umber-finch")
        (self.data / "Claude-HwKey-device-registry-test").touch()
        after, findings = self.scan()
        self.assertEqual(after["installs"][0]["version"], "20.3155.2")
        self.assertEqual(after["status"], "not_detected")
        self.assertEqual(after["active_scanner"], dict(status="not_detected", artifacts=[]))
        traces = after["leftover_remnants"]
        self.assertEqual(traces["status"], "present")
        self.assertEqual(traces["log_hits"][0]["matches"], 3)
        self.assertEqual(traces["log_hits"][0]["markers"], list(dc.LOG_MARKERS))
        self.assertNotIn("SECRET", json.dumps([after, findings]))
        self.assertEqual([f["id"] for f in findings], ["claude.device_check.leftover_remnants"])

    def test_versions(self):
        import plistlib
        for name, expected in (("Claude_20.3155.1.0_x64__abc", "20.3155.1.0"),
                               ("app-20.3155.2", "20.3155.2"), ("Claude", "3.4.5")):
            self.root = self.home / name
            folder = self.root / "resources"
            folder.mkdir(parents=True)
            package = b'{"version":"3.4.5"}'
            (folder / "app.asar").write_bytes(asar(
                {"package.json": {"offset": "3", "size": len(package)}}, b"abc" + package + b"xyz"))
            install = self.scan()[0]["installs"][0]
            self.assertEqual(install["version"], expected)
            self.assertTrue(install["version_source"])
        (self.root / "Contents").mkdir()
        (self.root / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": "4.5"}))
        self.assertEqual(self.scan()[0]["installs"][0]["version"], "4.5")

    def test_squirrel_siblings(self):
        self.root.mkdir(parents=True)
        self.assertEqual(self.scan()[0]["status"], "not_installed")
        old = self.root / "app-20.3155.1/resources"
        current = self.root / "app-20.3155.2/resources"
        old.mkdir(parents=True)
        (old / "app.asar").write_bytes(asar({}, b"heavyWorkWorker"))
        (old / "a/b/c/umber-finch-dir").mkdir(parents=True)
        self.assertIn("resources/a/b/c/umber-finch-dir", self.scan()[0]["artifacts_found"])
        current.mkdir(parents=True)
        (current / "app.asar").write_bytes(asar({}))
        result, findings = self.scan()
        self.assertEqual(result["active_scanner"], {"status": "not_detected", "artifacts": []})
        self.assertEqual([(v["state"], v["version"]) for v in result["installs"]],
                         [("current", "20.3155.2"), ("superseded", "20.3155.1")])
        self.assertEqual([f["id"] for f in findings], ["claude.device_check.leftover_remnants"])
        current.parent.rename(self.root / "app-unknown")
        result, _ = self.scan()
        self.assertTrue(result["version_uncertain"])
        self.assertEqual(result["status"], "unreadable")

    def test_windows_store(self):
        store = self.home / "WindowsApps"
        env = {"ProgramFiles": str(self.home)}
        for suffix in ("neutral_split.scale-100_pub", "neutral_~_pub"):
            (store / ("Claude_9.0_" + suffix) / "resources").mkdir(parents=True)
        with mock.patch.object(dc, "winreg", None):
            self.assertEqual(dc.scan_device_check(platform="win32", env=env)[0]["installs"], [])
        old = store / "Claude_20.3155.1.0_x64__pub"
        current = store / "Claude_20.3155.2.0_x64__pub"
        for path in (old, current):
            (path / "app/resources").mkdir(parents=True)
        (old / "app/resources/umber-finch").touch()
        registry = mock.MagicMock()
        registry.EnumKey.side_effect = [current.name, OSError(), old.name, OSError()]
        registry.QueryValueEx.side_effect = [(str(p / "AppxManifest.xml"), 1) for p in (current, old)]
        original = Path.lstat

        def restricted(path):
            if path == store:
                raise PermissionError
            return original(path)

        with mock.patch.object(dc, "winreg", registry), mock.patch.object(Path, "lstat", restricted):
            result, _ = dc.scan_device_check(platform="win32", env=env)
        self.assertEqual(result["status"], "not_detected")
        self.assertEqual([i["state"] for i in result["installs"]], ["current", "superseded"])
        (store / "Claude_1.0_arm64__pub/resources").mkdir(parents=True)
        (store / "Claude_1.0_arm64__pub/resources/umber-finch").touch()
        with mock.patch.object(dc, "winreg", None):
            result, _ = dc.scan_device_check(platform="win32", env=env)
        self.assertEqual(result["status"], "detected")
        self.assertEqual(len(result["installs"]), 3)

    def test_data_locations(self):
        for platform, folders in (
            ("win32", ["Packages/Claude_pub/LocalCache/" + b + "/Claude" for b in ("Roaming", "Local")]),
            ("darwin", ["Library/Logs/Claude"]),
        ):
            for name in folders:
                folder = self.home / name
                folder.mkdir(parents=True)
                (folder / "main.log").write_bytes(b"x" * (dc.CHUNK - 2) + b"device_check_token")
                (folder / "Claude-HwKey-device-registry-test").touch()
            result, _ = dc.scan_device_check(platform=platform, home=self.home, install_roots=[],
                                             env={"LOCALAPPDATA": str(self.home)})
            self.assertEqual(result["status"], "not_installed")
            self.assertEqual(len(result["leftover_remnants"]["log_hits"]), len(folders))
            self.assertEqual(result["hardware_keys"]["count"], len(folders))

    def test_log_limits(self):
        self.resources.mkdir(parents=True)
        self.data.mkdir()
        (self.data / "main-old.log").touch()
        (self.data / "main.log").write_bytes(b"umber-finch device_check_token")
        with mock.patch.object(dc, "MAX_LOG_FILES", 1), mock.patch.object(dc, "MAX_LOG", 12):
            result, _ = self.scan()
        self.assertEqual(result["leftover_remnants"]["log_hits"][0]["matches"], 1)
        with mock.patch.object(dc, "_log_matches", side_effect=PermissionError):
            result, _ = self.scan()
        self.assertEqual(result["status"], "not_detected")
        self.assertEqual(result["leftover_remnants"]["status"], "unreadable")

    def test_metadata_edges(self):
        import io
        raw = b'\xef\xbb\xbf{"version":"1.2"}'
        node = {"offset": "0", "size": len(raw)}
        self.assertEqual(dc._package_version(io.BytesIO(raw), node, 0, len(raw)), "1.2")
        for change in (dict(size=True), dict(size=dc.MAX_METADATA+1), dict(unpacked=True),
                       dict(link="file"), dict(offset="-1"), dict(offset="x"), dict(offset=1)):
            self.assertIsNone(dc._package_version(io.BytesIO(raw), {**node, **change}, 0, len(raw)))
        self.resources.mkdir(parents=True)
        xml = '<Package><!-- <Identity Version="0.1"/> --><Identity Version="3.4"/></Package>'
        (self.root / "AppxManifest.xml").write_bytes(xml.encode("utf-16"))
        self.assertEqual(self.scan()[0]["installs"][0]["version"], "3.4")
        files = {"umber-finch" + str(i): {} for i in range(64)}
        files["heavyWorkWorker"] = {}
        header = json.dumps({"files": files}).encode().replace(b"heavyWorkWorker", br"\u0068eavyWorkWorker")
        matches, hits, _ = dc._archive_entries(header)
        self.assertEqual(len(matches), 64)
        self.assertIn("heavyWorkWorker", hits)
        for tag, expected in ((0xA000000C, True), (0xA0000003, True), (0x9000001A, False)):
            info = SimpleNamespace(st_mode=0, st_file_attributes=1024, st_reparse_tag=tag)
            self.assertEqual(dc._link(info), expected)

    def test_path_scope(self):
        self.root = self.home / "outer/home/example/Claude"
        folder = self.root / "resources"
        folder.mkdir(parents=True)
        (folder / "umber-finch").touch()
        with mock.patch.dict(os.environ, AISCAN_REDACT="1"):
            summary, _ = self.scan()
            self.assertNotIn("example", json.dumps(summary))
        original = Path.lstat

        def restricted(path):
            if path == self.root.parent:
                raise PermissionError
            return original(path)

        with mock.patch.object(Path, "lstat", restricted):
            summary, _ = dc.scan_device_check(env={}, install_roots=[self.root], data_roots=[])
        self.assertEqual(summary["status"], "detected")
        self.assertEqual(Path(summary["installs"][0]["path"]).parts[-4:], self.root.parts[-4:])

    def test_unreadable_newer_sibling(self):
        older = self.root / "app-1.9/resources"
        newer = self.root / "app-1.10/resources"
        older.mkdir(parents=True)
        newer.mkdir(parents=True)
        (older / "umber-finch").touch()
        original = Path.lstat

        def restricted(path):
            if path == newer:
                raise PermissionError
            return original(path)

        with mock.patch.object(Path, "lstat", restricted):
            result, _ = self.scan()
        self.assertEqual(result["status"], "unreadable")
        self.assertEqual(result["installs"][0]["version"], "1.10")
        self.assertEqual(result["leftover_remnants"]["status"], "present")

    def test_worker_only_archive(self):
        self.root = self.home / "Claude_20.3155.2.0_x64__pub"
        folder = self.root / "app/resources"
        folder.mkdir(parents=True)
        (folder / "app.asar").write_bytes(asar(
            {"src": {"files": {"heavyWorkWorker.js": {}}}}, b"heavyWorkWorker"))
        result, findings = self.scan()
        self.assertEqual(result["installs"][0]["version"], "20.3155.2.0")
        self.assertTrue(result["installs"][0]["asar"]["indicators"]["heavyWorkWorker"])
        self.assertEqual(result["installs"][0]["artifacts"], [])
        self.assertEqual(result["status"], "not_detected")
        self.assertEqual(result["active_scanner"], dict(status="not_detected", artifacts=[]))
        self.assertEqual(result["artifacts_found"], [])
        self.assertEqual(result["leftover_remnants"]["artifacts"], [])
        self.assertEqual([f["id"] for f in findings if f["id"] == "claude.device_check.present"], [])
        # With a scanner marker present, the worker stays as supporting context.
        (folder / "app.asar").write_bytes(asar(
            {"src": {"files": {"heavyWorkWorker.js": {}}}}, b"heavyWorkWorker device_check_token"))
        result, findings = self.scan()
        self.assertEqual(result["status"], "detected")
        self.assertEqual(result["artifacts_found"],
                         ["app.asar:device_check_token", "app.asar:heavyWorkWorker"])

    def test_worker_only_superseded_folder(self):
        old = self.root / "app-20.3155.1/resources"
        current = self.root / "app-20.3155.2/resources"
        old.mkdir(parents=True)
        current.mkdir(parents=True)
        (old / "app.asar").write_bytes(asar({"heavyWorkWorker.js": {}}, b"heavyWorkWorker"))
        (current / "app.asar").write_bytes(asar({"heavyWorkWorker.js": {}}, b"heavyWorkWorker"))
        result, findings = self.scan()
        self.assertEqual(result["status"], "not_detected")
        self.assertEqual([i["artifacts"] for i in result["installs"]], [[], []])
        self.assertEqual(result["leftover_remnants"]["status"], "none")
        self.assertEqual(result["leftover_remnants"]["artifacts"], [])
        self.assertEqual(findings, [])

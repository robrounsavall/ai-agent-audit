"""Synthetic desktop installs and plugin homes."""
import ctypes
import os
import sys
import hashlib
import json
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import MagicMock, patch

import bootstrap
import desktop_integrity as desktop


def archive(resources, main=desktop.EXPECTED, loader=False):
    resources.mkdir(parents=True, exist_ok=True)
    package = json.dumps({"main": main}).encode()
    files = {"package.json": {"offset": "3", "size": len(package)}}
    if loader:
        files["loader"] = {"files": {"plugin-loader.cjs": {}}}
    raw = json.dumps({"files": files}).encode()
    padded = raw + bytes(-len(raw) % 4)
    prefix = struct.pack("<4I", 4, len(padded)+8, len(padded)+4, len(raw))
    (resources / "app.asar").write_bytes(prefix + padded + b"pad" + package)
    return hashlib.sha256(raw).hexdigest()


class Desktop(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.app = self.home / "app"
        self.resources = self.app / "resources"
        self.data = self.home / "LiteLoaderCC"

    def scan(self, **options):
        args = dict(home=self.home, platform="linux", installs=[self.app], env={}, temp=self.home,
                    data_root=self.data, backup=self.home / "backup", acl=False)
        result, findings = desktop.scan(**(args | options))
        return result, {f["id"].split(".")[-1] for f in findings}

    def test_asar(self):
        archive(self.resources)
        result, ids = self.scan()
        self.assertEqual((result["status"], ids), ("clean", set()))
        for main in ("loader/plugin-loader.cjs", "../loader/plugin-loader.cjs", "unknown.js"):
            archive(self.resources, main, True)
            result, ids = self.scan()
            self.assertEqual(result["installs"][0]["liteloader_entry"], main != "unknown.js")
            self.assertEqual(result["status"], "tampered")
            self.assertEqual(ids, {"entry_redirected", "plugin_loader_present"})
        archive(self.resources)
        (self.resources / "loader").mkdir()
        self.assertEqual(self.scan()[1], {"plugin_loader_present"})

    def test_unreadable(self):
        self.resources.mkdir(parents=True)
        for raw in (b"", b"bad", struct.pack("<4I", 4, 2**31, 2**31-4, 2**31-8),
                    struct.pack("<4I", 4, 12, 8, 4) + b"oops"):
            (self.resources / "app.asar").write_bytes(raw)
            self.assertEqual(self.scan()[0]["status"], "unreadable")
        archive(self.resources)
        with patch.object(os, "open", side_effect=PermissionError):
            self.assertFalse(self.scan()[0]["installs"][0]["readable"])
        with patch.object(Path, "iterdir", side_effect=PermissionError):
            result, _ = self.scan(platform="win32", installs=None, windows_apps=self.home)
            self.assertEqual(result["status"], "not_installed")
            self.assertEqual(result["installs"], [])

    def test_windows(self):
        app = self.home / "Claude_123/app"
        archive(app / "resources")
        for value in (b"0", b"1"):
            (app / "claude.exe").write_bytes(bytes(desktop.LIMIT-15) + desktop.WIRE + b"\x01\x05" + b"1111" + value)
            with patch.object(desktop, "admin_access", return_value=True):
                result, ids = self.scan(platform="win32", installs=None, windows_apps=self.home, acl=True)
            self.assertIn("signature_or_bundle_modified", ids)
            self.assertEqual("asar_integrity_disabled" in ids, value == b"0")
            self.assertTrue(result["installs"][0]["readable"])

    def test_bundle(self):
        contents = self.app / "Contents"
        resources = contents / "Resources"
        digest = archive(resources)
        binary = contents / "Frameworks/Electron Framework.framework/Versions/A/Electron Framework"
        binary.parent.mkdir(parents=True)
        for enabled in (1, 0):
            binary.write_bytes(desktop.MAC + bytes([enabled, 1]) + bytes.fromhex(digest))
            plist = {"ElectronAsarIntegrity": {"Resources/app.asar": {"hash": digest if enabled else "0"*64}}}
            if not enabled:
                (resources / "liteloadercc.json").touch()
                plist["CFBundleIdentifier"] = "com.liteloadercc.claude"
            (contents / "Info.plist").write_bytes(plistlib.dumps(plist))
            result, ids = self.scan(platform="darwin")
            self.assertEqual(ids, set() if enabled else {"asar_integrity_disabled", "asar_hash_mismatch",
                                                        "signature_or_bundle_modified"})
            self.assertEqual(len(result["installs"][0]["signature_indicators"]), 0 if enabled else 3)

    def test_plugins_settings_and_devices(self):
        archive(self.resources)
        plugin = self.data / "plugins/sample"
        (plugin / "logs").mkdir(parents=True)
        temp = self.home / "LLCC-Network-Inspector-test"
        temp.mkdir()
        user = self.home / ".config/Claude"
        user.mkdir(parents=True)
        protected = [plugin / "logs/events.jsonl", temp / "test.pem", self.resources / "umber-finch.bin",
                     user / "CLAUDE-HwKey-device-registry-test", plugin / "anti-check-runtime.json.observed-facts.json",
                     self.data / "plugin-host.log", self.data / "liteloadercc-loader.log"]
        protected.append(plugin / "Anti-Check-extra.pem")
        protected.extend(self.data / name for name in desktop.ANTI)
        for path in protected:
            path.write_text("private-fixture", encoding="utf-8")
        proxy = "http://user:private-fixture@localhost:8080"
        (self.data / "settings.json").write_text(json.dumps({"proxy": proxy}), encoding="utf-8")
        (self.data / "plugin-host.json").write_text('{"disabled":["sample"]}', encoding="utf-8")
        (plugin / "plugin.json").write_text(json.dumps(dict(id="sample", main="worker-hook.cjs",
                                                             renderer="logs/events.jsonl", version="1")), encoding="utf-8")
        (plugin / "worker-hook.cjs").write_bytes(b"test")
        settings = self.home / ".claude"
        settings.mkdir()
        (settings / "settings.json").write_text(json.dumps({"env": dict(DISABLE_TELEMETRY="1",
            CLAUDE_PLUGIN_HOME="private-fixture", HTTPS_PROXY=proxy)}), encoding="utf-8")
        original = os.open

        def guarded(path, *args, **kwargs):
            self.assertNotIn(Path(path).name, {p.name for p in protected})
            return original(path, *args, **kwargs)

        with patch.object(os, "open", guarded):
            result, ids = self.scan()
        self.assertNotIn("private-fixture", json.dumps(result))
        self.assertEqual(ids, {"telemetry_opt_out_configured", "plugin_home_or_proxy_configured",
                               "liteloader_data_present", "plugin_main_process_code",
                               "anticheck_artifacts_present", "network_inspector_artifacts_present"})
        item = result["plugins"][0]
        self.assertEqual(item["main_sha256"], hashlib.sha256(b"test").hexdigest())
        self.assertIsNone(item["renderer_sha256"])
        self.assertEqual(item["classification"], "anti-check")
        self.assertFalse(item["enabled"])
        self.assertEqual(len(result["device_check_artifacts"]), 2)
        self.assertEqual(len(result["anticheck_artifacts"]), 6)
        self.assertEqual(next(m["pem_count"] for m in result["network_inspector_artifacts"] if "pem_count" in m), 1)
        self.assertEqual(len(result["logs"]), 2)

    def test_discovery_overrides_and_backup(self):
        backup = self.home / "backup"
        backup.touch()
        self.assertTrue(self.scan()[0]["liteloader_data_present"])
        self.data.mkdir()
        first = self.home / "configured"
        second = self.home / "override"
        for directory in (first, second):
            plugin = directory / "plugin"
            plugin.mkdir(parents=True)
            (plugin / "plugin.json").write_text(json.dumps(dict(id=directory.name, renderer="view.js")), encoding="utf-8")
            (plugin / "view.js").write_bytes(b"fixture")
        (self.data / "settings.json").write_text(json.dumps(dict(pluginHome=str(first))), encoding="utf-8")
        self.assertEqual(self.scan()[0]["plugins"][0]["id"], "configured")
        settings = self.home / "config"
        settings.mkdir()
        (settings / "settings.json").write_text('{"env":{"DO_NOT_TRACK":"1"}}', encoding="utf-8")
        result, ids = self.scan(env={"CLAUDE_PLUGIN_HOME": str(second), "CLAUDE_CONFIG_DIR": str(settings)})
        self.assertIn("telemetry_opt_out_configured", ids)
        plugin = result["plugins"][0]
        self.assertEqual(plugin["id"], "override")
        self.assertEqual(plugin["privilege"], "renderer")
        self.assertEqual(plugin["renderer_sha256"], hashlib.sha256(b"fixture").hexdigest())
        self.assertEqual(plugin["file_count"], 2)

    def test_manifest_cannot_redirect_reads(self):
        plugin = self.home / "plugin"
        plugin.mkdir()
        for entry in ("../outside.js", "anti-check-runtime.json", "logs/file.js",
                      "hidden.pem", "hidden.jsonl", "anti-check-runtime.json:stream.js"):
            with patch.object(os, "fdopen", side_effect=AssertionError):
                self.assertIsNone(desktop.entry_hash(plugin, entry))
        key = self.home / "anti-check-key.json"
        key.write_text("private-fixture", encoding="utf-8")
        try:
            (plugin / "alias.js").symlink_to(key)
        except OSError as exc:
            self.skipTest(str(exc))
        with patch.object(os, "fdopen", side_effect=AssertionError):
            self.assertIsNone(desktop.entry_hash(plugin, "alias.js"))

    def test_desktop_only_collector(self):
        import claude
        from test_claude_project_settings import tool_paths

        archive(self.resources, "loader/plugin-loader.cjs")
        scan = desktop.scan
        with patch.object(claude, "desktop_config_path", return_value=self.home / "missing"), \
                patch.object(desktop, "scan", side_effect=lambda **kw: scan(
                    home=self.home, platform="linux", installs=[self.app], env={}, temp=self.home,
                    backup=self.home / "missing", **kw)):
            result = claude.collect("all", tool_paths(self.home, self.home / "none"), repo_roots=[])
        self.assertTrue(result["platform_detected"])
        self.assertEqual(result["summary"]["desktop_integrity"]["status"], "tampered")
        self.assertEqual(result["findings"][0]["id"], "claude.desktop.entry_redirected")

    def test_mac_records(self):
        binary = self.home / "binary"
        enabled = desktop.MAC + b"\x01\x01" + b"x"*32
        invalid = desktop.MAC + b"\0" + b"x"*33 + desktop.MAC + b"\0\x01" + bytes(32)
        for split in (33, 65):
            binary.write_bytes(invalid + bytes(desktop.LIMIT - split - len(invalid)) + enabled)
            self.assertEqual(desktop.switches(binary, True), {"__asar_integrity": True})
        binary.write_bytes(enabled + desktop.MAC + b"\0\x01" + b"x"*32)
        self.assertEqual(desktop.switches(binary, True), {"__asar_integrity": False})

    def test_wire_validation(self):
        binary = self.home / "binary"
        for count, data in [(33, b"1"*33), (6, b"11111"), (6, b"11111x"), (4, b"11111")]:
            binary.write_bytes(desktop.WIRE + bytes([1, count]) + data)
            self.assertEqual(desktop.switches(binary, False), {})
        binary.write_bytes(bytes(desktop.LIMIT - 40) + desktop.WIRE + b"\x01\x20" + b"r1111" + b"0"*27)
        self.assertEqual(desktop.switches(binary, False), {"fuse4": True})

    def test_pickle_variants(self):
        self.resources.mkdir(parents=True)
        path = self.resources / "app.asar"
        package = b'\xef\xbb\xbf{"main":".vite/build/launcher.js"}'

        def write(data=package, **changes):
            entry = {"offset": "0", "size": len(data)} | changes
            raw = json.dumps({"files": {"package.json": entry}}).encode()
            if len(raw) % 4 == 0:
                raw += b" "
            padded = raw + bytes(-len(raw) % 4)
            path.write_bytes(struct.pack("<4I", 4, len(padded)+8, len(raw)+4, len(raw)) + padded + data)

        write()
        self.assertEqual(self.scan()[0]["status"], "clean")
        path.write_bytes(path.read_bytes()[:23])
        self.assertEqual(self.scan()[0]["status"], "unreadable")
        for change in (dict(unpacked=True), dict(link="other"), dict(offset="０"), dict(offset="1"),
                       dict(size=True), dict(data=b'\xff{"main":"x"}')):
            with self.subTest(change=change):
                write(**change)
                self.assertEqual(self.scan()[0]["status"], "unreadable")

    def test_paths(self):
        for value in (r"\\host\share", r"\\?\C:\temp", r"\\.\device", "//host/share", "/a\0b", "relative"):
            self.assertIsNone(desktop.absolute(value))
        for path in ("/Users/alice1/Library/Application Support/LiteLoaderCC",
                     "/home/user1/workspace/LiteLoaderCC/plugins/sample",
                     "/var/folders/xx/long12345678901234567890123456789/T/file",
                     str(PureWindowsPath("C:/", "Users", "alice@corp.com", "AppData", "Roaming", "LiteLoaderCC#1"))):
            with patch.dict(os.environ, AISCAN_REDACT="0"):
                self.assertEqual(desktop.clean_path(path), path)
            with patch.dict(os.environ, AISCAN_REDACT="1"):
                self.assertNotIn(path, desktop.clean_path(path))

    def test_hardlinks_and_size(self):
        entry = self.home / "main.js"
        entry.write_bytes(b"foo")
        alias = self.home / "alias.js"
        alias.hardlink_to(entry)
        self.assertIsNone(desktop.entry_hash(self.home, entry.name))
        with desktop.open_regular(alias) as stream:
            self.assertEqual(stream.read(), b"foo")
        alias.unlink()
        with entry.open("wb") as stream:
            stream.truncate(16 * desktop.LIMIT + 1)
        self.assertIsNone(desktop.entry_hash(self.home, entry.name))

    def test_linked_directories(self):
        self.app.mkdir()
        (self.app / "private.jsonl").touch()
        (self.app / "entry.js").touch()
        try:
            for name in ("logs", "sub"):
                (self.home / name).symlink_to(self.app, target_is_directory=True)
        except OSError as exc:
            self.skipTest(str(exc))
        network = []
        desktop.artifacts(self.home, [], network)
        self.assertFalse(network)
        self.assertIsNone(desktop.entry_hash(self.home, "sub/entry.js"))

    def test_registry(self):
        registry = MagicMock()
        registry.QueryInfoKey.return_value = (2, 0, 0)
        registry.EnumKey.side_effect = lambda key, i: ("Other", "Claude_123")[i]
        registry.QueryValueEx.side_effect = [OSError(), (str(self.home), 1)] * 2
        self.app.mkdir()
        with patch.dict(sys.modules, winreg=registry):
            result, _ = self.scan(platform="win32", installs=None)
        self.assertEqual([m["path"] for m in result["installs"]], [desktop.clean_path(str(self.app))])
        self.assertEqual(registry.QueryValueEx.call_count, 4)

    def test_acl(self):
        dll = MagicMock()
        api = dll.advapi32
        acl = ctypes.create_string_buffer(struct.pack("<BBHHH", 2, 0, 32, 1, 0))
        ace = ctypes.create_string_buffer(24)

        def security(path, kind, fields, owner, group, dacl, sacl, descriptor):
            dacl._obj.value = ctypes.addressof(acl)
            return 0

        def get_ace(dacl, index, ptr):
            ptr._obj.value = ctypes.addressof(ace)
            return 1

        api.GetNamedSecurityInfoW.side_effect = security
        api.GetAce.side_effect = get_ace
        api.IsWellKnownSid.return_value = True
        with patch.object(ctypes, "windll", dll, create=True), patch.object(sys, "platform", "win32"):
            for mask in (0x10000000, 0x1301BF, 2, 0x1F01FF, 1):
                struct.pack_into("<BBHI", ace, 0, 0, 0, 24, mask)
                self.assertEqual(desktop.admin_access(self.app), mask != 1)
            struct.pack_into("<BBHI", ace, 0, 0, 16, 24, 2)
            self.assertFalse(desktop.admin_access(self.app))

    def test_scope_and_config(self):
        import claude
        from test_claude_project_settings import tool_paths

        default = self.home / ".claude"
        default.mkdir()
        (default / "settings.json").write_text('{"env":{"DO_NOT_TRACK":"1"}}', encoding="utf-8")
        self.assertFalse(self.scan(config_dir=self.home / "other")[1])
        with patch.object(desktop, "scan", side_effect=AssertionError):
            claude.collect("workspace", tool_paths(self.home, default), repo_roots=[])

    def test_windows_tags_and_environment(self):
        path = MagicMock()
        info = path.lstat.return_value
        info.st_mode = 0o100644
        info.st_file_attributes = 1024
        for tag, expected in ((0x80000017, False), (0xA000000C, True), (0xA0000003, True)):
            info.st_reparse_tag = tag
            self.assertEqual(desktop.linked(path), expected)
        (self.home / "WindowsApps/Claude_123/app").mkdir(parents=True)
        (self.home / "Claude").mkdir()
        (self.home / "Claude/claude-hwkey-device-registry-a").touch()
        env = {"pRoGrAmFiLeS": str(self.home), "appdata": str(self.home), "do_not_track": "1"}
        with patch.object(desktop, "msix_apps", return_value=[]):
            result, ids = self.scan(platform="win32", installs=None, env=env)
        self.assertEqual(len(result["installs"]), 1)
        self.assertEqual(result["device_check_artifacts"][0]["marker"], "Claude-HwKey-device-registry")
        self.assertIn("telemetry_opt_out_configured", ids)

    def test_skip_log_and_redacted_entries(self):
        plugin = self.data / "plugins/plugin"
        plugin.mkdir(parents=True)
        log = plugin / "log.js"
        log.touch()
        (plugin / "plugin.json").write_text(
            json.dumps(dict(id="test", main="log.js", renderer="@private.js")), encoding="utf-8")
        with patch.object(desktop, "entry_hash", wraps=desktop.entry_hash) as hashed:
            result, _ = self.scan(env={"LITELOADERCC_LOG": str(log)})
        hashed.assert_called_once_with(plugin, "log.js", log)
        self.assertIsNone(result["plugins"][0]["main_sha256"])
        self.assertIsNone(result["plugins"][0]["renderer_sha256"])

    def test_ancestor_and_user_config_links(self):
        archive(self.resources)
        alias = self.home / "alias"
        settings = self.home / "settings.json"
        config = self.home / "real.json"
        config.write_text('{"env":{"DO_NOT_TRACK":"1"}}', encoding="utf-8")
        artifact = self.home / "anti-check-key.json"
        artifact.touch()
        binary = self.home / "binary"
        try:
            alias.symlink_to(self.app, target_is_directory=True)
            settings.symlink_to(config)
            binary.symlink_to(artifact)
        except OSError as exc:
            self.skipTest(str(exc))
        result, ids = self.scan(installs=[alias], config_dir=self.home)
        self.assertEqual(result["status"], "clean")
        self.assertIn("telemetry_opt_out_configured", ids)
        with patch.object(os, "open", side_effect=AssertionError), self.assertRaises(ValueError):
            desktop.switches(binary, True)

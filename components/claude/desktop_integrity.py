"""Read-only Claude Desktop inspection. Only named metadata and code may be opened."""

import hashlib
import json
import os
import plistlib
import stat
import struct
import sys
from xml.parsers.expat import ExpatError
from pathlib import Path

from configfmt import parse_jsonc_text
from common import make_finding, mask_secrets, sanitize_text

EXPECTED = ".vite/build/launcher.js"
WIRE = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
MAC = b"AGbevlPCksUGKNL8TSn7wGmJEuJsXb2A"
LIMIT = 1024 * 1024
ERRORS = (OSError, ValueError, OverflowError, RecursionError, RuntimeError)
TELEMETRY = ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY",
             "DO_NOT_TRACK", "DISABLE_ERROR_REPORTING", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
             "DISABLE_FEEDBACK_COMMAND")
PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
ANTI = {"anti-check-runtime.json", "anti-check-key.json", "anti-check-proof-key.pem",
        "anti-check-cli-profile.json"}


def clean_text(value):
    if not isinstance(value, str) or not value:
        return ""
    if len(value) > 1024 or not value.isprintable():
        return "[redacted]"
    if any(part in value for part in ("@", "?", "#", "-----BEGIN", "Bearer ", "://")) and not (
            value.startswith("https://") and all(c not in value for c in "@?# ")
    ):
        return "[redacted]"
    return sanitize_text(mask_secrets(value))


def clean_path(value):
    if not isinstance(value, str) or not value:
        return ""
    if len(value) > 1024 or not value.isprintable():
        return "[redacted]"
    return sanitize_text(mask_secrets(value, filesystem_path=True))


def metadata(path):
    try:
        info = path.lstat()
        return dict(path=clean_path(str(path)), size=info.st_size, mtime=info.st_mtime)
    except ERRORS:
        return None


def children(path):
    try:
        return sorted(path.iterdir())
    except ERRORS:
        return []


def linked(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) in (
        getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
        getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003))


def open_regular(path, plugin_root=None, log=None, *, follow_config=False):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    parent = None
    if plugin_root is None and not follow_config:
        if linked(path):
            raise ValueError
        flags |= getattr(os, "O_NOFOLLOW", 0)
    if plugin_root is not None:
        relative = path.relative_to(plugin_root)
        if ".." in relative.parts:
            raise ValueError
        if os.name == "posix":
            # Pin each directory so a rename cannot redirect the next lookup.
            flags |= os.O_NOFOLLOW
            parent = os.open(plugin_root, flags | os.O_DIRECTORY)
        else:
            if linked(plugin_root) or linked(path) or any(
                    linked(plugin_root / part) for part in relative.parents if part.parts):
                raise ValueError
    try:
        if parent is not None:
            for part in relative.parts[:-1]:
                child = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
                os.close(parent)
                parent = child
        target = relative.name if parent is not None else path
        if plugin_root is not None:
            # Reject existing aliases before opening, then verify the descriptor below.
            before = os.stat(target, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise ValueError
            if log is not None:
                if os.path.normcase(path) == os.path.normcase(log):
                    raise ValueError
                try:
                    if os.path.samestat(before, log.stat()):
                        raise ValueError
                except FileNotFoundError:
                    pass
        fd = os.open(target, flags, dir_fd=parent)
    finally:
        if parent is not None:
            os.close(parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink < 1:
            raise ValueError
        if plugin_root is not None and (info.st_nlink != 1 or not os.path.samestat(before, info)):
            raise ValueError
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def obj(value):
    return value if isinstance(value, dict) else {}


def config(path, plist=False, jsonc=False, plugin_root=None):
    try:
        with open_regular(path, plugin_root, follow_config=jsonc) as stream:
            raw = stream.read(LIMIT + 1)
        if len(raw) <= LIMIT:
            if jsonc:
                return obj(parse_jsonc_text(raw.decode("utf-8-sig"))[0])
            return obj((plistlib.loads if plist else json.loads)(raw))
    except ERRORS + (ExpatError, plistlib.InvalidFileException, TypeError, KeyError, IndexError, struct.error):
        # plistlib can also raise parser-specific errors for corrupt bundles.
        pass
    return {}


def inspect_asar(path, result):
    with open_regular(path) as stream:
        length = os.fstat(stream.fileno()).st_size
        prefix = stream.read(16)
        if len(prefix) != 16:
            raise ValueError
        size, block, payload, n = struct.unpack("<4I", prefix)
        aligned = (n + 3) & ~3
        if (size != 4 or not 0 < n <= 16 * LIMIT or block != 8 + aligned
                or payload not in (4 + n, 4 + aligned) or block + 8 > length):
            raise ValueError
        raw = stream.read(n)
        if len(raw) != n:
            raise ValueError
        files = obj(obj(json.loads(raw.decode())).get("files"))
        result["loader_present"] |= isinstance(obj(files.get("loader")).get("files"), dict)
        result["header_sha256"] = hashlib.sha256(raw).hexdigest()
        package = obj(files.get("package.json"))
        offset, count = package.get("offset"), package.get("size")
        if (package.get("unpacked") or "link" in package or not isinstance(offset, str)
                or not offset.isascii() or not offset.isdigit()
                or len(offset) > 19 or type(count) is not int or not 0 < count <= LIMIT
                or block + 8 + int(offset) + count > length):
            raise ValueError
        stream.seek(block + 8 + int(offset))
        pkg_raw = stream.read(count)
        if len(pkg_raw) != count:
            raise ValueError
        data = json.loads(pkg_raw.decode("utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError
        main = data.get("main")
        result["asar_main"] = clean_text(main) or None
        result["liteloader_entry"] = main in ("loader/plugin-loader.cjs", "../loader/plugin-loader.cjs")
        result["redirected"] = main != EXPECTED


def switches(path, mac):
    found = {}
    with open_regular(path) as stream:
        tail = b""
        while chunk := stream.read(LIMIT):
            buf = tail + chunk
            for marker, key, length in ((WIRE, "fuse4", 39), (MAC, "__asar_integrity", 66)):
                if marker == MAC and not mac:
                    continue
                start = 0
                while (i := buf.find(marker, start)) >= 0 and i + length <= len(buf):
                    start = i + len(marker)
                    if marker == WIRE:
                        count = buf[start + 1]
                        fuses = buf[start + 2:start + 2 + count]
                        if (buf[start] != 1 or not 5 <= count <= 32 or len(fuses) != count
                                or any(v not in b"01r" for v in fuses) or fuses[4] == 114):
                            continue
                        enabled = fuses[4] == 49
                    else:
                        if (buf[start] not in (0, 1) or buf[start + 1] != 1
                                or not any(buf[start + 2:start + 34])):
                            continue
                        enabled = bool(buf[start])
                    found[key] = found.get(key, True) and enabled
            tail = buf[-65:]
    return found


def admin_access(path):
    if sys.platform != "win32":
        return False
    import ctypes as ct
    api = ct.windll.advapi32
    owner, acl, descriptor = ct.c_void_p(), ct.c_void_p(), ct.c_void_p()
    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
    if api.GetNamedSecurityInfoW(str(path), 1, 5, ct.byref(owner), None,
                                 ct.byref(acl), None, ct.byref(descriptor)):
        return False
    try:
        administrators = 26  # WinBuiltinAdministratorsSid
        if owner and api.IsWellKnownSid(owner, administrators):
            return True
        if not acl:
            return False
        count = ct.c_ushort.from_address(acl.value + 4).value
        ace = ct.c_void_p()
        for index in range(count):
            if not api.GetAce(acl, index, ct.byref(ace)):
                continue
            # ACCESS_ALLOWED_ACE: header, access mask, then trustee SID.
            kind, flags, size, mask = struct.unpack("<BBHI", ct.string_at(ace, 8))
            if kind != 0 or flags & 0x10 or size < 16:
                continue
            if (mask & (0x10000000 | 0x2) and
                    api.IsWellKnownSid(ct.c_void_p(ace.value + 8), administrators)):
                # Modify and FullControl both include WriteData.
                return True
        return False
    finally:
        ct.windll.kernel32.LocalFree(descriptor)


def inspect_install(base, platform, acl, devices, flags):
    mac = platform == "darwin"
    contents = base / "Contents"
    resources = contents / "Resources" if mac else base / "resources"
    asar = resources / "app.asar"
    signs = []
    row = dict(path=clean_path(str(base)), readable=False, asar_main=None, integrity_switch={},
               signature_indicators=signs, loader_present=bool(metadata(resources / "loader")))
    if device := metadata(resources / "umber-finch.bin"):
        devices.append(dict(device, marker="umber-finch.bin"))
    try:
        inspect_asar(asar, row)
        row["readable"] = True
    except ERRORS:
        pass
    if row.get("redirected"):
        flags.add("entry_redirected")
    if row["loader_present"]:
        flags.add("plugin_loader_present")
    binary = base / "claude.exe"
    if mac:
        binary = contents / "Frameworks/Electron Framework.framework/Versions/A/Electron Framework"
        plist = config(contents / "Info.plist", True)
        if not plist:
            row["readable"] = False
        hashes = obj(plist.get("ElectronAsarIntegrity"))
        digest = obj(hashes.get("Resources/app.asar")).get("hash")
        if isinstance(digest, str) and row.get("header_sha256"):
            row["hash_match"] = digest.lower() == row["header_sha256"]
            if not row["hash_match"]:
                flags.add("asar_hash_mismatch")
        row["code_signature"] = metadata(contents / "_CodeSignature/CodeResources")
        row["provisionprofile_present"] = bool(metadata(contents / "embedded.provisionprofile"))
        if metadata(resources / "liteloadercc.json"):
            signs.append("liteloadercc.json")
        if plist.get("CFBundleIdentifier") == "com.liteloadercc.claude":
            signs.append("com.liteloadercc.claude")

    if mac or platform == "win32":
        row["binary"] = metadata(binary)
        try:
            row["integrity_switch"] = switches(binary, mac)
            if not row["integrity_switch"]:
                row["readable"] = False
        except ERRORS:
            row["readable"] = False
        if False in row["integrity_switch"].values():
            flags.add("asar_integrity_disabled")
        if not mac and acl and any(admin_access(p) for p in (binary, asar)):
            signs.append("BUILTIN/Administrators")
    if mac and not row["provisionprofile_present"] and (
        signs or row["loader_present"] or row.get("redirected") or row.get("hash_match") is False
        or False in row["integrity_switch"].values()
    ):
        signs.append("-embedded.provisionprofile")
    if signs:
        flags.add("signature_or_bundle_modified")
    return row


def artifacts(root, anti, network):
    for path in children(root):
        name = path.name.lower()
        if ((name.startswith("anti-check-") and name.endswith((".json", ".pem")))
                or (".observed-" in name and name.endswith(".json"))):
            if item := metadata(path):
                anti.append(item)
    try:
        if linked(root / "logs"):
            return
    except ERRORS:
        return
    logs = [m for p in children(root / "logs") if p.suffix.lower() == ".jsonl"
            and (m := metadata(p))]
    if logs:
        network.append(dict(path=clean_path(str(root / "logs")), count=len(logs),
                            size=sum(m["size"] for m in logs), newest=max(m["mtime"] for m in logs)))


def entry_hash(root, entry, log=None):
    path = Path(entry.replace("\\", "/"))
    if (path.anchor or ".." in path.parts or ":" in entry
            or path.suffix.lower() not in {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".html", ".node"}
            or any(part.lower().startswith(("llcc-network-inspector-", "claude-hwkey-device-registry-"))
                   or part.lower() == "logs" for part in path.parts)):
        return None
    try:
        target = root / path
        with open_regular(target, plugin_root=root, log=log) as stream:
            if os.fstat(stream.fileno()).st_size > 16 * LIMIT:
                return None
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except ERRORS:
        return None


def file_totals(root):
    # An explicit stack also handles deep trees on Python 3.11.
    pending = [root]
    count = size = 0
    while pending:
        for path in children(pending.pop()):
            try:
                if linked(path):
                    continue
                info = path.lstat()
            except ERRORS:
                continue
            if stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif stat.S_ISREG(info.st_mode):
                count += 1
                size += info.st_size
    return count, size


def inventory(home, disabled, anti, network, log):
    for root in children(home):
        try:
            if linked(root) or not root.is_dir():
                continue
        except ERRORS:
            continue
        artifacts(root, anti, network)
        manifest = config(root / "plugin.json", plugin_root=root)
        if not isinstance(manifest.get("id"), str) or not manifest["id"].strip():
            continue
        plugin = {key: clean_text(manifest.get(key)) for key in
                  ("id", "name", "version", "author", "repository", "main", "renderer")}
        for key, field in (("author", "name"), ("repository", "url")):
            if isinstance(manifest.get(key), dict):
                plugin[key] = clean_text(manifest[key].get(field))
        plugin["enabled"] = manifest["id"] not in disabled
        plugin["privilege"] = "main" if plugin["main"] else "renderer" if plugin["renderer"] else "unknown"
        names = {p.name.lower() for p in children(root)}
        kind = plugin["id"].lower()
        if names & {"worker-hook.cjs", "cli-transform.cjs"}:
            kind = "anti-check"
        elif names & {"cli-proxy.cjs", "cli-cert.cjs"}:
            kind = "network-inspector"
        plugin["classification"] = kind if kind in (
            "anti-check", "network-inspector", "devtools-plugin", "liteloader-home") else "unknown"
        plugin["file_count"], plugin["total_size"] = file_totals(root)
        for key in ("main", "renderer"):
            if plugin[key]:
                entry = manifest[key].replace("\\", "/")
                plugin[key + "_sha256"] = None
                if plugin[key] != "[redacted]":
                    plugin[key + "_sha256"] = entry_hash(root, entry, log)
        yield plugin


def absolute(value):
    if not isinstance(value, str) or not value or "\x00" in value or value.startswith(("\\\\", "//")):
        return None
    path = Path(value)
    return path if path.is_absolute() and not path.drive.startswith("\\\\") else None


def msix_apps():
    try:
        import winreg
    except ImportError:
        return []
    keys = (
        (winreg.HKEY_CURRENT_USER, r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications"),
    )
    apps = set()
    for hive, key in keys:
        try:
            with winreg.OpenKey(hive, key) as packages:
                for index in range(winreg.QueryInfoKey(packages)[0]):
                    try:
                        name = winreg.EnumKey(packages, index)
                        if not name.lower().startswith("claude_"):
                            continue
                        with winreg.OpenKey(packages, name) as package:
                            for field in ("PackageRootFolder", "InstallLocation"):
                                try:
                                    root = absolute(winreg.QueryValueEx(package, field)[0])
                                except OSError:
                                    continue
                                if root:
                                    apps.add(root / "app")
                                    break
                    except OSError:
                        continue
        except OSError:
            continue
    return sorted(apps)


def scan(*, home=None, platform=None, env=None, installs=None, data_root=None,
         temp=None, backup=None, config_dir=None, acl=True, windows_apps=None):
    """Override installs with app directories (bundle roots on macOS).

    Pass env={} and explicit roots to isolate a synthetic scan. Set acl=False
    to avoid running the Windows ownership query.
    """
    home = home or Path.home()
    platform = platform or sys.platform
    env = os.environ if env is None else env
    if platform == "win32":
        env = {k.upper(): v for k, v in env.items()}
    # Avoid tempfile's write probe during a read-only inspection.
    temp = temp or next((absolute(env.get(k)) for k in ("TMPDIR", "TEMP", "TMP")
                         if absolute(env.get(k))), home / "AppData/Local/Temp" if platform == "win32" else Path("/tmp"))
    if platform == "win32":
        support = absolute(env.get("APPDATA")) or home / "AppData/Roaming"
    elif platform == "darwin":
        support = home / "Library/Application Support"
    else:
        support = absolute(env.get("XDG_CONFIG_HOME")) or home / ".config"
        backup = backup or Path("/var/lib/liteloadercc/app.asar.original")
    root = data_root or support / "LiteLoaderCC"
    rows, flags = [], set()
    user_dirs = [support / "Claude"]
    if platform == "linux" and support != home / ".config":
        user_dirs.append(home / ".config/Claude")
    devices = [dict(m, marker="Claude-HwKey-device-registry") for folder in user_dirs for p in children(folder)
               if p.name.lower().startswith("claude-hwkey-device-registry-") and (m := metadata(p))]
    if installs is None:
        if platform == "win32":
            installs = msix_apps() if windows_apps is None else []
            if not installs:
                program_files = absolute(env.get("PROGRAMFILES")) or Path("C:/Program Files")
                apps = windows_apps or program_files / "WindowsApps"
                installs = [p / "app" for p in children(apps) if p.name.lower().startswith("claude_")]
        elif platform == "darwin":
            installs = [Path("/Applications/Claude.app"), home / "Applications/Claude.app",
                        home / "Applications/Claude LiteLoader.app"]
        else:
            installs = [Path("/usr/lib/claude-desktop")]
    for base in installs:
        try:
            base.stat()
        except FileNotFoundError:
            continue
        except ERRORS:
            rows.append(dict(path=clean_path(str(base)), readable=False))
            continue
        rows.append(inspect_install(base, platform, acl, devices, flags))
    status = "clean" if rows else "not_installed"
    if any(not row["readable"] for row in rows):
        status = "unreadable"
    if flags:
        status = "tampered"

    backups = [m for p in [backup, root / "backup.noindex/Claude.original", *children(root / "backup")]
               if p and (m := metadata(p))]
    present = bool(metadata(root) or backups)
    if present:
        flags.add("liteloader_data_present")
    settings = config(root / "settings.json")
    folder = config_dir or absolute(env.get("CLAUDE_CONFIG_DIR")) or home / ".claude"
    configured = obj(config(folder / "settings.json", jsonc=True).get("env"))
    if platform == "win32":
        configured = {k.upper(): v for k, v in configured.items()}
    sources = [env, configured]
    variables = sorted({key for source in sources for key in
                        (*TELEMETRY, *PROXIES, "CLAUDE_PLUGIN_HOME", "LITELOADERCC_LOG") if source.get(key)})
    telemetry = [key for key in variables if key in TELEMETRY]
    proxy = bool(settings.get("proxy") or settings.get("proxyUrl") or set(variables).intersection(PROXIES))
    if telemetry:
        flags.add("telemetry_opt_out_configured")
    if proxy or "CLAUDE_PLUGIN_HOME" in variables or "LITELOADERCC_LOG" in variables or settings.get("pluginHome"):
        flags.add("plugin_home_or_proxy_configured")
    configured_home = absolute(settings.get("pluginHome"))
    plugin_home = absolute(env.get("CLAUDE_PLUGIN_HOME")) or configured_home or root / "plugins"
    log = absolute(env.get("LITELOADERCC_LOG"))
    host = (config(root / "plugin-host.json")
            or config(plugin_home / "plugin-host.json", plugin_root=plugin_home))
    disabled = host.get("disabled", host.get("disabledPlugins", []))
    anti, network = [], []
    artifacts(root, anti, network)
    plugins = list(inventory(plugin_home, disabled if isinstance(disabled, list) else [], anti, network, log))
    for path in children(temp):
        if path.name.lower().startswith("llcc-network-inspector-") and (item := metadata(path)):
            item["pem_count"] = sum(p.suffix.lower() == ".pem" for p in children(path))
            network.append(item)
    logs = [m for p in (root / "plugin-host.log", root / "liteloadercc-loader.log",
                        log) if p and (m := metadata(p))]
    if any(p["main"] for p in plugins):
        flags.add("plugin_main_process_code")
    if anti:
        flags.add("anticheck_artifacts_present")
    if network:
        flags.add("network_inspector_artifacts_present")
    if status in ("clean", "not_installed") and (present or plugins or anti or network or logs):
        status = "modified"
    summary = dict(status=status, installs=rows, plugins=plugins, backups=backups, logs=logs,
                   liteloader_data_present=present, data_root=clean_path(str(root)) if present else None,
                   anticheck_artifacts=anti, network_inspector_artifacts=network,
                   device_check_artifacts=devices, settings_side_effects=dict(
                       variables=variables, proxy_configured=proxy, telemetry_with_loader=bool(telemetry and present),
                       configured_plugin_home=clean_path(str(configured_home)) if configured_home else None,
                       plugin_home=clean_path(str(plugin_home)) if present or plugins or settings.get("pluginHome")
                       or env.get("CLAUDE_PLUGIN_HOME") else None))
    return summary, [make_finding(fid, severity, "Desktop Agent Integrity", title)
                     for key, (fid, severity, title) in FINDINGS.items() if key in flags]


FINDINGS = {
    "entry_redirected": (
        "claude.desktop.entry_redirected", "high",
        "Claude Desktop starts a different ASAR entry point"),
    "plugin_loader_present": (
        "claude.desktop.plugin_loader_present", "high",
        "Claude Desktop contains a plugin loader"),
    "asar_integrity_disabled": (
        "claude.desktop.asar_integrity_disabled", "high",
        "Electron ASAR validation is disabled"),
    "asar_hash_mismatch": (
        "claude.desktop.asar_hash_mismatch", "high",
        "The ASAR header differs from the bundle hash"),
    "signature_or_bundle_modified": (
        "claude.desktop.signature_or_bundle_modified", "medium",
        "Claude Desktop has unusual bundle or ownership markers"),
    "liteloader_data_present": (
        "claude.desktop.liteloader_data_present", "medium",
        "LiteLoaderCC data or backups are present"),
    "plugin_main_process_code": (
        "claude.desktop.plugin_main_process_code", "high",
        "A plugin declares main process code"),
    "anticheck_artifacts_present": (
        "claude.desktop.anticheck_artifacts_present", "high",
        "AntiCheck artifacts are present"),
    "network_inspector_artifacts_present": (
        "claude.desktop.network_inspector_artifacts_present", "high",
        "NetworkInspector artifacts are present"),
    "telemetry_opt_out_configured": (
        "claude.settings.telemetry_opt_out_configured", "low",
        "Claude telemetry preferences are configured"),
    "plugin_home_or_proxy_configured": (
        "claude.settings.plugin_home_or_proxy_configured", "low",
        "Claude plugin or proxy settings are configured"),
}

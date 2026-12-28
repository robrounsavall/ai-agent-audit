"""Read-only checks for installed Claude Desktop code and persisted traces."""

import json
import os
import plistlib
import re
import stat
import struct
import sys
from pathlib import Path
from xml.parsers.expat import ExpatError

from xml.etree import ElementTree

from common import _hash_path, make_finding, redaction_disabled, sanitize_text

try:
    import winreg
except ImportError:
    winreg = None

INDICATORS = ("device_check_token", "heavyWorkWorker", "umber-finch")
CHUNK = 128 * 1024
MAX_SCAN = 256 * 1024 * 1024
MAX_HEADER = 64 * 1024 * 1024
KEY_PREFIX = "claude-hwkey-device-registry-"


def _local(value):
    if not value or str(value).replace("\\", "/").startswith("//") or "\0" in str(value):
        return None
    path = Path(value)
    return path if path.is_absolute() and ".." not in path.parts else None


def _link(info):
    if stat.S_ISLNK(info.st_mode):
        return True
    if not hasattr(info, "st_reparse_tag"):
        return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    return info.st_reparse_tag in (
        getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
        getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
    )


def _directory(path):
    try:
        info = path.lstat()
        return stat.S_ISDIR(info.st_mode) and not _link(info)
    except (FileNotFoundError, NotADirectoryError):
        return False


def _entries(path):
    with os.scandir(path) as entries:
        for index, entry in enumerate(entries):
            if index >= 4096:
                raise OSError("directory limit")
            info = entry.stat(follow_symlinks=False)
            if not _link(info):
                yield Path(entry.path), info


def _split(name):
    return "_split." in name.lower() or "_~_" in name.lower()


def _packages():
    if winreg is None:
        return
    for hive, key in (
        (winreg.HKEY_CURRENT_USER, r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications"),
    ):
        try:
            with winreg.OpenKey(hive, key) as packages:
                for i in range(4096):
                    name = winreg.EnumKey(packages, i)
                    if not name.lower().startswith("claude") or _split(name):
                        continue
                    try:
                        with winreg.OpenKey(packages, name) as package:
                            for field in ("PackageRootFolder", "InstallLocation", "Path"):
                                try:
                                    value = winreg.QueryValueEx(package, field)[0]
                                except OSError:
                                    continue
                                if isinstance(value, str) and (root := _local(value)):
                                    yield (root.parent if root.name.lower() == "appxmanifest.xml" else root), name
                                    break
                    except OSError:
                        continue
        except OSError:
            continue


def _roots(platform, env, home, installs, data):
    packages = {}
    partial = False
    if platform.startswith("win"):
        local = _local(env.get("LOCALAPPDATA"))
        programs = _local(env.get("ProgramFiles") or env.get("PROGRAMFILES"))
        if data is None:
            data = [p / "Claude" for p in (_local(env.get("APPDATA")), local) if p]
            if local:
                try:
                    base = local / "Packages"
                    if _directory(base):
                        for package, info in _entries(base):
                            if not package.name.lower().startswith("claude_") or not stat.S_ISDIR(info.st_mode):
                                continue
                            cache = package / "LocalCache"
                            if _directory(cache):
                                for branch in ("Roaming", "Local"):
                                    if _directory(cache / branch):
                                        data.append(cache / branch / "Claude")
                except OSError:
                    partial = True
        if installs is None:
            installs = []
            if local:
                installs.extend([local / "AnthropicClaude", local / "Programs/claude", local / "Programs/Claude"])
            if programs:
                installs.append(programs / "Claude")
                store = programs / "WindowsApps"
                try:
                    if _directory(store):
                        installs.extend(p for p, s in _entries(store)
                                        if p.name.lower().startswith("claude") and stat.S_ISDIR(s.st_mode))
                except OSError:
                    pass
            packages.update(_packages())
            installs.extend(packages)
    elif platform in ("darwin", "macos"):
        if installs is None:
            installs = [Path("/Applications/Claude.app")]
            if home:
                installs.append(home / "Applications/Claude.app")
        if data is None:
            data = [home / "Library/Application Support/Claude", home / "Library/Logs/Claude"] if home else []
    else:
        if installs is None:
            installs = [Path("/usr/lib/claude-desktop"), Path("/opt/Claude")]
            if home:
                installs.append(home / ".local/share/claude-desktop")
        if data is None:
            data = [home / ".config/Claude"] if home else []
    roots = dict.fromkeys(p for v in installs if (p := _local(v)) and not _split(p.name))
    return roots, dict.fromkeys(p for v in data if (p := _local(v))), packages, partial


def _archive_entries(header):
    # Limit object allocation before decoding densely packed JSON.
    if header.count(b"{") + header.count(b"[") > 250_000 or header.count(b",") > 1_000_000:
        raise ValueError("directory limit")
    matches = []
    hits = set()
    tree = json.loads(header.decode("utf-8"))
    stack = [(tree["files"], 0)]
    while stack:
        files, depth = stack.pop()
        if depth > 48 or not isinstance(files, dict):
            raise ValueError("invalid directory")
        for name, node in files.items():
            if not isinstance(node, dict):
                raise ValueError("invalid entry")
            if "files" in node:
                stack.append((node["files"], depth + 1))
            for token in INDICATORS:
                if token in name:
                    hits.add(token)
                    if len(matches) >= 64:
                        continue
                    # A directory entry is a basename. Never emit embedded paths.
                    entry = name if len(name) <= 240 and name.isprintable() and not (
                        "/" in name or "\\" in name
                    ) else token
                    matches.append({"indicator": token, "entry": entry})
    return matches, hits, tree["files"].get("package.json")


MAX_METADATA = 1024 * 1024
MAX_LOG = 32 * 1024 * 1024
MAX_LOG_FILES = 32
LOG_MARKERS = ("umber-finch", "device_check_token")


def _version(value):
    if isinstance(value, str) and len(value) <= 32 and re.fullmatch(r"[0-9]+(?:[.][0-9]+)+", value):
        return value
    return None


def _install_version(root, app, package):
    if app.name.lower().startswith("app-") and (version := _version(app.name[4:])):
        return version, "app_folder"
    for name in (package, root.name):
        match = re.fullmatch(r"claude_([0-9.]+)_.*", name, re.I)
        if match and (version := _version(match[1])):
            return version, "msix_folder" if name == root.name else "msix_registry"
    for path in (app / "AppxManifest.xml", app / "Contents/Info.plist"):
        try:
            if not _directory(path.parent):
                continue
            info = path.lstat()
            if _link(info) or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_METADATA:
                continue
            with path.open("rb") as stream:
                raw = stream.read(MAX_METADATA + 1)
            if len(raw) > MAX_METADATA:
                continue
            if path.suffix == ".plist":
                plist = plistlib.loads(raw)
                value = plist.get("CFBundleShortVersionString") if isinstance(plist, dict) else None
                if not _version(value) and isinstance(plist, dict):
                    value = plist.get("CFBundleVersion")
            else:
                xml = ElementTree.fromstring(raw)
                identity = xml.find("{*}Identity")
                value = identity.get("Version") if identity is not None else None
            if version := _version(value):
                return version, path.name
        except (OSError, ValueError, AttributeError, TypeError, OverflowError, RecursionError,
                plistlib.InvalidFileException, ExpatError, ElementTree.ParseError, LookupError):
            continue
    return None, None


def _package_version(stream, node, start, size):
    if not isinstance(node, dict) or node.get("unpacked") or "link" in node:
        return None
    offset, length = node.get("offset"), node.get("size")
    if (not re.fullmatch("[0-9]{1,16}", str(offset)) or type(length) is not int
            or not 0 < length <= MAX_METADATA or start + int(offset) + length > size):
        return None
    stream.seek(start + int(offset))
    try:
        raw = stream.read(length)
        if len(raw) != length:
            return None
        package = json.loads(raw)
        return _version(package.get("version")) if isinstance(package, dict) else None
    except (ValueError, RecursionError):
        return None


def _log_matches(path, size):
    counts = dict.fromkeys(LOG_MARKERS, 0)
    remaining = min(size, MAX_LOG)
    tail = b""
    overlap = max(map(len, LOG_MARKERS)) - 1
    with path.open("rb") as stream:
        while remaining:
            chunk = stream.read(min(CHUNK, remaining))
            if not chunk:
                raise OSError("short log read")
            remaining -= len(chunk)
            for marker in counts:
                prefix = tail[-(len(marker) - 1):] if len(marker) > 1 else b""
                counts[marker] += (prefix + chunk).count(marker.encode())
            tail = (tail + chunk)[-overlap:] if overlap else b""
    return [key for key in counts if counts[key]], sum(counts.values())


def _content_matches(block, result):
    for token in INDICATORS:
        if token not in result["content_matches"] and token.encode() in block:
            result["content_matches"].append(token)
            result["indicators"][token] = True


def _asar(path, size, result):
    result["present"] = True
    # The outer pickle holds the size of the inner, padded string pickle.
    with path.open("rb") as stream:
        prefix = stream.read(16)
        if len(prefix) != 16:
            return
        outer, total, payload, length = struct.unpack("<4I", prefix)
        if (outer != 4 or total != payload + 4 or total % 4
                or not 0 < length <= payload - 4 <= length + 3
                or total > MAX_HEADER or total + 8 > min(size, MAX_SCAN)):
            return
        try:
            header = stream.read(length)
            if len(header) != length:
                return
            result["matched_entries"], hits, package = _archive_entries(header)
            for token in hits:
                result["indicators"][token] = True
            _content_matches(header, result)
            del header
        except (ValueError, KeyError, TypeError, RecursionError):
            return
        version = _package_version(stream, package, 8 + total, size)
        stream.seek(8 + total)
        remaining = min(size, MAX_SCAN) - 8 - total
        tail = b""
        overlap = max(map(len, INDICATORS)) - 1
        while remaining > 0:
            chunk = stream.read(min(remaining, CHUNK))
            if not chunk:
                return
            remaining -= len(chunk)
            block = tail + chunk
            _content_matches(block, result)
            tail = block[-overlap:]
        result["readable"] = size <= MAX_SCAN
        return version


def scan_device_check(*, platform=None, env=None, home=None, install_roots=None, data_roots=None):
    platform = (platform or sys.platform).lower()
    env = os.environ if env is None else env
    home = _local(home if home is not None else env.get("USERPROFILE") or env.get("HOME"))
    roots, dirs, packages, partial = _roots(platform, env, home, install_roots, data_roots)

    redact = not redaction_disabled()

    def display(path):
        if redact:
            return _hash_path(str(path))
        for profile in (home, _local(env.get("USERPROFILE")), _local(env.get("HOME"))):
            if profile and path.is_relative_to(profile):
                return str(Path("~") / path.relative_to(profile))
        parts = path.parts
        if len(parts) >= 3 and parts[1].lower() in ("users", "home"):
            path = Path("~", *parts[3:])
        return str(path)

    def metadata(path, info):
        return dict(name=path.name, path=display(path), size=info.st_size, mtime=info.st_mtime)

    installs = []
    keys = {"count": 0, "files": [], "data_dirs_checked": []}
    artifacts = set()
    incomplete = len(roots) > 64
    seen = set()

    families = {}
    unresolved_families = set()

    def inspect(folder, install, base, budget, depth=0):
        for path, info in _entries(folder):
            budget[0] -= 1
            if budget[0] < 0:
                raise OSError("resource limit")
            name = path.name.lower()
            if name.startswith("umber-finch") and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                install["umber_finch_files"].append(metadata(path, info))
                relative = path.name if redact else path.relative_to(base).as_posix()
                install["artifacts"].append(sanitize_text("resources/" + relative))
            elif stat.S_ISDIR(info.st_mode) and depth < 3:
                try:
                    inspect(path, install, base, budget, depth + 1)
                except OSError:
                    install["readable"] = False
                    if budget[0] < 0:
                        raise
            elif depth == 0 and name == "app.asar" and stat.S_ISREG(info.st_mode):
                archive = install["asar"]
                archive["path"] = display(path)
                try:
                    version = _asar(path, info.st_size, archive)
                except OSError:
                    install["readable"] = False
                    continue
                if version and not install["version"]:
                    install.update(version=version, version_source="app.asar/package.json")
                markers = archive["indicators"]
                # heavyWorkWorker also ships in builds without the scanner, so it
                # counts only as supporting context next to a scanner marker.
                scanner = bool(install["umber_finch_files"] or markers["umber-finch"]
                               or markers["device_check_token"])
                install["artifacts"].extend("app.asar:" + k for k, v in markers.items()
                                            if v and (scanner or k != "heavyWorkWorker"))
                if not archive["readable"]:
                    install["readable"] = False

    for root in list(roots)[:64]:
        package = packages.get(root, "")
        readable = True
        marker = False
        unresolved = False
        folders = []
        try:
            if not _directory(root):
                continue
            for path, info in _entries(root):
                accessible = True
                name = path.name.lower()
                if stat.S_ISREG(info.st_mode) and name in ("appxmanifest.xml", "claude.exe"):
                    marker = True
                if not stat.S_ISDIR(info.st_mode):
                    continue
                if name == "resources":
                    folder = path
                elif name in ("app", "contents") or name.startswith("app-"):
                    if name == "contents":
                        marker |= any(p.name == "Info.plist" and stat.S_ISREG(i.st_mode)
                                      for p, i in _entries(path))
                    folder = path / ("Resources" if name == "contents" else "resources")
                    try:
                        if not _directory(folder):
                            continue
                    except OSError:
                        # Keep the version in the ranking even if its resources are restricted.
                        accessible = False
                else:
                    continue
                folders.append((folder, accessible))
                if len(folders) > 32:
                    unresolved = True
                    break
        except OSError:
            readable = False
            unresolved = bool(folders)
        incomplete |= unresolved
        if not folders and readable and not marker:
            continue
        for folder, accessible in folders[:32] or [(None, readable)]:
            if folder and folder in seen:
                continue
            seen.add(folder)
            archive = dict(present=False, readable=False, indicators=dict.fromkeys(INDICATORS, False),
                           matched_entries=[], content_matches=[])
            app = folder.parent if folder and folder.parent.name.lower().startswith("app-") else root
            version, source = _install_version(root, app, package)
            install = dict(path=display(app), platform=platform, readable=accessible,
                           version=version, version_source=source,
                           umber_finch_files=[], asar=archive, artifacts=[])
            installs.append(install)
            if folder and accessible:
                try:
                    inspect(folder, install, folder, [16384])
                except OSError:
                    install["readable"] = False
            family = ("root", root)
            if app.name.lower().startswith("app-"):
                family = ("squirrel", app.parent)
            else:
                for name in (package, root.name):
                    match = re.fullmatch(r"claude_[^_]+_(.+)", name.lower())
                    if match:
                        family = ("msix", match[1])
                        break
            families.setdefault(family, []).append(install)
            if unresolved or (len(roots) > 64 and family[0] == "msix"):
                unresolved_families.add(family)

    def rank(item):
        return tuple(map(int, item["version"].split("."))) if item["version"] else ()

    older = False
    uncertain = False
    for family, group in families.items():
        highest = max(map(rank, group))
        ambiguous = family in unresolved_families or (len(group) > 1 and not all(map(rank, group)))
        uncertain |= ambiguous
        for item in group:
            if ambiguous:
                item["state"] = "undetermined"
            elif rank(item) < highest:
                item["state"] = "superseded"
                older |= bool(item["artifacts"])
                partial |= not item["readable"]
            else:
                item["state"] = "current"
                artifacts.update(item["artifacts"])
                incomplete |= not item["readable"]
    installs.sort(key=rank, reverse=True)
    incomplete |= uncertain

    log_hits = []
    logs = []
    partial |= len(dirs) > 64
    for directory in list(dirs)[:64]:
        for folder in (directory, directory / "logs"):
            try:
                if not _directory(folder):
                    if folder == directory:
                        break
                    continue
                if folder == directory:
                    keys["data_dirs_checked"].append(display(directory))
                for path, info in _entries(folder):
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    name = path.name.lower()
                    if name.startswith(KEY_PREFIX):
                        if folder == directory:
                            keys["files"].append(metadata(path, info))
                    elif name.startswith("main") and name.endswith(".log"):
                        logs.append((path, info))
            except OSError:
                partial = True
                if folder == directory:
                    break
    logs.sort(key=lambda pair: (pair[0].name.lower() != "main.log", str(pair[0])))
    partial |= len(logs) > MAX_LOG_FILES
    for path, info in logs[:MAX_LOG_FILES]:
        partial |= info.st_size > MAX_LOG
        try:
            markers, matches = _log_matches(path, info.st_size)
        except OSError:
            partial = True
            continue
        if matches:
            log_hits.append(dict(metadata(path, info), markers=markers, matches=matches))
    keys["count"] = len(keys["files"])
    remnants = []
    if older:
        remnants.append("Older install folders still on disk")
    if log_hits:
        remnants.append("main*.log")
    if keys["count"]:
        remnants.append("Claude-HwKey-device-registry-*")
    findings = []
    if artifacts:
        status = "detected"
        findings.append(make_finding(
            "claude.device_check.present", "low", "Cross-Agent Visibility",
            "Claude Desktop device-check artifacts detected",
            sample_redacted=", ".join(sorted(artifacts)[:8]),
        ))
    elif incomplete:
        status = "unreadable"
    elif installs:
        status = "not_detected"
    else:
        status = "not_installed"
    if remnants:
        findings.append(make_finding(
            "claude.device_check.leftover_remnants", "low", "Cross-Agent Visibility",
            "Claude Desktop device-check remnants found",
            sample_redacted=", ".join(remnants),
        ))
    leftover = dict(status="present" if remnants else "unreadable" if partial else "none",
                    artifacts=remnants, log_hits=log_hits, hardware_keys=keys)
    return dict(status=status, version_uncertain=uncertain, installs=installs, hardware_keys=keys,
                active_scanner=dict(status=status, artifacts=sorted(artifacts)),
                leftover_remnants=leftover,
                artifacts_found=sorted(artifacts)), findings

"""Read-only visibility for claude.ai web storage keys and Sift host markers."""

import json
import os
import re
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from common import _hash_path, make_finding, redaction_disabled

SIFT_HOST = "s-cdn.anthropic.com"
SUMMIT = "cai_glistening_summit"
SUMMIT_NEXT = "cai_glistening_summit.next"
MAX_FILE = 256 * 1024 * 1024
MAX_FILES = 4096
LOCK_NAMES = {"lock"}

LS_KEY = re.compile(rb"^_((?:https?|chrome-extension)[^\x00]*)\x00\x01(.*)$", re.S)
FLAG_NAME = re.compile(r"^(?:persisted\.[a-z0-9_.\-]*?:|spa:)?(cai_[a-z0-9_]+)", re.I)
SUMMIT_NAME = re.compile(r"cai_glistening_summit(?:\.[a-z0-9_]+)?", re.I)
SIFT_NAME = re.compile(r"(?:^|[.:_\-])sift(?:$|[.:_\-])|^__ssid$", re.I)
CLAUDE_ORIGIN = re.compile(r"^https://(?:[a-z0-9\-]+\.)*(?:claude\.ai|claude\.com)$", re.I)


def _link(info):
    if stat.S_ISLNK(info.st_mode):
        return True
    if not hasattr(info, "st_reparse_tag"):
        return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    return info.st_reparse_tag in (
        getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
        getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
    )


def _iso(ts):
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def _varint(buf, i):
    shift = 0
    result = 0
    while True:
        c = buf[i]
        i += 1
        result |= (c & 0x7F) << shift
        if not c & 0x80:
            return result, i
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def _snappy(buf):
    expected, i = _varint(buf, 0)
    out = bytearray()
    n = len(buf)
    while i < n:
        tag = buf[i]
        i += 1
        kind = tag & 3
        if kind == 0:
            ln = tag >> 2
            if ln >= 60:
                nb = ln - 59
                ln = int.from_bytes(buf[i:i + nb], "little")
                i += nb
            ln += 1
            out += buf[i:i + ln]
            i += ln
            continue
        if kind == 1:
            ln = ((tag >> 2) & 7) + 4
            off = ((tag >> 5) << 8) | buf[i]
            i += 1
        elif kind == 2:
            ln = (tag >> 2) + 1
            off = int.from_bytes(buf[i:i + 2], "little")
            i += 2
        else:
            ln = (tag >> 2) + 1
            off = int.from_bytes(buf[i:i + 4], "little")
            i += 4
        if off == 0 or off > len(out):
            raise ValueError("bad snappy copy")
        start = len(out) - off
        for k in range(ln):
            out.append(out[start + k])
    if len(out) != expected:
        raise ValueError("snappy length mismatch")
    return bytes(out)


def _block(data, off, size):
    raw = data[off:off + size]
    if off + size >= len(data):
        raise ValueError("block out of range")
    if data[off + size] == 1:
        return _snappy(raw)
    return raw


def _block_entries(block):
    restarts = int.from_bytes(block[-4:], "little")
    end = len(block) - 4 - 4 * restarts
    i = 0
    key = b""
    while i < end:
        shared, i = _varint(block, i)
        non_shared, i = _varint(block, i)
        vlen, i = _varint(block, i)
        key = key[:shared] + block[i:i + non_shared]
        i += non_shared
        value = block[i:i + vlen]
        i += vlen
        yield key, value


def ldb_records(data):
    footer = data[-48:]
    i = 0
    _, i = _varint(footer, i)
    _, i = _varint(footer, i)
    index_off, i = _varint(footer, i)
    index_size, i = _varint(footer, i)
    index = _block(data, index_off, index_size)
    out = []
    for _, handle in _block_entries(index):
        j = 0
        off, j = _varint(handle, j)
        size, j = _varint(handle, j)
        out.extend((k, v) for k, v in _block_entries(_block(data, off, size)))
    return out


def _log_payloads(data):
    for base in range(0, len(data), 32768):
        blk = data[base:base + 32768]
        i = 0
        pending = bytearray()
        while i + 7 <= len(blk):
            ln = int.from_bytes(blk[i + 4:i + 6], "little")
            kind = blk[i + 6]
            if kind == 0:
                break
            frag = blk[i + 7:i + 7 + ln]
            i += 7 + ln
            if kind == 1:
                yield bytes(frag)
            elif kind == 2:
                pending = bytearray(frag)
            elif kind == 3:
                pending += frag
            elif kind == 4:
                pending += frag
                yield bytes(pending)


def _batch(record):
    if len(record) < 12:
        return
    count = int.from_bytes(record[8:12], "little")
    i = 12
    for _ in range(count):
        if i >= len(record):
            return
        kind = record[i]
        i += 1
        klen, i = _varint(record, i)
        key = record[i:i + klen]
        i += klen
        value = b""
        if kind == 1:
            vlen, i = _varint(record, i)
            value = record[i:i + vlen]
            i += vlen
        yield key, value


class _Reader:
    def __init__(self):
        self.temp = None
        self.copied = 0

    def read(self, path):
        try:
            with open(path, "rb") as fh:
                return fh.read(), "direct"
        except OSError:
            pass
        try:
            if self.temp is None:
                self.temp = Path(tempfile.mkdtemp(prefix="aiscan-web-visibility-"))
            target = self.temp / f"{self.copied}_{path.name}"
            with open(path, "rb") as src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
            self.copied += 1
            return target.read_bytes(), "copy"
        except OSError:
            return None, "locked_or_unreadable"

    def close(self):
        if self.temp is None:
            return
        try:
            for child in self.temp.iterdir():
                child.unlink()
            self.temp.rmdir()
        except OSError:
            pass
        self.temp = None


def _decode_value_name(raw):
    if not raw:
        return ""
    if raw[0] == 0:
        return raw[1:].decode("utf-16-le", "replace")
    if raw[0] == 1:
        return raw[1:].decode("latin1")
    return raw.decode("latin1", "replace")


def _leveldb_files(folder):
    files = []
    try:
        with os.scandir(folder) as entries:
            for n, entry in enumerate(entries):
                if n >= MAX_FILES:
                    break
                name = entry.name
                if name.lower() in LOCK_NAMES:
                    continue
                if name.endswith(".ldb") or (name.endswith(".log") and not name.upper().startswith("LOG")):
                    files.append(Path(entry.path))
    except OSError:
        return None
    return sorted(files)


def local_storage_keys(folder, reader):
    files = _leveldb_files(Path(folder))
    result = {"present": files is not None, "files": 0, "unreadable": 0, "copied": 0, "origins": {}}
    if files is None:
        return result
    for path in files:
        try:
            if path.stat().st_size > MAX_FILE:
                result["unreadable"] += 1
                continue
        except OSError:
            result["unreadable"] += 1
            continue
        data, mode = reader.read(path)
        if data is None:
            result["unreadable"] += 1
            continue
        if mode == "copy":
            result["copied"] += 1
        try:
            if path.suffix == ".ldb":
                records = ldb_records(data)
            else:
                records = [r for payload in _log_payloads(data) for r in _batch(payload)]
        except Exception:
            result["unreadable"] += 1
            continue
        result["files"] += 1
        mtime = _iso(path.stat().st_mtime)
        for key, _ in records:
            m = LS_KEY.match(key)
            if not m:
                continue
            origin = m.group(1).decode("latin1", "replace")
            if not CLAUDE_ORIGIN.match(origin):
                continue
            name = _decode_value_name(m.group(2))
            slot = result["origins"].setdefault(origin, {})
            prev = slot.get(name)
            if prev is None or mtime > prev:
                slot[name] = mtime
    return result


def _summarize_origin(names):
    flags = {}
    summit = []
    sift = []
    for name, mtime in names.items():
        m = FLAG_NAME.match(name)
        if m:
            flag = m.group(1).lower()
            if flag not in flags or mtime > flags[flag]:
                flags[flag] = mtime
        for hit in SUMMIT_NAME.findall(name):
            summit.append({"key": hit.lower(), "file_mtime": mtime})
        if SIFT_NAME.search(name):
            sift.append({"key": name[:80], "file_mtime": mtime})
    return {
        "key_count": len(names),
        "feature_flag_keys": [{"key": k, "file_mtime": v} for k, v in sorted(flags.items())],
        "glistening_summit_keys": sorted(summit, key=lambda x: x["key"]),
        "sift_named_keys": sorted(sift, key=lambda x: x["key"]),
    }


def indexeddb_markers(folder, reader):
    folder = Path(folder)
    result = {"present": folder.is_dir(), "origins": []}
    if not folder.is_dir():
        return result
    try:
        children = sorted(p for p in folder.iterdir() if p.is_dir())
    except OSError:
        result["unreadable"] = True
        return result
    for child in children[:MAX_FILES]:
        low = child.name.lower()
        if not (("claude.ai" in low or "claude.com" in low) and low.endswith(".indexeddb.leveldb")):
            continue
        entry = {"origin_dir": child.name, "files": 0, "unreadable": 0,
                 "glistening_summit": False, "s_cdn": False, "feature_flag_keys": []}
        flags = set()
        for path in _leveldb_files(child) or []:
            data, _ = reader.read(path)
            if data is None:
                entry["unreadable"] += 1
                continue
            try:
                if path.suffix == ".ldb":
                    records = ldb_records(data)
                else:
                    records = [r for payload in _log_payloads(data) for r in _batch(payload)]
            except Exception:
                entry["unreadable"] += 1
                continue
            entry["files"] += 1
            for key, value in records:
                blob = (key + b"\x00" + value).replace(b"\x00", b"").lower()
                if SUMMIT.encode() in blob:
                    entry["glistening_summit"] = True
                if SIFT_HOST.encode() in blob:
                    entry["s_cdn"] = True
                for m in re.finditer(rb"cai_[a-z0-9_]{2,60}", blob):
                    flags.add(m.group(0).decode("latin1"))
        entry["feature_flag_keys"] = sorted(flags)[:200]
        try:
            entry["mtime"] = _iso(child.stat().st_mtime)
        except OSError:
            entry["mtime"] = ""
        result["origins"].append(entry)
    return result


def network_state_marker(path, reader):
    path = Path(path)
    result = {"present": path.is_file(), "s_cdn_listed": False}
    if not path.is_file():
        return result
    data, _ = reader.read(path)
    if data is None:
        result["unreadable"] = True
        return result
    result["s_cdn_listed"] = SIFT_HOST.encode() in data.lower()
    try:
        result["mtime"] = _iso(path.stat().st_mtime)
        parsed = json.loads(data.decode("utf-8", "replace"))
        servers = parsed.get("net", {}).get("http_server_properties", {}).get("servers", [])
        hosts = []
        for item in servers if isinstance(servers, list) else []:
            server = item.get("server") if isinstance(item, dict) else None
            if isinstance(server, str):
                hosts.append(server.split(":")[0].lower())
        result["s_cdn_listed"] = SIFT_HOST in hosts or result["s_cdn_listed"]
        result["server_count"] = len(hosts)
    except (ValueError, AttributeError):
        pass
    return result


def cache_markers(folder, reader):
    folder = Path(folder)
    result = {"present": folder.is_dir(), "files_checked": 0, "unreadable": 0,
              "s_cdn_files": 0, "s_cdn_beacon_files": 0, "newest_mtime": ""}
    if not folder.is_dir():
        return result
    candidates = []
    for sub in (folder / "Cache_Data", folder):
        if sub.is_dir():
            try:
                candidates.extend(p for p in sub.iterdir() if p.is_file())
            except OSError:
                result["unreadable"] += 1
    seen = set()
    for path in candidates[:MAX_FILES]:
        if path in seen or path.name.lower() in LOCK_NAMES or path.name.lower().startswith("cookies"):
            continue
        seen.add(path)
        try:
            if path.stat().st_size > MAX_FILE:
                continue
        except OSError:
            continue
        data, _ = reader.read(path)
        if data is None:
            result["unreadable"] += 1
            continue
        result["files_checked"] += 1
        low = data.lower()
        if SIFT_HOST.encode() in low:
            result["s_cdn_files"] += 1
            if re.search(rb"s-cdn\.anthropic\.com/images/", low):
                result["s_cdn_beacon_files"] += 1
            m = _iso(path.stat().st_mtime)
            if m > result["newest_mtime"]:
                result["newest_mtime"] = m
    return result


def _desktop_data_dirs(platform, env, home):
    dirs = []
    if platform.startswith("win"):
        for base in (env.get("APPDATA"), env.get("LOCALAPPDATA")):
            if base:
                dirs.append(Path(base) / "Claude")
        local = env.get("LOCALAPPDATA")
        if local:
            packages = Path(local) / "Packages"
            try:
                for p in packages.iterdir():
                    if p.name.lower().startswith("claude_") and p.is_dir():
                        for branch in ("Roaming", "Local"):
                            dirs.append(p / "LocalCache" / branch / "Claude")
            except OSError:
                pass
    elif platform == "darwin":
        dirs.append(home / "Library/Application Support/Claude")
    else:
        config = env.get("XDG_CONFIG_HOME")
        dirs.append((Path(config) if config else home / ".config") / "Claude")
    return list(dict.fromkeys(dirs))


def _browser_roots(platform, env, home):
    if platform.startswith("win"):
        local = Path(env.get("LOCALAPPDATA") or home / "AppData/Local")
        roaming = Path(env.get("APPDATA") or home / "AppData/Roaming")
        roots = {
            "chrome": [local / "Google/Chrome/User Data"],
            "edge": [local / "Microsoft/Edge/User Data"],
            "brave": [local / "BraveSoftware/Brave-Browser/User Data"],
        }
        firefox = [roaming / "Mozilla/Firefox/Profiles"]
    elif platform == "darwin":
        base = home / "Library/Application Support"
        roots = {
            "chrome": [base / "Google/Chrome"],
            "edge": [base / "Microsoft Edge"],
            "brave": [base / "BraveSoftware/Brave-Browser"],
        }
        firefox = [base / "Firefox/Profiles"]
    else:
        config = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
        roots = {
            "chrome": [config / "google-chrome", config / "chromium"],
            "edge": [config / "microsoft-edge"],
            "brave": [config / "BraveSoftware/Brave-Browser"],
        }
        firefox = [home / ".mozilla/firefox"]
    return roots, firefox


def _profiles(root):
    try:
        return sorted(p for p in root.iterdir()
                      if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile ")))
    except OSError:
        return []


def scan_web_visibility(*, platform=None, env=None, home=None, include_browsers=False):
    platform = (platform or sys.platform).lower()
    env = os.environ if env is None else env
    home = Path(home or env.get("USERPROFILE") or env.get("HOME") or Path.home())
    redact = not redaction_disabled()

    def display(path):
        path = Path(path)
        if redact:
            return _hash_path(str(path))
        try:
            return str(Path("~") / path.relative_to(home))
        except ValueError:
            return path.name

    reader = _Reader()
    findings = []
    desktop = []
    try:
        for data in _desktop_data_dirs(platform, env, home):
            if not data.is_dir():
                continue
            ls = local_storage_keys(data / "Local Storage" / "leveldb", reader)
            origins = {o: _summarize_origin(names) for o, names in sorted(ls["origins"].items())}
            entry = {
                "path": display(data),
                "local_storage": {"present": ls["present"], "files_read": ls["files"],
                                  "unreadable_files": ls["unreadable"], "origins": origins},
                "indexeddb": indexeddb_markers(data / "IndexedDB", reader),
                "network_state": network_state_marker(data / "Network" / "Network Persistent State", reader),
                "cache": cache_markers(data / "Cache", reader),
            }
            desktop.append(entry)

        browsers = {"checked": False, "profiles": []}
        if include_browsers:
            browsers["checked"] = True
            roots, firefox = _browser_roots(platform, env, home)
            for browser, paths in roots.items():
                for root in paths:
                    if not root.is_dir():
                        continue
                    for profile in _profiles(root):
                        ls = local_storage_keys(profile / "Local Storage" / "leveldb", reader)
                        browsers["profiles"].append({
                            "browser": browser,
                            "profile": profile.name,
                            "local_storage": {"present": ls["present"], "files_read": ls["files"],
                                              "unreadable_files": ls["unreadable"],
                                              "origins": {o: _summarize_origin(n)
                                                          for o, n in sorted(ls["origins"].items())}},
                            "indexeddb": indexeddb_markers(profile / "IndexedDB", reader),
                            "cache": cache_markers(profile / "Cache", reader),
                        })
            for root in firefox:
                if not root.is_dir():
                    continue
                try:
                    profiles = sorted(p for p in root.iterdir() if p.is_dir())
                except OSError:
                    profiles = []
                for profile in profiles:
                    storage = profile / "storage" / "default"
                    origins = []
                    try:
                        if storage.is_dir():
                            origins = sorted(p.name for p in storage.iterdir()
                                             if p.is_dir() and ("claude" in p.name.lower()))
                    except OSError:
                        pass
                    browsers["profiles"].append({
                        "browser": "firefox",
                        "profile": profile.name,
                        "claude_storage_origins": origins,
                        "note": "Firefox stores Local Storage in SQLite; key inventory not parsed in this scaffold",
                    })
    finally:
        reader.close()

    def summit_hits(origins):
        return [k for o in origins.values() for k in o["glistening_summit_keys"]]

    for entry in desktop:
        hits = summit_hits(entry["local_storage"]["origins"])
        idb = [o for o in entry["indexeddb"]["origins"] if o["glistening_summit"]]
        if hits or idb:
            findings.append(make_finding(
                "claude.web_visibility.glistening_summit_storage", "low", "Cross-Agent Visibility",
                "claude.ai storage holds a cai_glistening_summit key in Claude Desktop data",
                evidence_count=len(hits) + len(idb),
                sample_redacted=", ".join(sorted({h["key"] for h in hits})) or "IndexedDB marker",
            ))
        net = entry["network_state"]
        cache = entry["cache"]
        if net.get("s_cdn_listed") or cache.get("s_cdn_files"):
            findings.append(make_finding(
                "claude.web_visibility.sift_host", "info", "Cross-Agent Visibility",
                "Claude Desktop contacted s-cdn.anthropic.com, the host that serves the Sift script",
                sample_redacted=", ".join(x for x in (
                    "Network Persistent State" if net.get("s_cdn_listed") else "",
                    f"cache files: {cache.get('s_cdn_files')}" if cache.get("s_cdn_files") else "",
                ) if x),
            ))
    for profile in browsers["profiles"]:
        hits = summit_hits(profile.get("local_storage", {}).get("origins", {}))
        if hits:
            findings.append(make_finding(
                "claude.web_visibility.browser_glistening_summit_storage", "low", "Cross-Agent Visibility",
                "claude.ai storage holds a cai_glistening_summit key in a browser profile",
                evidence_count=len(hits),
                sample_redacted=f"{profile['browser']} {profile['profile']}: "
                                + ", ".join(sorted({h['key'] for h in hits})),
            ))

    summary = {
        "scope": "claude.ai web storage and Sift host markers",
        "browser_profiles_included": bool(include_browsers),
        "desktop": desktop,
        "browsers": browsers,
        "limits": [
            "Key names and file times only; stored values are never recorded.",
            "A storage key shows the claude.ai page stored it, not that a report was sent.",
            "s-cdn.anthropic.com in network state shows the host was contacted, not what was sent.",
            "Cache entries can be absent even when requests were sent.",
        ],
    }
    return summary, findings

"""Read-only visibility for claude.ai web storage keys and Sift host markers."""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import struct
import sys
import tempfile
import zlib
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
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


CACHE_MARKERS = ("cai_glistening_summit", "device_check_token", "browser_report")
LOCKED = "unreadable (locked)"
MAX_DECODED = 64 * 1024 * 1024
SQLITE_CACHE = re.compile(r"^sqldb[0-9]+$", re.I)
SQLITE_SIDE = re.compile(r"^sqldb[0-9]+-(?:wal|shm|journal)$", re.I)
SIMPLE_MAGIC = struct.pack("<Q", 0xFCFB6D1BA7725C30)
SIMPLE_EOF = struct.pack("<Q", 0xF4FA6F45970D41D8)
_MARKER_BYTES = re.compile(
    rb"(?<![A-Za-z0-9_])(" + b"|".join(m.encode() for m in CACHE_MARKERS) + rb")(?![A-Za-z0-9_])")
_MARKER_WIDE = {
    m: re.compile(
        rb"(?<![A-Za-z0-9_]\x00)" + re.escape(m.encode("utf-16-le")) + rb"(?![A-Za-z0-9_]\x00)")
    for m in CACHE_MARKERS
}


class _CacheError(Exception):
    def __init__(self, status):
        super().__init__(status)
        self.status = status


def _bytes(value):
    if value is None:
        return b""
    if isinstance(value, str):
        return value.encode("utf-8", "surrogateescape")
    return bytes(value)


def _file_error(exc):
    if isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (32, 33):
        return LOCKED
    if isinstance(exc, sqlite3.Error):
        text = str(exc).lower()
        if "locked" in text or "busy" in text:
            return LOCKED
    return "unreadable"


def _exact_markers(chunks):
    found = set()
    for chunk in chunks:
        if not chunk:
            continue
        for m in _MARKER_BYTES.finditer(chunk):
            found.add(m.group(1).decode("ascii"))
        for name, pattern in _MARKER_WIDE.items():
            if name.encode("utf-16-le") in chunk and pattern.search(chunk):
                found.add(name)
    return sorted(found)


def _inflate(data, wbits, gzip_members=False):
    out = bytearray()
    while True:
        dec = zlib.decompressobj(wbits)
        out += dec.decompress(data, MAX_DECODED - len(out) + 1)
        if len(out) > MAX_DECODED:
            raise _CacheError("compressed, not inspected (size limit)")
        if not dec.eof:
            raise ValueError("incomplete compressed data")
        data = dec.unused_data
        if gzip_members and data.startswith(b"\x1f\x8b"):
            continue
        return bytes(out)


def _optional_brotli():
    try:
        import brotli
        return brotli
    except (ImportError, OSError):
        return None


def _brotli_decode(module, data):
    out = module.decompress(data)
    if len(out) > MAX_DECODED:
        raise _CacheError("compressed (brotli), not inspected (size limit)")
    return out


def _zstd_decode(data):
    if sys.version_info < (3, 14):
        raise _CacheError("compressed (zstd), not inspected")
    try:
        from compression import zstd
    except ImportError:
        raise _CacheError("compressed (zstd), not inspected") from None
    out = bytearray()
    while data:
        dec = zstd.ZstdDecompressor()
        out += dec.decompress(data, max_length=MAX_DECODED - len(out) + 1)
        if len(out) > MAX_DECODED:
            raise _CacheError("compressed (zstd), not inspected (size limit)")
        if not dec.eof:
            raise ValueError("incomplete zstd data")
        data = dec.unused_data
    return bytes(out)


def _encoding(head):
    # Chromium pickles can put a length byte immediately before a header name,
    # so only exclude the known prefixed copy of this header.
    for m in re.finditer(rb"content-encoding:[ \t]*([A-Za-z0-9_, \t.-]*)", head, re.I):
        prefix = head[max(0, m.start() - 32):m.start()].lower()
        if prefix.endswith(b"x-goog-stored-"):
            continue
        return m.group(1).decode("ascii", "ignore").strip().lower()
    return ""


DCZ_MAGIC = bytes.fromhex("5e2a4d1820000000")
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
MAX_DICTIONARY_BYTES = 128 * 1024 * 1024
MAX_DICTIONARIES = 256 * 1024 * 1024


def _zstd_module():
    if sys.version_info < (3, 14):
        return None
    try:
        from compression import zstd
        return zstd
    except ImportError:
        return None


def _zstd_with_dictionary(data, dictionary):
    module = _zstd_module()
    if module is None:
        raise _CacheError("compressed (dcz), not inspected")
    zdict = module.ZstdDict(dictionary, is_raw=True)
    out = bytearray()
    while data:
        dec = module.ZstdDecompressor(zstd_dict=zdict)
        out += dec.decompress(data, max_length=MAX_DECODED - len(out) + 1)
        if len(out) > MAX_DECODED:
            raise _CacheError("compressed (dcz), not inspected (size limit)")
        if not dec.eof:
            raise ValueError("incomplete zstd data")
        data = dec.unused_data
    return bytes(out)


def _decode_dcz(body, dictionaries, stats):
    if body.startswith(DCZ_MAGIC):
        if len(body) < 40:
            stats["failed"] += 1
            return None, "compressed (dcz), not inspected (decompression failed)"
        digest = body[8:40]
        frame = body[40:]
        if _zstd_module() is None:
            stats["not_inspected"] += 1
            return None, "compressed (dcz), not inspected"
        dictionary = dictionaries.get(digest) if dictionaries else None
        if dictionary is None:
            stats["dictionary_missing"] += 1
            return None, "compressed (dcz), dictionary not found"
        try:
            out = _zstd_with_dictionary(frame, dictionary)
        except _CacheError as exc:
            stats["failed"] += 1
            return None, exc.status
        except Exception:
            stats["failed"] += 1
            return None, "compressed (dcz), not inspected (decompression failed)"
        stats["inspected"] += 1
        return out, "inspected"
    # Chromium can store a dcz response after decoding it, either as plain
    # bytes or recompressed with ordinary zstd and without the dictionary header.
    if body.startswith(ZSTD_MAGIC):
        if _zstd_module() is None:
            stats["not_inspected"] += 1
            return None, "compressed (dcz), not inspected"
        try:
            out = _zstd_decode(body)
        except _CacheError as exc:
            stats["failed"] += 1
            return None, exc.status
        except Exception:
            stats["failed"] += 1
            return None, "compressed (dcz), not inspected (decompression failed)"
        stats["inspected"] += 1
        return out, "inspected"
    stats["inspected"] += 1
    return body, "inspected"


def _decode_body(body, head, brotli_module, dictionaries=None, dcz_stats=None):
    if not body:
        return b"", "inspected"
    enc = _encoding(head)
    layers = [x.strip() for x in enc.split(",") if x.strip() and x.strip() != "identity"]
    if not layers and body.startswith(b"\x1f\x8b"):
        layers = ["gzip"]
    data = body
    for layer in reversed(layers):
        try:
            if layer in ("gzip", "x-gzip"):
                data = _inflate(data, 16 + zlib.MAX_WBITS, gzip_members=True)
            elif layer == "deflate":
                try:
                    data = _inflate(data, zlib.MAX_WBITS)
                except zlib.error:
                    data = _inflate(data, -zlib.MAX_WBITS)
            elif layer == "br":
                if brotli_module is None:
                    return None, "compressed (brotli), not inspected"
                data = _brotli_decode(brotli_module, data)
            elif layer == "zstd":
                data = _zstd_decode(data)
            elif layer == "dcz":
                stats = dcz_stats if dcz_stats is not None else {
                    "inspected": 0, "dictionary_missing": 0, "failed": 0, "not_inspected": 0}
                data, status = _decode_dcz(data, dictionaries or {}, stats)
                if data is None:
                    return None, status
            else:
                return None, "compressed (unsupported encoding), not inspected"
        except _CacheError as exc:
            return None, exc.status
        except Exception:
            label = "brotli" if layer == "br" else layer if layer in (
                "gzip", "x-gzip", "deflate", "zstd") else "unknown"
            return None, f"compressed ({label}), not inspected (decompression failed)"
    return data, "inspected"


def _entry_date(head, last_used, fallback):
    m = re.search(
        rb"date:[ \t]*([A-Za-z]{3}, [0-9]{1,2} [A-Za-z]{3} [0-9]{4} "
        rb"[0-9]{2}:[0-9]{2}:[0-9]{2} GMT)", head, re.I)
    if m:
        try:
            return parsedate_to_datetime(m.group(1).decode("ascii")).astimezone(
                timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "response Date"
        except (ValueError, OverflowError, TypeError):
            pass
    if last_used:
        try:
            from datetime import timedelta
            dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(last_used))
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), "entry last_used"
        except (ValueError, OverflowError, TypeError):
            pass
    return fallback, "file mtime"


def _request_url(key):
    text = _bytes(key).decode("utf-8", "replace")
    # Double-keyed Chromium entries place the request URL after the site keys.
    parts = text.split(" ")
    for part in reversed(parts):
        if re.match(r"https?://", part, re.I):
            return part
    m = re.search(r"https?://", text, re.I)
    return text[m.start():] if m else ""


def _sift_entry(url):
    try:
        p = urlsplit(url)
        if p.scheme.lower() not in ("http", "https") or (p.hostname or "").lower() != SIFT_HOST:
            return None
    except ValueError:
        return None
    if re.fullmatch(r"/images/[^/]+\.gif", p.path):
        kind = "beacon"
    elif re.fullmatch(r"/js/[^/]+\.js", p.path) or p.path == "/s.js":
        kind = "script"
    else:
        kind = "other"
    count = sum(1 for part in p.query.split("&") if part and part.split("=", 1)[0])
    return {"kind": kind, "parameter_name_count": count}


def _new_cache_result(present):
    return {"present": present, "status": "ok" if present else "absent",
            "files_checked": 0, "unreadable": 0, "s_cdn_files": 0,
            "s_cdn_beacon_files": 0, "newest_mtime": "",
            "entries_checked": 0, "s_cdn_beacons": 0, "s_cdn_scripts": 0,
            "s_cdn_other": 0, "s_cdn_entries": [],
            "markers": {m: 0 for m in CACHE_MARKERS}, "marker_entries": [],
            "not_inspected": 0, "not_inspected_entries": [],
            "dcz": {"inspected": 0, "dictionary_missing": 0, "failed": 0, "not_inspected": 0}}


def _response_status(head):
    m = re.search(rb"HTTP/[0-9.]+\s+([0-9]{3})(?![0-9])", head)
    return int(m.group(1)) if m else None


def _safe_host(url):
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return host if re.fullmatch(r"[a-z0-9.-]{1,253}", host) else ""


def _safe_sift_path(url, kind):
    # Individual beacon and script names can contain identifiers.
    if kind == "beacon":
        return "/images/*.gif"
    if kind == "script":
        return "/s.js" if urlsplit(url).path == "/s.js" else "/js/*.js"
    return ""


def _record_cache_entry(result, key, head, body, last_used, fallback, brotli_module, dictionaries=None):
    result["entries_checked"] += 1
    key, head, body = _bytes(key), _bytes(head), _bytes(body)
    date, source = _entry_date(head, last_used, fallback)
    meta = {"date": date, "date_source": source, "http_status": _response_status(head)}
    decoded, status = _decode_body(body, head, brotli_module, dictionaries, result["dcz"])
    url = _request_url(key)
    sift = _sift_entry(url)
    if sift:
        count_key = {"beacon": "s_cdn_beacons", "script": "s_cdn_scripts",
                     "other": "s_cdn_other"}[sift["kind"]]
        result[count_key] += 1
        result["s_cdn_entries"].append({
            "kind": sift["kind"], **meta,
            "host": SIFT_HOST, "path": _safe_sift_path(url, sift["kind"]),
            "parameter_name_count": sift["parameter_name_count"],
            "body_status": status,
        })
    if decoded is None:
        result["not_inspected"] += 1
        missing = {**meta, "status": status}
        if any(layer.strip() in ("dcz", "dcb") for layer in _encoding(head).split(",")):
            missing["encoding"] = "dcz" if "dcz" in [x.strip() for x in _encoding(head).split(",")] else "dcb"
        result["not_inspected_entries"].append(missing)
    markers = _exact_markers([key, head, decoded or b""])
    if markers:
        for marker in markers:
            result["markers"][marker] += 1
        result["marker_entries"].append({"markers": markers, **meta, "host": _safe_host(url)})
    return sift


def _signature(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if _link(info) or not stat.S_ISREG(info.st_mode):
        raise _CacheError("unreadable")
    if info.st_size > MAX_FILE:
        raise _CacheError("unreadable (size limit)")
    return info.st_size, info.st_mtime_ns


def _sqlite_cache(path, result, fallback, brotli_module, shared_dictionaries=None):
    sources = [path, Path(str(path) + "-wal"), Path(str(path) + "-journal")]
    temp = Path(tempfile.mkdtemp(prefix="aiscan-web-visibility-"))
    con = None
    local = _new_cache_result(True)
    try:
        before = [_signature(p) for p in sources]
        for source, signature in zip(sources, before):
            if signature is None:
                continue
            target = temp / source.name
            with open(source, "rb") as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
        if before != [_signature(p) for p in sources]:
            raise _CacheError("unreadable (changed during scan)")
        if before[0] is None:
            raise _CacheError("unreadable")
        copied = temp / path.name
        # The copy may need to recover a hot journal; the original is never opened by SQLite.
        journal = Path(str(copied) + "-journal")
        mode = "rw" if journal.exists() and journal.stat().st_size else "ro"
        con = sqlite3.connect(copied.as_uri() + "?mode=" + mode, uri=True, timeout=0)
        con.text_factory = bytes
        if mode == "ro":
            con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA trusted_schema=OFF")
        blobs = {}
        for res_id, blob in con.execute("SELECT res_id, blob FROM blobs ORDER BY res_id, start"):
            blobs.setdefault(res_id, []).append(_bytes(blob))
        rows = []
        for res_id, last_used, key, head in con.execute(
                "SELECT res_id, last_used, cache_key, head FROM resources ORDER BY res_id"):
            rows.append((last_used, key, head, b"".join(blobs.get(res_id, []))))
        dictionaries = shared_dictionaries if shared_dictionaries is not None else {}
        for last_used, key, head, body in rows:
            layers = [x.strip() for x in _encoding(_bytes(head)).split(",") if x.strip()]
            if "dcz" in layers or "dcb" in layers:
                continue
            decoded, _status = _decode_body(body, _bytes(head), brotli_module)
            _remember_dictionary(dictionaries, decoded)
        for last_used, key, head, body in rows:
            _record_cache_entry(local, key, head, body, last_used,
                                fallback, brotli_module, dictionaries)
    except (OSError, sqlite3.Error) as exc:
        raise _CacheError(_file_error(exc)) from None
    except TypeError:
        raise _CacheError("unreadable") from None
    finally:
        if con is not None:
            con.close()
        shutil.rmtree(temp, ignore_errors=True)
    _merge_cache(result, local)


def _merge_cache(result, local):
    for key, value in local.items():
        if key in ("present", "status", "files_checked", "unreadable", "s_cdn_files",
                   "s_cdn_beacon_files", "newest_mtime"):
            continue
        if isinstance(value, list):
            result[key].extend(value)
        elif isinstance(value, dict):
            for name, count in value.items():
                result[key][name] += count
        elif isinstance(value, int):
            result[key] += value


def _simple_cache(data):
    if len(data) < 24 or not data.startswith(SIMPLE_MAGIC):
        return None
    _, key_len = struct.unpack_from("<II", data, 8)
    start = 24 + key_len
    if start > len(data):
        return None
    key = data[24:start]
    end = data.find(SIMPLE_EOF, start)
    if end < 0 or end + 24 > len(data):
        return None
    flags = struct.unpack_from("<I", data, end + 8)[0]
    head_start = end + 24 + (32 if flags & 2 else 0)
    final = data.rfind(SIMPLE_EOF)
    if final < head_start:
        final = len(data)
    return key, data[head_start:final], data[start:end]


def _generic_cache(data, result, fallback, brotli_module):
    low = data.lower()
    have_sift = SIFT_HOST.encode() in low
    # Block-file caches can contain compressed bodies without a separate key file.
    if re.search(rb"content-encoding:[ \t]*(?:br|gzip|deflate)\b", low):
        result["not_inspected"] += 1
        result["not_inspected_entries"].append({
            "date": fallback, "date_source": "file mtime",
            "http_status": _response_status(data),
            "status": ("compressed (brotli), not inspected"
                       if brotli_module is None and re.search(rb"content-encoding:[ \t]*br\b", low)
                       else "compressed, not inspected (unrecognized cache format)"),
        })
    if have_sift:
        seen = set()
        for m in re.finditer(
                rb"https?://s-cdn\.anthropic\.com(?![A-Za-z0-9.-])[^\x00-\x20\x7f-\xff\"'<>]*",
                data, re.I):
            raw = m.group(0)
            if raw in seen:
                continue
            seen.add(raw)
            sift = _sift_entry(raw.decode("ascii"))
            if sift:
                count_key = {"beacon": "s_cdn_beacons", "script": "s_cdn_scripts",
                             "other": "s_cdn_other"}[sift["kind"]]
                result[count_key] += 1
                date, source = _entry_date(data, None, fallback)
                result["s_cdn_entries"].append({
                    "kind": sift["kind"], "date": date, "date_source": source,
                    "host": SIFT_HOST, "path": _safe_sift_path(raw.decode("ascii"), sift["kind"]),
                    "http_status": _response_status(data),
                    "parameter_name_count": sift["parameter_name_count"],
                })
    markers = _exact_markers([data])
    if markers:
        for marker in markers:
            result["markers"][marker] += 1
        date, source = _entry_date(data, None, fallback)
        result["marker_entries"].append({
            "markers": markers, "date": date, "date_source": source,
            "http_status": _response_status(data)})


def _read_cache_file(path):
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise _CacheError(_file_error(exc)) from None



def _remember_dictionary(dictionaries, decoded):
    if not decoded or len(decoded) > MAX_DICTIONARY_BYTES:
        return
    digest = hashlib.sha256(decoded).digest()
    if digest in dictionaries:
        return
    if sum(len(v) for v in dictionaries.values()) + len(decoded) > MAX_DICTIONARIES:
        return
    dictionaries[digest] = decoded


def _load_shared_dictionaries(cache_folder, brotli_module):
    dictionaries = {}
    root = Path(cache_folder).parent / "Shared Dictionary" / "cache"
    if not root.is_dir():
        return dictionaries
    try:
        files = sorted(p for p in root.iterdir() if p.is_file() and not p.is_symlink())
    except OSError:
        return dictionaries
    for path in files[:MAX_FILES]:
        if path.name.lower() in LOCK_NAMES or path.name in ("index",):
            continue
        try:
            if path.stat().st_size > MAX_FILE:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        parsed = _simple_cache(data)
        if parsed is None:
            continue
        _key, head, body = parsed
        decoded, _status = _decode_body(body, head, brotli_module)
        _remember_dictionary(dictionaries, decoded)
    return dictionaries


def cache_markers(folder, reader=None):
    folder = Path(folder)
    result = _new_cache_result(folder.is_dir())
    if not folder.is_dir():
        return result
    errors = []
    candidates = []
    for sub in (folder / "Cache_Data", folder):
        if sub.is_dir():
            try:
                candidates.extend(p for p in sub.iterdir() if p.is_file() and not p.is_symlink())
            except OSError as exc:
                result["unreadable"] += 1
                errors.append(_file_error(exc))
    candidates.sort(key=lambda p: (0 if SQLITE_CACHE.fullmatch(p.name) else 1, str(p)))
    brotli_module = _optional_brotli()
    dictionaries = _load_shared_dictionaries(folder, brotli_module)

    def failed(status):
        result["unreadable"] += 1
        errors.append(status)

    selected = [p for p in candidates
                if p.name.lower() not in LOCK_NAMES
                and not p.name.lower().startswith("cookies")
                and not SQLITE_SIDE.fullmatch(p.name)]
    if len(selected) > MAX_FILES:
        errors.append("partial (file limit)")
    for path in selected[:MAX_FILES]:
        if SQLITE_CACHE.fullmatch(path.name):
            continue
        try:
            if path.stat().st_size > MAX_FILE:
                continue
            parsed = _simple_cache(_read_cache_file(path))
        except (OSError, _CacheError):
            continue
        if parsed is None:
            continue
        _key, head, body = parsed
        layers = [x.strip() for x in _encoding(head).split(",") if x.strip()]
        if "dcz" in layers or "dcb" in layers:
            continue
        decoded, _status = _decode_body(body, head, brotli_module)
        _remember_dictionary(dictionaries, decoded)
    seen = set()
    for path in selected[:MAX_FILES]:
        if path in seen:
            continue
        seen.add(path)
        try:
            info = path.stat()
            if info.st_size > MAX_FILE:
                failed("unreadable (size limit)")
                continue
            fallback = _iso(info.st_mtime)
            if SQLITE_CACHE.fullmatch(path.name):
                before = len(result["s_cdn_entries"])
                before_beacons = result["s_cdn_beacons"]
                _sqlite_cache(path, result, fallback, brotli_module, dictionaries)
                sift = len(result["s_cdn_entries"]) > before
                beacon = result["s_cdn_beacons"] > before_beacons
            else:
                data = _read_cache_file(path)
                parsed = _simple_cache(data)
                if parsed is not None:
                    key, head, body = parsed
                    decoded, _status = _decode_body(body, head, brotli_module)
                    layers = [x.strip() for x in _encoding(head).split(",") if x.strip()]
                    if "dcz" not in layers and "dcb" not in layers:
                        _remember_dictionary(dictionaries, decoded)
                    entry = _record_cache_entry(result, key, head, body, None,
                                                fallback, brotli_module, dictionaries)
                    sift = entry is not None
                    beacon = bool(entry and entry["kind"] == "beacon")
                else:
                    _generic_cache(data, result, fallback, brotli_module)
                    low = data.lower()
                    sift = SIFT_HOST.encode() in low
                    beacon = bool(re.search(rb"s-cdn\.anthropic\.com/images/", low))
        except _CacheError as exc:
            failed(exc.status)
            continue
        except OSError as exc:
            failed(_file_error(exc))
            continue
        result["files_checked"] += 1
        if sift:
            result["s_cdn_files"] += 1
            if beacon:
                result["s_cdn_beacon_files"] += 1
            if fallback > result["newest_mtime"]:
                result["newest_mtime"] = fallback
    if LOCKED in errors:
        result["status"] = LOCKED
        result["locked_files"] = errors.count(LOCKED)
    elif errors:
        result["status"] = errors[0] if len(set(errors)) == 1 else "partial"
    elif result["not_inspected"]:
        result["status"] = "partial"
    result["s_cdn_entries"].sort(key=lambda e: e["date"])
    result["marker_entries"].sort(key=lambda e: e["date"])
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


BROTLI_HINT = "To read Brotli-compressed cache entries, run python -m pip install --user brotli"
ZSTD_HINT = "To read zstd and dictionary-compressed (dcz) cache entries, upgrade to Python 3.14 or newer."
BROTLI_HINT_ES = "Para leer las entradas de caché comprimidas con Brotli, ejecute python -m pip install --user brotli"
ZSTD_HINT_ES = "Para leer las entradas de caché zstd y las comprimidas con diccionario (dcz), actualice a Python 3.14 o posterior."


def compression_hints(caches):
    brotli = False
    zstd = False
    for cache in caches:
        if not isinstance(cache, dict):
            continue
        entries = cache.get("not_inspected_entries")
        if not isinstance(entries, list):
            continue
        for item in entries:
            if not isinstance(item, dict):
                continue
            state = item.get("status")
            if state == "compressed (brotli), not inspected":
                brotli = True
            elif state in ("compressed (zstd), not inspected", "compressed (dcz), not inspected"):
                zstd = True
    hints = []
    if brotli:
        hints.append({"en": BROTLI_HINT, "es": BROTLI_HINT_ES})
    if zstd:
        hints.append({"en": ZSTD_HINT, "es": ZSTD_HINT_ES})
    return hints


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
        cache = entry["cache"]
        if cache.get("marker_entries"):
            markers = cache["marker_entries"]
            findings.append(make_finding(
                "claude.web_visibility.cache_markers", "info", "Cross-Agent Visibility",
                "Claude Desktop cache holds Glistening Summit or device-check markers",
                evidence_count=len(markers),
                first_seen=markers[0]["date"], last_seen=markers[-1]["date"],
                sample_redacted=", ".join(sorted({m for e in markers for m in e["markers"]})),
            ))
        if cache.get("status") == LOCKED:
            findings.append(make_finding(
                "claude.web_visibility.cache_locked", "info", "Cross-Agent Visibility",
                "Claude Desktop cache is unreadable (locked); close Claude Desktop and scan again",
                sample_redacted=LOCKED,
            ))
        net = entry["network_state"]
        if net.get("s_cdn_listed") or cache.get("s_cdn_files"):
            findings.append(make_finding(
                "claude.web_visibility.sift_host", "info", "Cross-Agent Visibility",
                "Claude Desktop contacted s-cdn.anthropic.com, the host that serves the Sift script",
                sample_redacted=", ".join(x for x in (
                    "Network Persistent State" if net.get("s_cdn_listed") else "",
                    f"cache files: {cache.get('s_cdn_files')}, beacons: {cache.get('s_cdn_beacons', 0)}, scripts: {cache.get('s_cdn_scripts', 0)}" if cache.get("s_cdn_files") else "",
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
            "Cached markers show that code or data was stored, not that a device check ran or sent a report.",
            "Key names and file times only; stored values are never recorded.",
            "A storage key shows the claude.ai page stored it, not that a report was sent.",
            "s-cdn.anthropic.com in network state shows the host was contacted, not what was sent.",
            "Cache entries can be absent even when requests were sent.",
        ],
    }
    caches = [e.get("cache", {}) for e in desktop]
    caches += [e.get("cache", {}) for e in browsers["profiles"]]
    hints = compression_hints(caches)
    if hints:
        summary["compression_hints"] = hints
    return summary, findings

"""Report language catalog and the HTML translation pass.

Catalogs live in report/locales/<lang>.json as flat {key: text} maps. English
is the source of truth: each en value is the literal the briefing shows. A
key missing from another language falls back to the English text.

The briefing is built in English first. For any other language the finished
HTML is then walked once and each visible text node, a few labelled
attributes, and the small UI script strings are swapped for the catalog text.
Technical identifiers, paths, commands, and tool names are never in the
catalog, so they pass through untouched. Text with no catalog entry stays in
English.

Placeholders are written {name}. A catalog text that has placeholders matches
rendered text such as "15 findings across 7 categories." and the captured
values are carried into the translation. A captured value never spans a
sentence boundary, so one sentence cannot swallow the one before it.

A target text may write {name|filter} to reformat a captured value for the
language (see _FILTERS): num, pct and dur.

Plural agreement. A target catalog may hold variants of a key named
"<key>#<name>=1" (or "<key>#<name>=1&<other>=1"). The variant is used when the
captured values named in the suffix are exactly 1. English never needs them:
the English catalog is the source of truth and has no "#" keys.

Evidence is never translated. Text inside <code>, <pre>, <kbd>, <samp>, inside
elements whose class marks sample or path data, and every attribute that
carries a path or value (data-path, href) passes through untouched.

Code fragments. Keys starting with "jscode." hold a whole script statement.
The English text must appear verbatim in the page script and is replaced by the
target text, which lets a language pick singular or plural wording in the UI.
"""

from __future__ import annotations

import html
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

DEFAULT_LANG = "en"
SUPPORTED_LANGS = ("en", "es")
LOCALES_DIR = Path(__file__).resolve().parent / "locales"

_PLACEHOLDER = re.compile(r"\{(\w+)(?:\|(\w+))?\}")
# A captured value stops before a sentence boundary (". " "! " "? ").
_CAPTURE = r"(?:(?![.!?]\s).)+?"
_VARIANT_SEP = "#"
_SENTENCE_GAP = re.compile(r"(?<=[.!?])(\s+)(?=\S)")
_DOT_GAP = re.compile(r"( · )")
_TAG_SPLIT = re.compile(r"(<[^>]*>)")
_ATTR = re.compile(
    r"""(\s(?:aria-label|placeholder|title|data-label|data-show-label)=)(["'])(.*?)\2""",
    re.S,
)
_SEARCH_ATTR = re.compile(r"""(\sdata-search=)(["'])(.*?)\2""", re.S)
_SCRIPT_BLOCK = re.compile(r"(<script\b[^>]*>)(.*?)(</script>)", re.S | re.I)
_SKIP_BLOCK = re.compile(r"(<(?:style|script)\b.*?</(?:style|script)>)", re.S | re.I)
JS_PREFIX = "js."
JSCODE_PREFIX = "jscode."
HTML_PREFIX = "html."
CAT_PREFIX = "cat."

# Elements whose text is evidence or a path. Their text is never translated.
_SKIP_TAGS = frozenset({"code", "pre", "kbd", "samp", "dd"})
_SKIP_CLASSES = frozenset({"sample", "ev-path", "evidence", "sample-text"})
# Inside a class-marked evidence cell these spans still carry interface text
# such as "3 files" or "n/a", so they are translated.
_UI_CLASSES = frozenset({"mono"})
_VOID_TAGS = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"})
_TAG_NAME = re.compile(r"<(/?)([A-Za-z][\w:-]*)")
_CLASS_ATTR = re.compile(r"""\sclass=(["'])(.*?)\1""", re.S)


def normalize_lang(lang: str | None) -> str:
    """Return a supported language code or raise ValueError."""
    code = DEFAULT_LANG if lang is None else str(lang).strip().lower()
    if code not in SUPPORTED_LANGS:
        raise ValueError(
            f"Unsupported report language {lang!r}. Use one of: {', '.join(SUPPORTED_LANGS)}."
        )
    return code


def _read_catalog(lang: str) -> dict[str, str]:
    path = LOCALES_DIR / f"{lang}.json"
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    return {str(k): str(v) for k, v in data.items()}


@lru_cache(maxsize=None)
def load_catalog(lang: str) -> dict[str, str]:
    """Catalog for one language. Treat the result as read-only."""
    return _read_catalog(normalize_lang(lang))


def t(key: str, lang: str = DEFAULT_LANG, **fmt: Any) -> str:
    """Text for key in lang. Falls back to English when lang lacks the key."""
    code = normalize_lang(lang)
    text = load_catalog(code).get(key)
    if text is None:
        text = load_catalog(DEFAULT_LANG)[key]
    return text.format(**fmt) if fmt else text


def placeholders(text: str) -> set[str]:
    """Placeholder names in text, ignoring any |filter suffix."""
    return {name for name, _ in _PLACEHOLDER.findall(text)}


# Placeholder names that hold a number, a count, or a short duration such as
# "1h 5m". They match digits only, so "{n} files" cannot match "Transcript files".
_NUMERIC_NAMES = frozenset({"n", "m", "c", "h", "d", "p"})
_NUMBER = r"\d[\d.,]*[a-z]*(?:\s\d[\d.,]*[a-z]*)*"
# Other typed names. Anything else captures free text up to a sentence boundary.
_DATE_NAMES = frozenset({"from_date", "to_date", "one_date"})
_TOKEN_NAMES = frozenset({"id", "col", "ts"})  # one word, no " · "
_LIST_NAMES = frozenset({"lst"})  # words and commas, no " · "
_TYPED = {
    **{name: r"\d{4}-\d\d-\d\d" for name in _DATE_NAMES},
    **{name: r"[^\s·]+" for name in _TOKEN_NAMES},
    **{name: r"[^·]+?" for name in _LIST_NAMES},
    "dur": r"\d+(?:\.\d+)?(?:ms|s|m|h)(?:\s\d+(?:s|m))?",
}
_MARKUP_CAPTURE = r"[^<>]+?"
_NBSP = "\u00a0"


def _f_num(value: str) -> str:
    """English number text to Spanish: 12,450 -> 12 450 and 8.3 -> 8,3."""
    m = re.fullmatch(r"\s*([+-]?)(\d[\d,]*)(?:\.(\d+))?\s*", value)
    if not m:
        return value
    sign, whole, frac = m.groups()
    digits = whole.replace(",", "")
    if len(digits) >= 5:  # four digits stay ungrouped
        head = len(digits) % 3 or 3
        groups = [digits[:head]] + [digits[k:k + 3] for k in range(head, len(digits), 3)]
        digits = _NBSP.join(groups)
    return sign + digits + ("," + frac if frac else "")


_DUR_UNITS = {"ms": "ms", "s": "s", "m": "min", "h": "h", "d": "d"}


def _f_dur(value: str) -> str:
    """Short duration text: 0m -> 0 min, 45.0s -> 45,0 s, 1h 5m -> 1 h 5 min."""

    def one(m: re.Match[str]) -> str:
        return f"{_f_num(m.group(1))}{_NBSP}{_DUR_UNITS[m.group(2)]}"

    return re.sub(r"(\d+(?:\.\d+)?)(ms|s|m|h|d)\b", one, value)


_MONTHS = (
    "enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto",
    "septiembre", "octubre", "noviembre", "diciembre",
)


def _f_dlong(value: str) -> str:
    """2026-07-11 -> 11 de julio de 2026."""
    m = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)", value.strip())
    if not m or not 1 <= int(m.group(2)) <= 12:
        return value
    return f"{int(m.group(3))} de {_MONTHS[int(m.group(2)) - 1]} de {m.group(1)}"


_FILTERS = {"num": _f_num, "dur": _f_dur, "dlong": _f_dlong}


def _fill(target: str, groups: dict[str, str], tr: "Translator | None" = None) -> str:
    def sub(g: re.Match[str]) -> str:
        name, flt = g.group(1), g.group(2)
        if name not in groups:
            return g.group(0)
        value = groups[name]
        if flt == "tr":  # translate known words (such as ACTIVE) inside the value
            return tr.words(value) if tr is not None else value
        return _FILTERS[flt](value) if flt else value

    return _PLACEHOLDER.sub(sub, target)


def _is_one(value: str) -> bool:
    return value.strip() == "1"


class _Entry:
    __slots__ = ("key", "en", "target", "regex", "literal_len", "variants")

    def __init__(self, key: str, en: str, target: str, markup: bool = False) -> None:
        self.key = key
        self.en = en
        self.target = target
        self.variants: list[tuple[tuple[str, ...], str]] = []
        names = [name for name, _ in _PLACEHOLDER.findall(en)]
        if names:
            pattern = ""
            pos = 0
            for m in _PLACEHOLDER.finditer(en):
                pattern += re.escape(en[pos:m.start()])
                name = m.group(1)
                if markup:
                    cap = _MARKUP_CAPTURE
                elif name in _TYPED:
                    cap = _TYPED[name]
                elif name in _NUMERIC_NAMES:
                    cap = _NUMBER
                else:
                    cap = _CAPTURE
                pattern += f"(?P<{name}>{cap})"
                pos = m.end()
            pattern += re.escape(en[pos:])
            self.regex: re.Pattern[str] | None = re.compile(pattern, re.S)
        else:
            self.regex = None
        self.literal_len = len(_PLACEHOLDER.sub("", en))

    def add_variant(self, cond: str, text: str) -> None:
        names = tuple(part.split("=", 1)[0] for part in cond.split("&"))
        self.variants.append((names, text))
        self.variants.sort(key=lambda v: -len(v[0]))

    def render(self, groups: dict[str, str], tr: "Translator | None" = None) -> str:
        for names, text in self.variants:
            if all(n in groups and _is_one(groups[n]) for n in names):
                return _fill(text, groups, tr)
        return _fill(self.target, groups, tr)


class Translator:
    """Swaps English report text for another language using a catalog pair."""

    def __init__(self, en: dict[str, str], target: dict[str, str]) -> None:
        self._static: dict[str, _Entry] = {}
        self._dynamic: list[_Entry] = []
        self._markup_entries: list[_Entry] = []
        self._js: list[tuple[str, str]] = []
        self._jscode: list[tuple[str, str]] = []
        self._cats: list[tuple[str, str]] = []
        entries: dict[str, _Entry] = {}
        for key, en_text in en.items():
            tgt = target.get(key, en_text)
            if tgt == en_text:
                continue
            if key.startswith(JS_PREFIX):
                self._js.append((en_text, tgt))
            elif key.startswith(JSCODE_PREFIX):
                self._jscode.append((en_text, tgt))
            elif key.startswith(HTML_PREFIX):
                entry = _Entry(key, en_text, tgt, markup=True)
                entries[key] = entry
                self._markup_entries.append(entry)
            else:
                entry = _Entry(key, en_text, tgt)
                entries[key] = entry
                if key.startswith(CAT_PREFIX):
                    self._cats.append((en_text.lower(), tgt.lower()))
                if entry.regex is None:
                    self._static.setdefault(en_text, entry)
                else:
                    self._dynamic.append(entry)
        for key, text in target.items():
            base, sep, cond = key.partition(_VARIANT_SEP)
            if sep and base in entries:
                entries[base].add_variant(cond, text)
        self._dynamic.sort(key=lambda e: -e.literal_len)
        self._js.sort(key=lambda pair: -len(pair[0]))
        self._jscode.sort(key=lambda pair: -len(pair[0]))
        self._cats.sort(key=lambda pair: -len(pair[0]))

    def _match(self, text: str) -> str | None:
        hit = self._static.get(text)
        if hit is not None:
            return hit.target
        for entry in self._dynamic:
            m = entry.regex.fullmatch(text)  # type: ignore[union-attr]
            if m:
                return entry.render(m.groupdict(), self)
        return None

    def words(self, value: str) -> str:
        """Swap whole upper-case words that have a static entry, such as ACTIVE."""

        def sub(m: re.Match[str]) -> str:
            hit = self._static.get(m.group(0))
            return hit.target if hit is not None else m.group(0)

        return re.sub(r"\b[A-Z][A-Z_]{2,}\b", sub, value)

    def text(self, plain: str) -> str | None:
        """Translate one plain-text run, or None when nothing in it is known."""
        whole = self._match(plain)
        if whole is not None:
            return whole
        for gap in (_SENTENCE_GAP, _DOT_GAP):
            got = self._split(plain, gap)
            if got is not None:
                return got
        return None

    def _split(self, plain: str, gap: re.Pattern[str]) -> str | None:
        parts = gap.split(plain)
        if len(parts) < 3:
            return None
        out: list[str] = []
        changed = False
        for i, part in enumerate(parts):
            if i % 2:
                out.append(part)
                continue
            got = self._match(part)
            if got is None:
                out.append(part)
            else:
                out.append(got)
                changed = True
        return "".join(out) if changed else None

    def _node(self, raw: str) -> str:
        core = raw.strip()
        if not core:
            return raw
        got = self.text(html.unescape(core))
        if got is None:
            return raw
        lead = raw[: len(raw) - len(raw.lstrip())]
        trail = raw[len(raw.rstrip()):]
        return lead + html.escape(got) + trail

    def _attr(self, m: re.Match[str]) -> str:
        got = self.text(html.unescape(m.group(3)))
        if got is None:
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}{html.escape(got)}{m.group(2)}"

    def _search_value(self, value: str, texts: list[str]) -> str:
        """Search index for one element: localized title and category.

        The index is title + sample + tags + category, lowercased. Only the
        leading title and the trailing category are swapped, once and by
        position, so evidence text in the middle is never touched and one
        replacement can never land inside another.
        """
        plain = html.unescape(value)
        changed = False
        title = ""
        for node in texts:
            low = node.lower()
            if (
                len(low) > len(title)
                and plain.startswith(low)
                and (len(plain) == len(low) or plain[len(low)] == " ")
            ):
                title = low
                source = node
        if title:
            got = self.text(source)
            if got is not None:
                plain = got.lower() + plain[len(title):]
                changed = True
        for en_cat, tgt_cat in self._cats:
            if plain.endswith(" " + en_cat) or plain == en_cat:
                plain = plain[: len(plain) - len(en_cat)] + tgt_cat
                changed = True
                break
        return html.escape(plain) if changed else value

    def _markup(self, chunk: str) -> str:
        pieces = _TAG_SPLIT.split(chunk)
        out: list[str] = []
        stack: list[tuple[str, str]] = []
        for i, piece in enumerate(pieces):
            if not (piece.startswith("<") and piece.endswith(">")):
                out.append(piece if _skipping(stack) else self._node(piece))
                continue
            m = _TAG_NAME.match(piece)
            if m is None:  # comment, doctype
                out.append(piece)
                continue
            name = m.group(2).lower()
            if m.group(1):
                for k in range(len(stack) - 1, -1, -1):
                    if stack[k][0] == name:
                        del stack[k:]
                        break
                out.append(piece)
                continue
            if not _skipping(stack):
                piece = _ATTR.sub(self._attr, piece)
                if "data-search" in piece:
                    texts = _element_texts(pieces, i, name)
                    piece = _SEARCH_ATTR.sub(
                        lambda sm: f"{sm.group(1)}{sm.group(2)}{self._search_value(sm.group(3), texts)}{sm.group(2)}",
                        piece,
                    )
            if name not in _VOID_TAGS and not piece.endswith("/>"):
                stack.append((name, _mode(name, piece, stack)))
            out.append(piece)
        return "".join(out)

    def _fragments(self, chunk: str) -> str:
        for entry in self._markup_entries:
            chunk = entry.regex.sub(lambda m, e=entry: e.render(m.groupdict(), self), chunk)  # type: ignore[union-attr]
        return chunk

    def _script(self, body: str) -> str:
        for en_text, target in self._jscode:
            body = body.replace(en_text, target)
        for en_text, target in self._js:
            body = body.replace(f'"{en_text}"', f'"{_js_literal(target)}"')
        return body

    def html(self, doc: str) -> str:
        out: list[str] = []
        for chunk in _SKIP_BLOCK.split(doc):
            low = chunk[:8].lower()
            if low.startswith("<style"):
                out.append(chunk)
            elif low.startswith("<script"):
                out.append(_SCRIPT_BLOCK.sub(lambda m: m.group(1) + self._script(m.group(2)) + m.group(3), chunk))
            else:
                out.append(self._markup(self._fragments(chunk)))
        return "".join(out)


def _mode(name: str, tag: str, stack: list[tuple[str, str]]) -> str:
    """How an opened element treats its text: tag, class, ui, or normal."""
    if name in _SKIP_TAGS:
        return "tag"
    cm = _CLASS_ATTR.search(tag)
    classes = set(cm.group(2).split()) if cm else set()
    if classes & _SKIP_CLASSES:
        return "class"
    if classes & _UI_CLASSES:
        for _, mode in reversed(stack):
            if mode in ("tag", "class"):
                return "ui" if mode == "class" else "normal"
            if mode == "ui":
                break
    return "normal"


def _skipping(stack: list[tuple[str, str]]) -> bool:
    for _, mode in reversed(stack):
        if mode in ("tag", "class"):
            return True
        if mode == "ui":
            return False
    return False


def _element_texts(pieces: list[str], start: int, name: str) -> list[str]:
    """Plain text nodes inside the element opened at pieces[start]."""
    texts: list[str] = []
    depth = 0
    for piece in pieces[start:]:
        if piece.startswith("<") and piece.endswith(">"):
            m = _TAG_NAME.match(piece)
            if m and m.group(2).lower() == name:
                depth += -1 if m.group(1) else 1
                if depth <= 0:
                    break
        else:
            text = html.unescape(piece).strip()
            if text:
                texts.append(text)
    return texts


def _js_literal(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


@lru_cache(maxsize=None)
def _translator(lang: str) -> Translator:
    return Translator(load_catalog(DEFAULT_LANG), load_catalog(lang))


def translate_html(doc: str, lang: str = DEFAULT_LANG) -> str:
    """Return doc in lang. English input comes back unchanged."""
    code = normalize_lang(lang)
    if code == DEFAULT_LANG:
        return doc
    return _translator(code).html(doc)

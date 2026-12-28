"""Report language: --lang es, the catalog, and the unchanged English default."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
REPORT_DIR = ROOT / "report"
BRIEFING_PATH = REPORT_DIR / "build-briefing.py"
DEMO_ROOT = ROOT / "samples" / "synthetic-demo"
AISCAN_PS1 = ROOT / "aiscan.ps1"
DRAFT_PS1 = ROOT / "scripts" / "build-draft-report.ps1"

if str(REPORT_DIR) not in sys.path:
    sys.path.insert(0, str(REPORT_DIR))
import i18n  # noqa: E402

# sha256 of the default synthetic-demo briefing after _normalize().
# Reflects the reworded access-map subtitle plus the Antigravity CLI rows
# that reached main before the Spanish briefing branch was rebased onto it.
EN_DEMO_SHA256 = "a621eefb8825bdeab2d7dc2c376ea04726616d684e0c352be3b73b42074ddb3f"

# English keys that have no Spanish text yet. Keep this empty.
ES_MISSING_ALLOWED: set[str] = set()

# Product feature names that stay as the vendor spells them in Spanish.
ES_SAME_ALLOWED = {"label.cursor_cloud_agents", "label.cursor_cloud_agents_2"}


def _load_briefing():
    spec = importlib.util.spec_from_file_location("briefing_i18n", BRIEFING_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _normalize(doc: str) -> str:
    """Drop what differs per run or per machine: time and absolute paths."""
    doc = doc.replace("\r\n", "\n")
    doc = re.sub(
        r'(<div class="sig-line">)\d{4}-\d\d-\d\d \d\d:\d\d:\d\d',
        r"\1<TIME>",
        doc,
    )

    return re.sub(
        r"""(href|data-path)=(["'])((?:file://)?[^"']*?)(evidence/?)([^"']*)\2""",
        lambda m: f"{m.group(1)}={m.group(2)}<ROOT>{m.group(4)}{m.group(5).replace(chr(92), '/')}{m.group(2)}",
        doc,
    )


class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.briefing = _load_briefing()

    def setUp(self) -> None:
        patcher = patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("AISCAN_REDACT", None)

    def build(self, **kwargs) -> str:
        return self.briefing.build_html(DEMO_ROOT, customer=None, operator=None, **kwargs)


class EnglishDefaultTests(_Base):
    def test_default_equals_explicit_en(self) -> None:
        self.assertEqual(
            _normalize(self.build()),
            _normalize(self.build(lang="en")),
        )

    @unittest.skipIf(os.name == "nt", "golden hash recorded on POSIX; path rendering differs on Windows")
    def test_golden_hash_of_default_demo(self) -> None:
        digest = hashlib.sha256(_normalize(self.build()).encode("utf-8")).hexdigest()
        self.assertEqual(digest, EN_DEMO_SHA256)

    def test_html_lang_attribute(self) -> None:
        self.assertIn('<html lang="en">', self.build())
        self.assertIn('<html lang="en">', self.build(lang="en"))
        self.assertIn('<html lang="es">', self.build(lang="es"))


class SpanishRenderingTests(_Base):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        with patch.dict(os.environ):
            os.environ.pop("AISCAN_REDACT", None)
            cls.es = cls.briefing.build_html(DEMO_ROOT, customer=None, operator=None, lang="es")

    def test_known_spanish_text_present(self) -> None:
        for text in (
            "RESUMEN EJECUTIVO",
            "HALLAZGOS",
            "Evidencia",
            "Nivel de gravedad",
            "Crítico",
            "Alto",
            "Medio",
            "Bajo",
            "Buscar hallazgos",
            "Limitaciones de cobertura",
            "Mapa de acceso",
            "Expandir todo",
            "Copiar ruta",
            "hallazgos en",
        ):
            self.assertIn(text, self.es, text)

    def test_english_headings_gone(self) -> None:
        # Visible chrome only; the same words may remain inside identifiers.
        for text in (
            ">EXECUTIVE SUMMARY<",
            ">Search findings<",
            ">Coverage gaps<",
            ">Evidence index<",
            ">Access map<",
            ">Severity<",
            ">Collapse<",
            ">git posture<",
            ">Critical<",
            "No findings match this search.",
        ):
            self.assertNotIn(text, self.es, text)

    def test_identifiers_and_products_untouched(self) -> None:
        for text in (
            "Claude Code",
            "evidence/accounts.json",
            "permission_mode=always-approve yolo=true",
            "skipDangerousModePermissionPrompt=true",
        ):
            self.assertIn(text, self.es, text)

    def test_script_strings_translated(self) -> None:
        self.assertIn('"Pulse Ctrl+C"', self.es)
        self.assertNotIn('"Press Ctrl+C"', self.es)
        self.assertNotIn("matches in other tabs", self.es)
        self.assertIn('(otherN === 1 ? " Hay 1 coincidencia"', self.es)
        self.assertIn('"Se muestran " + activeN', self.es)

    def test_utf8_round_trip(self) -> None:
        self.assertEqual(self.es.encode("utf-8").decode("utf-8"), self.es)
        self.assertNotIn("\ufffd", self.es)


class EvidencePreservedTests(_Base):
    """Evidence samples and captured values are never translated."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        with patch.dict(os.environ):
            os.environ.pop("AISCAN_REDACT", None)
            cls.en = cls.briefing.build_html(DEMO_ROOT, customer=None, operator=None)
            cls.es = cls.briefing.build_html(DEMO_ROOT, customer=None, operator=None, lang="es")

    SAMPLES = (
        "lockfile present",
        "Local Storage present; Session Storage present; Network present; sand-client-persistence present",
        "Dollar cost is not in the Cloud Agents API. Per-agent cost exists only on the enterprise Admi...",
    )

    def test_sample_text_inside_code_matches_english(self) -> None:
        for sample in self.SAMPLES:
            with self.subTest(sample=sample):
                self.assertIn(f"<code>{sample}</code>", self.en)
                self.assertIn(f"<code>{sample}</code>", self.es)

    def test_every_code_element_is_identical(self) -> None:
        code = re.compile(r"<code>(.*?)</code>", re.S)
        self.assertEqual(code.findall(self.en), code.findall(self.es))

    def test_sample_cells_are_identical(self) -> None:
        cell = re.compile(r'<td class="sample meta"[^>]*>(.*?)</td>', re.S)
        self.assertEqual(cell.findall(self.en), cell.findall(self.es))

    def test_paths_and_data_path_attributes_are_identical(self) -> None:
        for pattern in (r'data-path="[^"]*"', r'<a class="ev-path"[^>]*>[^<]*</a>'):
            self.assertEqual(
                re.findall(pattern, self.en), re.findall(pattern, self.es), pattern
            )

    def test_search_index_keeps_evidence_and_has_no_overlap_damage(self) -> None:
        rows = re.findall(r'data-search="([^"]*)"', self.es)
        self.assertTrue(rows)
        self.assertFalse([r for r in rows if "presentee" in r])
        grok = [r for r in rows if "sand-client-persistence" in r]
        self.assertTrue(grok)
        for row in grok:
            self.assertIn(
                "local storage present; session storage present; network present; sand-client-persistence present",
                row,
            )

    def test_search_index_uses_the_displayed_terms(self) -> None:
        rows = " ".join(re.findall(r'data-search="([^"]*)"', self.es))
        self.assertIn("seguridad de git", rows)
        self.assertNotIn("git posture", rows)
        self.assertNotIn("api de agentes en la nube", rows)
        self.assertIn("ejecución de comandos de shell", rows)

    def test_headline_is_not_mixed_language(self) -> None:
        self.assertIn(
            "Se utilizan 6 agentes de programación en el equipo. 3 hallazgos críticos requieren medidas correctivas.",
            self.es,
        )
        self.assertNotIn("coding agents", self.es)

    def test_ui_items_from_report_code_are_translated(self) -> None:
        for text in (
            ">Contraer</button>",
            ">servidor registrado<",
            ">hallazgo de configuración<",
            'class="tag">Seguridad de Git<',
            'class="tag">Ejecución de comandos de shell<',
            "ID codex.sandbox.bypass · recopilador codex",
            "etiquetas auto_approve",
            "primera detección ",
            "última detección ",
            "creación 2026",
            " · actualización 2026",
            "Período de evaluación · del 11 de julio de 2026 al 16 de octubre de 2026",
            ">Ninguno<",
            "<span>·archivo</span>",
            "<span>·días</span>",
            "<b>2</b> reglas",
            "<b>1</b> regla<",
            "Por estado · ACTIVO 1 · ARCHIVADO 1 · INACTIVO 1",
        ):
            self.assertIn(text, self.es, text)
        for text in (">Collapse<", ">none<", "·files<", "·days<", " rules<", "server registered"):
            self.assertNotIn(text, self.es, text)

    def test_demo_has_no_wrong_plurals(self) -> None:
        for text in (
            "1 coincidencias",
            "1 reglas",
            "1 entradas",
            "1 activos",
            "1 hallazgos ",
            "1 repositorios",
            "1 archivos",
        ):
            self.assertNotIn(text, self.es, text)


class MechanismTests(unittest.TestCase):
    """Translator behavior on small documents, with the shipped catalogs."""

    def es(self, doc: str) -> str:
        return i18n.translate_html(doc, "es")

    def test_skipped_elements(self) -> None:
        for tag in ("code", "kbd", "samp", "pre"):
            doc = f"<{tag}>Collapse</{tag}>"
            self.assertEqual(self.es(doc), doc, tag)
        for cls in ("sample meta", "ev-path"):
            doc = f'<td class="{cls}"><b>Collapse</b> Collapse</td>'
            self.assertEqual(self.es(doc), doc, cls)
        # Interface text next to evidence is still translated.
        self.assertEqual(self.es("<p>Collapse</p>"), "<p>Contraer</p>")
        self.assertEqual(
            self.es('<td class="sample meta"><span class=\'mono\'>n/a</span></td>'),
            '<td class="sample meta"><span class=\'mono\'>n/d</span></td>',
        )
        self.assertEqual(
            self.es("<dl><dt>Sample</dt><dd>Collapse</dd></dl>"),
            "<dl><dt>Muestra</dt><dd>Collapse</dd></dl>",
        )

    def test_nested_skip_resumes_after_the_element(self) -> None:
        self.assertEqual(
            self.es("<p><code>Collapse</code> Collapse</p>"),
            "<p><code>Collapse</code> Contraer</p>",
        )

    def test_attributes_keep_values(self) -> None:
        doc = '<button class="copy-path" data-path="Collapse">Copy path</button>'
        self.assertEqual(
            self.es(doc), '<button class="copy-path" data-path="Collapse">Copiar ruta</button>'
        )

    def test_placeholder_never_spans_a_sentence(self) -> None:
        text = "6 coding agents are in use on the endpoint. 3 critical findings need action."
        self.assertEqual(
            self.es(f"<p>{text}</p>"),
            "<p>Se utilizan 6 agentes de programación en el equipo. "
            "3 hallazgos críticos requieren medidas correctivas.</p>",
        )

    def test_count_placeholder_needs_a_number(self) -> None:
        self.assertEqual(self.es("<p>Transcript files</p>"), "<p>Transcript files</p>")

    def test_search_index_swaps_title_and_category_once(self) -> None:
        doc = (
            '<tr data-search="codex sandbox bypass observed sandbox=disabled  shell execution">'
            "<td><span>Codex sandbox bypass observed</span></td>"
            "<td><code>sandbox=disabled</code></td></tr>"
        )
        out = self.es(doc)
        self.assertIn(
            'data-search="se detectó una ejecución sin el aislamiento de codex sandbox=disabled  ejecución de comandos de shell"',
            out,
        )
        self.assertIn("<code>sandbox=disabled</code>", out)

    def test_search_index_leaves_unknown_rows_alone(self) -> None:
        doc = '<tr data-search="custom row note here"><td>Custom row</td></tr>'
        self.assertEqual(self.es(doc), doc)

    def test_english_is_returned_unchanged(self) -> None:
        doc = "<p>1 secret hits</p><code>x</code>"
        self.assertEqual(i18n.translate_html(doc, "en"), doc)


class PluralTests(unittest.TestCase):
    """Spanish singular and plural agreement. English text is never rewritten."""

    def es(self, text: str) -> str:
        out = i18n.translate_html(f"<p>{text}</p>", "es")
        return out[3:-4]

    def test_one_value(self) -> None:
        cases = {
            "1 secret hits": "1 coincidencia de secretos",
            "2 secret hits": "2 coincidencias de secretos",
            "1 permission rules": "1 regla de permisos",
            "3 permission rules": "3 reglas de permisos",
            "1 entries": "1 entrada",
            "4 entries": "4 entradas",
            "1 entries - config.toml": "1 entrada · config.toml",
            "1 non-MCP entries": "1 entrada ajena a MCP",
            "1 MCP servers recorded": "1 servidor MCP registrado",
            "5 MCP servers recorded": "5 servidores MCP registrados",
            "1 git repos": "1 repositorio Git",
            "7 git repos": "7 repositorios Git",
            "Git posture · 1 repos": "Seguridad de Git · 1 repositorio",
            "Git posture · 2 repos": "Seguridad de Git · 2 repositorios",
            "1 chat messages": "1 mensaje de chat",
            "1 cloud agents": "1 agente en la nube",
            "1 coding agents are in use on the endpoint.": "Se utiliza 1 agente de programación en el equipo.",
            "3 coding agents are in use on the endpoint.": "Se utilizan 3 agentes de programación en el equipo.",
            "1 collectors produced local evidence. Versions are in the table below.": (
                "1 recopilador generó evidencia local. Las versiones están en la tabla siguiente."
            ),
            "1 critical findings need action.": "1 hallazgo crítico requiere medidas correctivas.",
            "3 critical findings need action.": "3 hallazgos críticos requieren medidas correctivas.",
            "1 high-severity findings need review.": "1 hallazgo de gravedad alta requiere revisión.",
            "Secrets scan · 1 hits": "Análisis de secretos · 1 coincidencia",
            "Secrets scan · 9 hits": "Análisis de secretos · 9 coincidencias",
            "with 1 hits.": "con 1 coincidencia.",
            "with 6 hits.": "con 6 coincidencias.",
            "+1 more posture findings": "+1 hallazgo de seguridad",
            "+4 more posture findings": "+4 hallazgos de seguridad",
        }
        for en, es in cases.items():
            with self.subTest(en=en):
                self.assertEqual(self.es(en), es)

    def test_two_values_agree_independently(self) -> None:
        cases = {
            "1 findings across 1 categories.": "1 hallazgo en 1 categoría.",
            "2 findings across 1 categories.": "2 hallazgos en 1 categoría.",
            "1 findings across 3 categories.": "1 hallazgo en 3 categorías.",
            "5 findings across 3 categories.": "5 hallazgos en 3 categorías.",
            "1 agents can run shell commands; 1 can push to GitHub.": (
                "1 agente puede ejecutar comandos de shell; 1 puede enviar cambios a GitHub."
            ),
            "3 agents can run shell commands; 1 can push to GitHub.": (
                "3 agentes pueden ejecutar comandos de shell; 1 puede enviar cambios a GitHub."
            ),
            "1 agents can run shell commands; 2 can push to GitHub.": (
                "1 agente puede ejecutar comandos de shell; 2 pueden enviar cambios a GitHub."
            ),
            "3 agents can run shell commands; 2 can push to GitHub.": (
                "3 agentes pueden ejecutar comandos de shell; 2 pueden enviar cambios a GitHub."
            ),
            "4 findings. 1 high-severity items to review.": (
                "4 hallazgos. 1 hallazgo de gravedad alta pendiente de revisión."
            ),
            "4 findings. 2 require action.": "4 hallazgos. 2 requieren medidas correctivas.",
            "4 findings. 1 require action.": "4 hallazgos. 1 requiere medidas correctivas.",
            "4 signed in, 1 distinct identities.": (
                "4 herramientas con sesión iniciada y 1 identidad distinta."
            ),
            "1 signed in, 3 distinct identities.": (
                "1 herramienta con sesión iniciada y 3 identidades distintas."
            ),
            "2 servers - 1 scoped rows": "2 servidores · 1 registro por ámbito",
            "2 servers - 3 scoped rows": "2 servidores · 3 registros por ámbito",
        }
        for en, es in cases.items():
            with self.subTest(en=en):
                self.assertEqual(self.es(en), es)

    def test_active_agents_count_agrees_on_its_own(self) -> None:
        nb = "\u00a0"
        self.assertEqual(
            self.es("3 cloud agents (1 active), 12,450 tokens. Token totals are not dollars."),
            f"3 agentes en la nube, 1 de ellos activo. Consumo de 12{nb}450 tokens. "
            "Esta cifra no representa un importe en dólares.",
        )
        self.assertEqual(
            self.es("3 cloud agents (2 active), 450 tokens. Token totals are not dollars."),
            "3 agentes en la nube, 2 de ellos activos. Consumo de 450 tokens. "
            "Esta cifra no representa un importe en dólares.",
        )
        self.assertEqual(
            self.es("1 cloud agents (1 active), 4,000 tokens. Token totals are not dollars."),
            "1 agente en la nube, 1 de ellos activo. Consumo de 4000 tokens. "
            "Esta cifra no representa un importe en dólares.",
        )

    def test_days_and_active_time(self) -> None:
        nb = "\u00a0"
        self.assertEqual(
            self.es("0d · 1 file · 0m active est."),
            f"0 días · 1 archivo · 0{nb}min de actividad estimada",
        )
        self.assertEqual(
            self.es("1d · 3 files · 1h 5m active est."),
            f"1 día · 3 archivos · 1{nb}h 5{nb}min de actividad estimada",
        )

    def test_markup_fragments(self) -> None:
        self.assertEqual(self.es("<span><b>1</b> rules</span>"), "<span><b>1</b> regla</span>")
        self.assertEqual(self.es("<span><b>2</b> rules</span>"), "<span><b>2</b> reglas</span>")
        self.assertEqual(
            i18n.translate_html('<div class="stat-num">1<span>·files</span></div>', "es"),
            '<div class="stat-num">1<span>·archivo</span></div>',
        )
        self.assertEqual(
            i18n.translate_html('<div class="stat-num">12<span>·days</span></div>', "es"),
            '<div class="stat-num">12<span>·días</span></div>',
        )

    def test_numbers_and_dates(self) -> None:
        nb = "\u00a0"
        self.assertEqual(
            self.es("transcript files with secret patterns · ≈ 8.3% of all transcripts"),
            f"archivos de transcripción con patrones de secretos · ≈ 8,3{nb}% de todas las transcripciones",
        )
        self.assertEqual(self.es("45.0s"), f"45,0{nb}s")
        self.assertEqual(
            self.es("2026-07-11 to 2026-10-16"), "del 11 de julio de 2026 al 16 de octubre de 2026"
        )

    def test_english_output_never_changes(self) -> None:
        doc = "<p>1 entries</p><p>1 secret hits</p><p>Collapse</p>"
        self.assertEqual(i18n.translate_html(doc, "en"), doc)


class CatalogHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._locales = Path(self._tmp.name)
        patcher = patch.object(i18n, "LOCALES_DIR", self._locales)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._clear)
        self._clear()

    @staticmethod
    def _clear() -> None:
        i18n.load_catalog.cache_clear()
        i18n._translator.cache_clear()

    def _write(self, lang: str, data: dict[str, str]) -> None:
        (self._locales / f"{lang}.json").write_text(
            json.dumps(data, ensure_ascii=False), encoding="utf-8"
        )

    def test_missing_es_key_falls_back_to_en(self) -> None:
        self._write("en", {"a": "Hello", "b": "World"})
        self._write("es", {"a": "Hola"})
        self.assertEqual(i18n.t("a", "es"), "Hola")
        self.assertEqual(i18n.t("b", "es"), "World")
        self.assertEqual(i18n.t("b", "en"), "World")

    def test_format_values(self) -> None:
        self._write("en", {"n": "{n} findings"})
        self._write("es", {"n": "{n} hallazgos"})
        self.assertEqual(i18n.t("n", "es", n=3), "3 hallazgos")
        self.assertEqual(i18n.t("n", "en", n=3), "3 findings")

    def test_singular_variant_keys(self) -> None:
        self._write("en", {"n": "{n} items", "r": "{n} items in {m} boxes"})
        self._write(
            "es",
            {
                "n": "{n} elementos",
                "n#n=1": "{n} elemento",
                "r": "{n} elementos en {m} cajas",
                "r#n=1": "{n} elemento en {m} cajas",
                "r#m=1": "{n} elementos en {m} caja",
                "r#n=1&m=1": "{n} elemento en {m} caja",
            },
        )
        run = lambda text: i18n.translate_html(f"<p>{text}</p>", "es")[3:-4]  # noqa: E731
        self.assertEqual(run("1 items"), "1 elemento")
        self.assertEqual(run("2 items"), "2 elementos")
        self.assertEqual(run("1 items in 1 boxes"), "1 elemento en 1 caja")
        self.assertEqual(run("1 items in 4 boxes"), "1 elemento en 4 cajas")
        self.assertEqual(run("3 items in 1 boxes"), "3 elementos en 1 caja")
        self.assertEqual(run("3 items in 4 boxes"), "3 elementos en 4 cajas")
        self.assertEqual(i18n.translate_html("<p>1 items</p>", "en"), "<p>1 items</p>")

    def test_html_pass_leaves_untranslated_text_alone(self) -> None:
        self._write("en", {"a": "Hello", "b": "World"})
        self._write("es", {"a": "Hola"})
        doc = "<p>Hello</p><p>World</p><p>Other</p>"
        self.assertEqual(
            i18n.translate_html(doc, "es"), "<p>Hola</p><p>World</p><p>Other</p>"
        )
        self.assertEqual(i18n.translate_html(doc, "en"), doc)

    def test_placeholder_text_is_matched(self) -> None:
        self._write("en", {"n": "{n} findings across {c} categories."})
        self._write("es", {"n": "{n} hallazgos en {c} categorías."})
        self.assertEqual(
            i18n.translate_html("<h2>15 findings across 7 categories.</h2>", "es"),
            "<h2>15 hallazgos en 7 categorías.</h2>",
        )

    def test_multi_sentence_text_translates_per_sentence(self) -> None:
        self._write("en", {"a": "First one.", "b": "Second one."})
        self._write("es", {"a": "Primera.", "b": "Segunda."})
        self.assertEqual(
            i18n.translate_html("<p>First one. Second one. Third.</p>", "es"),
            "<p>Primera. Segunda. Third.</p>",
        )

    def test_script_and_style_blocks(self) -> None:
        self._write("en", {"js.go": "Go", "a": "Go"})
        self._write("es", {"js.go": "Ir", "a": "Ir"})
        doc = '<style>.x::after{content:"Go"}</style><script>var a = "Go";</script><b>Go</b>'
        self.assertEqual(
            i18n.translate_html(doc, "es"),
            '<style>.x::after{content:"Go"}</style><script>var a = "Ir";</script><b>Ir</b>',
        )


class InvalidLangTests(_Base):
    def test_cli_rejects_unknown_lang(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.html"
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    self.briefing.main(
                        ["--evidence-root", str(DEMO_ROOT), "--out", str(out), "--lang", "fr"]
                    )
            self.assertEqual(ctx.exception.code, 2)
            self.assertFalse(out.exists())

    def test_cli_accepts_es(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.html"
            with contextlib.redirect_stdout(io.StringIO()):
                code = self.briefing.main(
                    ["--evidence-root", str(DEMO_ROOT), "--out", str(out), "--lang", "es"]
                )
            self.assertEqual(code, 0)
            self.assertIn('<html lang="es">', out.read_text(encoding="utf-8"))

    def test_build_html_rejects_unknown_lang(self) -> None:
        with self.assertRaises(ValueError):
            self.build(lang="fr")


class CatalogParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.en = json.loads((REPORT_DIR / "locales" / "en.json").read_text(encoding="utf-8"))
        cls.es = json.loads((REPORT_DIR / "locales" / "es.json").read_text(encoding="utf-8"))
        cls.variants = {k: v for k, v in cls.es.items() if "#" in k}
        cls.plain = {k: v for k, v in cls.es.items() if "#" not in k}

    def test_es_keys_exist_in_en(self) -> None:
        self.assertEqual(sorted(set(self.plain) - set(self.en)), [])

    def test_variants_belong_to_an_english_key(self) -> None:
        for key in self.variants:
            base, cond = key.split("#", 1)
            self.assertIn(base, self.en, key)
            names = {part.split("=", 1)[0] for part in cond.split("&")}
            self.assertTrue(names <= i18n.placeholders(self.en[base]), key)
            self.assertTrue(all(part.endswith("=1") for part in cond.split("&")), key)

    def test_english_has_no_variant_keys(self) -> None:
        self.assertEqual([k for k in self.en if "#" in k], [])

    def test_en_keys_missing_from_es_are_allowed(self) -> None:
        self.assertEqual(set(self.en) - set(self.plain), ES_MISSING_ALLOWED)

    def test_placeholders_match(self) -> None:
        bad = {
            key: (i18n.placeholders(self.en[key]), i18n.placeholders(self.plain[key]))
            for key in self.plain
            if key in self.en
            and i18n.placeholders(self.en[key]) != i18n.placeholders(self.plain[key])
        }
        self.assertEqual(bad, {})

    def test_variant_placeholders_are_a_subset(self) -> None:
        # A singular variant may write the 1 out instead of using the placeholder.
        for key, text in self.variants.items():
            base = key.split("#", 1)[0]
            self.assertTrue(i18n.placeholders(text) <= i18n.placeholders(self.en[base]), key)

    def test_es_is_translated_text(self) -> None:
        same = {k for k in self.plain if k in self.en and self.plain[k] == self.en[k]}
        self.assertEqual(same, ES_SAME_ALLOWED)

    def test_no_empty_values(self) -> None:
        self.assertEqual([k for k, v in {**self.en, **self.es}.items() if not v.strip()], [])

    def test_script_fragments_exist_in_the_english_script(self) -> None:
        briefing = _load_briefing()
        with patch.dict(os.environ):
            os.environ.pop("AISCAN_REDACT", None)
            doc = briefing.build_html(DEMO_ROOT, customer=None, operator=None)
        for key, text in self.en.items():
            if key.startswith(("jscode.", "js.")):
                literal = text if key.startswith("jscode.") else f'"{text}"'
                self.assertIn(literal, doc, key)

    def test_glossary_terms(self) -> None:
        # One term per concept across the whole Spanish catalog. The scanning
        # software keeps "escáner"; the flags -Redact and AISCAN_REDACT are literal.
        banned = {
            "escane": "use análisis / analizar",
            "postura": "use estado de seguridad / seguridad",
            "brecha": "use limitación de cobertura",
            "severidad": "use gravedad",
            "redact": "use enmascar-",
            "recolector": "use recopilador",
            "duradera": "use persistente",
        }
        for key, text in self.plain.items():
            low = text.lower().replace("-redact", "").replace("aiscan_redact", "")
            for word, advice in banned.items():
                self.assertNotIn(word, low, f"{key}: {advice}")


class PowerShellParameterTests(unittest.TestCase):
    PATTERN = re.compile(
        r'\[ValidateSet\("en",\s*"es"\)\]\s*\[string\]\$Lang\s*=\s*"en"'
    )

    def test_aiscan_declares_lang(self) -> None:
        text = AISCAN_PS1.read_text(encoding="utf-8")
        self.assertRegex(text, self.PATTERN)
        self.assertIn(".PARAMETER Lang", text)
        self.assertIn('--lang", $Lang', text)

    def test_draft_report_declares_lang(self) -> None:
        text = DRAFT_PS1.read_text(encoding="utf-8")
        self.assertRegex(text, self.PATTERN)
        self.assertIn('--lang", $Lang', text)

    def test_scripts_stay_ascii(self) -> None:
        for path in (AISCAN_PS1, DRAFT_PS1):
            data = path.read_bytes()
            if data.startswith(b"\xef\xbb\xbf"):
                data = data[3:]
            self.assertTrue(data.isascii(), path.name)


if __name__ == "__main__":
    unittest.main()

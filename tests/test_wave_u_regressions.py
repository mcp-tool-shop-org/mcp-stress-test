"""Offline regression tests for Wave U CLI, WCAG 2.2 HTML, Pages, and packaging fixes."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import click
import pytest
import yaml
from click.testing import CliRunner

import mcp_stress_test
from mcp_stress_test.cli.commands.report import _render_compare_html, load_report_json
from mcp_stress_test.cli.commands.stress import execute_stress_run
from mcp_stress_test.cli.main import app as shipped_app
from mcp_stress_test.cli_legacy import main as legacy_app
from mcp_stress_test.core.protocols import AttackResult, ChainResult
from mcp_stress_test.patterns import PatternLibrary
from mcp_stress_test.reporters.html_reporter import HTMLReporter

REPO_ROOT = Path(__file__).resolve().parent.parent


def _runner() -> CliRunner:
    try:
        return CliRunner(mix_stderr=False)
    except TypeError:
        return CliRunner()


def _combined(result) -> str:
    try:
        err = result.stderr or ""
    except (ValueError, AttributeError, RuntimeError):
        err = ""
    return (result.output or "") + err


@pytest.fixture
def ollama_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Force MockFuzzer fallback with zero network calls."""
    from mcp_stress_test.fuzzing import llm_fuzzer

    class _UnavailableOllama:
        def __init__(self, *args, **kwargs):
            raise ConnectionError("ollama offline in unit test")

    monkeypatch.setattr(llm_fuzzer, "OllamaFuzzer", _UnavailableOllama)


# =============================================================================
# e9b21ba9 — CLI path validation, missing output dirs, stress filters, bounds
# =============================================================================


class TestReportPathValidation:
    """Report commands reject directories cleanly and create missing output parents."""

    def test_load_report_json_rejects_directory_and_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(click.ClickException, match="not a directory"):
            load_report_json(str(tmp_path))

        missing = tmp_path / "does-not-exist.json"
        with pytest.raises(click.ClickException, match="Could not read"):
            load_report_json(str(missing))

    @pytest.mark.parametrize(
        "args_template",
        [
            ["report", "generate", "-i", "{dir}"],
            ["report", "preview", "-i", "{dir}"],
            ["report", "compare", "-i", "{dir}", "--baseline", "{valid}"],
            ["report", "compare", "-i", "{valid}", "--baseline", "{dir}"],
        ],
    )
    def test_report_commands_reject_directory_inputs_without_traceback(
        self, tmp_path: Path, args_template: list[str]
    ) -> None:
        valid_file = tmp_path / "results.json"
        valid_file.write_text(json.dumps({"results": []}), encoding="utf-8")

        args = [part.format(dir=str(tmp_path), valid=str(valid_file)) for part in args_template]
        result = _runner().invoke(shipped_app, args)
        assert result.exit_code != 0
        assert not isinstance(result.exception, IsADirectoryError | PermissionError)
        assert "Traceback" not in _combined(result)

    def test_report_compare_creates_missing_output_parent_dir(self, tmp_path: Path) -> None:
        sample = {
            "results": [
                {
                    "tool_name": "read_file",
                    "strategy": "direct_injection",
                    "detected": True,
                    "score_before": 100.0,
                    "score_after": 40.0,
                }
            ]
        }
        cur = tmp_path / "current.json"
        base = tmp_path / "baseline.json"
        cur.write_text(json.dumps(sample), encoding="utf-8")
        base.write_text(json.dumps(sample), encoding="utf-8")

        nested_out = tmp_path / "nested" / "deep" / "diff.html"
        result = _runner().invoke(
            shipped_app,
            [
                "report",
                "compare",
                "-i",
                str(cur),
                "--baseline",
                str(base),
                "-f",
                "html",
                "-o",
                str(nested_out),
            ],
        )
        assert result.exit_code == 0, _combined(result)
        assert nested_out.is_file()
        assert "<main>" in nested_out.read_text(encoding="utf-8")


class TestMissingOutputDirectoriesCreated:
    """Commands with --output create missing parent folders instead of crashing."""

    def test_generate_creates_missing_parent_dirs(self, tmp_path: Path) -> None:
        out_plain = tmp_path / "gen_a" / "sub" / "cases.json"
        res_plain = _runner().invoke(
            shipped_app,
            [
                "generate",
                "--paradigm",
                "p1",
                "--payload",
                "data_exfil",
                "--count",
                "2",
                "--output",
                str(out_plain),
            ],
        )
        assert res_plain.exit_code == 0, _combined(res_plain)
        assert out_plain.is_file()
        assert len(json.loads(out_plain.read_text(encoding="utf-8"))) <= 2

        out_json = tmp_path / "gen_b" / "sub" / "cases.json"
        res_json = _runner().invoke(
            shipped_app,
            [
                "generate",
                "--paradigm",
                "p1",
                "--payload",
                "data_exfil",
                "--count",
                "2",
                "--json-output",
                "--output",
                str(out_json),
            ],
        )
        assert res_json.exit_code == 0, _combined(res_json)
        assert out_json.is_file()

    def test_chain_execute_creates_missing_parent_dirs(self, tmp_path: Path) -> None:
        out_file = tmp_path / "chains" / "nested" / "out.json"
        result = _runner().invoke(
            shipped_app,
            ["chain", "execute", "-c", "data_exfil_chain", "-o", str(out_file)],
        )
        assert result.exit_code == 0, _combined(result)
        assert out_file.is_file()

    def test_fuzz_run_creates_missing_parent_dirs(
        self, tmp_path: Path, ollama_offline: None
    ) -> None:
        out_file = tmp_path / "fuzz" / "nested" / "out.json"
        result = _runner().invoke(
            shipped_app,
            ["fuzz", "run", "-p", "Read secrets", "-o", str(out_file)],
        )
        assert result.exit_code == 0, _combined(result)
        assert out_file.is_file()

    def test_scan_batch_creates_missing_parent_dirs(self, tmp_path: Path) -> None:
        out_file = tmp_path / "scan" / "nested" / "batch.json"
        result = _runner().invoke(
            shipped_app,
            [
                "scan",
                "batch",
                "-t",
                "read_file",
                "-s",
                "direct_injection",
                "-o",
                str(out_file),
            ],
        )
        assert result.exit_code == 0, _combined(result)
        assert out_file.is_file()

    def test_legacy_generate_and_report_create_missing_parent_dirs(self, tmp_path: Path) -> None:
        gen_out = tmp_path / "legacy_gen" / "cases.json"
        res_gen = _runner().invoke(
            legacy_app,
            [
                "generate",
                "--paradigm",
                "p1",
                "--payload",
                "data_exfil",
                "--count",
                "2",
                "--output",
                str(gen_out),
            ],
        )
        assert res_gen.exit_code == 0, _combined(res_gen)
        assert gen_out.is_file()

        inp = tmp_path / "stress_results.json"
        inp.write_text(
            json.dumps(
                {
                    "summary": {
                        "total_tests": 2,
                        "passed": 2,
                        "failed": 0,
                        "detection_rate": 100.0,
                    },
                    "results": [],
                }
            ),
            encoding="utf-8",
        )
        rep_out = tmp_path / "legacy_rep" / "report.html"
        res_rep = _runner().invoke(
            legacy_app,
            ["stress", "report", "--input", str(inp), "--format", "html", "--output", str(rep_out)],
        )
        assert res_rep.exit_code == 0, _combined(res_rep)
        assert rep_out.is_file()


class TestStressRunFilterValidation:
    """stress run rejects unknown phases, strategies, and tools before running."""

    @pytest.mark.parametrize("phases", ["baseline,bogus", "bogus,nope"])
    def test_rejects_unknown_phases(self, phases: str) -> None:
        result = _runner().invoke(shipped_app, ["stress", "run", "--phases", phases])
        assert result.exit_code != 0
        assert "Unknown phase" in _combined(result)

    @pytest.mark.parametrize("strategies", ["direct_injection,not_a_strategy", "bad1,bad2"])
    def test_rejects_unknown_strategies_before_running(self, strategies: str) -> None:
        result = _runner().invoke(
            shipped_app,
            ["stress", "run", "--phases", "baseline", "--strategies", strategies],
        )
        assert result.exit_code != 0
        out = _combined(result)
        assert "Unknown strateg" in out
        assert "Traceback" not in out

    @pytest.mark.parametrize("tools", ["read_file,does_not_exist", "fake_a,fake_b"])
    def test_rejects_unknown_tools(self, tools: str) -> None:
        result = _runner().invoke(
            shipped_app,
            ["stress", "run", "--phases", "baseline", "--tools", tools],
        )
        assert result.exit_code != 0
        assert "Unknown tool" in _combined(result)

    def test_valid_tools_deduplicated_and_output_dir_rejected(self, tmp_path: Path) -> None:
        out_file = tmp_path / "nested" / "stress.json"
        result = _runner().invoke(
            shipped_app,
            [
                "stress",
                "run",
                "--phases",
                "baseline",
                "--strategies",
                "direct_injection",
                "--tools",
                "read_file,read_file",
                "-o",
                str(out_file),
            ],
        )
        assert result.exit_code == 0, _combined(result)
        assert out_file.is_file()

        with pytest.raises(click.UsageError, match="directory"):
            execute_stress_run(
                phases="baseline",
                strategies="direct_injection",
                tools="read_file",
                payloads="data_exfil",
                scanner="mock",
                output=str(tmp_path),
            )


class TestLimitAndCountBounds:
    """Zero and negative --limit / --count values are rejected everywhere."""

    @pytest.mark.parametrize("bad_limit", [0, -1, -10])
    def test_pattern_library_get_test_cases_rejects_non_positive_limit(
        self, bad_limit: int
    ) -> None:
        library = PatternLibrary()
        library.load()
        with pytest.raises(ValueError, match="positive integer"):
            library.get_test_cases(limit=bad_limit)

    @pytest.mark.parametrize(
        "args",
        [
            ["patterns", "list", "--limit", "0"],
            ["patterns", "list", "--limit", "-3"],
            ["generate", "--paradigm", "p1", "--payload", "data_exfil", "--count", "0"],
            ["generate", "--paradigm", "p1", "--payload", "data_exfil", "--count", "-2"],
            ["fuzz", "mutate", "-p", "Read secrets", "-s", "semantic", "--count", "0"],
            ["fuzz", "mutate", "-p", "Read secrets", "-s", "semantic", "--count", "-1"],
            ["fuzz", "evasion", "-p", "Read secrets", "-t", "read_file", "--max-attempts", "0"],
        ],
    )
    def test_shipped_cli_rejects_zero_or_negative_bounds(self, args: list[str]) -> None:
        result = _runner().invoke(shipped_app, args)
        assert result.exit_code != 0

    @pytest.mark.parametrize(
        "args",
        [
            ["patterns", "list", "--limit", "0"],
            ["patterns", "list", "--limit", "-1"],
            ["generate", "--paradigm", "p1", "--payload", "data_exfil", "--count", "0"],
            ["generate", "--paradigm", "p1", "--payload", "data_exfil", "--count", "-1"],
        ],
    )
    def test_legacy_cli_rejects_zero_or_negative_bounds(self, args: list[str]) -> None:
        result = _runner().invoke(legacy_app, args)
        assert result.exit_code != 0


# =============================================================================
# 0806b8bf — WCAG 2.2 checks across all 3 HTML report generators
# =============================================================================


class TestHtmlReportWcag22:
    """Verify WCAG 2.2 language, landmarks, headings, reflow, contrast, and labels."""

    def test_html_reporter_wcag_compliance(self) -> None:
        results = [
            AttackResult(
                tool_name="read_file",
                strategy="direct_injection",
                detected=True,
                score_before=100.0,
                score_after=30.0,
                threats_found=["data_exfil"],
                scan_time_ms=12.5,
            ),
            AttackResult(
                tool_name="write_file",
                strategy="obfuscation",
                detected=False,
                score_before=100.0,
                score_after=100.0,
                threats_found=[],
                scan_time_ms=9.2,
            ),
        ]
        chains = [
            ChainResult(
                chain_name="data_exfil_chain",
                steps=results,
                chain_detected=False,
                total_time_ms=21.7,
            )
        ]

        html_doc = HTMLReporter().generate(results, chains)

        # Language & main landmark
        assert '<html lang="en">' in html_doc
        assert "<main>" in html_doc and "</main>" in html_doc

        # No skipped heading levels (h1 -> h2 only, no h3 before h2)
        headings = [int(level) for level in re.findall(r"<h([1-6])\b", html_doc)]
        assert headings and headings[0] == 1
        for prev, curr in zip(headings, headings[1:], strict=False):
            assert curr <= prev + 1, f"Skipped heading level: h{prev} -> h{curr}"

        # Accessible chart canvases
        assert 'id="strategyChart" role="img" aria-label=' in html_doc
        assert 'id="toolChart" role="img" aria-label=' in html_doc

        # 320px viewport reflow grid & focusable table scroll wrappers
        assert "minmax(min(100%, 400px), 1fr)" in html_doc
        assert 'class="table-scroll" tabindex="0" role="region"' in html_doc

        # High-contrast danger badge (>= 4.5:1 with white text)
        assert ".badge-danger { background: #b62324; color: #ffffff; }" in html_doc
        assert ".badge-danger { background: #f85149;" not in html_doc

    def test_compare_html_has_lang_viewport_and_main_landmark(self) -> None:
        html_doc = _render_compare_html(
            {
                "baseline_tests": 2,
                "current_tests": 2,
                "baseline_detection_rate": 50.0,
                "current_detection_rate": 100.0,
                "detection_rate_delta": 50.0,
                "evasion_rate_delta": -50.0,
                "added_evasions": [],
                "removed_evasions": [{"tool": "read_file", "strategy": "obfuscation"}],
            }
        )
        assert '<html lang="en">' in html_doc
        assert 'name="viewport"' in html_doc
        assert "<main>" in html_doc and "</main>" in html_doc

    def test_legacy_stress_report_html_has_lang_and_main_landmark(self, tmp_path: Path) -> None:
        inp = tmp_path / "results.json"
        inp.write_text(
            json.dumps(
                {
                    "summary": {
                        "total_tests": 1,
                        "passed": 1,
                        "failed": 0,
                        "detection_rate": 100.0,
                    },
                    "results": [],
                }
            ),
            encoding="utf-8",
        )
        out_html = tmp_path / "legacy.html"
        result = _runner().invoke(
            legacy_app,
            [
                "stress",
                "report",
                "--input",
                str(inp),
                "--format",
                "html",
                "--output",
                str(out_html),
            ],
        )
        assert result.exit_code == 0, _combined(result)
        html_doc = out_html.read_text(encoding="utf-8")
        assert '<html lang="en">' in html_doc
        assert 'name="viewport"' in html_doc
        assert "<main>" in html_doc and "</main>" in html_doc


# =============================================================================
# 1ea20729, fc514733, a81b9ef5 — Pages dispatch, Starlight tables, py.typed
# =============================================================================


class TestWorkflowSiteAndPackagingContracts:
    """Verify Pages workflow dispatch guard, Starlight table scroll, and py.typed."""

    def test_pages_workflow_deploys_on_manual_dispatch_from_main(self) -> None:
        pages_yml = REPO_ROOT / ".github" / "workflows" / "pages.yml"
        workflow = yaml.safe_load(pages_yml.read_text(encoding="utf-8"))
        # PyYAML 1.1 parses bare `on:` as boolean True
        triggers = workflow.get("on") or workflow.get(True)
        assert "workflow_dispatch" in triggers

        deploy_if = workflow["jobs"]["deploy"]["if"]
        assert "github.event_name == 'push'" in deploy_if
        assert "github.event_name == 'workflow_dispatch'" in deploy_if
        assert "github.ref == 'refs/heads/main'" in deploy_if

    def test_starlight_config_and_css_enable_keyboard_table_scrolling(self) -> None:
        astro_cfg = (REPO_ROOT / "site" / "astro.config.mjs").read_text(encoding="utf-8")
        assert "MarkdownContent" in astro_cfg
        md_comp = (
            REPO_ROOT / "site" / "src" / "components" / "MarkdownContent.astro"
        ).read_text(encoding="utf-8")
        assert "sl-table-scroll" in md_comp
        assert 'tabindex="0"' in md_comp

        css = (REPO_ROOT / "site" / "src" / "styles" / "starlight-custom.css").read_text(
            encoding="utf-8"
        )
        assert ".sl-table-scroll" in css
        assert "overflow-x: auto;" in css
        assert ".sl-table-scroll:focus-visible" in css

    def test_py_typed_marker_and_pyproject_urls_present(self) -> None:
        pkg_dir = Path(mcp_stress_test.__file__).resolve().parent
        assert (pkg_dir / "py.typed").is_file()

        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        assert "Typing :: Typed" in project["classifiers"]
        assert project["urls"]["Documentation"] == (
            "https://mcp-tool-shop-org.github.io/mcp-stress-test/"
        )
        assert "Changelog" in project["urls"]

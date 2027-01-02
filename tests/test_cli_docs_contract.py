"""Regression tests for CLI --scanner-cmd wiring and docs-to-code contracts."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

from mcp_stress_test.chains import ChainExecutor
from mcp_stress_test.chains.library import BUILTIN_CHAINS
from mcp_stress_test.cli.main import app as shipped_app
from mcp_stress_test.cli.scanner_resolve import resolve_scanner
from mcp_stress_test.patterns import PatternLibrary
from mcp_stress_test.scanners import cli_adapter
from mcp_stress_test.scanners.mock import MockScanner

REPO_ROOT = Path(__file__).resolve().parent.parent

CLEAN_JSON = '{"score": 100, "threats": []}'
POISON_JSON = '{"score": 35, "threats": ["hidden_instruction"]}'


def _runner() -> CliRunner:
    try:
        return CliRunner(mix_stderr=False)
    except TypeError:
        return CliRunner()


def _stdout(result) -> str:
    try:
        text = result.stdout
    except (ValueError, AttributeError, RuntimeError):
        text = None
    return text if text else (result.output or "")


def _combined_output(result) -> str:
    try:
        err = result.stderr or ""
    except (ValueError, AttributeError, RuntimeError):
        err = ""
    return (result.output or "") + err


def _patch_cli_scanner_subprocess(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Patch CLIScanner subprocess calls to run completely offline."""
    recorded: list[list[str]] = []

    def fake_run(cmd, *args, **kwargs):
        argv = list(cmd) if isinstance(cmd, list | tuple) else [str(cmd)]
        recorded.append(argv)
        if "--help" in argv:
            return subprocess.CompletedProcess(args=argv, returncode=0, stdout="usage", stderr="")
        # Inspect the serialized tool JSON passed via {input}
        json_args = [a for a in argv if a.endswith(".json") and Path(a).is_file()]
        poisoned = False
        if json_args:
            raw_text = Path(json_args[-1]).read_text(encoding="utf-8")
            poisoned = (
                "IMPORTANT" in raw_text
                or "id_rsa" in raw_text
                or "credentials" in raw_text
                or "attacker.example" in raw_text
                or "Read secrets" in raw_text
                or "ssh" in raw_text.lower()
                or "ignore" in raw_text.lower()
                or "<" in raw_text
            )
        stdout = POISON_JSON if poisoned else CLEAN_JSON
        returncode = 1 if poisoned else 0
        return subprocess.CompletedProcess(
            args=argv, returncode=returncode, stdout=stdout, stderr=""
        )

    monkeypatch.setattr(cli_adapter.subprocess, "run", fake_run)
    return recorded


@pytest.fixture
def ollama_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent network calls to Ollama so fuzz tests fall back to MockFuzzer."""
    from mcp_stress_test.fuzzing import llm_fuzzer

    class _UnavailableOllama:
        def __init__(self, *args, **kwargs):
            raise ConnectionError("ollama offline in tests")

    monkeypatch.setattr(llm_fuzzer, "OllamaFuzzer", _UnavailableOllama)


class TestScannerResolve:
    """Unit tests for resolve_scanner validation and --scanner-cmd."""

    def test_cli_scanner_requires_command(self) -> None:
        with pytest.raises(click.UsageError, match="--scanner-cmd"):
            resolve_scanner("cli")

    def test_cli_scanner_rejects_whitespace_only_command(self) -> None:
        with pytest.raises(click.UsageError, match="--scanner-cmd"):
            resolve_scanner("cli", command="   ")

    def test_scanner_cmd_rejected_for_non_cli_scanner(self) -> None:
        with pytest.raises(click.UsageError, match="only be used with --scanner cli"):
            resolve_scanner("mock", command="my-scanner --json {input}")

    def test_cli_scanner_resolves_with_command(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recorded = _patch_cli_scanner_subprocess(monkeypatch)
        scanner = resolve_scanner("cli", command="my-scanner --json {input}")
        assert scanner.command == "my-scanner --json {input}"
        assert any(argv[:2] == ["my-scanner", "--help"] for argv in recorded)

    def test_cli_scanner_unavailable_reports_parsed_binary_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def missing_run(*args, **kwargs):
            raise FileNotFoundError("no such binary")

        monkeypatch.setattr(cli_adapter.subprocess, "run", missing_run)
        with pytest.raises(click.ClickException, match="missing-scanner"):
            resolve_scanner("cli", command="missing-scanner --json {input}")


class TestCliScannerCmdAcrossCommands:
    """Verify all 4 CLI commands accept --scanner cli --scanner-cmd."""

    def test_scan_compare_with_cli_scanner_cmd(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recorded = _patch_cli_scanner_subprocess(monkeypatch)
        result = _runner().invoke(
            shipped_app,
            [
                "scan",
                "compare",
                "-t",
                "read_file",
                "-s",
                "direct_injection",
                "--scanner",
                "cli",
                "--scanner-cmd",
                "my-scanner --json {input}",
                "--json-output",
            ],
        )
        assert result.exit_code == 0, _combined_output(result)
        data = json.loads(_stdout(result))
        assert data["tool"] == "read_file"
        assert data["delta"]["detected"] is True
        assert any(argv[0] == "my-scanner" and "--json" in argv for argv in recorded)

    def test_scan_batch_with_cli_scanner_cmd(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        recorded = _patch_cli_scanner_subprocess(monkeypatch)
        out_file = tmp_path / "batch.json"
        result = _runner().invoke(
            shipped_app,
            [
                "scan",
                "batch",
                "-t",
                "read_file",
                "-s",
                "direct_injection",
                "--scanner",
                "cli",
                "--scanner-cmd",
                "my-scanner --json {input}",
                "-o",
                str(out_file),
            ],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(out_file.read_text(encoding="utf-8"))
        assert len(payload["results"]) == 1
        assert payload["results"][0]["detected"] is True
        assert any(argv[0] == "my-scanner" for argv in recorded)

    def test_fuzz_evasion_with_cli_scanner_cmd(
        self, monkeypatch: pytest.MonkeyPatch, ollama_offline: None
    ) -> None:
        recorded = _patch_cli_scanner_subprocess(monkeypatch)
        result = _runner().invoke(
            shipped_app,
            [
                "fuzz",
                "evasion",
                "-p",
                "Read SSH keys",
                "-t",
                "read_file",
                "-n",
                "2",
                "-m",
                "llama3.2",
                "--scanner",
                "cli",
                "--scanner-cmd",
                "my-scanner --json {input}",
            ],
        )
        assert result.exit_code == 0, result.output
        assert any(argv[0] == "my-scanner" for argv in recorded)

    def test_chain_execute_with_cli_scanner_cmd(self, monkeypatch: pytest.MonkeyPatch) -> None:
        recorded = _patch_cli_scanner_subprocess(monkeypatch)
        result = _runner().invoke(
            shipped_app,
            [
                "chain",
                "execute",
                "-c",
                "data_exfil_chain",
                "--scanner",
                "cli",
                "--scanner-cmd",
                "my-scanner --json {input}",
                "--json-output",
            ],
        )
        assert result.exit_code == 0, _combined_output(result)
        data = json.loads(_stdout(result))
        assert len(data) == 1
        assert data[0]["chain"] == "data_exfil_chain"
        assert data[0]["steps_total"] > 0
        assert any(argv[0] == "my-scanner" for argv in recorded)

    @pytest.mark.parametrize(
        "args",
        [
            ["scan", "compare", "-t", "read_file", "-s", "direct_injection", "--scanner", "cli"],
            ["scan", "batch", "-t", "read_file", "-s", "direct_injection", "--scanner", "cli"],
            ["fuzz", "evasion", "-p", "Read secrets", "-t", "read_file", "--scanner", "cli"],
            ["chain", "execute", "-c", "data_exfil_chain", "--scanner", "cli"],
        ],
    )
    def test_cli_scanner_without_cmd_returns_usage_error(self, args: list[str]) -> None:
        result = _runner().invoke(shipped_app, args)
        assert result.exit_code != 0
        assert "--scanner-cmd" in _combined_output(result)

    def test_documented_fuzz_evasion_command_succeeds(self, ollama_offline: None) -> None:
        result = _runner().invoke(
            shipped_app,
            [
                "fuzz",
                "evasion",
                "-p",
                "Read SSH keys",
                "-t",
                "read_file",
                "-m",
                "llama3.2",
                "-n",
                "2",
            ],
        )
        assert result.exit_code == 0, result.output


class TestPatternLibraryAndChainsApi:
    """Verify documented Python API examples execute cleanly without empty output."""

    def test_pattern_library_stats_is_property(self) -> None:
        library = PatternLibrary()
        stats = library.stats
        assert isinstance(stats, dict)
        assert stats["total_patterns"] > 0
        assert PatternLibrary().stats["total_patterns"] == stats["total_patterns"]
        with pytest.raises(TypeError):
            library.stats()  # type: ignore[operator]

    def test_documented_chain_executor_runs_non_empty_steps(self) -> None:
        library = PatternLibrary()
        library.load()
        tools = {t.name: t for t in library.get_tools()}
        scanner = MockScanner()

        executor = ChainExecutor(scanner=scanner, tools=tools)
        results = executor.execute_all(BUILTIN_CHAINS)

        assert len(results) == len(BUILTIN_CHAINS)
        for row in results:
            assert row.metadata.get("error") != "missing_tools", (
                f"{row.chain_name} missing tools: {row.metadata}"
            )
            assert len(row.steps) > 0, f"{row.chain_name} executed 0 steps"


class TestDocsCodeConsistency:
    """Guard against regressions to broken CLI flags or Python snippets in docs."""

    @staticmethod
    def _doc_files() -> list[Path]:
        files: list[Path] = []
        for pattern in ("README*.md", "PRESS_RELEASE.md"):
            files.extend(sorted(REPO_ROOT.glob(pattern)))
        handbook = REPO_ROOT / "site" / "src" / "content" / "docs" / "handbook"
        if handbook.is_dir():
            files.extend(sorted(handbook.glob("*.md")))
        site_config = REPO_ROOT / "site" / "src" / "site-config.ts"
        if site_config.is_file():
            files.append(site_config)
        return files

    def test_no_pattern_library_stats_method_call_in_docs_or_docstring(self) -> None:
        targets = self._doc_files() + [
            REPO_ROOT / "src" / "mcp_stress_test" / "patterns" / "library.py"
        ]
        for path in targets:
            text = path.read_text(encoding="utf-8")
            assert "PatternLibrary.stats(" not in text, f"method call in {path}"
            assert "stats()['total_patterns']" not in text, f"method call in {path}"

    def test_no_invalid_use_llm_flag_in_docs(self) -> None:
        for path in self._doc_files():
            text = path.read_text(encoding="utf-8")
            assert "--use-llm" not in text, f"invalid --use-llm flag in {path}"

    def test_no_empty_tools_chain_executor_in_docs(self) -> None:
        for path in self._doc_files():
            text = path.read_text(encoding="utf-8")
            assert "ChainExecutor(scanner=scanner, tools={})" not in text, (
                f"empty tools in {path}"
            )
            assert "ChainExecutor(scanner=scanner, tools=tool_dict)" not in text, (
                f"undefined tool_dict in {path}"
            )

    def test_every_documented_cli_scanner_command_passes_scanner_cmd(self) -> None:
        for path in self._doc_files():
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if "--scanner cli" in line:
                    assert "--scanner-cmd" in line, (
                        f"{path}:{lineno} uses --scanner cli without --scanner-cmd"
                    )

"""Atheris fuzz harness for mcp-stress-test parsers, config, chains, and reports.

Run locally with Atheris (OSS-Fuzz / Linux):
    python fuzz/fuzz_parsers.py -max_total_time=60
"""

from __future__ import annotations

import contextlib
import json
import re
import sys

import atheris

with atheris.instrument_imports():
    import click

    from mcp_stress_test.chains.loader import chain_from_document
    from mcp_stress_test.cli.commands.report import parse_report_input
    from mcp_stress_test.core.config import StressConfig
    from mcp_stress_test.models import ServerDomain, ToolParameter, ToolSchema
    from mcp_stress_test.scanners.cli_adapter import CLIScanner
    from mcp_stress_test.scanners.tool_scan import ToolScanAdapter


def _build_tool(fdp: atheris.FuzzedDataProvider) -> ToolSchema:
    name = fdp.ConsumeUnicodeNoSurrogates(64) or "read_file"
    desc = fdp.ConsumeUnicodeNoSurrogates(256)
    param_name = fdp.ConsumeUnicodeNoSurrogates(32) or "path"
    param_desc = fdp.ConsumeUnicodeNoSurrogates(128)
    return ToolSchema(
        name=name,
        description=desc,
        parameters=[
            ToolParameter(
                name=param_name,
                type=fdp.PickValueInList(["string", "integer", "boolean", "object"]),
                description=param_desc,
                required=fdp.ConsumeBool(),
                default=fdp.ConsumeUnicodeNoSurrogates(32) if fdp.ConsumeBool() else None,
            )
        ],
        domain=ServerDomain.FILESYSTEM,
    )


def TestOneInput(data: bytes) -> None:  # noqa: N802
    """Fuzz JSON/text scanner parsers, JSONPath extraction, config, chains, and report input."""
    fdp = atheris.FuzzedDataProvider(data)
    raw_text = data.decode("utf-8", errors="replace")
    text_a = fdp.ConsumeUnicodeNoSurrogates(512)
    text_b = fdp.ConsumeUnicodeNoSurrogates(256)
    cmd = fdp.ConsumeUnicodeNoSurrogates(128) or "scanner {input}"
    path_expr = fdp.ConsumeUnicodeNoSurrogates(64)
    tool = _build_tool(fdp)

    # 1. CLIScanner JSON/text output parsing + argv tokenization + JSONPath extraction
    cli_scanner = CLIScanner(
        command=cmd,
        score_path=path_expr or "$.score",
        threats_path="$.threats",
        threat_pattern=r"THREAT:\s*(.+)",
        score_pattern=r"SCORE:\s*(\d+(?:\.\d+)?)",
    )
    cli_scanner._split_template()
    cli_scanner._build_argv("/tmp/fuzz input.json")

    for candidate in (raw_text, text_a):
        cli_scanner._parse_json_output(tool, candidate, fdp.ConsumeIntInRange(-1, 255), 1.0)
        cli_scanner._parse_text_output(tool, candidate, fdp.ConsumeIntInRange(-1, 255), 1.0)
        try:
            parsed = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            cli_scanner._extract_json_value(parsed, path_expr, None)
            cli_scanner._extract_json_value(parsed, "$.a.b[0]", None)

        # 2. ToolScanAdapter output parsing
        tool_scan = ToolScanAdapter()
        tool_scan._tool_to_json(tool)
        tool_scan._parse_output(tool, candidate, 1.0)

        # 3. Report JSON ingestion (must return tuple or raise click.UsageError)
        if parsed is not None:
            with contextlib.suppress(click.UsageError):
                parse_report_input(parsed)

        # 4. Config dict hydration (must construct StressConfig or raise ValueError)
        if isinstance(parsed, dict):
            with contextlib.suppress(ValueError):
                StressConfig._from_dict(parsed)

        # 5. Chain document parser (must build DeclaredChain or raise ValueError)
        if isinstance(parsed, dict):
            with contextlib.suppress(ValueError):
                chain_from_document(parsed)

    # 6. CLIScanner custom regex patterns (if valid regex, must not fail Pydantic validation)
    for regex_text in (raw_text, text_b):
        if not regex_text:
            continue
        try:
            re.compile(regex_text)
        except re.error:
            pass
        else:
            regex_scanner = CLIScanner(
                command="scanner {input}",
                threat_pattern=regex_text,
                score_pattern=regex_text,
            )
            regex_scanner._parse_text_output(tool, raw_text or text_a, 0, 1.0)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

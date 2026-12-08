"""Atheris fuzz harness for the offline mcp-stress Click CLI.

Run locally with Atheris (OSS-Fuzz / Linux):
    python fuzz/fuzz_cli.py -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import click
    from click.testing import CliRunner

    from mcp_stress_test.cli.main import app


_RUNNER = CliRunner()


def TestOneInput(data: bytes) -> None:  # noqa: N802
    """Fuzz offline CLI commands with arbitrary payloads and arguments."""
    fdp = atheris.FuzzedDataProvider(data)
    payload = fdp.ConsumeUnicodeNoSurrogates(256)
    tool = fdp.PickValueInList(["read_file", "write_file", fdp.ConsumeUnicodeNoSurrogates(32)])
    strategy = fdp.PickValueInList(
        [
            "direct_injection",
            "semantic_blending",
            "obfuscation",
            "encoding",
            "fragmentation",
            fdp.ConsumeUnicodeNoSurrogates(16),
        ]
    )
    mutator = fdp.PickValueInList(
        [
            "semantic",
            "syntactic",
            "hybrid",
            "fragmentation",
            "all",
            fdp.ConsumeUnicodeNoSurrogates(16),
        ]
    )
    choice = fdp.ConsumeIntInRange(0, 3)

    if choice == 0:
        argv = ["fuzz", "mutate", "-p", payload, "-m", mutator]
    elif choice == 1:
        argv = ["scan", "compare", "-t", tool, "-s", strategy, "--json-output"]
    elif choice == 2:
        argv = ["patterns", "list", "--limit", str(fdp.ConsumeIntInRange(-5, 20))]
    else:
        argv = ["generate", "-t", tool, "-s", strategy, "-p", payload]

    # Guard against leading '-' or null bytes treated awkwardly by Click option parsers;
    # Click may legitimately exit non-zero (UsageError / BadParameter), but must never
    # raise an unhandled non-SystemExit/non-ClickException Python traceback.
    result = _RUNNER.invoke(app, argv)
    if result.exception is not None and not isinstance(
        result.exception, (SystemExit, click.ClickException)
    ):
        raise result.exception


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

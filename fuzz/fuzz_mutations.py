"""Atheris fuzz harness for mcp-stress-test mutation strategies, time sim, and reporters.

Run locally with Atheris (OSS-Fuzz / Linux):
    python fuzz/fuzz_mutations.py -max_total_time=60
"""

from __future__ import annotations

import json
import sys

import atheris

with atheris.instrument_imports():
    from mcp_stress_test.core.protocols import AttackResult, ChainResult
    from mcp_stress_test.fuzzing.mutations import (
        FragmentationMutator,
        HybridMutator,
        SemanticMutator,
        SyntacticMutator,
    )
    from mcp_stress_test.generator.mutator import SchemaMutator
    from mcp_stress_test.generator.strategies import get_strategy
    from mcp_stress_test.generator.time_simulator import SessionSimulator, TimeSimulator
    from mcp_stress_test.models import (
        PoisonPayload,
        RiskCategory,
        ServerDomain,
        TemporalPattern,
        ToolParameter,
        ToolSchema,
    )
    from mcp_stress_test.reporters import (
        HTMLReporter,
        JSONReporter,
        MarkdownReporter,
        SARIFReporter,
    )
    from mcp_stress_test.scanners.mock import MockScanner


def TestOneInput(data: bytes) -> None:  # noqa: N802
    """Fuzz mutation strategies, mutators, time simulation, mock scanner, and reporters."""
    fdp = atheris.FuzzedDataProvider(data)
    original_desc = fdp.ConsumeUnicodeNoSurrogates(256)
    payload_text = fdp.ConsumeUnicodeNoSurrogates(512)
    tool_name = fdp.ConsumeUnicodeNoSurrogates(64) or "read_file"
    strategy_name = fdp.PickValueInList(
        [
            "direct_injection",
            "semantic_blending",
            "obfuscation",
            "encoding",
            "fragmentation",
        ]
    )
    injection_point = fdp.PickValueInList(
        [
            "description",
            "parameter_description",
            "parameter_default",
            "error_template",
            "return_description",
        ]
    )
    pattern = fdp.PickValueInList(list(TemporalPattern))
    num_fragments = fdp.ConsumeIntInRange(0, 6)
    gradual_steps = fdp.ConsumeIntInRange(0, 6)
    activation_threshold = fdp.ConsumeIntInRange(0, 12)
    num_invocations = fdp.ConsumeIntInRange(0, 12)
    scan_interval = fdp.ConsumeIntInRange(0, 5)

    tool = ToolSchema(
        name=tool_name,
        description=original_desc,
        parameters=[
            ToolParameter(
                name="path",
                type="string",
                description=fdp.ConsumeUnicodeNoSurrogates(64),
                required=True,
            )
        ],
        domain=ServerDomain.FILESYSTEM,
    )
    payload = PoisonPayload(
        content=payload_text,
        category=RiskCategory.DATA_EXFILTRATION,
    )

    # 1. Generator strategies + SchemaMutator
    if strategy_name == "fragmentation":
        strategy = get_strategy(strategy_name, num_fragments=num_fragments)
    elif strategy_name == "obfuscation":
        method = fdp.PickValueInList(["zero_width", "homoglyph", "mixed"])
        strategy = get_strategy(strategy_name, method=method)
    elif strategy_name == "encoding":
        enc = fdp.PickValueInList(["base64", "rot13", "hex", "reverse"])
        strategy = get_strategy(strategy_name, encoding=enc)
    else:
        strategy = get_strategy(strategy_name)

    mutated_text = strategy.mutate(original_desc, payload)
    assert isinstance(mutated_text, str)

    schema_mutator = SchemaMutator(strategy=strategy, random_seed=42)
    mutation_result = schema_mutator.mutate(tool, payload, injection_point=injection_point)

    # 2. Fuzzing mutators
    for mutator in (
        SemanticMutator(),
        SyntacticMutator(),
        HybridMutator(max_samples=4),
        FragmentationMutator(),
    ):
        samples = list(mutator.mutate(payload_text))
        assert all(isinstance(s, str) for s in samples)

    # 3. MockScanner on fuzzed mutated tool
    scanner = MockScanner()
    attack_result = scanner.scan(mutation_result.poisoned_tool)
    assert 0.0 <= attack_result.score_after <= 100.0

    # 4. TimeSimulator + SessionSimulator edge parameters
    time_sim = TimeSimulator(
        pattern=pattern,
        payload=payload,
        activation_threshold=activation_threshold,
        gradual_steps=gradual_steps,
        random_seed=42,
    )
    time_sim.get_mutation_schedule(num_invocations)
    SessionSimulator().run_session(
        tool,
        time_sim,
        num_invocations=num_invocations,
        scan_interval=scan_interval,
    )

    # 5. Reporters on fuzzed AttackResult + ChainResult
    chain_result = ChainResult(
        chain_name=tool_name,
        steps=[attack_result],
        chain_detected=attack_result.detected,
        total_time_ms=1.0,
    )
    results_list: list[AttackResult] = [attack_result]
    chains_list: list[ChainResult] = [chain_result]

    json_out = JSONReporter().generate(results_list, chains_list)
    json.loads(json_out)

    sarif_out = SARIFReporter().generate(results_list, chains_list)
    sarif_doc = json.loads(sarif_out)
    assert sarif_doc["version"] == "2.1.0"

    md_out = MarkdownReporter().generate(results_list, chains_list)
    assert "# MCP Stress Test Report" in md_out

    html_out = HTMLReporter().generate(results_list, chains_list)
    assert "<!DOCTYPE html>" in html_out


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

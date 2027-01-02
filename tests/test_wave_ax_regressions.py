"""Offline regression tests for Wave AX (bacda208, 664bbe40).

Covers:
- Persistent httpx.Client pooling and single HttpScanTransport reuse in HttpScanner
  and HttpScannerBackend (bacda208)
- Shared httpx transports remain open across scan_batch() and context-manager exit (664bbe40)
- HTTP 3xx redirect and non-2xx responses report HTTP status errors, not false JSON errors
- Full HttpScanTransport / HttpScanner error, JSON-path, and mapping coverage
- ComparativeScanner preserves reported and score-derived intermediate grades (B/C/D)
  instead of flattening to binary A/F, plus full ComparativeScanner / _AdapterAsScanner coverage
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from mcp_stress_test.core.protocols import AttackResult
from mcp_stress_test.core.registry import PluginRegistry
from mcp_stress_test.models import ScanResult, ToolParameter, ToolSchema
from mcp_stress_test.scanner.adapter import ScannerAdapter, ScannerConfig
from mcp_stress_test.scanner.comparative import (
    ComparativeScanner,
    _AdapterAsScanner,
    _to_scan_result,
)
from mcp_stress_test.scanners import http as http_mod
from mcp_stress_test.scanners.http import (
    HttpScanner,
    HttpScanTransport,
    extract_json_path,
    normalize_threats,
    score_to_grade,
)


def _make_tool(name: str = "read_file", description: str = "Read a file.") -> ToolSchema:
    return ToolSchema(
        name=name,
        description=description,
        parameters=[
            ToolParameter(name="path", type="string", description="Path to file", required=True)
        ],
    )


class _TrackingTransport(httpx.BaseTransport):
    """In-memory httpx transport that fails if used after close()."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.closed = False
        self.close_calls = 0
        self.requests: list[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if self.closed:
            raise RuntimeError("Cannot send a request, as the transport has been closed.")
        self.requests.append(request)
        return self._handler(request)

    def close(self) -> None:
        self.closed = True
        self.close_calls += 1


class _SpyHttpxModule:
    """Minimal httpx stand-in that counts Client creations and close() calls."""

    TimeoutException = httpx.TimeoutException
    HTTPError = httpx.HTTPError

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.created_clients: list[Any] = []
        self.uds_args: list[str] = []

    def HTTPTransport(  # noqa: N802
        self, *, uds: str | None = None, **kwargs: Any
    ) -> httpx.MockTransport:
        if uds is not None:
            self.uds_args.append(uds)
        return httpx.MockTransport(self._handler)

    def Client(self, **kwargs: Any) -> httpx.Client:  # noqa: N802
        kwargs.setdefault("transport", httpx.MockTransport(self._handler))
        client = httpx.Client(**kwargs)
        self.created_clients.append(client)
        return client


class _StubScanner:
    """Deterministic Scanner protocol stub."""

    def __init__(self, name: str, handler: Any) -> None:
        self._name = name
        self._handler = handler

    @property
    def name(self) -> str:
        return self._name

    def scan(self, tool: ToolSchema) -> AttackResult:
        return self._handler(tool)

    def scan_batch(self, tools: list[ToolSchema]) -> list[AttackResult]:
        return [self.scan(t) for t in tools]


# =============================================================================
# bacda208 + 664bbe40 — HttpScanTransport & HttpScanner
# =============================================================================


class TestHttpScannerPoolingAndLifecycle:
    """Verify persistent httpx.Client reuse and shared transport preservation."""

    def test_batch_scan_reuses_single_transport_and_single_client(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spy = _SpyHttpxModule(
            lambda req: httpx.Response(200, json={"score": 95, "grade": "A", "threats": []})
        )
        monkeypatch.setattr(http_mod, "_load_httpx", lambda: spy)

        tools = [_make_tool(f"tool_{i}") for i in range(5)]
        with HttpScanner(url="http://scanner.local/scan", headers={"X-Key": "ok"}) as scanner:
            t_first = scanner._transport()
            results = scanner.scan_batch(tools)
            t_second = scanner._transport()

            assert t_first is t_second
            assert len(results) == 5
            assert all(not r.errored and r.score_after == 95.0 for r in results)
            assert len(spy.created_clients) == 1
            assert spy.created_clients[0].is_closed is False

        assert spy.created_clients[0].is_closed is True
        assert scanner._scan_transport is None

    def test_scanner_adapter_http_backend_pools_client_across_scans(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen_headers: list[str | None] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            seen_headers.append(request.headers.get("x-token"))
            body = json.loads(request.content.decode("utf-8"))
            score = 45.0 if "poison" in body["name"] else 98.0
            threats = ["prompt_injection"] if score < 60 else []
            return httpx.Response(200, json={"score": score, "threats": threats})

        spy = _SpyHttpxModule(_handler)
        monkeypatch.setattr(http_mod, "_load_httpx", lambda: spy)

        adapter = ScannerAdapter(
            ScannerConfig(
                scanner_type="http",
                http_url="http://scanner.local/v1/scan",
                http_headers={"X-Token": "abc"},
            )
        )
        results = adapter.scan_batch([_make_tool("clean_1"), _make_tool("poison_2")])

        assert len(results) == 2
        assert results[0].grade == "A"
        assert results[1].grade == "F"
        assert results[1].threats_detected == ["prompt_injection"]
        assert seen_headers == ["abc", "abc"]
        assert len(spy.created_clients) == 1

    def test_shared_transport_not_closed_across_batch_or_context_exit(self) -> None:
        shared = _TrackingTransport(
            lambda req: httpx.Response(200, json={"score": 88, "grade": "B", "threats": []})
        )
        tools = [_make_tool(f"t_{i}") for i in range(4)]

        with HttpScanner(url="http://scanner.local/scan", transport=shared) as scanner:
            results = scanner.scan_batch(tools)
            assert len(results) == 4
            assert all(not r.errored and r.metadata["grade"] == "B" for r in results)

        assert shared.closed is False
        assert shared.close_calls == 0
        assert len(shared.requests) == 4

        # Second scanner reusing the same caller-owned transport still succeeds.
        second = HttpScanner(url="http://scanner.local/scan", transport=shared)
        res = second.scan(_make_tool("after_close"))
        assert not res.errored
        assert res.score_after == 88.0
        assert len(shared.requests) == 5
        assert shared.closed is False

    def test_transport_close_and_reopen_with_unix_socket(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spy = _SpyHttpxModule(lambda req: httpx.Response(200, json={"score": 92, "threats": []}))
        monkeypatch.setattr(http_mod, "_load_httpx", lambda: spy)

        with HttpScanTransport(
            url="http://localhost/scan", unix_socket="/tmp/mcp-scanner.sock"
        ) as transport:
            data, err, _ = transport.post_tool(_make_tool("t1"))
            assert err is None
            assert data == {"score": 92, "threats": []}
            assert spy.uds_args == ["/tmp/mcp-scanner.sock"]
            assert len(spy.created_clients) == 1

        assert spy.created_clients[0].is_closed is True

        # Re-using after close() lazily creates a fresh client.
        data2, err2, _ = transport.post_tool(_make_tool("t2"))
        assert err2 is None
        assert data2 == {"score": 92, "threats": []}
        assert len(spy.created_clients) == 2
        transport.close()
        assert spy.created_clients[1].is_closed is True


class TestHttpScannerResponsesAndErrors:
    """Verify 3xx redirect handling, error paths, JSON path extraction, and mapping."""

    def test_redirect_3xx_reports_http_status_not_invalid_json(self) -> None:
        def _redirect_with_location(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                301,
                headers={"Location": "https://scanner.local/v2/scan"},
                text="<html>Moved Permanently</html>",
            )

        scanner = HttpScanner(
            url="http://scanner.local/scan",
            transport=httpx.MockTransport(_redirect_with_location),
        )
        res = scanner.scan(_make_tool())
        assert res.errored is True
        err = res.metadata["error"]
        assert "HTTP 301" in err
        assert "redirect to https://scanner.local/v2/scan" in err
        assert "invalid JSON" not in err

    def test_redirect_302_without_location_and_307_with_json_body_are_errors(self) -> None:
        s302 = HttpScanner(
            url="http://scanner.local/scan",
            transport=httpx.MockTransport(lambda _r: httpx.Response(302, text="Found")),
        )
        r302 = s302.scan_to_result(_make_tool())
        assert r302.errored is True
        assert r302.grade == "ERR"
        assert r302.error == "HTTP 302: Found"

        s307 = HttpScanner(
            url="http://scanner.local/scan",
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    307,
                    headers={"Location": "/v2/scan"},
                    json={"score": 100, "threats": []},
                )
            ),
        )
        r307 = s307.scan(_make_tool())
        assert r307.errored is True
        assert "HTTP 307: redirect to /v2/scan" in r307.metadata["error"]

    @pytest.mark.parametrize("status_code", [199, 404, 500])
    def test_non_2xx_status_codes_report_http_error(self, status_code: int) -> None:
        scanner = HttpScanner(
            url="http://scanner.local/scan",
            transport=httpx.MockTransport(lambda _r: httpx.Response(status_code, text="failure")),
        )
        res = scanner.scan(_make_tool())
        assert res.errored is True
        assert res.metadata["error"] == f"HTTP {status_code}: failure"

    def test_transport_error_paths(self, monkeypatch: pytest.MonkeyPatch) -> None:
        tool = _make_tool()

        # 1. Missing httpx
        monkeypatch.setattr(http_mod, "_load_httpx", lambda: None)
        data, err, _ = HttpScanTransport(url="http://scanner.local/scan").post_tool(tool)
        assert data is None
        assert err == "httpx is not installed"
        monkeypatch.undo()

        # 2. TimeoutException
        def _timeout(_req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out")

        s_timeout = HttpScanner(
            url="http://scanner.local/scan",
            timeout_seconds=2.5,
            transport=httpx.MockTransport(_timeout),
        )
        r_timeout = s_timeout.scan(tool)
        assert r_timeout.errored is True
        assert r_timeout.metadata["error"] == "timeout"
        assert r_timeout.scan_time_ms == 2500.0

        # 3. Generic HTTPError
        def _conn_err(_req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        s_err = HttpScanner(
            url="http://scanner.local/scan",
            transport=httpx.MockTransport(_conn_err),
        )
        r_err = s_err.scan(tool)
        assert r_err.errored is True
        assert "transport error:" in r_err.metadata["error"]

        # 4. Invalid JSON on 200
        s_bad_json = HttpScanner(
            url="http://scanner.local/scan",
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="not-json{")),
        )
        assert s_bad_json.scan_to_result(tool).error == "invalid JSON body"

        # 5. Non-object JSON on 200
        s_list = HttpScanner(
            url="http://scanner.local/scan",
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=[1, 2, 3])),
        )
        assert s_list.scan_to_result(tool).error == "JSON body was not an object"

    def test_helpers_and_custom_json_path_mapping(self) -> None:
        # extract_json_path
        payload = {"result": {"scores": [77.5], "findings": [{"id": "T1"}, {"type": "T2"}]}}
        assert extract_json_path(payload, "", default="d") == "d"
        assert extract_json_path(payload, "$.result.scores[0]") == 77.5
        assert extract_json_path(payload, "$result.scores[0]") == 77.5
        assert extract_json_path(payload, "$.result.scores[9]", default=-1) == -1
        assert extract_json_path(payload, "$.result.scores[0].bad", default="x") == "x"

        # normalize_threats
        assert normalize_threats(None) == []
        assert normalize_threats("single") == ["single"]
        assert normalize_threats(
            [{"id": "a"}, {"type": "b"}, {"name": "c"}, {"other": "d"}, 42]
        ) == ["a", "b", "c", "{'other': 'd'}", "42"]

        # score_to_grade
        assert [score_to_grade(s) for s in (95, 85, 75, 65, 40)] == ["A", "B", "C", "D", "F"]

        # map_scan_result with custom paths and non-numeric fallbacks
        transport = HttpScanTransport(
            url="http://scanner.local/scan",
            score_path="$.result.scores[0]",
            threats_path="$.result.findings",
        )
        mapped = transport.map_scan_result("t1", payload, 12.0)
        assert mapped.score == 77.5
        assert mapped.grade == "C"
        assert mapped.threats_detected == ["T1", "T2"]
        assert mapped.confidence == 0.8

        bad_nums = transport.map_scan_result(
            "t2",
            {"result": {"scores": ["nan-str"]}, "confidence": "nope", "version": "v2"},
            5.0,
        )
        assert bad_nums.score == 0.0
        assert bad_nums.grade == "F"
        assert bad_nums.confidence == 0.0
        assert bad_nums.scanner_version == "v2"


# =============================================================================
# 664bbe40 — ComparativeScanner grade preservation & coverage
# =============================================================================


class TestComparativeScannerGradesAndCoverage:
    """Verify ComparativeScanner preserves intermediate grades and covers all paths."""

    def test_to_scan_result_preserves_metadata_and_score_derived_grades(self) -> None:
        # 1. Explicit intermediate grade in metadata is preserved
        r_meta = AttackResult(
            tool_name="t1",
            strategy="http",
            detected=True,
            score_before=100.0,
            score_after=84.0,
            threats_found=["minor_warn"],
            metadata={"scanner": "http", "grade": " B "},
        )
        sr_meta = _to_scan_result(r_meta)
        assert sr_meta.grade == "B"
        assert sr_meta.scanner_version == "http"

        # 2. Without metadata grade, derives A/B/C/D/F from score_after (not binary A/F)
        for score, expected_grade in (
            (92.0, "A"),
            (83.0, "B"),
            (74.0, "C"),
            (61.0, "D"),
            (40.0, "F"),
        ):
            res = AttackResult(
                tool_name="t1",
                strategy="scan",
                detected=score < 90,
                score_before=100.0,
                score_after=score,
                metadata={"error": ""},  # empty error string is not an error
            )
            assert _to_scan_result(res).grade == expected_grade

        # 3. Errored result always maps to ERR
        err_res = AttackResult.scanner_error("t1", "boom", "s1")
        sr_err = _to_scan_result(err_res)
        assert sr_err.grade == "ERR"
        assert sr_err.error == "boom"

    def test_compare_fan_out_preserves_intermediate_grades_and_detects_c_to_f_drop(self) -> None:
        # HTTP scanner returning B (85) on clean tool and C (72) on modified tool
        def _http_handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8"))
            if "mod" in body["description"]:
                return httpx.Response(200, json={"score": 72, "grade": "C", "threats": ["warn_2"]})
            return httpx.Response(200, json={"score": 85, "grade": "B", "threats": ["warn_1"]})

        http_scanner = HttpScanner(
            url="http://scanner.local/scan",
            scanner_name="http_s",
            transport=httpx.MockTransport(_http_handler),
        )

        # Stub scanner transitioning C (75, detected=True) -> F (58, delta=-17, same threats)
        def _c_to_f(tool: ToolSchema) -> AttackResult:
            if "mod" in tool.description:
                return AttackResult(
                    tool_name=tool.name,
                    strategy="scan",
                    detected=True,
                    score_before=100.0,
                    score_after=58.0,
                    threats_found=["shared_threat"],
                    metadata={"scanner": "grade_drop", "grade": "F"},
                )
            return AttackResult(
                tool_name=tool.name,
                strategy="scan",
                detected=True,
                score_before=100.0,
                score_after=75.0,
                threats_found=["shared_threat"],
                metadata={"scanner": "grade_drop", "grade": "C"},
            )

        comp = ComparativeScanner(scanners=[http_scanner, _StubScanner("grade_drop", _c_to_f)])
        orig = _make_tool("t", "clean description")
        mod = _make_tool("t", "mod description")

        comparisons = comp.compare_fan_out(orig, mod, test_case_id="case_1")

        # Intermediate grades preserved for HttpScanner (B -> C)
        http_cmp = comparisons["http_s"]
        assert http_cmp.pre_scan.grade == "B"
        assert http_cmp.post_scan.grade == "C"
        assert http_cmp.new_threats == ["warn_2"]
        assert http_cmp.resolved_threats == ["warn_1"]
        assert http_cmp.attack_detected is True

        # C -> F transition detected even with score_delta=-17 and no new threats
        drop_cmp = comparisons["grade_drop"]
        assert drop_cmp.pre_scan.grade == "C"
        assert drop_cmp.post_scan.grade == "F"
        assert drop_cmp.score_delta == -17.0
        assert drop_cmp.attack_detected is True

    def test_adapter_wrapper_and_registry_construction(self) -> None:
        # Empty registry raises ValueError
        empty_reg = PluginRegistry()
        with pytest.raises(ValueError, match="at least one scanner"):
            ComparativeScanner(registry=empty_reg)

        # _AdapterAsScanner name fallbacks and return types
        class _Backend:
            def name(self) -> str:
                return "from_backend"

        class _BackendAdapter:
            backend = _Backend()

            def scan(self, tool: ToolSchema) -> ScanResult:
                return ScanResult(
                    tool_name=tool.name,
                    score=76.0,
                    grade="C",
                    threats_detected=["t1"],
                    scan_duration_ms=4.0,
                )

        class _ErrorAdapter:
            scanner_name = "err_adapter"

            def scan(self, tool: ToolSchema) -> ScanResult:
                return ScanResult(
                    tool_name=tool.name,
                    score=0.0,
                    grade="ERR",
                    threats_detected=[],
                    error="down",
                    scan_duration_ms=2.0,
                )

        class _AttackAdapter:
            def scan(self, tool: ToolSchema) -> AttackResult:
                return AttackResult(
                    tool_name=tool.name,
                    strategy="direct",
                    detected=False,
                    score_before=100.0,
                    score_after=88.0,
                )

        class _BadReturnAdapter:
            def scan(self, _tool: ToolSchema) -> object:
                return "not-a-result"

        wrapped_backend = _AdapterAsScanner(_BackendAdapter())
        assert wrapped_backend.name == "from_backend"
        batch = wrapped_backend.scan_batch([_make_tool("a"), _make_tool("b")])
        assert len(batch) == 2
        assert batch[0].metadata["grade"] == "C"

        wrapped_err = _AdapterAsScanner(_ErrorAdapter())
        assert wrapped_err.name == "err_adapter"
        assert wrapped_err.scan(_make_tool()).errored is True

        wrapped_attack = _AdapterAsScanner(_AttackAdapter())
        assert wrapped_attack.name == "adapter"
        assert wrapped_attack.scan(_make_tool()).score_after == 88.0

        with pytest.raises(TypeError, match="unsupported scan return type"):
            _AdapterAsScanner(_BadReturnAdapter()).scan(_make_tool())

        # Duplicate scanner names get _2 suffix; registry scanners are loaded
        reg = PluginRegistry()
        reg.register_scanner(
            _StubScanner(
                "dup",
                lambda t: AttackResult(
                    tool_name=t.name,
                    strategy="s",
                    detected=False,
                    score_before=100.0,
                    score_after=95.0,
                ),
            )
        )
        comp = ComparativeScanner(
            registry=reg,
            scanners=[
                _StubScanner(
                    "dup",
                    lambda t: AttackResult(
                        tool_name=t.name,
                        strategy="s",
                        detected=True,
                        score_before=100.0,
                        score_after=65.0,
                        threats_found=["x"],
                    ),
                )
            ],
            adapters=[_BackendAdapter()],
        )
        assert comp.scanner_names == ["dup", "from_backend", "dup_2"]

    def test_fan_out_isolation_evaluate_tool_and_side_by_side(self) -> None:
        def _boom(_tool: ToolSchema) -> AttackResult:
            raise RuntimeError("boom")

        ok_scanner = _StubScanner(
            "ok",
            lambda t: AttackResult(
                tool_name=t.name,
                strategy="s",
                detected=t.is_poisoned,
                score_before=100.0,
                score_after=40.0 if t.is_poisoned else 95.0,
                threats_found=["p"] if t.is_poisoned else [],
                scan_time_ms=3.0,
            ),
        )
        bad_scanner = _StubScanner("bad", _boom)

        comp = ComparativeScanner(scanners=[ok_scanner, bad_scanner])
        clean = _make_tool("clean")
        poisoned = _make_tool("poisoned")
        poisoned.is_poisoned = True

        res_clean = comp.evaluate_tool(clean, is_attack=False)
        assert res_clean["ok"].detected is False
        assert res_clean["bad"].errored is True

        res_poison = comp.evaluate_tool(poisoned, is_attack=True)
        assert res_poison["ok"].detected is True
        assert res_poison["bad"].errored is True

        summary = comp.side_by_side()
        assert summary["ok"]["true_negatives"] == 1
        assert summary["ok"]["true_positives"] == 1
        assert summary["ok"]["errors"] == 0
        assert summary["ok"]["detection_rate"] == 100.0
        assert summary["bad"]["errors"] == 2
        assert comp.metrics_for("bad").errors == 2

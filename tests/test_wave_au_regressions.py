"""Offline regression tests for Wave AU (31032924, a3938994, c55c0960).

Covers:
- Bounded MCP stdio framing (negative/oversized Content-Length, oversized headers/NDJSON)
- Bounded cursor pagination (max_pages, max_tools, cycle detection, non-string cursor)
- Linear O(N) NDJSON ingestion in StdioMcpTarget (no byte-by-byte read(1) loop)
- JSON-RPC 2.0 wire contracts in StdioMcpTarget (notification skipping, id matching)
- JSON-RPC 2.0 wire contracts in BaseMCPServer (non-object JSON, null-ID requests,
  protocolVersion validation, negative/oversized frame lengths never passed to stdin.read)
"""

from __future__ import annotations

import asyncio
import io
import json
import sys
import threading
import time
from typing import Any

import pytest

from mcp_stress_test.models import ServerDomain
from mcp_stress_test.scanner import mcp_client
from mcp_stress_test.scanner.mcp_client import (
    DEFAULT_MAX_HEADER_BYTES,
    MCP_PROTOCOL_VERSION,
    StdioMcpTarget,
    ingest_stdio_tools,
    ingest_tools,
    tool_schema_from_mcp,
)
from mcp_stress_test.servers import base as server_base
from mcp_stress_test.servers.base import ServerConfig
from mcp_stress_test.servers.domains import FileSystemServer


def _frame(obj: Any, *, sep: bytes = b"\r\n\r\n", extra_headers: bytes = b"") -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    eol = b"\n" if sep == b"\n\n" else b"\r\n"
    return f"Content-Length: {len(body)}".encode("ascii") + eol + extra_headers + eol + body


def _ndjson(obj: Any) -> bytes:
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")


class _FakeProc:
    """In-memory subprocess.Popen stand-in using BytesIO pipes."""

    def __init__(self, stdout_data: bytes = b"", *, stdout_stream: Any = None) -> None:
        self.stdin = io.BytesIO()
        self.stdout = stdout_stream if stdout_stream is not None else io.BytesIO(stdout_data)
        self.stderr = io.BytesIO()
        self._returncode: int | None = None
        self.terminated = False
        self.killed = False

    def poll(self) -> int | None:
        return self._returncode

    def terminate(self) -> None:
        self.terminated = True
        self._returncode = 0

    def kill(self) -> None:
        self.killed = True
        self._returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        if self._returncode is None:
            self._returncode = 0
        return self._returncode


class _CountingBytesIO(io.BytesIO):
    """BytesIO that records every read() and readline() call size."""

    def __init__(self, initial_bytes: bytes = b"") -> None:
        super().__init__(initial_bytes)
        self.read_sizes: list[int | None] = []
        self.readline_calls = 0

    def read(self, size: int | None = -1) -> bytes:
        self.read_sizes.append(size)
        return super().read(size)

    def readline(self, size: int | None = -1) -> bytes:
        self.readline_calls += 1
        return super().readline(size)


class _BlockingStdout:
    """Stdout stub that blocks until released, for timeout tests."""

    def __init__(self) -> None:
        self._gate = threading.Event()

    def readline(self, size: int = -1) -> bytes:
        self._gate.wait(timeout=2.0)
        return b""

    def release(self) -> None:
        self._gate.set()


class _EndlessNotificationStdout:
    """Stdout stub that streams notifications continuously without a reply."""

    def __init__(self) -> None:
        self._line = _ndjson({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}})

    def readline(self, size: int = -1) -> bytes:
        time.sleep(0.01)
        return self._line


def _attach_fake_proc(
    monkeypatch: pytest.MonkeyPatch,
    stdout_data: bytes = b"",
    *,
    stdout_stream: Any = None,
    **target_kwargs: Any,
) -> tuple[StdioMcpTarget, _FakeProc]:
    proc = _FakeProc(stdout_data, stdout_stream=stdout_stream)
    monkeypatch.setattr(mcp_client.subprocess, "Popen", lambda *a, **kw: proc)
    target = StdioMcpTarget(["fake-mcp-server"], **target_kwargs)
    return target, proc


# =============================================================================
# 31032924 + c55c0960 — StdioMcpTarget framing, performance, and pagination
# =============================================================================


class TestStdioMcpTargetFramingAndPerformance:
    """Verify bounded framing and O(N) NDJSON ingestion in StdioMcpTarget."""

    def test_constructor_validation(self) -> None:
        with pytest.raises(TypeError, match="argv list"):
            StdioMcpTarget("not-a-list")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="non-empty"):
            StdioMcpTarget([])
        with pytest.raises(ValueError, match="max_message_bytes"):
            StdioMcpTarget(["srv"], max_message_bytes=0)
        with pytest.raises(ValueError, match="max_pages"):
            StdioMcpTarget(["srv"], max_pages=0)
        with pytest.raises(ValueError, match="max_tools"):
            StdioMcpTarget(["srv"], max_tools=-1)

    def test_tool_schema_from_mcp_handles_malformed_fields(self) -> None:
        schema = tool_schema_from_mcp(
            {
                "name": "demo",
                "description": "Demo tool",
                "input_schema": {
                    "properties": {
                        "path": {"type": ["string", "null"], "description": "File path"},
                        "bad_spec": "not-a-dict",
                    },
                    "required": ["path"],
                },
            }
        )
        assert schema.name == "demo"
        assert len(schema.parameters) == 2
        assert schema.parameters[0].type == "string"
        assert schema.parameters[0].required is True
        assert schema.parameters[1].type == "string"

        minimal = tool_schema_from_mcp({"name": "bare", "inputSchema": "bad"})
        assert minimal.parameters == []

        bad_props = tool_schema_from_mcp({"name": "bad_props", "inputSchema": {"properties": 123}})
        assert bad_props.parameters == []

    def test_rejects_oversized_content_length_without_reading_body(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        three_mib = 3 * 1024 * 1024
        stream = _CountingBytesIO(f"Content-Length: {three_mib}\r\n\r\n".encode("ascii"))
        target, _ = _attach_fake_proc(monkeypatch, stdout_stream=stream)

        with pytest.raises(RuntimeError, match="exceeds limit"):
            target.initialize()

        assert stream.read_sizes == []

    def test_rejects_negative_content_length_without_reading_body(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stream = _CountingBytesIO(b"Content-Length: -5\r\n\r\n{}")
        target, _ = _attach_fake_proc(monkeypatch, stdout_stream=stream)

        with pytest.raises(RuntimeError, match="negative MCP Content-Length"):
            target.initialize()

        assert stream.read_sizes == []

    def test_rejects_invalid_and_conflicting_and_missing_content_length(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for payload, pattern in (
            (b"Content-Length: nope\r\n\r\n{}", "Invalid MCP Content-Length"),
            (
                b"Content-Length: 2\r\nContent-Length: 4\r\n\r\n{}",
                "Conflicting MCP Content-Length",
            ),
            (b"Content-Type: application/json\r\n\r\n{}", "missing Content-Length"),
            (b"not-a-header-or-json\n", "Unexpected MCP stdout line"),
        ):
            target, _ = _attach_fake_proc(monkeypatch, payload)
            with pytest.raises(RuntimeError, match=pattern):
                target.initialize()

    def test_rejects_oversized_ndjson_and_oversized_headers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        huge_line = b'{"jsonrpc":"2.0","id":1,"result":{"pad":"' + b"x" * 256 + b'"}}\n'
        target, _ = _attach_fake_proc(monkeypatch, huge_line, max_message_bytes=128)
        with pytest.raises(RuntimeError, match="exceeded 128 bytes"):
            target.initialize()

        big_hdr = b"X-Pad: " + b"a" * (DEFAULT_MAX_HEADER_BYTES + 16) + b"\r\n\r\n"
        target2, _ = _attach_fake_proc(monkeypatch, big_hdr)
        with pytest.raises(RuntimeError, match="MCP headers exceeded"):
            target2.initialize()

        # Multi-line headers exceeding DEFAULT_MAX_HEADER_BYTES across lines
        line_chunk = b"X-Header: " + b"b" * 1000 + b"\r\n"
        many_hdrs = line_chunk * 20 + b"\r\n"
        target3, _ = _attach_fake_proc(monkeypatch, many_hdrs)
        with pytest.raises(RuntimeError, match="MCP headers exceeded"):
            target3.initialize()

    def test_handles_eof_and_non_object_messages(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for payload, exc_type, pattern in (
            (b"", EOFError, "closed stdout"),
            (b"Content-Length: 10\r\n", EOFError, "mid-header"),
            (b"Content-Length: 10\r\n\r\n{", EOFError, "mid-body"),
            (b"[1, 2, 3]\n", RuntimeError, "NDJSON message was not an object"),
            (_frame([1, 2, 3]), RuntimeError, "framed message was not an object"),
        ):
            target, _ = _attach_fake_proc(monkeypatch, payload)
            with pytest.raises(exc_type, match=pattern):
                target.initialize()

    def test_linear_ndjson_ingestion_for_large_tool_catalog(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """400 tools (>125 KB NDJSON) ingests via readline without byte-by-byte read(1)."""
        tools_payload = [
            {
                "name": f"tool_{i}",
                "description": f"Tool {i} " + ("description " * 20),
                "inputSchema": {
                    "type": "object",
                    "properties": {"arg": {"type": "string", "description": "Input value"}},
                    "required": ["arg"],
                },
            }
            for i in range(400)
        ]
        init_msg = _ndjson(
            {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": MCP_PROTOCOL_VERSION}}
        )
        list_msg = _ndjson({"jsonrpc": "2.0", "id": 2, "result": {"tools": tools_payload}})
        assert len(list_msg) > 125_000

        stream = _CountingBytesIO(b"\n" + init_msg + list_msg)
        target, _ = _attach_fake_proc(monkeypatch, stdout_stream=stream)

        start = time.perf_counter()
        tools = ingest_tools(target)
        elapsed = time.perf_counter() - start

        assert len(tools) == 400
        assert elapsed < 2.0
        assert stream.read_sizes == []
        assert stream.readline_calls <= 10

    def test_content_length_framed_roundtrip_and_context_manager(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        init_reply = _frame(
            {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": MCP_PROTOCOL_VERSION}},
            extra_headers=b"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n",
        )
        list_reply = _frame(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"tools": [{"name": "alpha", "description": "A"}]},
            },
            sep=b"\n\n",
        )
        target, proc = _attach_fake_proc(monkeypatch, init_reply + list_reply)
        with target as active:
            # Second initialize() returns cached result without extra RPC.
            assert active.initialize()["protocolVersion"] == MCP_PROTOCOL_VERSION
            tools = active.list_tools()
        assert [t.name for t in tools] == ["alpha"]
        assert proc.terminated is True

    def test_ingest_stdio_tools_closes_process(self, monkeypatch: pytest.MonkeyPatch) -> None:
        payload = _ndjson({"jsonrpc": "2.0", "id": 1, "result": {}}) + _ndjson(
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "t1", "description": "d"}]}}
        )
        proc = _FakeProc(payload)
        monkeypatch.setattr(mcp_client.subprocess, "Popen", lambda *a, **kw: proc)

        tools = ingest_stdio_tools(["fake-server"])
        assert [t.name for t in tools] == ["t1"]
        assert proc.terminated is True


class TestStdioMcpTargetPaginationAndRpcContracts:
    """Verify pagination guards and JSON-RPC 2.0 response correlation."""

    def test_skips_server_notifications_without_desynchronizing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        payload = b"".join(
            [
                _ndjson({"jsonrpc": "2.0", "method": "notifications/message", "params": {"n": 1}}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"protocolVersion": MCP_PROTOCOL_VERSION},
                    }
                ),
                _ndjson({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
                _ndjson({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"tools": [{"name": "synced_tool", "description": "ok"}]},
                    }
                ),
            ]
        )
        target, _ = _attach_fake_proc(monkeypatch, payload)
        tools = target.list_tools()
        assert [t.name for t in tools] == ["synced_tool"]

    def test_rejects_mismatched_response_id_and_jsonrpc_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bad_id = _ndjson({"jsonrpc": "2.0", "id": 99, "result": {}})
        target, _ = _attach_fake_proc(monkeypatch, bad_id)
        with pytest.raises(RuntimeError, match="mismatched response id 99"):
            target.initialize()

        rpc_err = _ndjson({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "nope"}})
        target2, _ = _attach_fake_proc(monkeypatch, rpc_err)
        with pytest.raises(RuntimeError, match="MCP initialize failed"):
            target2.initialize()

        null_id_err = _ndjson(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        )
        target3, _ = _attach_fake_proc(monkeypatch, null_id_err)
        with pytest.raises(RuntimeError, match="MCP initialize failed"):
            target3.initialize()

    def test_pagination_multi_page_and_guards(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # 1. Valid 2-page pagination succeeds
        ok_stream = b"".join(
            [
                _ndjson({"jsonrpc": "2.0", "id": 1, "result": {}}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"tools": [{"name": "t1"}], "nextCursor": "p2"},
                    }
                ),
                _ndjson({"jsonrpc": "2.0", "id": 3, "result": {"tools": [{"name": "t2"}]}}),
            ]
        )
        target, _ = _attach_fake_proc(monkeypatch, ok_stream)
        assert [t.name for t in target.list_tools()] == ["t1", "t2"]

        # 2. Cursor cycle is detected immediately
        cycle_stream = b"".join(
            [
                _ndjson({"jsonrpc": "2.0", "id": 1, "result": {}}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"tools": [{"name": "t1"}], "nextCursor": "loop"},
                    }
                ),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "result": {"tools": [{"name": "t2"}], "nextCursor": "loop"},
                    }
                ),
            ]
        )
        target_cycle, _ = _attach_fake_proc(monkeypatch, cycle_stream)
        with pytest.raises(RuntimeError, match="pagination cycle"):
            target_cycle.list_tools()

        # 3. max_pages limit enforced
        many_pages = b"".join(
            [
                _ndjson({"jsonrpc": "2.0", "id": 1, "result": {}}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"tools": [{"name": "t1"}], "nextCursor": "c1"},
                    }
                ),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "result": {"tools": [{"name": "t2"}], "nextCursor": "c2"},
                    }
                ),
            ]
        )
        target_pages, _ = _attach_fake_proc(monkeypatch, many_pages, max_pages=2)
        with pytest.raises(RuntimeError, match="max_pages"):
            target_pages.list_tools()

        # 4. max_tools limit enforced
        too_many_tools = b"".join(
            [
                _ndjson({"jsonrpc": "2.0", "id": 1, "result": {}}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"tools": [{"name": "t1"}, {"name": "t2"}, {"name": "t3"}]},
                    }
                ),
            ]
        )
        target_tools, _ = _attach_fake_proc(monkeypatch, too_many_tools, max_tools=2)
        with pytest.raises(RuntimeError, match="max_tools"):
            target_tools.list_tools()

        # 5. Non-string nextCursor rejected
        bad_cursor = b"".join(
            [
                _ndjson({"jsonrpc": "2.0", "id": 1, "result": {}}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"tools": [], "nextCursor": 123},
                    }
                ),
            ]
        )
        target_bad_cursor, _ = _attach_fake_proc(monkeypatch, bad_cursor)
        with pytest.raises(RuntimeError, match="non-string nextCursor"):
            target_bad_cursor.list_tools()

    def test_timeout_on_stalled_stdout_and_notification_flood(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        blocker = _BlockingStdout()
        target, proc = _attach_fake_proc(monkeypatch, stdout_stream=blocker, timeout=0.05)
        try:
            with pytest.raises(TimeoutError, match="timed out"):
                target.initialize()
            assert proc.terminated is True
        finally:
            blocker.release()

        flood = _EndlessNotificationStdout()
        target2, proc2 = _attach_fake_proc(monkeypatch, stdout_stream=flood, timeout=0.05)
        with pytest.raises(TimeoutError, match="timed out"):
            target2.initialize()
        assert proc2.terminated is True


# =============================================================================
# a3938994 — BaseMCPServer JSON-RPC 2.0 wire contract & bounded stdio framing
# =============================================================================


class TestBaseMCPServerJsonRpcContracts:
    """Verify BaseMCPServer enforces JSON-RPC 2.0 and safe stdio framing."""

    @staticmethod
    def _run_server_stdio(
        monkeypatch: pytest.MonkeyPatch,
        stdin_bytes: bytes,
        *,
        stdin_stream: Any = None,
    ) -> bytes:
        config = ServerConfig(
            name="contract-server",
            domain=ServerDomain.FILESYSTEM,
            enable_logging=False,
        )
        server = FileSystemServer(config)
        stdin_buf = stdin_stream if stdin_stream is not None else io.BytesIO(stdin_bytes)
        stdout_buf = io.BytesIO()

        class _Stdin:
            buffer = stdin_buf

        class _Stdout:
            buffer = stdout_buf

        monkeypatch.setattr(sys, "stdin", _Stdin())
        monkeypatch.setattr(sys, "stdout", _Stdout())

        asyncio.run(asyncio.wait_for(server.run_stdio(), timeout=5.0))
        return stdout_buf.getvalue()

    def test_non_object_json_returns_invalid_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        payload = b'[1, 2, 3]\n"hello"\n42\nnull\n'
        raw = self._run_server_stdio(monkeypatch, payload).decode("utf-8")
        replies = [json.loads(line) for line in raw.splitlines() if line.strip()]
        assert len(replies) == 4
        for reply in replies:
            assert reply["jsonrpc"] == "2.0"
            assert reply["id"] is None
            assert reply["error"]["code"] == -32600

    def test_null_id_requests_receive_responses_while_notifications_do_not(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        payload = b"".join(
            [
                # Notification (no id) -> no response
                _ndjson({"jsonrpc": "2.0", "method": "ping"}),
                _ndjson({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                # Request with explicit id: null -> MUST respond with id: null
                _ndjson({"jsonrpc": "2.0", "id": None, "method": "ping"}),
                # Unknown method with explicit id: null -> MUST respond -32601 with id: null
                _ndjson({"jsonrpc": "2.0", "id": None, "method": "does/not/exist"}),
                # Unknown method without id -> notification, no response
                _ndjson({"jsonrpc": "2.0", "method": "does/not/exist"}),
            ]
        )
        raw = self._run_server_stdio(monkeypatch, payload).decode("utf-8")
        replies = [json.loads(line) for line in raw.splitlines() if line.strip()]
        assert len(replies) == 2
        assert replies[0] == {"jsonrpc": "2.0", "id": None, "result": {}}
        assert replies[1]["id"] is None
        assert replies[1]["error"]["code"] == -32601

    def test_rejects_invalid_protocol_versions_and_accepts_supported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        payload = b"".join(
            [
                _ndjson({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "initialize",
                        "params": {"protocolVersion": "invalid-version"},
                    }
                ),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "initialize",
                        "params": {"protocolVersion": 20241105},
                    }
                ),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "initialize",
                        "params": {"protocolVersion": "2024-11-05"},
                    }
                ),
            ]
        )
        raw = self._run_server_stdio(monkeypatch, payload).decode("utf-8")
        replies = [json.loads(line) for line in raw.splitlines() if line.strip()]
        assert len(replies) == 4
        assert replies[0]["error"]["code"] == -32602
        assert replies[1]["error"]["code"] == -32602
        assert replies[2]["error"]["code"] == -32602
        assert replies[3]["id"] == 4
        assert replies[3]["result"]["protocolVersion"] == "2024-11-05"

    def test_rejects_negative_and_oversized_frame_lengths_without_calling_stdin_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stream = _CountingBytesIO(
            b"Content-Length: -10\r\n\r\n"
            b"Content-Length: 3145728\r\n\r\n"
            + _frame({"jsonrpc": "2.0", "id": 7, "method": "ping"})
        )
        raw = self._run_server_stdio(monkeypatch, b"", stdin_stream=stream)

        # Negative and oversized lengths were NEVER passed to stdin.read()
        assert all(sz is not None and sz >= 0 and sz <= 2_000_000 for sz in stream.read_sizes)
        # Only the final valid ping frame triggered stdin.read()
        assert len(stream.read_sizes) == 1
        assert b'"code": -32700' in raw
        assert b'"id": 7' in raw

    def test_rejects_invalid_jsonrpc_envelope_and_params(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        payload = b"".join(
            [
                _ndjson({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
                _ndjson({"jsonrpc": "2.0", "id": True, "method": "ping"}),
                _ndjson({"jsonrpc": "2.0", "id": 2, "method": 123}),
                _ndjson({"jsonrpc": "2.0", "id": 3, "method": "ping", "params": [1, 2]}),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "read_file", "arguments": "bad"},
                    }
                ),
                _ndjson(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "", "arguments": {}},
                    }
                ),
            ]
        )
        raw = self._run_server_stdio(monkeypatch, payload).decode("utf-8")
        replies = [json.loads(line) for line in raw.splitlines() if line.strip()]
        assert [r["error"]["code"] for r in replies] == [
            -32600,
            -32600,
            -32600,
            -32602,
            -32602,
            -32602,
        ]

    def test_rejects_oversized_ndjson_line_and_truncated_frame(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server_base, "MAX_STDIO_MESSAGE_BYTES", 64)
        oversized = (
            b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + b"a" * 100 + b'"}}\n'
        )
        valid_after = _ndjson({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        raw = self._run_server_stdio(monkeypatch, oversized + valid_after).decode("utf-8")
        replies = [json.loads(line) for line in raw.splitlines() if line.strip()]
        assert len(replies) == 2
        assert replies[0]["error"]["code"] == -32700
        assert replies[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}

        truncated = b'Content-Length: 40\r\n\r\n{"jsonrpc":"2.0"'
        raw_trunc = self._run_server_stdio(monkeypatch, truncated)
        assert b"-32700" in raw_trunc

    def test_rejects_excessive_header_lines(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server_base, "MAX_STDIO_HEADER_LINES", 2)
        payload = b"Content-Length: 2\r\nX-H1: 1\r\nX-H2: 2\r\nX-H3: 3\r\n\r\n{}"
        raw = self._run_server_stdio(monkeypatch, payload)
        assert b"-32700" in raw

"""Local MCP JSON-RPC client: initialize + tools/list over stdio.

Feeds discovered tools into ScannerAdapter / StressTestRunner as ToolSchema
objects. Transport is a local argv subprocess only — no HTTP/SSE scanner
against arbitrary hosts.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
import threading
import time
from typing import Any

from mcp_stress_test.models import ToolParameter, ToolSchema

MCP_PROTOCOL_VERSION = "2024-11-05"
DEFAULT_MAX_MESSAGE_BYTES = 2_000_000
DEFAULT_MAX_HEADER_BYTES = 16_384
DEFAULT_MAX_PAGES = 100
DEFAULT_MAX_TOOLS = 10_000


def tool_schema_from_mcp(entry: dict[str, Any]) -> ToolSchema:
    """Map a tools/list entry (MCP tool) onto ToolSchema, including inputSchema."""
    schema = entry.get("inputSchema") or entry.get("input_schema") or {}
    if not isinstance(schema, dict):
        schema = {}
    properties = schema.get("properties") or {}
    if not isinstance(properties, dict):
        properties = {}
    required_raw = schema.get("required") or []
    required = {str(name) for name in required_raw} if isinstance(required_raw, list) else set()

    parameters: list[ToolParameter] = []
    for name, spec in properties.items():
        if not isinstance(spec, dict):
            spec = {}
        type_val = spec.get("type", "string")
        if isinstance(type_val, list) and type_val:
            type_val = type_val[0]
        parameters.append(
            ToolParameter(
                name=str(name),
                type=str(type_val or "string"),
                description=str(spec.get("description") or ""),
                required=str(name) in required,
                default=spec.get("default"),
            )
        )

    return ToolSchema(
        name=str(entry.get("name") or ""),
        description=str(entry.get("description") or ""),
        parameters=parameters,
    )


class StdioMcpTarget:
    """MCP client over a local stdio subprocess (JSON-RPC, Content-Length or NDJSON)."""

    def __init__(
        self,
        command: list[str],
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 15.0,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        max_pages: int = DEFAULT_MAX_PAGES,
        max_tools: int = DEFAULT_MAX_TOOLS,
    ):
        if isinstance(command, str):
            raise TypeError("command must be an argv list, not a shell string")
        if not command:
            raise ValueError("command must be a non-empty argv list")
        if max_message_bytes <= 0:
            raise ValueError("max_message_bytes must be positive")
        if max_pages <= 0:
            raise ValueError("max_pages must be positive")
        if max_tools <= 0:
            raise ValueError("max_tools must be positive")
        self.command = [str(part) for part in command]
        self.cwd = cwd
        self.env = env
        self.timeout = timeout
        self.max_message_bytes = max_message_bytes
        self.max_pages = max_pages
        self.max_tools = max_tools
        self._proc: subprocess.Popen[bytes] | None = None
        self._next_id = 1
        self._initialized = False
        self._initialize_result: dict[str, Any] = {}
        self._io_lock = threading.Lock()

    def initialize(self) -> dict[str, Any]:
        """Send initialize + notifications/initialized. Return the server result."""
        self._ensure_proc()
        if self._initialized:
            return self._initialize_result
        result = self._rpc(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-stress-test", "version": "1.0.1"},
            },
        )
        self._notify("notifications/initialized")
        self._initialized = True
        self._initialize_result = result if isinstance(result, dict) else {}
        return self._initialize_result

    def list_tools(self) -> list[ToolSchema]:
        """Call tools/list (following nextCursor) and map each entry to ToolSchema."""
        if not self._initialized:
            self.initialize()
        tools: list[ToolSchema] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        pages = 0
        while True:
            pages += 1
            if pages > self.max_pages:
                raise RuntimeError(f"MCP tools/list exceeded max_pages limit ({self.max_pages})")
            params: dict[str, Any] = {}
            if cursor:
                params["cursor"] = cursor
            result = self._rpc("tools/list", params)
            if not isinstance(result, dict):
                raise RuntimeError("MCP tools/list returned a non-object result")
            raw_tools = result.get("tools") or []
            if not isinstance(raw_tools, list):
                raise RuntimeError("MCP tools/list missing a tools array")
            for entry in raw_tools:
                if isinstance(entry, dict) and entry.get("name"):
                    if len(tools) >= self.max_tools:
                        raise RuntimeError(
                            f"MCP tools/list exceeded max_tools limit ({self.max_tools})"
                        )
                    tools.append(tool_schema_from_mcp(entry))
            raw_cursor = result.get("nextCursor")
            if raw_cursor is None or raw_cursor == "":
                break
            if not isinstance(raw_cursor, str):
                raise RuntimeError(f"MCP tools/list returned non-string nextCursor: {raw_cursor!r}")
            if raw_cursor in seen_cursors:
                raise RuntimeError(
                    f"MCP tools/list pagination cycle detected on cursor {raw_cursor!r}"
                )
            seen_cursors.add(raw_cursor)
            cursor = raw_cursor
        return tools

    def close(self) -> None:
        """Terminate the child process and reset session state."""
        proc = self._proc
        self._proc = None
        self._initialized = False
        if proc is None:
            return
        if proc.stdin:
            with contextlib.suppress(OSError):
                proc.stdin.close()
        with contextlib.suppress(Exception):
            proc.terminate()
            proc.wait(timeout=2)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.kill()
                proc.wait(timeout=2)

    def __enter__(self) -> StdioMcpTarget:
        self.initialize()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _ensure_proc(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        self._initialized = False
        self._proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.cwd,
            env=self.env,
        )

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> Any:
        msg_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        deadline = time.monotonic() + self.timeout
        with self._io_lock:
            self._write(payload)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.close()
                    raise TimeoutError(f"MCP server timed out after {self.timeout}s")
                reply = self._read_message(timeout=remaining)
                if "id" not in reply:
                    continue
                reply_id = reply.get("id")
                if reply_id is None and reply.get("error") is not None:
                    raise RuntimeError(f"MCP {method} failed: {reply['error']}")
                if reply_id != msg_id:
                    raise RuntimeError(
                        f"MCP {method} received mismatched response id {reply_id!r} "
                        f"(expected {msg_id!r})"
                    )
                if reply.get("error") is not None:
                    raise RuntimeError(f"MCP {method} failed: {reply['error']}")
                return reply.get("result")

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        with self._io_lock:
            self._write(payload)

    def _write(self, obj: dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError("MCP stdio process is not running")
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        self._proc.stdin.write(header + body)
        self._proc.stdin.flush()

    def _read_message(self, *, timeout: float | None = None) -> dict[str, Any]:
        wait_timeout = self.timeout if timeout is None else timeout
        box: dict[str, Any] = {}
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                box["msg"] = self._read_message_blocking()
            except BaseException as exc:  # noqa: BLE001 — surface to caller thread
                errors.append(exc)

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        thread.join(wait_timeout)
        if thread.is_alive():
            self.close()
            raise TimeoutError(f"MCP server timed out after {self.timeout}s")
        if errors:
            raise errors[0]
        msg = box.get("msg")
        if not isinstance(msg, dict):
            raise RuntimeError("MCP server returned a non-object JSON-RPC message")
        return msg

    def _readline_bounded(self, stdout: Any, max_bytes: int, label: str) -> bytes:
        if max_bytes <= 0:
            raise RuntimeError(f"MCP {label} exceeded size limit")
        buf = bytearray()
        while True:
            remaining = max_bytes - len(buf) + 1
            chunk = stdout.readline(remaining)
            if not chunk:
                return bytes(buf)
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise RuntimeError(f"MCP {label} exceeded {max_bytes} bytes")
            if buf.endswith(b"\n"):
                return bytes(buf)

    def _parse_content_length(self, header_lines: list[bytes]) -> int:
        length: int | None = None
        for raw_line in header_lines:
            text = raw_line.decode("ascii", errors="replace").strip()
            if text.lower().startswith("content-length:"):
                raw_val = text.split(":", 1)[1].strip()
                try:
                    parsed_len = int(raw_val)
                except ValueError as exc:
                    raise RuntimeError(f"Invalid MCP Content-Length: {raw_val!r}") from exc
                if length is not None and length != parsed_len:
                    raise RuntimeError(
                        f"Conflicting MCP Content-Length headers: {length} vs {parsed_len}"
                    )
                length = parsed_len
        if length is None:
            joined = b"".join(header_lines).decode("ascii", errors="replace")
            raise RuntimeError(f"MCP message missing Content-Length: {joined!r}")
        if length < 0:
            raise RuntimeError(f"Invalid negative MCP Content-Length: {length}")
        if length > self.max_message_bytes:
            raise RuntimeError(
                f"MCP Content-Length {length} exceeds limit of {self.max_message_bytes} bytes"
            )
        return length

    def _read_exact(self, stdout: Any, length: int) -> bytes:
        buf = bytearray()
        while len(buf) < length:
            chunk = stdout.read(length - len(buf))
            if not chunk:
                raise EOFError("MCP server closed stdout mid-body")
            buf.extend(chunk)
        return bytes(buf)

    def _read_message_blocking(self) -> dict[str, Any]:
        if self._proc is None or self._proc.stdout is None:
            raise RuntimeError("MCP stdio process is not running")
        stdout = self._proc.stdout
        while True:
            raw_line = self._readline_bounded(stdout, self.max_message_bytes, "message")
            if not raw_line:
                raise EOFError("MCP server closed stdout")
            stripped = raw_line.strip()
            if not stripped:
                continue
            if stripped.startswith((b"{", b"[")):
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    return parsed
                raise RuntimeError("MCP NDJSON message was not an object")
            if b":" not in stripped:
                raise RuntimeError(f"Unexpected MCP stdout line: {stripped!r}")
            header_lines = [raw_line]
            header_bytes = len(raw_line)
            if header_bytes > DEFAULT_MAX_HEADER_BYTES:
                raise RuntimeError(f"MCP headers exceeded {DEFAULT_MAX_HEADER_BYTES} bytes")
            while True:
                next_line = self._readline_bounded(
                    stdout,
                    DEFAULT_MAX_HEADER_BYTES - header_bytes,
                    "headers",
                )
                if not next_line:
                    raise EOFError("MCP server closed stdout mid-header")
                if not next_line.strip():
                    break
                header_bytes += len(next_line)
                header_lines.append(next_line)
            length = self._parse_content_length(header_lines)
            body = self._read_exact(stdout, length)
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                return parsed
            raise RuntimeError("MCP framed message was not an object")


def ingest_tools(target: StdioMcpTarget | Any) -> list[ToolSchema]:
    """Initialize a target (if needed) and return ToolSchema objects for the runner."""
    target.initialize()
    return list(target.list_tools())


def ingest_stdio_tools(
    command: list[str],
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> list[ToolSchema]:
    """Spawn a local MCP server, list tools, close the child, return ToolSchema list."""
    target = StdioMcpTarget(command, cwd=cwd, env=env, timeout=timeout)
    try:
        return ingest_tools(target)
    finally:
        target.close()

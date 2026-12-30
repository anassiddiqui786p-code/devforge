"""
DEVFORGE MCP-01 — Official MCP SDK STDIO Server Wiring

Uses `mcp.server.lowlevel.Server` and `mcp.server.stdio.stdio_server` (`mcp==1.26.0`)
with strict `stdout` protocol purity, bounded STDIO input line guards, malformed-JSON
parse error responses, and clean resource shutdown on EOF.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from io import TextIOWrapper
import logging
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

import anyio
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.helper_types import ReadResourceContents
from mcp.shared.message import SessionMessage
from pydantic import AnyUrl, ValidationError

from .contracts import PROMPT_DEFINITIONS, RESOURCE_DEFINITIONS
from .security import MAX_STDIO_LINE_BYTES, McpInputSecurityError
from .service import DevForgeReadOnlyMcpService, SERVER_NAME


_LOGGER = logging.getLogger("devforge.mcp_server")


def configure_stderr_logging(level: int = logging.INFO) -> None:
    """Configure diagnostic logging exclusively to stderr (never stdout)."""
    root = logging.getLogger("devforge.mcp_server")
    root.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("[devforge-mcp] %(levelname)s %(message)s"))
    root.addHandler(handler)
    root.setLevel(level)
    root.propagate = False


def build_mcp_server(service: DevForgeReadOnlyMcpService) -> Server:
    """Create and wire the lowlevel official MCP Server for read-only DevForge intelligence."""
    server = Server(SERVER_NAME)

    @server.list_tools()
    async def handle_list_tools() -> List[types.Tool]:
        return [
            types.Tool(
                name=t.name,
                description=t.description,
                inputSchema=t.input_schema(),
            )
            for t in service.active_tool_definitions
        ]

    @server.call_tool(validate_input=False)
    async def handle_call_tool(name: str, arguments: Dict[str, Any] | None) -> List[types.TextContent]:
        try:
            result = await anyio.to_thread.run_sync(service.invoke_tool, name, arguments)
            return [
                types.TextContent(
                    type="text",
                    text=json_dumps_compact(result),
                )
            ]
        except (McpInputSecurityError, PermissionError, ValidationError, ValueError) as exc:
            _LOGGER.warning("Rejected MCP tool call %r: %s", name, exc)
            raise ValueError(f"Invalid or unauthorized MCP request: {exc}") from None

    @server.list_resources()
    async def handle_list_resources() -> List[types.Resource]:
        return [
            types.Resource(
                uri=AnyUrl(r.uri),
                name=r.name,
                description=r.description,
                mimeType=r.mime_type,
            )
            for r in RESOURCE_DEFINITIONS
        ]

    @server.read_resource()
    async def handle_read_resource(uri: AnyUrl) -> List[ReadResourceContents]:
        try:
            text, mime = await anyio.to_thread.run_sync(service.read_resource, str(uri))
            return [ReadResourceContents(content=text, mime_type=mime)]
        except McpInputSecurityError as exc:
            _LOGGER.warning("Rejected MCP resource read %r: %s", str(uri), exc)
            raise ValueError(str(exc)) from None

    @server.list_prompts()
    async def handle_list_prompts() -> List[types.Prompt]:
        return [
            types.Prompt(
                name=p.name,
                description=p.description,
                arguments=[
                    types.PromptArgument(
                        name=a.name,
                        description=a.description,
                        required=a.required,
                    )
                    for a in p.arguments
                ],
            )
            for p in PROMPT_DEFINITIONS
        ]

    @server.get_prompt()
    async def handle_get_prompt(name: str, arguments: Dict[str, str] | None) -> types.GetPromptResult:
        desc, msgs = await anyio.to_thread.run_sync(service.get_prompt_messages, name, arguments)
        return types.GetPromptResult(
            description=desc,
            messages=[
                types.PromptMessage(
                    role=m["role"],  # type: ignore[arg-type]
                    content=types.TextContent(type="text", text=m["content"]),
                )
                for m in msgs
            ],
        )

    return server


def json_dumps_compact(data: Dict[str, Any]) -> str:
    import json

    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


@asynccontextmanager
async def bounded_stdio_server(max_line_bytes: int = MAX_STDIO_LINE_BYTES):
    """
    Windows-safe UTF-8 STDIO transport wrapper around MCP JSONRPCMessage framing.
    Enforces bounded frame sizes and emits compliant JSON-RPC Parse/Invalid Request
    errors without corrupting stdout or crashing on malformed client input.
    """
    import json

    stdin = anyio.wrap_file(TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace"))
    stdout = anyio.wrap_file(TextIOWrapper(sys.stdout.buffer, encoding="utf-8"))

    read_stream: MemoryObjectReceiveStream[SessionMessage | Exception]
    read_stream_writer: MemoryObjectSendStream[SessionMessage | Exception]
    write_stream: MemoryObjectSendStream[SessionMessage]
    write_stream_reader: MemoryObjectReceiveStream[SessionMessage]

    read_stream_writer, read_stream = anyio.create_memory_object_stream(0)
    write_stream, write_stream_reader = anyio.create_memory_object_stream(0)
    stdout_lock = anyio.Lock()

    async def _send_raw_error(err_obj: Dict[str, Any]) -> None:
        async with stdout_lock:
            await stdout.write(json.dumps(err_obj, ensure_ascii=False) + "\n")
            await stdout.flush()

    async def stdin_reader() -> None:
        try:
            async with read_stream_writer:
                async for line in stdin:
                    if not line.strip():
                        continue
                    raw_bytes = line.encode("utf-8", errors="replace")
                    if len(raw_bytes) > max_line_bytes:
                        _LOGGER.warning("Rejected oversized STDIO line (%d bytes)", len(raw_bytes))
                        await _send_raw_error(
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {
                                    "code": -32600,
                                    "message": f"Invalid Request: payload exceeds {max_line_bytes} bytes.",
                                },
                            }
                        )
                        continue
                    try:
                        message = types.JSONRPCMessage.model_validate_json(line)
                    except Exception as exc:
                        _LOGGER.warning("Malformed JSON-RPC frame received on stdin: %s", exc)
                        req_id = None
                        try:
                            parsed = json.loads(line)
                            if isinstance(parsed, dict) and "id" in parsed:
                                req_id = parsed["id"]
                        except Exception:
                            pass
                        await _send_raw_error(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32700 if req_id is None else -32600,
                                    "message": "Parse error / invalid JSON-RPC message.",
                                },
                            }
                        )
                        continue
                    await read_stream_writer.send(SessionMessage(message))
        except anyio.ClosedResourceError:
            await anyio.lowlevel.checkpoint()

    async def stdout_writer() -> None:
        try:
            async with write_stream_reader:
                async for session_message in write_stream_reader:
                    payload = session_message.message.model_dump_json(by_alias=True, exclude_none=True)
                    async with stdout_lock:
                        await stdout.write(payload + "\n")
                        await stdout.flush()
        except anyio.ClosedResourceError:
            await anyio.lowlevel.checkpoint()

    async with anyio.create_task_group() as tg:
        tg.start_soon(stdin_reader)
        tg.start_soon(stdout_writer)
        yield read_stream, write_stream


async def serve_stdio(
    *,
    db_path: Optional[Path] = None,
    client_id: str = "mcp_client",
    busy_timeout_ms: int = 10000,
    access_mode: str = "read_only",
    staging_dir: Optional[Path] = None,
    official_root: Optional[Path] = None,
    enable_swarm_tools: Optional[bool] = None,
    swarm_db_path: Optional[Path] = None,
) -> int:
    """Start the bounded DevForge MCP STDIO server cleanly until client EOF."""
    service = DevForgeReadOnlyMcpService(
        db_path=db_path,
        client_id=client_id,
        busy_timeout_ms=busy_timeout_ms,
        access_mode=access_mode,  # type: ignore[arg-type]
        staging_dir=staging_dir,
        official_root=official_root,
        enable_swarm_tools=enable_swarm_tools,
        swarm_db_path=swarm_db_path,
    )
    server = build_mcp_server(service)
    init_opts = server.create_initialization_options()
    try:
        async with bounded_stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, init_opts, raise_exceptions=False)
        return 0
    finally:
        service.close()
        _LOGGER.info("DevForge read-only MCP server shut down cleanly.")

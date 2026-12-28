"""
DEVFORGE MCP-06 Track III — Streamable HTTP Remote MCP Gateway (mcp==1.26.0 + Starlette)

Disabled by default; activated only when explicitly configured with `--transport streamable_http`.
Features:
  - Official SDK `StreamableHTTPSessionManager` (POST/GET/DELETE /mcp, Mcp-Session-Id tracking)
  - RFC 9728 `/.well-known/oauth-protected-resource` + WWW-Authenticate challenge
  - Host & Origin anti-DNS-rebinding guards + optional HTTPS enforcement
  - Sliding-window per-token rate limiter (429)
  - Request size limit (64 KB -> 413) & JSON syntax check (400)
  - Strict Mcp-Session-Id -> PrincipalContext ownership binding (blocks cross-tenant session misuse)
  - Query-string token prohibition (?token= -> 400) + zero token logging
"""

from __future__ import annotations

import contextlib
import contextvars
from dataclasses import dataclass, field
import json
import logging
from pathlib import Path
import threading
import time
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple
import urllib.parse

import anyio
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.helper_types import ReadResourceContents
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from pydantic import AnyUrl, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route

from .auth import (
    PrincipalContext,
    RemoteAuthError,
    RemoteAuthorizationError,
    RemoteTokenStore,
    SlidingWindowRateLimiter,
    build_protected_resource_metadata,
    redact_auth_secrets,
)
from .remote_service import REMOTE_RESOURCES, RemoteOfficialMcpService
from .security import MAX_PAYLOAD_BYTES, McpInputSecurityError


_LOGGER = logging.getLogger("devforge.remote_mcp")
_CURRENT_PRINCIPAL: contextvars.ContextVar[Optional[PrincipalContext]] = contextvars.ContextVar(
    "devforge_remote_principal",
    default=None,
)


@dataclass(frozen=True)
class RemoteGatewayConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    profile: str = "local_http_test"  # "local_http_test" | "staging" | "production"
    resource_url: str = "http://127.0.0.1:8765/mcp"
    authorization_servers: Tuple[str, ...] = ("https://auth.devforge.local",)
    allowed_hosts: Tuple[str, ...] = ("127.0.0.1", "localhost")
    allowed_origins: Tuple[str, ...] = ()
    trusted_proxies: Tuple[str, ...] = ()
    require_https: bool = False
    max_body_bytes: int = MAX_PAYLOAD_BYTES
    max_active_sessions: int = 32
    session_ttl_s: float = 900.0
    request_timeout_s: float = 15.0


def build_remote_mcp_server(remote_service: RemoteOfficialMcpService) -> Server:
    """Create lowlevel official MCP SDK Server backed strictly by RemoteOfficialMcpService."""
    server = Server("devforge-remote-official-mcp")

    def _require_principal() -> PrincipalContext:
        p = _CURRENT_PRINCIPAL.get()
        if p is None or p.role == "PUBLIC_VISITOR":
            raise PermissionError("Unauthenticated remote MCP principal.")
        return p

    @server.list_tools()
    async def handle_list_tools() -> List[types.Tool]:
        p = _require_principal()
        return [
            types.Tool(name=t.name, description=t.description, inputSchema=t.input_schema())
            for t in remote_service.list_tools_for_principal(p)
        ]

    @server.call_tool(validate_input=False)
    async def handle_call_tool(name: str, arguments: Dict[str, Any] | None) -> List[types.TextContent]:
        p = _require_principal()
        try:
            res = await anyio.to_thread.run_sync(remote_service.invoke_tool, p, name, arguments)
            return [types.TextContent(type="text", text=json.dumps(res, ensure_ascii=False, indent=2, default=str))]
        except (RemoteAuthorizationError, McpInputSecurityError, PermissionError, ValidationError, ValueError) as exc:
            _LOGGER.warning("Rejected remote tool %r for sub=%s: %s", name, p.sub, redact_auth_secrets(exc))
            raise ValueError(f"Rejected remote tool request: {redact_auth_secrets(exc)}") from None

    @server.list_resources()
    async def handle_list_resources() -> List[types.Resource]:
        p = _require_principal()
        if not p.has_scope("mcp:read"):
            raise RemoteAuthorizationError("Missing mcp:read permission for resource discovery.")
        return [
            types.Resource(
                uri=AnyUrl(r["uri"]),
                name=r["name"],
                description=r["description"],
                mimeType=r["mime_type"],
            )
            for r in REMOTE_RESOURCES
        ]

    @server.read_resource()
    async def handle_read_resource(uri: AnyUrl) -> List[ReadResourceContents]:
        p = _require_principal()
        try:
            text, mime = await anyio.to_thread.run_sync(remote_service.read_resource, p, str(uri))
            return [ReadResourceContents(content=text, mime_type=mime)]
        except (RemoteAuthorizationError, McpInputSecurityError, PermissionError, ValueError) as exc:
            _LOGGER.warning("Rejected remote resource read %r: %s", str(uri), redact_auth_secrets(exc))
            raise ValueError(redact_auth_secrets(exc)) from None

    return server


def _host_without_port(host_hdr: str) -> str:
    raw = str(host_hdr or "").strip().lower()
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")]
    return raw.split(":", 1)[0]


def create_remote_mcp_asgi_app(
    *,
    remote_service: RemoteOfficialMcpService,
    token_store: RemoteTokenStore,
    config: Optional[RemoteGatewayConfig] = None,
) -> Starlette:
    """Create a security-hardened Starlette ASGI app exposing Streamable HTTP `/mcp`."""
    cfg = config or RemoteGatewayConfig()
    if cfg.profile in ("staging", "production") and not cfg.require_https:
        raise ValueError("Remote gateway staging/production profiles require HTTPS (`require_https=True`).")

    mcp_server = build_remote_mcp_server(remote_service)
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        event_store=None,
        json_response=True,
        stateless=False,
    )
    rate_limiter = SlidingWindowRateLimiter(window_seconds=60)
    session_lock = threading.Lock()
    session_owners: Dict[str, Dict[str, Any]] = {}  # sid -> {"owner": ..., "created_at": float, "last_seen": float}

    def _evict_expired_sessions(now_mono: float) -> int:
        ttl = max(0.01, float(cfg.session_ttl_s))
        expired = [sid for sid, rec in session_owners.items() if (now_mono - float(rec["last_seen"])) > ttl]
        for sid in expired:
            session_owners.pop(sid, None)
        return len(expired)

    base_meta_url = cfg.resource_url.rsplit("/mcp", 1)[0].rstrip("/") + "/.well-known/oauth-protected-resource"
    allowed_hosts_set = {h.lower() for h in cfg.allowed_hosts}
    allowed_origins_set = {o.lower().rstrip("/") for o in cfg.allowed_origins}

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "service": "devforge-remote-official-mcp",
                "profile": cfg.profile,
                "remote_personal_pei_access": False,
            }
        )

    async def protected_resource_metadata(_request: Request) -> JSONResponse:
        return JSONResponse(
            build_protected_resource_metadata(
                resource_url=cfg.resource_url,
                authorization_servers=list(cfg.authorization_servers),
            )
        )

    async def _send_json_error(
        send: Any,
        *,
        status_code: int,
        error: str,
        description: str,
        extra_headers: Optional[List[Tuple[bytes, bytes]]] = None,
    ) -> None:
        payload = json.dumps({"error": error, "error_description": redact_auth_secrets(description)}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("ascii")),
            (b"cache-control", b"no-store"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": payload})

    async def mcp_asgi_endpoint(scope: Any, receive: Any, send: Any) -> None:
        headers_map = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        method = str(scope.get("method") or "GET").upper()
        raw_qs = bytes(scope.get("query_string") or b"").decode("latin1")

        # 1. Host & Origin anti-DNS-rebinding check
        host_val = _host_without_port(headers_map.get("host", ""))
        if allowed_hosts_set and host_val not in allowed_hosts_set:
            token_store.log_audit_event(action="http_guard", tool_or_route="/mcp", outcome="BAD_HOST", status_code=403)
            await _send_json_error(send, status_code=403, error="forbidden_host", description="Disallowed Host header.")
            return

        origin_val = headers_map.get("origin", "").strip().lower().rstrip("/")
        if origin_val and origin_val not in allowed_origins_set:
            # Allow explicit same-origin host only when origin matches allowed host & allowed_origins empty is strict-deny for browsers
            token_store.log_audit_event(action="http_guard", tool_or_route="/mcp", outcome="BAD_ORIGIN", status_code=403)
            await _send_json_error(send, status_code=403, error="forbidden_origin", description="Disallowed Origin header.")
            return

        # 2. HTTPS requirement for staging/production profiles (only trust X-Forwarded-Proto from explicit trusted_proxies)
        if cfg.require_https:
            scheme = str(scope.get("scheme") or "http").lower()
            peer_ip = str((scope.get("client") or ("", 0))[0] or "")
            xfproto = headers_map.get("x-forwarded-proto", "").strip().lower()
            trusted_xfp = xfproto == "https" and peer_ip in set(cfg.trusted_proxies)
            if scheme != "https" and not trusted_xfp:
                token_store.log_audit_event(action="http_guard", tool_or_route="/mcp", outcome="HTTPS_REQUIRED", status_code=403)
                await _send_json_error(send, status_code=403, error="https_required", description="HTTPS required.")
                return

        # 3. Forbid bearer/access tokens in query strings
        qs_params = urllib.parse.parse_qs(raw_qs, keep_blank_values=True)
        if "token" in qs_params or "access_token" in qs_params:
            token_store.log_audit_event(action="auth", tool_or_route="/mcp", outcome="QUERY_TOKEN_REJECTED", status_code=400)
            await _send_json_error(
                send, status_code=400, error="invalid_request", description="Tokens in URL query string are prohibited; use Authorization header."
            )
            return

        # 4. OAuth 2.1 Bearer Auth
        try:
            principal, rate_limit = token_store.authenticate_bearer(headers_map.get("authorization"))
        except RemoteAuthError as exc:
            token_store.log_audit_event(
                action="auth", tool_or_route="/mcp", outcome=exc.error_code.upper(), status_code=exc.status_code, detail=str(exc)
            )
            challenge = f'Bearer resource_metadata="{base_meta_url}", error="{exc.error_code}"'.encode("ascii")
            await _send_json_error(
                send,
                status_code=exc.status_code,
                error=exc.error_code,
                description=str(exc),
                extra_headers=[(b"www-authenticate", challenge)],
            )
            return

        # 5. Per-token sliding-window rate limit
        allowed_rate, _rem = rate_limiter.check_and_record(principal.token_id, limit_per_window=rate_limit)
        if not allowed_rate:
            token_store.log_audit_event(
                action="rate_limit", tool_or_route="/mcp", outcome="RATE_LIMITED", status_code=429, principal=principal
            )
            await _send_json_error(send, status_code=429, error="rate_limited", description="Rate limit exceeded; retry later.")
            return

        # 6. Buffer & validate bounded JSON body before touching MCP SDK session manager
        body_chunks: List[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            msg = await receive()
            mtype = msg.get("type")
            if mtype == "http.disconnect":
                return
            if mtype == "http.request":
                chunk = bytes(msg.get("body") or b"")
                total_bytes += len(chunk)
                if total_bytes > cfg.max_body_bytes:
                    token_store.log_audit_event(
                        action="http_guard", tool_or_route="/mcp", outcome="OVERSIZED_BODY", status_code=413, principal=principal
                    )
                    await _send_json_error(
                        send, status_code=413, error="payload_too_large", description=f"Request body exceeds {cfg.max_body_bytes} bytes."
                    )
                    return
                body_chunks.append(chunk)
                more_body = bool(msg.get("more_body", False))
            else:
                break

        raw_body = b"".join(body_chunks)
        if method == "POST":
            if not raw_body.strip():
                await _send_json_error(send, status_code=400, error="invalid_json", description="Empty JSON-RPC body.")
                return
            try:
                parsed_rpc = json.loads(raw_body.decode("utf-8"))
                if not isinstance(parsed_rpc, (dict, list)):
                    raise ValueError("JSON-RPC root must be object or array.")
            except Exception:
                token_store.log_audit_event(
                    action="http_guard", tool_or_route="/mcp", outcome="INVALID_JSON", status_code=400, principal=principal
                )
                await _send_json_error(send, status_code=400, error="parse_error", description="Malformed JSON payload.")
                return

        # 7. Mcp-Session-Id principal ownership binding & TTL lifecycle (anti-hijacking + bounded cleanup)
        incoming_sid = headers_map.get("mcp-session-id", "").strip()
        principal_key = (principal.sub, principal.org_id, principal.token_id)
        now_mono = time.monotonic()
        if incoming_sid:
            with session_lock:
                _evict_expired_sessions(now_mono)
                rec = session_owners.get(incoming_sid)
                if rec is not None and rec["owner"] != principal_key:
                    token_store.log_audit_event(
                        action="session_guard", tool_or_route="/mcp", outcome="SESSION_HIJACK_BLOCKED",
                        status_code=403, principal=principal, detail=f"Session {incoming_sid[:8]} belongs to another principal",
                    )
                    await _send_json_error(
                        send, status_code=403, error="session_forbidden", description="Mcp-Session-Id belongs to a different principal/tenant."
                    )
                    return
                if rec is None:
                    token_store.log_audit_event(
                        action="session_guard", tool_or_route="/mcp", outcome="SESSION_EXPIRED_OR_UNKNOWN",
                        status_code=401, principal=principal, detail=f"Session {incoming_sid[:8]} expired or unknown",
                    )
                    await _send_json_error(
                        send, status_code=401, error="session_expired", description="MCP session expired or unknown; initialize a new session."
                    )
                    return
                rec["last_seen"] = now_mono
        elif method == "POST":
            with session_lock:
                _evict_expired_sessions(now_mono)
                if len(session_owners) >= cfg.max_active_sessions:
                    await _send_json_error(
                        send, status_code=503, error="server_busy", description="Maximum active remote MCP sessions reached."
                    )
                    return

        body_sent = False
        response_started = False

        async def replay_receive() -> Dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def capture_send(message: Dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
                for hk, hv in message.get("headers") or []:
                    if hk.lower() == b"mcp-session-id":
                        new_sid = hv.decode("latin1").strip()
                        if new_sid:
                            ts_now = time.monotonic()
                            with session_lock:
                                _evict_expired_sessions(ts_now)
                                session_owners[new_sid] = {
                                    "owner": principal_key,
                                    "created_at": ts_now,
                                    "last_seen": ts_now,
                                }
            await send(message)

        tok = _CURRENT_PRINCIPAL.set(principal)
        try:
            with anyio.move_on_after(cfg.request_timeout_s) as cancel_scope:
                await session_manager.handle_request(scope, replay_receive, capture_send)
            if cancel_scope.cancel_called:
                token_store.log_audit_event(
                    action="http_guard", tool_or_route="/mcp", outcome="REQUEST_TIMEOUT", status_code=504, principal=principal
                )
                if not response_started:
                    await _send_json_error(
                        send, status_code=504, error="request_timeout", description="Remote MCP request timed out."
                    )
            if method == "DELETE" and incoming_sid:
                with session_lock:
                    session_owners.pop(incoming_sid, None)
        finally:
            _CURRENT_PRINCIPAL.reset(tok)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with session_manager.run():
            yield

    starlette_app = Starlette(
        debug=False,
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource", protected_resource_metadata, methods=["GET"]),
        ],
        lifespan=lifespan,
    )

    class _RemoteMcpDispatcher:
        def __init__(self) -> None:
            self.state = starlette_app.state
            self.state.session_manager = session_manager
            self.state.session_owners = session_owners

        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if scope.get("type") == "http" and str(scope.get("path") or "").rstrip("/") == "/mcp":
                await mcp_asgi_endpoint(scope, receive, send)
                return
            await starlette_app(scope, receive, send)

    return _RemoteMcpDispatcher()  # type: ignore[return-value]


def serve_streamable_http(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    profile: str = "local_http_test",
    official_root: Optional[Path] = None,
    auth_db_path: Optional[Path] = None,
    tenant_db_path: Optional[Path] = None,
    require_https: bool = False,
    trusted_proxies: Tuple[str, ...] = (),
) -> int:
    """Launch optional uvicorn Streamable HTTP gateway (never invoked by default)."""
    import uvicorn

    scheme = "https" if require_https else "http"
    res_url = f"{scheme}://{host}:{port}/mcp"
    token_store = RemoteTokenStore(db_path=auth_db_path, expected_audience=res_url)
    remote_svc = RemoteOfficialMcpService(
        official_root=official_root,
        token_store=token_store,
        tenant_db_path=tenant_db_path,
    )
    cfg = RemoteGatewayConfig(
        host=host,
        port=port,
        profile=profile,
        resource_url=res_url,
        allowed_hosts=(host, "127.0.0.1", "localhost"),
        trusted_proxies=tuple(trusted_proxies),
        require_https=require_https,
    )
    app = create_remote_mcp_asgi_app(remote_service=remote_svc, token_store=token_store, config=cfg)
    try:
        uvicorn.run(
            app,
            host=host,
            port=port,
            log_level="warning",
            proxy_headers=False,
        )
        return 0
    finally:
        remote_svc.close()

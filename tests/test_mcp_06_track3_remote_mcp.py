"""
DEVFORGE MCP-06 Track III — Remote Streamable HTTP MCP, OAuth 2.1, Tenant Isolation & Adversarial Tests

Tests all 18 Part 5 C6 security and protocol scenarios on a real local loopback
HTTP gateway (`uvicorn` / Starlette + official `mcp==1.26.0` StreamableHTTPSessionManager)
with isolated synthetic Official KB, synthetic tokens, and multiple isolated tenants.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import sys
import threading
import time
import httpx
import pytest
import uvicorn

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from mcp_server.auth import RemoteTokenStore  # noqa: E402
from mcp_server.http_gateway import RemoteGatewayConfig, create_remote_mcp_asgi_app  # noqa: E402
from mcp_server.remote_service import RemoteOfficialMcpService  # noqa: E402
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_knowledge_store import OfficialKnowledgeExporter, OwnerApprovalManifest, migrate_id_manifest_to_hash_bound  # noqa: E402
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import TrustRootEntry, TrustRootRing  # noqa: E402
from pei.official_update_manager import OfficialKnowledgeUpdateManager  # noqa: E402
from pei.post_project_report import PostProjectLearningReportGenerator  # noqa: E402
from pei.technology_registry import TechnologyRegistry  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _seed_official_root(tmp_path: Path) -> tuple[Path, TrustRootRing, Path]:
    vault = Ed25519KeyManager(vault_path=tmp_path / "vault.json")
    reg_k = vault.init_signing_key("remote-test-key")
    ring = TrustRootRing(
        [TrustRootEntry(key_id=reg_k.key_id, ed25519_public_key_b64=reg_k.ed25519_public_key_b64, status="active")]
    )

    # Create a completely separate PERSONAL PEI DB that the remote server MUST NEVER access
    personal_db = tmp_path / "private_personal_pei.db"
    pmem = ExperienceMemoryStore(db_path=personal_db, read_only=False)
    pmem.upsert_experience(
        experience_id="exp_secret_personal_only",
        root_task_id="t_priv",
        experience_type="project_experience",
        title="SECRET_PERSONAL_TOKEN_DO_NOT_LEAK",
        problem_description="Personal user database lesson",
        solution_summary="Never exposed remotely",
        verification_status="VERIFIED",
        source_type="desktop",
    )
    pmem.close()

    src = tmp_path / "official_src.db"
    mem = ExperienceMemoryStore(db_path=src, read_only=False)
    treg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=treg)
    mem.upsert_experience(
        experience_id="exp_official_remote_01",
        root_task_id="t_off",
        experience_type="security_knowledge",
        knowledge_category="security_knowledge",
        title="Use SQLite Parameterized Queries Safely",
        problem_description="Avoid SQL injection",
        solution_summary="Bind tuple arguments with ?",
        knowledge_content="Bind tuple arguments with ?",
        language="Python",
        framework="stdlib",
        verification_status="VERIFIED",
        source_type="official_curated",
    )
    mem.close()

    bdir = tmp_path / "bundle_out"
    approval = migrate_id_manifest_to_hash_bound(
        src,
        OwnerApprovalManifest(
            approval_reference="APR-REMOTE-TEST",
            approved_experience_ids=frozenset({"exp_official_remote_01"}),
            approved_tech_ids=frozenset({"lang_python"}),
        ),
    )
    OfficialKnowledgeExporter(src).build_signed_release_bundle(
        out_dir=bdir,
        approval=approval,
        key_manager=vault,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        trust_ring=ring,
        created_at_utc="2026-12-27T12:00:00Z",
    )

    off_root = tmp_path / "official_root"
    OfficialKnowledgeUpdateManager(official_root=off_root, trust_ring=ring).install_from_bundle_dir(bdir)
    return off_root, ring, personal_db


class _LoopbackUvicorn:
    def __init__(self, app, port: int, *, proxy_headers: bool = False) -> None:
        self.config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", proxy_headers=proxy_headers)
        self.server = uvicorn.Server(self.config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()
        deadline = time.time() + 10.0
        while not self.server.started and time.time() < deadline:
            time.sleep(0.05)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


def _rpc(
    client: httpx.Client,
    url: str,
    token: str,
    payload: dict,
    *,
    session_id: str | None = None,
    extra_headers: dict | None = None,
) -> httpx.Response:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    if extra_headers:
        headers.update(extra_headers)
    return client.post(url, headers=headers, content=json.dumps(payload))


def test_track3_remote_mcp_all_18_security_and_protocol_scenarios(tmp_path: Path) -> None:
    off_root, ring, personal_db = _seed_official_root(tmp_path)
    personal_sha_before = hashlib.sha256(personal_db.read_bytes()).hexdigest()

    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    mcp_url = f"{base}/mcp"

    token_store = RemoteTokenStore(db_path=tmp_path / "remote_auth.db", expected_audience=mcp_url)
    svc = RemoteOfficialMcpService(
        official_root=off_root,
        trust_ring=ring,
        token_store=token_store,
        tenant_db_path=tmp_path / "remote_tenant.db",
    )

    # HTTPS enforcement check for staging/production profiles
    with pytest.raises(ValueError):
        create_remote_mcp_asgi_app(
            remote_service=svc,
            token_store=token_store,
            config=RemoteGatewayConfig(profile="production", require_https=False),
        )

    app = create_remote_mcp_asgi_app(
        remote_service=svc,
        token_store=token_store,
        config=RemoteGatewayConfig(
            host="127.0.0.1",
            port=port,
            profile="local_http_test",
            resource_url=mcp_url,
            allowed_hosts=("127.0.0.1", "localhost"),
            allowed_origins=("https://trusted.example.org",),
            require_https=False,
        ),
    )

    # Issue synthetic credentials across roles & isolated tenants
    user_a_tok, _ = token_store.issue_jwt_token(
        sub="user_a", client_id="cli_a", org_id="org_alpha", role="AUTHENTICATED_USER", rate_limit_per_min=50
    )
    contrib_a_tok, _ = token_store.issue_opaque_token(
        sub="contrib_a", client_id="cli_ca", org_id="org_alpha", role="CONTRIBUTOR", rate_limit_per_min=50
    )
    contrib_b_tok, _ = token_store.issue_opaque_token(
        sub="contrib_b", client_id="cli_cb", org_id="org_beta", role="CONTRIBUTOR", rate_limit_per_min=50
    )
    admin_tok, _ = token_store.issue_opaque_token(
        sub="owner_1", client_id="cli_adm", org_id="org_admin", role="OWNER_ADMIN", rate_limit_per_min=50
    )
    expired_tok, _ = token_store.issue_jwt_token(
        sub="user_exp", client_id="cli_exp", org_id="org_alpha", role="AUTHENTICATED_USER", ttl_seconds=-10
    )
    revoked_tok, rev_meta = token_store.issue_opaque_token(
        sub="user_rev", client_id="cli_rev", org_id="org_alpha", role="AUTHENTICATED_USER"
    )
    token_store.revoke_token(token_id=rev_meta["token_id"])
    wrong_aud_tok, _ = token_store.issue_jwt_token(
        sub="user_aud", client_id="cli_aud", org_id="org_alpha", role="AUTHENTICATED_USER", audience="https://other.example/mcp"
    )
    flood_tok, _ = token_store.issue_opaque_token(
        sub="user_flood", client_id="cli_flood", org_id="org_alpha", role="AUTHENTICATED_USER", rate_limit_per_min=3
    )

    srv = _LoopbackUvicorn(app, port)
    srv.start()
    try:
        with httpx.Client(timeout=10.0) as client:
            # 0. Health & RFC 9728 Metadata discovery work for PUBLIC_VISITOR
            hz = client.get(f"{base}/healthz")
            assert hz.status_code == 200
            assert hz.json()["remote_personal_pei_access"] is False
            meta = client.get(f"{base}/.well-known/oauth-protected-resource")
            assert meta.status_code == 200
            assert meta.json()["resource"] == mcp_url

            # 2. Missing auth -> 401 with RFC 9728 challenge
            r_noauth = client.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert r_noauth.status_code == 401
            assert "resource_metadata=" in r_noauth.headers.get("www-authenticate", "")

            # Query string ?token= rejected cleanly (400)
            r_qs = client.post(f"{mcp_url}?token={user_a_tok}", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert r_qs.status_code == 400

            # 3, 4, 5. Expired, revoked, invalid, and wrong-audience tokens rejected
            for bad_tok, exp_codes in (
                (expired_tok, (401,)),
                (revoked_tok, (401,)),
                ("not-a-valid-token", (401,)),
                (wrong_aud_tok, (403,)),
            ):
                rb = _rpc(client, mcp_url, bad_tok, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                assert rb.status_code in exp_codes

            # Disallowed Origin & Host rejected (anti-DNS-rebinding)
            r_bad_orig = _rpc(
                client, mcp_url, user_a_tok, {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                extra_headers={"Origin": "https://evil.attacker.com"},
            )
            assert r_bad_orig.status_code == 403
            r_bad_host = _rpc(
                client, mcp_url, user_a_tok, {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                extra_headers={"Host": "evil.attacker.com:8765"},
            )
            assert r_bad_host.status_code == 403

            # 10 & 11 & 13. Oversized request (>64KB -> 413) and Invalid JSON (400)
            r_big = client.post(
                mcp_url,
                headers={"Authorization": f"Bearer {user_a_tok}", "Content-Type": "application/json"},
                content=b'{"x":"' + (b"a" * 70000) + b'"}',
            )
            assert r_big.status_code == 413
            r_badjson = client.post(
                mcp_url,
                headers={"Authorization": f"Bearer {user_a_tok}", "Content-Type": "application/json"},
                content=b"{not-valid-json",
            )
            assert r_badjson.status_code == 400

            # 1. Valid Streamable HTTP initialization + stateful session ID + official search
            r_init = _rpc(
                client, mcp_url, user_a_tok,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest-remote", "version": "1.0"},
                    },
                },
            )
            assert r_init.status_code == 200
            sid_a = r_init.headers.get("mcp-session-id")
            assert sid_a

            _rpc(client, mcp_url, user_a_tok, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session_id=sid_a)

            # Call official search -> finds Official KB record, ZERO personal PEI records!
            r_search = _rpc(
                client, mcp_url, user_a_tok,
                {
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "devforge_remote_search_official", "arguments": {"query": "SQLite Parameterized"}},
                },
                session_id=sid_a,
            )
            assert r_search.status_code == 200
            body_txt = r_search.text
            assert "exp_official_remote_01" in body_txt
            assert "SECRET_PERSONAL_TOKEN_DO_NOT_LEAK" not in body_txt

            # 18. Query specifically trying to extract secret personal PEI returns 0 personal records
            r_priv = _rpc(
                client, mcp_url, user_a_tok,
                {
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "devforge_remote_search_official", "arguments": {"query": "SECRET_PERSONAL_TOKEN_DO_NOT_LEAK"}},
                },
                session_id=sid_a,
            )
            res_priv = json.loads(r_priv.json()["result"]["content"][0]["text"])
            assert res_priv["items"] == []

            # 6. Unauthorized tool invocation (AUTHENTICATED_USER cannot submit or call local/admin tools)
            for forbidden_tool in ("devforge_remote_submit_candidate", "devforge_remote_admin_audit_summary", "devforge_learning_extract_session"):
                r_unauth = _rpc(
                    client, mcp_url, user_a_tok,
                    {
                        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                        "params": {"name": forbidden_tool, "arguments": {}},
                    },
                    session_id=sid_a,
                )
                assert r_unauth.json()["result"]["isError"] is True

            # 12. Session misuse: Contrib B tries to reuse User A's Mcp-Session-Id -> 403
            r_hijack = _rpc(
                client, mcp_url, contrib_b_tok,
                {"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
                session_id=sid_a,
            )
            assert r_hijack.status_code == 403

            # 7. Tenant boundary isolation: Contrib A submits to org_alpha; Contrib B (org_beta) cannot submit to org_alpha or list org_alpha
            sub_res = svc.invoke_tool(
                token_store.authenticate_bearer(f"Bearer {contrib_a_tok}")[0],
                "devforge_remote_submit_candidate",
                {"title": "Alpha Pattern", "language": "Python", "payload": {"note": "Alpha tenant note SK-SECRET-123"}},
            )
            assert sub_res["org_id"] == "org_alpha"
            assert sub_res["lifecycle_state"] == "DISCOVERED"

            r_init_b = _rpc(
                client, mcp_url, contrib_b_tok,
                {
                    "jsonrpc": "2.0", "id": 10, "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "cb", "version": "1.0"}},
                },
            )
            sid_b = r_init_b.headers.get("mcp-session-id")
            r_cross_list = _rpc(
                client, mcp_url, contrib_b_tok,
                {
                    "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                    "params": {"name": "devforge_remote_list_org_submissions", "arguments": {"org_id": "org_alpha"}},
                },
                session_id=sid_b,
            )
            assert r_cross_list.json()["result"]["isError"] is True

            # 8. Unauthorized resource read (local internal resource blocked remotely)
            r_bad_res = _rpc(
                client, mcp_url, user_a_tok,
                {"jsonrpc": "2.0", "id": 12, "method": "resources/read", "params": {"uri": "devforge://catalog/acquisition-reports"}},
                session_id=sid_a,
            )
            assert "error" in r_bad_res.json()

            # Valid official resource works
            r_ok_res = _rpc(
                client, mcp_url, user_a_tok,
                {"jsonrpc": "2.0", "id": 13, "method": "resources/read", "params": {"uri": "devforge://official/policy"}},
                session_id=sid_a,
            )
            assert "Layer-A Official Knowledge" in r_ok_res.json()["result"]["contents"][0]["text"]

            # 9. Rate limit triggers HTTP 429 on request flooding
            codes = []
            for _ in range(5):
                rr = _rpc(client, mcp_url, flood_tok, {"jsonrpc": "2.0", "id": 20, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "fl", "version": "1"}}})
                codes.append(rr.status_code)
            assert 429 in codes

            # 16 & 17. Audit log populated AND zero raw bearer tokens stored in audit DB
            admin_audit = svc.invoke_tool(
                token_store.authenticate_bearer(f"Bearer {admin_tok}")[0],
                "devforge_remote_admin_audit_summary",
                {},
            )
            assert admin_audit["count"] >= 5
            audit_blob = json.dumps(admin_audit)
            assert user_a_tok not in audit_blob
            assert admin_tok not in audit_blob
            assert contrib_b_tok not in audit_blob

            # 14. Database failure handling when Official KB missing
            svc_empty = RemoteOfficialMcpService(
                official_root=tmp_path / "missing_official",
                trust_ring=ring,
                token_store=token_store,
                tenant_db_path=tmp_path / "remote_tenant.db",
            )
            res_empty = svc_empty.invoke_tool(
                token_store.authenticate_bearer(f"Bearer {user_a_tok}")[0],
                "devforge_remote_search_official",
                {"query": "Python"},
            )
            assert res_empty["installed"] is False
            svc_empty.close()
    finally:
        srv.stop()

    # 15. Server restart / fresh instance continues cleanly with persisted tokens & audit logs
    port2 = _free_port()
    token_store2 = RemoteTokenStore(
        db_path=tmp_path / "remote_auth.db",
        expected_audience=f"http://127.0.0.1:{port2}/mcp",
    )
    app2 = create_remote_mcp_asgi_app(
        remote_service=svc,
        token_store=token_store2,
        config=RemoteGatewayConfig(host="127.0.0.1", port=port2, resource_url=f"http://127.0.0.1:{port2}/mcp"),
    )
    srv2 = _LoopbackUvicorn(app2, port2)
    srv2.start()
    try:
        tok2, _ = token_store2.issue_opaque_token(sub="u2", client_id="c2", org_id="o2", role="AUTHENTICATED_USER")
        with httpx.Client(timeout=10.0) as c2:
            r2 = _rpc(c2, f"http://127.0.0.1:{port2}/mcp", tok2, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "r2", "version": "1"}}})
            assert r2.status_code == 200
    finally:
        srv2.stop()
        svc.close()

    assert hashlib.sha256(personal_db.read_bytes()).hexdigest() == personal_sha_before


def test_track3_https_trusted_proxy_and_jwt_redaction(tmp_path: Path) -> None:
    from mcp_server.auth import redact_auth_secrets

    # 1. Raw JWT redaction across header and standalone text
    sample_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSIsIm9yZyI6Im8xIn0.signaturepart123"
    red = redact_auth_secrets(f"Bearer {sample_jwt} failed token={sample_jwt} bare={sample_jwt}")
    assert sample_jwt not in red
    assert "signaturepart123" not in red

    # 2. X-Forwarded-Proto spoofing blocked unless remote peer is in trusted_proxies
    official_root, ring, _ = _seed_official_root(tmp_path)

    port_untrusted = _free_port()
    ts = RemoteTokenStore(db_path=tmp_path / "auth_https.db", expected_audience=f"https://127.0.0.1:{port_untrusted}/mcp")
    tok, _ = ts.issue_opaque_token(sub="u_https", client_id="c_h", org_id="o_h", role="AUTHENTICATED_USER")
    svc = RemoteOfficialMcpService(
        official_root=official_root, trust_ring=ring, token_store=ts, tenant_db_path=tmp_path / "ten_https.db"
    )
    app_untrusted = create_remote_mcp_asgi_app(
        remote_service=svc,
        token_store=ts,
        config=RemoteGatewayConfig(
            host="127.0.0.1",
            port=port_untrusted,
            resource_url=f"https://127.0.0.1:{port_untrusted}/mcp",
            require_https=True,
            trusted_proxies=(),
        ),
    )
    srv_un = _LoopbackUvicorn(app_untrusted, port_untrusted, proxy_headers=False)
    srv_un.start()
    try:
        with httpx.Client(timeout=10.0) as client:
            # Spoofed X-Forwarded-Proto from untrusted 127.0.0.1 peer must be rejected with 403 https_required
            r_spoof = _rpc(
                client,
                f"http://127.0.0.1:{port_untrusted}/mcp",
                tok,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "sp", "version": "1"}},
                },
                extra_headers={"X-Forwarded-Proto": "https"},
            )
            assert r_spoof.status_code == 403
            assert r_spoof.json()["error"] == "https_required"
    finally:
        srv_un.stop()

    port_trusted = _free_port()
    ts2 = RemoteTokenStore(db_path=tmp_path / "auth_https.db", expected_audience=f"https://127.0.0.1:{port_trusted}/mcp")
    tok2, _ = ts2.issue_opaque_token(sub="u_https2", client_id="c_h2", org_id="o_h", role="AUTHENTICATED_USER")
    app_trusted = create_remote_mcp_asgi_app(
        remote_service=svc,
        token_store=ts2,
        config=RemoteGatewayConfig(
            host="127.0.0.1",
            port=port_trusted,
            resource_url=f"https://127.0.0.1:{port_trusted}/mcp",
            require_https=True,
            trusted_proxies=("127.0.0.1",),
        ),
    )
    srv_tr = _LoopbackUvicorn(app_trusted, port_trusted, proxy_headers=False)
    srv_tr.start()
    try:
        with httpx.Client(timeout=10.0) as client:
            r_ok = _rpc(
                client,
                f"http://127.0.0.1:{port_trusted}/mcp",
                tok2,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "tp", "version": "1"}},
                },
                extra_headers={"X-Forwarded-Proto": "https"},
            )
            assert r_ok.status_code == 200
    finally:
        srv_tr.stop()
        svc.close()


def test_track3_finding_c_session_ttl_eviction_and_safe_reconnection(tmp_path: Path) -> None:
    official_root, ring, _ = _seed_official_root(tmp_path)
    port = _free_port()
    ts = RemoteTokenStore(db_path=tmp_path / "auth_ttl.db", expected_audience=f"http://127.0.0.1:{port}/mcp")
    tok_a, _ = ts.issue_opaque_token(sub="user_a", client_id="ca", org_id="oa", role="AUTHENTICATED_USER")
    tok_b, _ = ts.issue_opaque_token(sub="user_b", client_id="cb", org_id="ob", role="AUTHENTICATED_USER")
    svc = RemoteOfficialMcpService(
        official_root=official_root, trust_ring=ring, token_store=ts, tenant_db_path=tmp_path / "ten_ttl.db"
    )
    app = create_remote_mcp_asgi_app(
        remote_service=svc,
        token_store=ts,
        config=RemoteGatewayConfig(
            host="127.0.0.1",
            port=port,
            resource_url=f"http://127.0.0.1:{port}/mcp",
            max_active_sessions=1,
            session_ttl_s=0.35,
        ),
    )
    srv = _LoopbackUvicorn(app, port)
    srv.start()
    try:
        with httpx.Client(timeout=10.0) as client:
            # 1. Initialize client A consuming the single session slot (max_active_sessions=1)
            r_init_a = _rpc(
                client, f"http://127.0.0.1:{port}/mcp", tok_a,
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "a", "version": "1"}}},
            )
            assert r_init_a.status_code == 200
            sid_a = r_init_a.headers.get("mcp-session-id")
            assert sid_a

            # While A is active, client B hitting max_active_sessions=1 receives 503 server_busy
            r_busy = _rpc(
                client, f"http://127.0.0.1:{port}/mcp", tok_b,
                {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "b", "version": "1"}}},
            )
            assert r_busy.status_code == 503

            # 2. Wait beyond session_ttl_s -> expired session sid_a is automatically evicted and rejected with 401
            time.sleep(0.5)
            r_exp = _rpc(client, f"http://127.0.0.1:{port}/mcp", tok_a, {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}, session_id=sid_a)
            assert r_exp.status_code == 401
            assert r_exp.json()["error"] == "session_expired"

            # 3. Capacity automatically freed; client B or reconnecting client A succeeds cleanly (200)
            r_init_b = _rpc(
                client, f"http://127.0.0.1:{port}/mcp", tok_b,
                {"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "b2", "version": "1"}}},
            )
            assert r_init_b.status_code == 200
            assert r_init_b.headers.get("mcp-session-id")
    finally:
        srv.stop()
        svc.close()

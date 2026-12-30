"""
DEVFORGE Unified Update System — Coordinator Orchestrating Desktop, MCP, and Engineering Intelligence.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .compatibility import CompatibilityResolver, CrossChannelCompatibilityMatrix
from .desktop_adapter import DesktopUpdateAdapter
from .intelligence_adapter import IntelligenceUpdateAdapter
from .mcp_adapter import McpUpdateAdapter
from .models import (
    ALL_CHANNELS,
    CHANNEL_DESKTOP,
    CHANNEL_DISPLAY_NAMES,
    CHANNEL_INTELLIGENCE,
    CHANNEL_MCP,
    GLOBAL_ACTION_REQUIRED,
    GLOBAL_ALL_UP_TO_DATE,
    GLOBAL_UPDATES_AVAILABLE,
    GLOBAL_UPDATE_IN_PROGRESS,
    STATUS_DOWNLOADING,
    STATUS_FAILED,
    STATUS_INSTALLING,
    STATUS_RECOVERY_AVAILABLE,
    STATUS_RESTART_REQUIRED,
    STATUS_UP_TO_DATE,
    STATUS_UPDATE_AVAILABLE,
    STATUS_VERIFYING,
    ChannelUpdateRecord,
    UpdatePreferences,
    compare_versions,
    utc_now_iso,
)
from .storage import UpdateStateStore
from .trust_verification import verify_channel_release_trust
from pei.official_trust_roots import TrustRootRing, get_embedded_trust_ring


class UnifiedUpdateCoordinator:
    """
    Single cohesive backend coordinator backing DevForge -> Updates:
      - Throttled startup / background checks + immediate manual checks
      - Independent single-flight updates across Desktop, MCP Server, and Intelligence
      - Derived real-time global summary status (never static or mocked)
      - Cross-channel compatibility checks and deduplicated notifications
    """

    def __init__(
        self,
        *,
        state_store: Optional[UpdateStateStore] = None,
        desktop_adapter: Optional[DesktopUpdateAdapter] = None,
        mcp_adapter: Optional[McpUpdateAdapter] = None,
        intelligence_adapter: Optional[IntelligenceUpdateAdapter] = None,
        trust_ring: Optional[TrustRootRing] = None,
        pep740_verifier: Optional[Callable[..., Dict[str, Any]]] = None,
    ) -> None:
        self.state_store = state_store or UpdateStateStore()
        self.desktop_adapter = desktop_adapter or DesktopUpdateAdapter()
        self.mcp_adapter = mcp_adapter or McpUpdateAdapter()
        self.intelligence_adapter = intelligence_adapter or IntelligenceUpdateAdapter()
        self.trust_ring = trust_ring
        self.pep740_verifier = pep740_verifier

    def _effective_trust_ring(self) -> TrustRootRing:
        if self.trust_ring is not None:
            return self.trust_ring
        desk_ring = getattr(self.desktop_adapter, "trust_ring", None)
        if desk_ring is not None:
            return desk_ring
        intel_ring = getattr(self.intelligence_adapter, "trust_ring", None)
        if intel_ring is not None:
            return intel_ring
        return get_embedded_trust_ring()

    def get_preferences(self) -> UpdatePreferences:
        return self.state_store.get_preferences()

    def save_preferences(self, prefs: UpdatePreferences) -> UpdatePreferences:
        return self.state_store.save_preferences(prefs)

    def _emit_notifications_for_record(self, rec: ChannelUpdateRecord) -> None:
        rel_key = f"{rec.available_version or rec.installed_version}:{rec.release_id or rec.status}"
        if rec.status == STATUS_UPDATE_AVAILABLE:
            if rec.security_critical:
                self.state_store.push_notification(
                    channel_id=rec.channel_id,
                    release_key=rel_key,
                    category="security_critical",
                    title=f"Security-critical {rec.display_name} update ({rec.available_version})",
                    message=rec.release_notes or f"Important security update v{rec.available_version} is available.",
                )
            else:
                self.state_store.push_notification(
                    channel_id=rec.channel_id,
                    release_key=rel_key,
                    category="update_available",
                    title=f"{rec.display_name} update available ({rec.available_version})",
                    message=rec.release_notes or f"Version {rec.available_version} is ready to install.",
                )
        elif rec.status == STATUS_RESTART_REQUIRED:
            self.state_store.push_notification(
                channel_id=rec.channel_id,
                release_key=f"{rec.installed_version}:restart",
                category="restart_required",
                title=f"Restart required for {rec.display_name}",
                message=rec.status_detail or f"Restart to finish activating {rec.display_name}.",
            )
        elif rec.status == STATUS_FAILED and rec.error_details:
            self.state_store.push_notification(
                channel_id=rec.channel_id,
                release_key=f"err:{rec.available_version or rec.installed_version}",
                category="update_failed",
                title=f"{rec.display_name} update check attention needed",
                message=rec.status_detail or rec.error_details,
            )

    def compute_global_status(self, records: Dict[str, ChannelUpdateRecord]) -> str:
        statuses = {rec.status for rec in records.values()}
        if statuses & {STATUS_DOWNLOADING, STATUS_VERIFYING, STATUS_INSTALLING}:
            return GLOBAL_UPDATE_IN_PROGRESS
        if statuses & {STATUS_RESTART_REQUIRED, STATUS_FAILED, STATUS_RECOVERY_AVAILABLE}:
            return GLOBAL_ACTION_REQUIRED
        if STATUS_UPDATE_AVAILABLE in statuses:
            return GLOBAL_UPDATES_AVAILABLE
        return GLOBAL_ALL_UP_TO_DATE

    def check_channel(self, channel_id: str, *, manual: bool = False) -> ChannelUpdateRecord:
        lock = self.state_store.get_channel_lock(channel_id)
        if not lock.acquire(blocking=False):
            cached = self.state_store.get_cached_record(channel_id)
            if cached is not None:
                return cached
        else:
            lock.release()

        if not manual:
            cached = self.state_store.should_use_cached_check(channel_id, manual=False)
            if cached is not None:
                return cached

        with self.state_store.get_channel_lock(channel_id):
            prefs = self.get_preferences()
            installed_desk = self.desktop_adapter.get_installed_version()
            installed_mcp = self.mcp_adapter.get_installed_version()
            prev_mcp = self.state_store.get_channel_meta(CHANNEL_MCP).get("previous_version")

            if channel_id == CHANNEL_DESKTOP:
                rec = self.desktop_adapter.check_for_updates(
                    stability=prefs.stability_channel,
                    installed_mcp_version=installed_mcp,
                )
            elif channel_id == CHANNEL_MCP:
                rec = self.mcp_adapter.check_for_updates(
                    stability=prefs.stability_channel,
                    installed_desktop_version=installed_desk,
                    previous_version=prev_mcp,
                )
            elif channel_id == CHANNEL_INTELLIGENCE:
                rec = self.intelligence_adapter.check_for_updates()
            else:
                raise ValueError(f"Unknown update channel: {channel_id!r}")

            is_ok_check = rec.status != STATUS_FAILED
            prev_cached = self.state_store.get_cached_record(channel_id)
            if not is_ok_check and prev_cached is not None and prev_cached.status == STATUS_UPDATE_AVAILABLE:
                prev_cached.error_details = rec.error_details
                prev_cached.status_detail = f"{prev_cached.status_detail} (Offline/check error retained)"
                self.state_store.save_channel_record(prev_cached, checked_now=False)
                self._emit_notifications_for_record(rec)
                return rec
            self.state_store.save_channel_record(rec, checked_now=is_ok_check)
            self._emit_notifications_for_record(rec)
            return rec

    def check_all(self, *, manual: bool = False) -> Dict[str, Any]:
        """Check all 3 independent channels; one channel failure never blocks the others."""
        records: Dict[str, ChannelUpdateRecord] = {}
        for ch_id in ALL_CHANNELS:
            try:
                records[ch_id] = self.check_channel(ch_id, manual=manual)
            except Exception as exc:
                records[ch_id] = ChannelUpdateRecord(
                    channel_id=ch_id,
                    display_name=CHANNEL_DISPLAY_NAMES.get(ch_id, ch_id),
                    status=STATUS_FAILED,
                    install_status="check_failed",
                    status_detail="Unexpected error checking updates.",
                    error_details=str(exc),
                )
        return self.build_snapshot(records)

    def get_cached_snapshot(self) -> Dict[str, Any]:
        """Return latest known real state immediately without blocking UI on network calls."""
        records: Dict[str, ChannelUpdateRecord] = {}
        installed_desk = self.desktop_adapter.get_installed_version()
        installed_mcp = self.mcp_adapter.get_installed_version()
        off_snap = self.intelligence_adapter.holder.get_status_snapshot()
        mcp_env = self.mcp_adapter.discover_environment()
        desk_ptr = self.desktop_adapter.read_active_pointer()

        defaults = {
            CHANNEL_DESKTOP: ChannelUpdateRecord(
                channel_id=CHANNEL_DESKTOP,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_DESKTOP],
                installed_version=installed_desk,
                available_version=installed_desk,
                status=STATUS_RESTART_REQUIRED if (desk_ptr and desk_ptr.get("pending_restart")) else STATUS_UP_TO_DATE,
                status_detail="Restart Desktop to finish update." if (desk_ptr and desk_ptr.get("pending_restart")) else "Ready to check for Desktop updates.",
                recovery_available=bool(desk_ptr and desk_ptr.get("previous_release_id")),
                restart_required=bool(desk_ptr and desk_ptr.get("pending_restart")),
                install_context="Managed Desktop Runtime" if desk_ptr else ("Developer Workspace" if self.desktop_adapter.is_source_git_checkout() else "Standalone Desktop"),
            ),
            CHANNEL_MCP: ChannelUpdateRecord(
                channel_id=CHANNEL_MCP,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_MCP],
                installed_version=installed_mcp,
                available_version=installed_mcp,
                status=STATUS_UP_TO_DATE,
                status_detail=f"Ready ({mcp_env['context_label']}).",
                recovery_available=bool(self.state_store.get_channel_meta(CHANNEL_MCP).get("previous_version")),
                install_context=mcp_env["context_label"],
            ),
            CHANNEL_INTELLIGENCE: ChannelUpdateRecord(
                channel_id=CHANNEL_INTELLIGENCE,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_INTELLIGENCE],
                installed_version=str(off_snap.get("kb_release_version") or "not installed"),
                available_version=str(off_snap.get("kb_release_version") or "not installed"),
                status=STATUS_RECOVERY_AVAILABLE if off_snap.get("trust_error") and off_snap.get("previous_release_id") else STATUS_UP_TO_DATE,
                status_detail=(
                    f"Official KB v{off_snap.get('kb_release_version')} (r{off_snap.get('monotonic_revision')}) active."
                    if off_snap.get("installed")
                    else "Official Knowledge bundle not installed yet; click Check for Updates."
                ),
                recovery_available=bool(off_snap.get("previous_release_id")),
                install_context="Signed Layer-A Knowledge Store (Personal PEI Separate)",
                extra={"registry_summary": self.intelligence_adapter.get_registry_capability_summary()},
            ),
        }
        for ch_id in ALL_CHANNELS:
            cached = self.state_store.get_cached_record(ch_id)
            if cached is not None:
                # Reconcile installed versions against live disk state cleanly
                cached.installed_version = defaults[ch_id].installed_version
                if cached.status == STATUS_UPDATE_AVAILABLE and cached.available_version and compare_versions(cached.available_version, cached.installed_version) <= 0 and ch_id != CHANNEL_INTELLIGENCE:
                    cached.status = STATUS_UP_TO_DATE
                    cached.install_status = "installed"
                    cached.progress_pct = 100
                records[ch_id] = cached
            else:
                records[ch_id] = defaults[ch_id]
        return self.build_snapshot(records)

    def build_snapshot(self, records: Dict[str, ChannelUpdateRecord]) -> Dict[str, Any]:
        notifications = self.state_store.list_notifications(limit=30)
        unread_count = sum(1 for n in notifications if not bool(n.get("acknowledged", False)))
        return {
            "global_status": self.compute_global_status(records),
            "checked_at_utc": utc_now_iso(),
            "channels": {k: v.to_dict() for k, v in records.items()},
            "notifications": notifications,
            "unread_notifications": unread_count,
            "history": self.state_store.list_history(limit=25),
            "preferences": self.get_preferences().to_dict(),
        }

    def update_channel(
        self,
        channel_id: str,
        *,
        create_managed_mcp_if_missing: bool = False,
        signed_approval: Optional[Dict[str, Any]] = None,
        allow_unsigned_dev_override: bool = False,
        progress_cb: Optional[Callable[[str, str, int, str], None]] = None,
    ) -> Dict[str, Any]:
        """Run full verified update lifecycle on one channel under single-flight locking."""
        lock = self.state_store.get_channel_lock(channel_id)
        if not lock.acquire(blocking=False):
            raise RuntimeError(f"Update already in progress for {channel_id}.")

        def _cb(st: str, pct: int, msg: str) -> None:
            cur = self.state_store.get_cached_record(channel_id) or ChannelUpdateRecord(
                channel_id=channel_id,
                display_name=CHANNEL_DISPLAY_NAMES.get(channel_id, channel_id),
            )
            cur.status = st
            cur.progress_pct = int(pct)
            cur.status_detail = msg
            self.state_store.save_channel_record(cur, checked_now=False)
            if progress_cb is not None:
                progress_cb(channel_id, st, pct, msg)

        prefs = self.get_preferences()
        installed_desk = self.desktop_adapter.get_installed_version()
        installed_mcp = self.mcp_adapter.get_installed_version()
        try:
            cached_rec = self.state_store.get_cached_record(channel_id)
            if not allow_unsigned_dev_override and cached_rec is not None:
                trust_res = verify_channel_release_trust(
                    cached_rec,
                    trust_ring=self._effective_trust_ring(),
                    signed_approval=signed_approval,
                    consumed_nonces=self.state_store.list_consumed_nonces(),
                    pep740_verifier=self.pep740_verifier,
                )
                if trust_res.get("auth_method") == "signed_owner_approval" and trust_res.get("nonce"):
                    self.state_store.consume_approval_nonce(
                        str(trust_res["nonce"]),
                        channel_id=channel_id,
                        release_id=str(trust_res.get("release_id") or cached_rec.release_id or ""),
                    )

            if channel_id == CHANNEL_DESKTOP:
                res = self.desktop_adapter.download_and_install(
                    stability=prefs.stability_channel,
                    installed_mcp_version=installed_mcp,
                    progress_cb=_cb,
                )
                rec = self.desktop_adapter.check_for_updates(
                    stability=prefs.stability_channel,
                    installed_mcp_version=installed_mcp,
                )
                self.state_store.save_channel_record(rec, checked_now=True)
                self.state_store.append_history(
                    channel_id=CHANNEL_DESKTOP,
                    action="install",
                    status="RESTART_REQUIRED",
                    from_version=installed_desk,
                    to_version=str(res["desktop_version"]),
                    release_id=str(res["release_id"]),
                    details="Verified Desktop update staged; awaiting restart.",
                )
                self._emit_notifications_for_record(rec)
                return res

            if channel_id == CHANNEL_MCP:
                res = self.mcp_adapter.upgrade(
                    stability=prefs.stability_channel,
                    installed_desktop_version=installed_desk,
                    create_managed_if_missing=create_managed_mcp_if_missing,
                    progress_cb=_cb,
                )
                meta = self.state_store.get_channel_meta(CHANNEL_MCP)
                meta["previous_version"] = res["previous_version"]
                meta["last_contract_diff"] = res.get("contract_diff") or {}
                self.state_store.set_channel_meta(CHANNEL_MCP, meta)
                rec = self.mcp_adapter.check_for_updates(
                    stability=prefs.stability_channel,
                    installed_desktop_version=installed_desk,
                    previous_version=res["previous_version"],
                )
                if res.get("restart_required"):
                    rec.status = STATUS_RESTART_REQUIRED
                    rec.restart_required = True
                    rec.status_detail = (
                        f"MCP v{res['installed_version']} verified via STDIO; restart client to reconnect."
                    )
                self.state_store.save_channel_record(rec, checked_now=True)
                self.state_store.append_history(
                    channel_id=CHANNEL_MCP,
                    action="upgrade",
                    status="RESTART_REQUIRED" if res.get("restart_required") else "SUCCESS",
                    from_version=str(res["previous_version"]),
                    to_version=str(res["installed_version"]),
                    release_id=f"devforge-mcp-{res['installed_version']}",
                    details=f"STDIO verified; context={res['context_label']}.",
                )
                self._emit_notifications_for_record(rec)
                return res

            if channel_id == CHANNEL_INTELLIGENCE:
                pre_ver = str(self.intelligence_adapter.holder.get_status_snapshot().get("kb_release_version") or "none")
                res = self.intelligence_adapter.download_and_install(progress_cb=_cb)
                rec = self.intelligence_adapter.check_for_updates()
                self.state_store.save_channel_record(rec, checked_now=True)
                self.state_store.append_history(
                    channel_id=CHANNEL_INTELLIGENCE,
                    action="install",
                    status="SUCCESS",
                    from_version=pre_ver,
                    to_version=str(res.get("kb_release_version") or ""),
                    release_id=str(res.get("release_id") or ""),
                    details="Ed25519 signature, SHA-256, and SQLite integrity verified; Personal PEI intact.",
                )
                return res

            raise ValueError(f"Unsupported update channel: {channel_id!r}")
        except Exception as exc:
            cur = self.state_store.get_cached_record(channel_id) or ChannelUpdateRecord(
                channel_id=channel_id,
                display_name=CHANNEL_DISPLAY_NAMES.get(channel_id, channel_id),
            )
            cur.status = STATUS_FAILED
            cur.install_status = "failed"
            cur.error_details = str(exc)
            cur.status_detail = f"Update failed cleanly; prior installation preserved ({exc})."
            self.state_store.save_channel_record(cur, checked_now=False)
            self.state_store.append_history(
                channel_id=channel_id,
                action="update",
                status="FAILED",
                details=str(exc),
            )
            self.state_store.push_notification(
                channel_id=channel_id,
                release_key=f"fail:{cur.available_version or 'cur'}",
                category="update_failed",
                title=f"{cur.display_name} update failed",
                message=str(exc)[:220],
                deduplicate=False,
            )
            raise
        finally:
            lock.release()

    def rollback_channel(self, channel_id: str) -> Dict[str, Any]:
        lock = self.state_store.get_channel_lock(channel_id)
        if not lock.acquire(blocking=False):
            raise RuntimeError(f"Operation already in progress for {channel_id}.")
        try:
            if channel_id == CHANNEL_DESKTOP:
                res = self.desktop_adapter.rollback()
                rec = self.desktop_adapter.check_for_updates()
                self.state_store.save_channel_record(rec, checked_now=False)
                self.state_store.append_history(
                    channel_id=CHANNEL_DESKTOP,
                    action="rollback",
                    status="RESTART_REQUIRED",
                    to_version=str(res["desktop_version"]),
                    release_id=str(res["active_release_id"]),
                    details="Restored previous immutable Desktop release.",
                )
                return res
            if channel_id == CHANNEL_MCP:
                meta = self.state_store.get_channel_meta(CHANNEL_MCP)
                prev_ver = str(meta.get("previous_version") or "")
                res = self.mcp_adapter.rollback(previous_version=prev_ver)
                meta.pop("previous_version", None)
                self.state_store.set_channel_meta(CHANNEL_MCP, meta)
                rec = self.mcp_adapter.check_for_updates(previous_version=None)
                self.state_store.save_channel_record(rec, checked_now=False)
                self.state_store.append_history(
                    channel_id=CHANNEL_MCP,
                    action="rollback",
                    status="SUCCESS",
                    to_version=prev_ver,
                    details="Restored prior MCP version and verified STDIO handshake.",
                )
                return res
            if channel_id == CHANNEL_INTELLIGENCE:
                res = self.intelligence_adapter.rollback()
                rec = self.intelligence_adapter.check_for_updates()
                self.state_store.save_channel_record(rec, checked_now=False)
                self.state_store.append_history(
                    channel_id=CHANNEL_INTELLIGENCE,
                    action="rollback",
                    status="SUCCESS",
                    to_version=str(res["kb_release_version"]),
                    release_id=str(res["active_release_id"]),
                    details="Restored previous Official Knowledge release.",
                )
                return res
            raise ValueError(f"Unsupported channel: {channel_id!r}")
        finally:
            lock.release()

    def plan_coordinated_update(
        self,
        *,
        channels: Optional[List[str]] = None,
        strategy: str = "coordinated",
        user_approved: bool = False,
        require_owner_approval: bool = True,
        allow_unsigned_dev_override: bool = False,
        signed_approvals: Optional[Dict[str, Any]] = None,
        available_disk_mb: Optional[float] = None,
        min_required_disk_mb: float = 150.0,
        supported_kb_format_version: int = 1,
        swarm_schema_version: str = "1.0.0",
    ) -> Dict[str, Any]:
        """
        Stage 25 Coordinated Update Planner across Desktop, MCP, and Official Knowledge.
        Validates cross-channel compatibility, dependency execution order, disk space,
        rollback readiness, owner-approved release gates, and explicit user consent.
        """
        strat = str(strategy or "coordinated").strip().lower()
        if strat not in {"independent", "coordinated", "full"}:
            raise ValueError(f"Unsupported update strategy: {strategy!r}")

        snap = self.get_cached_snapshot()
        raw_channels = snap.get("channels", {})
        records = {k: ChannelUpdateRecord.from_dict(v) for k, v in raw_channels.items()}

        if strat == "full":
            selected = list(ALL_CHANNELS)
        elif channels:
            selected = [ch for ch in channels if ch in ALL_CHANNELS]
        else:
            selected = [
                ch for ch in ALL_CHANNELS
                if records.get(ch) is not None and records[ch].status == STATUS_UPDATE_AVAILABLE
            ]

        if strat == "independent" and len(selected) > 1:
            selected = selected[:1]

        outdated = [
            ch for ch in selected
            if records.get(ch) is not None and records[ch].status == STATUS_UPDATE_AVAILABLE
        ]
        # Only attempt installation of outdated channels when coordinated/full auto-selects;
        # explicit channels list must still pass compatibility/approval checks.
        execution_targets = outdated if (channels is None and strat in {"coordinated", "full"}) else selected

        ordered = CrossChannelCompatibilityMatrix.resolve_update_order(execution_targets)
        compat = CrossChannelCompatibilityMatrix.evaluate_coordinated_matrix(
            records,
            ordered,
            supported_kb_format_version=supported_kb_format_version,
            swarm_schema_version=swarm_schema_version,
        )

        blockers: List[str] = list(compat["errors"])
        trust_ring = self._effective_trust_ring()
        consumed_nonces = self.state_store.list_consumed_nonces()
        approvals_map = dict(signed_approvals or {})
        if require_owner_approval and not allow_unsigned_dev_override:
            for ch in ordered:
                rec = records.get(ch)
                if rec is None:
                    continue
                try:
                    verify_channel_release_trust(
                        rec,
                        trust_ring=trust_ring,
                        signed_approval=approvals_map.get(ch),
                        consumed_nonces=consumed_nonces,
                        pep740_verifier=self.pep740_verifier,
                    )
                except Exception as exc:
                    blockers.append(f"{ch}: fail-closed trust gate rejected release ({exc}).")

        if available_disk_mb is None:
            import shutil

            try:
                disk_mb = shutil.disk_usage(self.state_store.state_dir).free / (1024 * 1024)
            except Exception:
                disk_mb = float(min_required_disk_mb)
        else:
            disk_mb = float(available_disk_mb)
        if ordered and disk_mb < float(min_required_disk_mb):
            blockers.append(
                f"INSUFFICIENT_DISK_SPACE: {disk_mb:.1f} MB free < required {float(min_required_disk_mb):.1f} MB."
            )

        if ordered and not user_approved:
            plan_status = "AWAITING_USER_APPROVAL"
        elif blockers:
            plan_status = "BLOCKED_INCOMPATIBLE_OR_UNSAFE"
        elif not ordered:
            plan_status = "NO_UPDATES_REQUIRED"
        else:
            plan_status = "READY"

        plan = {
            "plan_id": f"uplan_{utc_now_iso().replace(':', '').replace('-', '')[:18]}",
            "strategy": strat,
            "plan_status": plan_status,
            "selected_channels": selected,
            "execution_order": ordered,
            "user_approved": bool(user_approved),
            "require_owner_approval": bool(require_owner_approval),
            "compatible": compat["compatible"],
            "compatibility": compat,
            "available_disk_mb": round(disk_mb, 2),
            "blockers": blockers,
            "rollback_paths": {
                ch: bool(records[ch].recovery_available or records[ch].installed_version)
                for ch in ordered
                if ch in records
            },
        }
        self.state_store.append_history(
            channel_id="global_coordinator",
            action=f"plan_{strat}",
            status=plan_status,
            details=f"order={ordered}; blockers={len(blockers)}",
        )
        return plan

    def execute_coordinated_update(
        self,
        *,
        channels: Optional[List[str]] = None,
        strategy: str = "coordinated",
        user_approved: bool = False,
        require_owner_approval: bool = True,
        allow_unsigned_dev_override: bool = False,
        signed_approvals: Optional[Dict[str, Any]] = None,
        rollback_on_partial_failure: bool = False,
        available_disk_mb: Optional[float] = None,
        min_required_disk_mb: float = 150.0,
        create_managed_mcp_if_missing: bool = False,
        progress_cb: Optional[Callable[[str, str, int, str], None]] = None,
    ) -> Dict[str, Any]:
        """
        Executes independent, coordinated, or full three-channel updates safely in
        dependency order. Never reports false full success if a partial failure occurs.
        """
        plan = self.plan_coordinated_update(
            channels=channels,
            strategy=strategy,
            user_approved=user_approved,
            require_owner_approval=require_owner_approval,
            allow_unsigned_dev_override=allow_unsigned_dev_override,
            signed_approvals=signed_approvals,
            available_disk_mb=available_disk_mb,
            min_required_disk_mb=min_required_disk_mb,
        )
        if not plan["execution_order"]:
            return {"status": "NO_OP", "plan": plan, "completed_channels": [], "results": {}}
        if not user_approved:
            return {
                "status": "DECLINED_BY_USER",
                "plan": plan,
                "completed_channels": [],
                "results": {},
                "message": "Update declined by user; existing installations left unchanged.",
            }
        if plan["blockers"]:
            return {
                "status": "BLOCKED",
                "plan": plan,
                "completed_channels": [],
                "results": {},
                "errors": list(plan["blockers"]),
            }

        completed: List[str] = []
        results: Dict[str, Any] = {}
        rolled_back: List[str] = []
        ordered = list(plan["execution_order"])
        approvals_map = dict(signed_approvals or {})

        for idx, ch_id in enumerate(ordered):
            try:
                res = self.update_channel(
                    ch_id,
                    create_managed_mcp_if_missing=create_managed_mcp_if_missing,
                    signed_approval=approvals_map.get(ch_id),
                    allow_unsigned_dev_override=bool(allow_unsigned_dev_override or not require_owner_approval),
                    progress_cb=progress_cb,
                )
                completed.append(ch_id)
                results[ch_id] = {"status": "OK", "result": res}
            except Exception as exc:
                remaining = ordered[idx + 1 :]
                if rollback_on_partial_failure:
                    for done_ch in reversed(completed):
                        try:
                            self.rollback_channel(done_ch)
                            rolled_back.append(done_ch)
                        except Exception:
                            pass
                overall = "PARTIAL_FAILURE" if completed else "FAILED"
                self.state_store.append_history(
                    channel_id="global_coordinator",
                    action=f"execute_{strategy}",
                    status=overall,
                    details=f"completed={completed}; failed={ch_id}; err={exc}",
                )
                return {
                    "status": overall,
                    "plan": plan,
                    "completed_channels": completed,
                    "failed_channel": ch_id,
                    "remaining_channels": remaining,
                    "rolled_back_channels": rolled_back,
                    "error": str(exc),
                    "results": results,
                }

        self.state_store.append_history(
            channel_id="global_coordinator",
            action=f"execute_{strategy}",
            status="COMPLETED",
            details=f"Updated channels in order: {completed}",
        )
        return {
            "status": "COMPLETED",
            "plan": plan,
            "completed_channels": completed,
            "rolled_back_channels": [],
            "results": results,
        }

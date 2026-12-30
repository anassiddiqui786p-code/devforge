"""
DEVFORGE Unified Update System — Persistent History, Throttled Check Cache, Notifications & Locks.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Dict, List, Optional
import uuid

from pei.official_update_manager import CrossProcessFileLock, _atomic_write_json

from .models import (
    ALL_CHANNELS,
    ChannelUpdateRecord,
    UpdateNotification,
    UpdatePreferences,
    utc_now_iso,
)


def _sanitize_text(val: str) -> str:
    """Scrub accidental bearer tokens, passwords, or user home paths before persisting update logs."""
    raw = str(val or "")
    try:
        from redactor import EventRedactor

        scrubbed, _ = EventRedactor.redact_text(raw)
        return scrubbed
    except Exception:
        return raw


class UpdateStateStore:
    """
    Thread-safe and cross-process-safe local store for DevForge's three-channel Update Center:
      - Throttled check cache (startup/periodic vs explicit manual check)
      - Update & rollback history ledger (secret-free)
      - Deduplicated notifications & user notification preferences
      - Non-overlapping per-channel update locks
    """

    def __init__(self, state_dir: Optional[Path] = None) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else (Path.home() / ".devforge" / "updates")
        self.state_path = self.state_dir / "updates_state.json"
        self._os_lock_path = self.state_dir / ".updates_state.lock"
        self._io_lock = threading.RLock()
        self._channel_locks: Dict[str, threading.Lock] = {ch: threading.Lock() for ch in ALL_CHANNELS}

    def get_channel_lock(self, channel_id: str) -> threading.Lock:
        with self._io_lock:
            if channel_id not in self._channel_locks:
                self._channel_locks[channel_id] = threading.Lock()
            return self._channel_locks[channel_id]

    def _default_state(self) -> Dict[str, Any]:
        return {
            "schema_version": 1,
            "preferences": UpdatePreferences().to_dict(),
            "check_cache": {},
            "notifications": [],
            "seen_release_keys": [],
            "history": [],
            "channel_meta": {},
            "consumed_approval_nonces": [],
        }

    def _load_unlocked(self) -> Dict[str, Any]:
        if not self.state_path.is_file():
            return self._default_state()
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return self._default_state()
            base = self._default_state()
            base.update(raw)
            return base
        except Exception:
            return self._default_state()

    def load(self) -> Dict[str, Any]:
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            return self._load_unlocked()

    def save(self, data: Dict[str, Any]) -> None:
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            _atomic_write_json(self.state_path, data)

    def get_preferences(self) -> UpdatePreferences:
        return UpdatePreferences.from_dict(self.load().get("preferences"))

    def save_preferences(self, prefs: UpdatePreferences) -> UpdatePreferences:
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            st = self._load_unlocked()
            st["preferences"] = prefs.to_dict()
            _atomic_write_json(self.state_path, st)
            return prefs

    def should_use_cached_check(self, channel_id: str, *, manual: bool = False) -> Optional[ChannelUpdateRecord]:
        if manual:
            return None
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            st = self._load_unlocked()
            prefs = UpdatePreferences.from_dict(st.get("preferences"))
            cached = (st.get("check_cache") or {}).get(channel_id)
            if not isinstance(cached, dict):
                return None
            ts_epoch = float(cached.get("checked_epoch") or 0.0)
            age = time.time() - ts_epoch
            if age >= float(prefs.background_check_interval_seconds):
                return None
            rec_data = cached.get("record")
            if not isinstance(rec_data, dict):
                return None
            return ChannelUpdateRecord.from_dict(rec_data)

    def get_cached_record(self, channel_id: str) -> Optional[ChannelUpdateRecord]:
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            cached = (self._load_unlocked().get("check_cache") or {}).get(channel_id)
            if isinstance(cached, dict) and isinstance(cached.get("record"), dict):
                return ChannelUpdateRecord.from_dict(cached["record"])
            return None

    def save_channel_record(self, record: ChannelUpdateRecord, *, checked_now: bool = True) -> None:
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            st = self._load_unlocked()
            cache = dict(st.get("check_cache") or {})
            prev_epoch = float((cache.get(record.channel_id) or {}).get("checked_epoch") or 0.0)
            cache[record.channel_id] = {
                "checked_epoch": time.time() if checked_now else prev_epoch,
                "checked_at_utc": record.last_successful_check_utc or utc_now_iso(),
                "record": record.to_dict(),
            }
            st["check_cache"] = cache
            _atomic_write_json(self.state_path, st)

    def append_history(
        self,
        *,
        channel_id: str,
        action: str,
        status: str,
        from_version: str = "",
        to_version: str = "",
        release_id: str = "",
        details: str = "",
    ) -> Dict[str, Any]:
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            st = self._load_unlocked()
            entry = {
                "history_id": f"uh_{uuid.uuid4().hex[:10]}",
                "timestamp_utc": utc_now_iso(),
                "channel_id": str(channel_id),
                "action": str(action),
                "status": str(status),
                "from_version": str(from_version),
                "to_version": str(to_version),
                "release_id": str(release_id),
                "details": _sanitize_text(details)[:400],
            }
            hist = list(st.get("history") or [])
            hist.append(entry)
            st["history"] = hist[-100:]
            _atomic_write_json(self.state_path, st)
            return entry

    def list_history(self, limit: int = 30) -> List[Dict[str, Any]]:
        hist = list(self.load().get("history") or [])
        return list(reversed(hist[-max(1, limit):]))

    def push_notification(
        self,
        *,
        channel_id: str,
        release_key: str,
        category: str,
        title: str,
        message: str,
        deduplicate: bool = True,
    ) -> Optional[UpdateNotification]:
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            st = self._load_unlocked()
            prefs = UpdatePreferences.from_dict(st.get("preferences"))
            if category != "security_critical":
                if channel_id == "desktop" and not prefs.notify_desktop:
                    return None
                if channel_id == "mcp_server" and not prefs.notify_mcp:
                    return None
                if channel_id == "engineering_intelligence" and not prefs.notify_intelligence:
                    return None
            elif not prefs.notify_security_critical:
                return None

            seen = list(st.get("seen_release_keys") or [])
            dedup_token = f"{channel_id}:{category}:{release_key}"
            if deduplicate and dedup_token in seen:
                return None

            notif = UpdateNotification(
                notification_id=f"un_{uuid.uuid4().hex[:10]}",
                channel_id=channel_id,
                release_key=release_key,
                category=category,
                title=_sanitize_text(title),
                message=_sanitize_text(message),
                created_at_utc=utc_now_iso(),
                acknowledged=False,
                target_view="updates",
            )
            notifs = list(st.get("notifications") or [])
            notifs.append(notif.to_dict())
            st["notifications"] = notifs[-100:]
            if dedup_token not in seen:
                seen.append(dedup_token)
            st["seen_release_keys"] = seen[-250:]
            _atomic_write_json(self.state_path, st)
            return notif

    def list_notifications(self, *, unread_only: bool = False, limit: int = 50) -> List[Dict[str, Any]]:
        notifs = list(self.load().get("notifications") or [])
        if unread_only:
            notifs = [n for n in notifs if not bool(n.get("acknowledged", False))]
        return list(reversed(notifs[-max(1, limit):]))

    def acknowledge_notification(self, notification_id: Optional[str] = None) -> int:
        """Mark one notification (or all when `notification_id=None`) as acknowledged."""
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            st = self._load_unlocked()
            notifs = list(st.get("notifications") or [])
            count = 0
            for item in notifs:
                if notification_id is None or item.get("notification_id") == notification_id:
                    if not item.get("acknowledged", False):
                        item["acknowledged"] = True
                        count += 1
            st["notifications"] = notifs
            if count:
                _atomic_write_json(self.state_path, st)
            return count

    def get_channel_meta(self, channel_id: str) -> Dict[str, Any]:
        return dict((self.load().get("channel_meta") or {}).get(channel_id) or {})

    def set_channel_meta(self, channel_id: str, meta: Dict[str, Any]) -> None:
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            st = self._load_unlocked()
            cm = dict(st.get("channel_meta") or {})
            cm[channel_id] = dict(meta)
            st["channel_meta"] = cm
            _atomic_write_json(self.state_path, st)

    def list_consumed_nonces(self) -> List[str]:
        entries = list(self.load().get("consumed_approval_nonces") or [])
        out: List[str] = []
        for item in entries:
            if isinstance(item, dict) and item.get("nonce"):
                out.append(str(item["nonce"]))
            elif isinstance(item, str) and item:
                out.append(item)
        return out

    def consume_approval_nonce(self, nonce: str, *, channel_id: str, release_id: str = "") -> None:
        clean = str(nonce or "").strip()
        if not clean:
            return
        with self._io_lock, CrossProcessFileLock(self._os_lock_path):
            st = self._load_unlocked()
            entries = list(st.get("consumed_approval_nonces") or [])
            existing = {
                (e.get("nonce") if isinstance(e, dict) else str(e))
                for e in entries
            }
            if clean in existing:
                raise RuntimeError(f"REPLAY_BLOCKED: Owner approval nonce {clean!r} already consumed.")
            entries.append(
                {
                    "nonce": clean,
                    "channel_id": str(channel_id),
                    "release_id": str(release_id),
                    "consumed_at_utc": utc_now_iso(),
                }
            )
            st["consumed_approval_nonces"] = entries[-500:]
            _atomic_write_json(self.state_path, st)

"""
DEVFORGE DF-SWARM-001 Stage 1 — Read-Only Bridge to Existing PEI TechnologyRegistry.

Maps DevForge's existing `TECH_STATUSES` (`DISCOVERED`, `ANALYSED`, `KNOWLEDGE_AVAILABLE`,
`PRACTICED`, `EVALUATED`, `VERIFIED`, `ADAPTED`, `DEPRECATED`) onto Swarm's strict
5-state capability lifecycle (`DISCOVERED`, `ANALYSED`, `PRACTISED`, `VERIFIED`, `DISABLED`)
without creating a second technology database or mutating existing PEI records.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pei.technology_registry import TechnologyRecord, TechnologyRegistry

from .models import CapabilityLifecycleState, SwarmValidationError


_TECH_STATUS_MAP: Dict[str, CapabilityLifecycleState] = {
    "DISCOVERED": CapabilityLifecycleState.DISCOVERED,
    "ANALYSED": CapabilityLifecycleState.ANALYSED,
    "KNOWLEDGE_AVAILABLE": CapabilityLifecycleState.ANALYSED,
    "PRACTICED": CapabilityLifecycleState.PRACTISED,
    "EVALUATED": CapabilityLifecycleState.PRACTISED,
    "VERIFIED": CapabilityLifecycleState.VERIFIED,
    "ADAPTED": CapabilityLifecycleState.VERIFIED,
    "DEPRECATED": CapabilityLifecycleState.DISABLED,
}


class TechnologyRegistryBridge:
    """Authoritative read-only bridge to `pei.technology_registry.TechnologyRegistry`."""

    def __init__(self, tech_registry: Optional[TechnologyRegistry] = None) -> None:
        self.tech_registry = tech_registry

    @staticmethod
    def map_status(tech_status: str) -> CapabilityLifecycleState:
        return _TECH_STATUS_MAP.get(str(tech_status or "").strip().upper(), CapabilityLifecycleState.DISCOVERED)

    def get_technology(self, tech_id: str) -> Optional[TechnologyRecord]:
        if self.tech_registry is None:
            return None
        return self.tech_registry.get(tech_id)

    def validate_technology_ids(self, tech_ids: List[str], *, strict: bool = False) -> Dict[str, Any]:
        """Validate technology references against the authoritative TechnologyRegistry."""
        if self.tech_registry is None:
            if strict and tech_ids:
                raise SwarmValidationError("TechnologyRegistry unavailable to verify strict technology references.")
            return {
                "registry_connected": False,
                "known": [],
                "unknown": list(tech_ids),
                "verified": [],
                "unverified": list(tech_ids),
            }

        known: List[str] = []
        unknown: List[str] = []
        verified: List[str] = []
        unverified: List[str] = []

        for tid in tech_ids:
            rec = self.tech_registry.get(tid)
            if rec is None:
                unknown.append(tid)
                unverified.append(tid)
                continue
            known.append(tid)
            mapped = self.map_status(rec.status)
            if mapped == CapabilityLifecycleState.VERIFIED:
                verified.append(tid)
            else:
                unverified.append(tid)

        if strict and unknown:
            raise SwarmValidationError(f"Unknown technology identifiers rejected: {unknown}")

        return {
            "registry_connected": True,
            "known": known,
            "unknown": unknown,
            "verified": verified,
            "unverified": unverified,
        }

    def list_selectable_technologies(self, *, category: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return only genuinely verified technologies eligible for UI selection and verified routing."""
        if self.tech_registry is None:
            return []
        out: List[Dict[str, Any]] = []
        for rec in self.tech_registry.list_technologies(category=category):
            mapped = self.map_status(rec.status)
            prof = self.tech_registry.get_capability_profile(rec.tech_id) or {}
            out.append({
                "tech_id": rec.tech_id,
                "name": rec.name,
                "category": rec.category,
                "pei_status": rec.status,
                "swarm_lifecycle_status": mapped.value,
                "selectable_verified": mapped == CapabilityLifecycleState.VERIFIED and bool(prof.get("safe_for_implementation", False)),
                "supported_versions": list(rec.supported_versions),
                "known_limitations": list(rec.known_limitations),
            })
        return out

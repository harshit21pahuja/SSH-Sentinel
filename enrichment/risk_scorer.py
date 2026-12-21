"""Explainable risk-based alert prioritization for SSH Sentinel detections."""

from __future__ import annotations

from typing import Any

from enrichment.mitre_mapping import get_mitre_mapping
from enrichment.threat_intel import (
    AllowlistMatch,
    IocMatch,
    classify_ip_scope,
    load_allowlist,
    load_ioc_feed,
    match_allowlist,
    match_ioc_feed,
)

BASE_RISK_BY_RULE: dict[str, int] = {
    "SSH-SENTINEL-001": 40,
    "SSH-SENTINEL-002": 45,
    "SSH-SENTINEL-003": 70,
    "SSH-SENTINEL-004": 50,
}

PRIVILEGED_USERS = frozenset(
    {"root", "admin", "administrator", "ubuntu", "kali", "postgres", "sudo", "wheel"}
)


def _priority_tier(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def _recommended_action(priority: str, allowlisted: AllowlistMatch, rule_id: str) -> str:
    if allowlisted.matched and allowlisted.suppress_auto_block:
        return "verify_allowlisted_host_activity"
    if rule_id == "SSH-SENTINEL-003":
        return "immediate_session_investigation_and_temp_block_review"
    if priority in ("critical", "high"):
        return "analyst_triage_and_temp_block_candidate"
    return "monitor_and_correlate"


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if parsed != parsed or parsed in (float("inf"), float("-inf")):
        return default
    return max(0, int(parsed))


def _extract_target_users(event: dict[str, Any]) -> list[str]:
    raw = event.get("target_user") or event.get("username") or event.get("usernames") or ""
    if isinstance(raw, list):
        tokens = [str(u).strip().lower() for u in raw if str(u).strip()]
    else:
        tokens = [part.strip().lower() for part in str(raw).split(",") if part.strip()]
    return sorted(set(tokens))


def score_detection(
    event: dict[str, Any],
    allowlist_entries: list[dict[str, Any]] | None = None,
    ioc_indicators: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Enrich a detection match with threat intel, MITRE ATT&CK, and explainable risk score."""
    if not isinstance(event, dict):
        raise TypeError("Detection event must be a dictionary.")
    rule_id = str(event.get("rule_id") or "").strip()
    src_ip = str(event.get("src_ip") or "").strip()
    attempts = _safe_int(event.get("failed_attempts") if event.get("failed_attempts") is not None else event.get("prior_failures"))
    users = _extract_target_users(event)

    allow_entries = allowlist_entries if allowlist_entries is not None else load_allowlist()
    iocs = ioc_indicators if ioc_indicators is not None else load_ioc_feed()

    ip_scope = classify_ip_scope(src_ip)
    allow_match: AllowlistMatch = match_allowlist(src_ip, allow_entries)
    ioc_match: IocMatch = match_ioc_feed(src_ip, iocs)
    mitre = get_mitre_mapping(rule_id)

    breakdown: list[str] = []
    base = BASE_RISK_BY_RULE.get(rule_id, 35)
    score = base
    breakdown.append(f"base({rule_id or 'unknown'}): +{base}")

    if attempts >= 20:
        score += 15
        breakdown.append(f"high_failure_volume({attempts}): +15")
    elif attempts >= 10:
        score += 10
        breakdown.append(f"elevated_failure_volume({attempts}): +10")
    elif attempts >= 5:
        score += 5
        breakdown.append(f"baseline_failure_volume({attempts}): +5")

    priv_hits = sorted(u for u in users if u in PRIVILEGED_USERS)
    if priv_hits:
        score += 10
        breakdown.append(f"privileged_target_user({','.join(priv_hits)}): +10")

    if ioc_match.matched:
        ioc_boost = 20 if ioc_match.confidence >= 75 else 10
        score += ioc_boost
        breakdown.append(f"ioc_match({ioc_match.source}, conf={ioc_match.confidence}): +{ioc_boost}")

    if allow_match.matched and allow_match.risk_delta != 0:
        score += allow_match.risk_delta
        sign = "+" if allow_match.risk_delta > 0 else ""
        breakdown.append(f"allowlist({allow_match.label}): {sign}{allow_match.risk_delta}")

    score = max(0, min(100, score))
    priority = _priority_tier(score)

    enriched = dict(event)
    enriched.update(
        {
            "ip_scope": ip_scope,
            "allowlisted": allow_match.matched,
            "allowlist_label": allow_match.label,
            "suppress_auto_block": allow_match.suppress_auto_block,
            "ioc_matched": ioc_match.matched,
            "ioc_source": ioc_match.source,
            "ioc_feed_type": ioc_match.feed_type,
            "ioc_confidence": ioc_match.confidence,
            "mitre_technique_id": mitre["technique_id"],
            "mitre_technique_name": mitre["technique_name"],
            "mitre_tactic": mitre["tactic"],
            "risk_score": score,
            "priority": priority,
            "score_breakdown": breakdown,
            "recommended_action": _recommended_action(priority, allow_match, rule_id),
            "confirmed_compromise": False,
        }
    )
    return enriched

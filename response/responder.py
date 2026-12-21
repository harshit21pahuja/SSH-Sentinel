"""Allowlist-guarded temporary SSH blocking and automatic TTL rollback engine."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from enrichment.threat_intel import DEFAULT_ALLOWLIST_PATH, load_allowlist, match_allowlist
from response.firewall import FirewallBackend, validate_blockable_ip

DEFAULT_STATE_PATH = Path(__file__).resolve().parent.parent / "runtime" / "active_blocks.json"
DEFAULT_AUDIT_PATH = Path(__file__).resolve().parent.parent / "runtime" / "response_audit.jsonl"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


class ResponseEngine:
    """Evaluates enriched alerts, enforces allowlists, and manages temporary IP blocks."""

    def __init__(
        self,
        firewall: FirewallBackend,
        allowlist_path: Path = DEFAULT_ALLOWLIST_PATH,
        state_path: Path = DEFAULT_STATE_PATH,
        audit_path: Path = DEFAULT_AUDIT_PATH,
        min_risk_score: int = 70,
        default_ttl_seconds: int = 900,
    ) -> None:
        if default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive.")
        self.firewall = firewall
        self.allowlist_path = allowlist_path
        self.state_path = state_path
        self.audit_path = audit_path
        self.min_risk_score = min_risk_score
        self.default_ttl_seconds = default_ttl_seconds

    def _load_state(self) -> dict[str, dict[str, Any]]:
        if not self.state_path.exists():
            return {}
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        return dict(data.get("blocks", {}))

    def _save_state(self, blocks: dict[str, dict[str, Any]]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(
            json.dumps({"blocks": blocks}, indent=2) + "\n",
            encoding="utf-8",
        )

    def _append_audit(self, record: dict[str, Any]) -> None:
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def process_event(
        self,
        event: dict[str, Any],
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Evaluate one enriched detection event and apply or skip temporary blocking."""
        ts = now or _utc_now()
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        src_ip = str(event.get("src_ip", "")).strip()
        rule_id = str(event.get("rule_id", "unknown")).strip()
        risk_score = int(float(event.get("risk_score", 0)))

        try:
            normalized_ip = str(validate_blockable_ip(src_ip))
        except ValueError as exc:
            decision = {
                "timestamp_utc": _iso(ts),
                "action": "skipped_invalid_or_protected_ip",
                "src_ip": src_ip,
                "rule_id": rule_id,
                "risk_score": risk_score,
                "reason": str(exc),
                "dry_run": self.firewall.dry_run,
            }
            self._append_audit(decision)
            return decision

        allow_entries = load_allowlist(self.allowlist_path)
        allow_match = match_allowlist(normalized_ip, allow_entries)
        if allow_match.matched and allow_match.suppress_auto_block:
            decision = {
                "timestamp_utc": _iso(ts),
                "action": "skipped_allowlisted",
                "src_ip": normalized_ip,
                "rule_id": rule_id,
                "risk_score": risk_score,
                "allowlist_label": allow_match.label,
                "reason": f"Allowlist entry '{allow_match.label}' forbids auto-blocking.",
                "dry_run": self.firewall.dry_run,
            }
            self._append_audit(decision)
            return decision

        if risk_score < self.min_risk_score:
            decision = {
                "timestamp_utc": _iso(ts),
                "action": "skipped_below_threshold",
                "src_ip": normalized_ip,
                "rule_id": rule_id,
                "risk_score": risk_score,
                "min_risk_score": self.min_risk_score,
                "reason": f"Risk score {risk_score} < threshold {self.min_risk_score}.",
                "dry_run": self.firewall.dry_run,
            }
            self._append_audit(decision)
            return decision

        blocks = self._load_state()
        existing = blocks.get(normalized_ip)
        if existing and existing.get("status") == "active":
            decision = {
                "timestamp_utc": _iso(ts),
                "action": "skipped_already_blocked",
                "src_ip": normalized_ip,
                "rule_id": rule_id,
                "risk_score": risk_score,
                "expires_at_utc": existing.get("expires_at_utc"),
                "dry_run": self.firewall.dry_run,
            }
            self._append_audit(decision)
            return decision

        cmd, _ = self.firewall.block_ip(normalized_ip)
        expires_at = ts + timedelta(seconds=ttl)
        record = {
            "src_ip": normalized_ip,
            "rule_id": rule_id,
            "risk_score": risk_score,
            "backend": self.firewall.backend,
            "command": cmd,
            "blocked_at_utc": _iso(ts),
            "expires_at_utc": _iso(expires_at),
            "ttl_seconds": ttl,
            "status": "dry_run" if self.firewall.dry_run else "active",
            "dry_run": self.firewall.dry_run,
        }
        blocks[normalized_ip] = record
        self._save_state(blocks)

        audit = {
            "timestamp_utc": _iso(ts),
            "action": "temporary_block_dry_run" if self.firewall.dry_run else "temporary_block_applied",
            **record,
        }
        self._append_audit(audit)
        return audit

    def rollback_ip(self, ip_str: str, reason: str = "manual_rollback", now: datetime | None = None) -> dict[str, Any]:
        """Remove an active or dry-run temporary block for a specific IP."""
        ts = now or _utc_now()
        normalized_ip = str(validate_blockable_ip(ip_str))
        blocks = self._load_state()
        entry = blocks.get(normalized_ip)
        if not entry or entry.get("status") == "rolled_back":
            decision = {
                "timestamp_utc": _iso(ts),
                "action": "rollback_noop",
                "src_ip": normalized_ip,
                "reason": "No active block found for IP.",
                "dry_run": self.firewall.dry_run,
            }
            self._append_audit(decision)
            return decision

        cmd, _ = self.firewall.unblock_ip(normalized_ip)
        entry["status"] = "rolled_back"
        entry["rolled_back_at_utc"] = _iso(ts)
        entry["rollback_reason"] = reason
        entry["rollback_command"] = cmd
        blocks[normalized_ip] = entry
        self._save_state(blocks)

        audit = {
            "timestamp_utc": _iso(ts),
            "action": "rollback_dry_run" if self.firewall.dry_run else "rollback_applied",
            "src_ip": normalized_ip,
            "reason": reason,
            "command": cmd,
            "dry_run": self.firewall.dry_run,
        }
        self._append_audit(audit)
        return audit

    def rollback_expired(self, now: datetime | None = None) -> list[dict[str, Any]]:
        """Automatically roll back all temporary blocks whose TTL has expired."""
        ts = now or _utc_now()
        blocks = self._load_state()
        results: list[dict[str, Any]] = []
        for ip_key, entry in list(blocks.items()):
            if entry.get("status") not in ("active", "dry_run"):
                continue
            expires_at = _parse_iso(str(entry["expires_at_utc"]))
            if ts >= expires_at:
                results.append(self.rollback_ip(ip_key, reason="ttl_expired", now=ts))
        return results

    def list_blocks(self) -> dict[str, dict[str, Any]]:
        """Return the current block state dictionary."""
        return self._load_state()

"""Allowlist-guarded temporary SSH blocking and automatic TTL rollback engine."""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from enrichment.threat_intel import DEFAULT_ALLOWLIST_PATH, load_allowlist, match_allowlist
from response.firewall import RULE_TAG, FirewallBackend, validate_blockable_ip

DEFAULT_STATE_PATH = Path(__file__).resolve().parent.parent / "runtime" / "active_blocks.json"
DEFAULT_SIMULATED_STATE_PATH = Path(__file__).resolve().parent.parent / "runtime" / "simulated_blocks.json"
DEFAULT_AUDIT_PATH = Path(__file__).resolve().parent.parent / "runtime" / "response_audit.jsonl"
DEFAULT_AUTHORIZED_TARGETS = ("ssh-sentinel-server", "192.168.43.10")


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
        simulated_state_path: Path | None = None,
        audit_path: Path = DEFAULT_AUDIT_PATH,
        min_risk_score: int = 70,
        default_ttl_seconds: int = 900,
        authorized_target_hosts: tuple[str, ...] = DEFAULT_AUTHORIZED_TARGETS,
    ) -> None:
        if default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive.")
        self.firewall = firewall
        self.allowlist_path = allowlist_path
        self.live_state_path = state_path
        if simulated_state_path is not None:
            self.simulated_state_path = simulated_state_path
        elif state_path == DEFAULT_STATE_PATH:
            self.simulated_state_path = DEFAULT_SIMULATED_STATE_PATH
        else:
            self.simulated_state_path = state_path.with_name(f"{state_path.stem}.simulated{state_path.suffix}")
        self.audit_path = audit_path
        self.min_risk_score = min_risk_score
        self.default_ttl_seconds = default_ttl_seconds
        self.authorized_target_hosts = tuple(h.strip().lower() for h in authorized_target_hosts if h.strip())

    @property
    def active_state_path(self) -> Path:
        """Return the state file isolated for the current mode (simulated vs. live)."""
        return self.simulated_state_path if self.firewall.dry_run else self.live_state_path

    @contextmanager
    def _locked_state(self, path: Path) -> Iterator[None]:
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = path.with_suffix(f"{path.suffix}.lock")
        with lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _load_state(self, path: Path | None = None) -> dict[str, dict[str, Any]]:
        target = path or self.active_state_path
        if not target.exists():
            return {}
        data = json.loads(target.read_text(encoding="utf-8"))
        return dict(data.get("blocks", {}))

    def _save_state_atomic(self, blocks: dict[str, dict[str, Any]], path: Path | None = None) -> None:
        target = path or self.active_state_path
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"blocks": blocks}, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_fh:
                tmp_fh.write(payload)
                tmp_fh.flush()
                os.fsync(tmp_fh.fileno())
            os.replace(tmp_name, target)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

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
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive.")

        src_ip = str(event.get("src_ip", "")).strip()
        rule_id = str(event.get("rule_id", "unknown")).strip()
        risk_score = int(float(event.get("risk_score", 0)))
        target_host = str(event.get("host") or event.get("target_host") or "").strip().lower()

        if not self.firewall.dry_run:
            if not self.authorized_target_hosts or not target_host or target_host not in self.authorized_target_hosts:
                decision = {
                    "timestamp_utc": _iso(ts),
                    "action": "skipped_unauthorized_target_host",
                    "src_ip": src_ip,
                    "target_host": target_host or None,
                    "rule_id": rule_id,
                    "risk_score": risk_score,
                    "reason": "Live execution requires a valid authorized target host.",
                    "dry_run": False,
                }
                self._append_audit(decision)
                return decision
        elif target_host and self.authorized_target_hosts and target_host not in self.authorized_target_hosts:
            decision = {
                "timestamp_utc": _iso(ts),
                "action": "skipped_unauthorized_target_host",
                "src_ip": src_ip,
                "target_host": target_host,
                "rule_id": rule_id,
                "risk_score": risk_score,
                "reason": f"Target host '{target_host}' is not in authorized SSH server list.",
                "dry_run": True,
            }
            self._append_audit(decision)
            return decision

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

        state_file = self.active_state_path
        expected_active_status = "dry_run" if self.firewall.dry_run else "active"
        with self._locked_state(state_file):
            blocks = self._load_state(state_file)
            existing = blocks.get(normalized_ip)
            if existing and existing.get("status") == expected_active_status:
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

            try:
                cmd, _ = self.firewall.block_ip(normalized_ip)
            except RuntimeError as exc:
                failure = {
                    "timestamp_utc": _iso(ts),
                    "action": "block_failed",
                    "src_ip": normalized_ip,
                    "rule_id": rule_id,
                    "risk_score": risk_score,
                    "backend": self.firewall.backend,
                    "reason": str(exc),
                    "dry_run": self.firewall.dry_run,
                }
                self._append_audit(failure)
                return failure

            expires_at = ts + timedelta(seconds=ttl)
            record = {
                "src_ip": normalized_ip,
                "rule_id": rule_id,
                "risk_score": risk_score,
                "target_host": target_host or None,
                "backend": self.firewall.backend,
                "rule_tag": RULE_TAG,
                "command": cmd,
                "blocked_at_utc": _iso(ts),
                "expires_at_utc": _iso(expires_at),
                "ttl_seconds": ttl,
                "status": expected_active_status,
                "dry_run": self.firewall.dry_run,
            }
            blocks[normalized_ip] = record
            self._save_state_atomic(blocks, state_file)

        audit = {
            "timestamp_utc": _iso(ts),
            "action": "temporary_block_dry_run" if self.firewall.dry_run else "temporary_block_applied",
            **record,
        }
        self._append_audit(audit)
        return audit

    def rollback_ip(self, ip_str: str, reason: str = "manual_rollback", now: datetime | None = None) -> dict[str, Any]:
        """Remove an active or simulated temporary block using its original backend."""
        ts = now or _utc_now()
        normalized_ip = str(validate_blockable_ip(ip_str))
        state_file = self.active_state_path

        with self._locked_state(state_file):
            blocks = self._load_state(state_file)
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

            if self.firewall.dry_run and entry.get("status") == "active":
                refusal = {
                    "timestamp_utc": _iso(ts),
                    "action": "rollback_refused_dry_run_isolation",
                    "src_ip": normalized_ip,
                    "reason": "Refusing to modify live active block state while in dry-run mode.",
                    "dry_run": True,
                }
                self._append_audit(refusal)
                return refusal

            if not self.firewall.dry_run:
                if entry.get("rule_tag") != RULE_TAG:
                    refusal = {
                        "timestamp_utc": _iso(ts),
                        "action": "rollback_refused_unowned_rule",
                        "src_ip": normalized_ip,
                        "reason": f"Live rollback requires rule_tag '{RULE_TAG}' (found '{entry.get('rule_tag')}').",
                        "dry_run": False,
                    }
                    self._append_audit(refusal)
                    return refusal
            elif entry.get("rule_tag") and entry.get("rule_tag") != RULE_TAG:
                refusal = {
                    "timestamp_utc": _iso(ts),
                    "action": "rollback_refused_unowned_rule",
                    "src_ip": normalized_ip,
                    "reason": f"Rule tag '{entry.get('rule_tag')}' does not match '{RULE_TAG}'.",
                    "dry_run": True,
                }
                self._append_audit(refusal)
                return refusal

            original_backend = str(entry.get("backend") or self.firewall.backend)
            rollback_fw = self.firewall.with_backend(original_backend)
            try:
                cmd, _ = rollback_fw.unblock_ip(normalized_ip)
            except RuntimeError as exc:
                entry["rollback_failures"] = int(entry.get("rollback_failures", 0)) + 1
                entry["last_rollback_error"] = str(exc)
                entry["last_rollback_attempt_utc"] = _iso(ts)
                blocks[normalized_ip] = entry
                self._save_state_atomic(blocks, state_file)
                failure = {
                    "timestamp_utc": _iso(ts),
                    "action": "rollback_failed",
                    "src_ip": normalized_ip,
                    "backend": original_backend,
                    "reason": str(exc),
                    "dry_run": self.firewall.dry_run,
                }
                self._append_audit(failure)
                return failure

            entry["status"] = "rolled_back"
            entry["rolled_back_at_utc"] = _iso(ts)
            entry["rollback_reason"] = reason
            entry["rollback_backend"] = original_backend
            entry["rollback_command"] = cmd
            blocks[normalized_ip] = entry
            self._save_state_atomic(blocks, state_file)

        audit = {
            "timestamp_utc": _iso(ts),
            "action": "rollback_dry_run" if self.firewall.dry_run else "rollback_applied",
            "src_ip": normalized_ip,
            "backend": original_backend,
            "reason": reason,
            "command": cmd,
            "dry_run": self.firewall.dry_run,
        }
        self._append_audit(audit)
        return audit

    def rollback_expired(self, now: datetime | None = None) -> list[dict[str, Any]]:
        """Automatically roll back all temporary blocks whose TTL has expired."""
        ts = now or _utc_now()
        target_status = "dry_run" if self.firewall.dry_run else "active"
        blocks = self._load_state(self.active_state_path)
        results: list[dict[str, Any]] = []
        for ip_key, entry in list(blocks.items()):
            if entry.get("status") != target_status:
                continue
            expires_at = _parse_iso(str(entry["expires_at_utc"]))
            if ts >= expires_at:
                results.append(self.rollback_ip(ip_key, reason="ttl_expired", now=ts))
        return results

    def list_blocks(self) -> dict[str, dict[str, Any]]:
        """Return the current block state dictionary for the active mode."""
        return self._load_state(self.active_state_path)

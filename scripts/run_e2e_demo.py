#!/usr/bin/env python3
"""Reproducible offline end-to-end dry-run demonstration for SSH Sentinel.

Pipeline:
  synthetic SSH logs -> detection evaluation (01-04) -> enrichment & risk scoring
  -> allowlist-guarded dry-run response -> Markdown incident report + audit trail.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from enrichment.risk_scorer import score_detection  # noqa: E402
from response.firewall import FirewallBackend  # noqa: E402
from response.responder import ResponseEngine  # noqa: E402

_REPORT_SPEC = importlib.util.spec_from_file_location(
    "generate_report",
    REPO_ROOT / "incident-reports" / "generate_report.py",
)
assert _REPORT_SPEC and _REPORT_SPEC.loader
generate_report = importlib.util.module_from_spec(_REPORT_SPEC)
_REPORT_SPEC.loader.exec_module(generate_report)

SSH_RE = re.compile(
    r"sshd\[\d+\]:\s+(?:message repeated (?P<repeat_count>\d+) times:\s*\[\s*)?"
    r"(?P<action>Accepted|Failed) password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<src_ip>\S+) port (?P<src_port>\d+)"
)


def detect_from_log_lines(lines: list[str], base_year: int = 2026) -> list[dict[str, Any]]:
    """Evaluate synthetic SSH log lines with weighted compressed-log rules 01-03."""
    parsed: list[dict[str, Any]] = []
    for line in lines:
        m = SSH_RE.search(line)
        if not m:
            continue
        ts_str = " ".join(line.split()[:3])
        dt = datetime.strptime(f"{base_year} {ts_str}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        repeat = int(m.group("repeat_count")) if m.group("repeat_count") else 1
        action = m.group("action")
        parsed.append(
            {
                "time": dt,
                "action": action,
                "username": m.group("username"),
                "src_ip": m.group("src_ip"),
                "host": "ssh-sentinel-server",
                "failure_weight": repeat if action == "Failed" else 0,
            }
        )

    detections: list[dict[str, Any]] = []

    # Rule 001: 5m brute force >= 5
    b1: dict[tuple[datetime, str, str], dict[str, Any]] = {}
    for e in parsed:
        if e["action"] != "Failed":
            continue
        t: datetime = e["time"]
        win = t.replace(minute=(t.minute // 5) * 5, second=0, microsecond=0)
        key = (win, e["src_ip"], e["username"])
        slot = b1.setdefault(key, {"count": 0, "first": t})
        slot["count"] += e["failure_weight"]
        slot["first"] = min(slot["first"], t)
    for (win, ip, user), slot in b1.items():
        if slot["count"] >= 5:
            detections.append(
                {
                    "rule_id": "SSH-SENTINEL-001",
                    "host": "ssh-sentinel-server",
                    "src_ip": ip,
                    "target_user": user,
                    "failed_attempts": slot["count"],
                    "first_event_utc": slot["first"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "detected_at": (win + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S UTC"),
                }
            )

    # Rule 002: 5m password spraying >= 5 users, max <= 3/user
    b2: dict[tuple[datetime, str], dict[str, Any]] = {}
    for e in parsed:
        if e["action"] != "Failed":
            continue
        t = e["time"]
        win = t.replace(minute=(t.minute // 5) * 5, second=0, microsecond=0)
        key2 = (win, e["src_ip"])
        slot2 = b2.setdefault(key2, {"users": {}, "first": t})
        slot2["users"][e["username"]] = slot2["users"].get(e["username"], 0) + e["failure_weight"]
        slot2["first"] = min(slot2["first"], t)
    for (win, ip), slot2 in b2.items():
        users_map = slot2["users"]
        if len(users_map) >= 5 and max(users_map.values()) <= 3:
            detections.append(
                {
                    "rule_id": "SSH-SENTINEL-002",
                    "host": "ssh-sentinel-server",
                    "src_ip": ip,
                    "target_user": ", ".join(sorted(users_map)),
                    "failed_attempts": sum(users_map.values()),
                    "first_event_utc": slot2["first"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "detected_at": (win + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S UTC"),
                }
            )

    # Rule 003: Accepted after >= 5 failures within 5m
    prior: dict[tuple[str, str], list[tuple[datetime, int]]] = {}
    for e in sorted(parsed, key=lambda item: item["time"]):
        key3 = (e["src_ip"], e["username"])
        t = e["time"]
        if e["action"] == "Failed":
            prior.setdefault(key3, []).append((t, e["failure_weight"]))
        elif e["action"] == "Accepted":
            in_win = [(ft, w) for ft, w in prior.get(key3, []) if t - ft <= timedelta(minutes=5)]
            total = sum(w for _, w in in_win)
            if total >= 5:
                detections.append(
                    {
                        "rule_id": "SSH-SENTINEL-003",
                        "host": "ssh-sentinel-server",
                        "src_ip": key3[0],
                        "target_user": key3[1],
                        "failed_attempts": total,
                        "first_event_utc": min(ft for ft, _ in in_win).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "detected_at": t.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    }
                )
            prior[key3] = []

    return detections


def run_pipeline(
    log_path: Path,
    output_dir: Path,
    incident_id: str = "INC-E2E-DEMO",
) -> dict[str, Any]:
    """Run the full dry-run detection -> enrichment -> response -> report pipeline."""
    output_dir.mkdir(parents=True, exist_ok=True)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    detections = detect_from_log_lines(lines)
    enriched = [score_detection(d) for d in detections]
    enriched.sort(key=lambda item: item["risk_score"], reverse=True)

    fw = FirewallBackend(backend="ufw", dry_run=True)
    engine = ResponseEngine(
        firewall=fw,
        state_path=output_dir / "active_blocks.json",
        simulated_state_path=output_dir / "simulated_blocks.json",
        audit_path=output_dir / "response_audit.jsonl",
    )
    responses = [engine.process_event(evt) for evt in enriched]
    report_md = generate_report.build_incident_report(
        enriched_events=enriched,
        response_actions=responses,
        incident_id=incident_id,
        confirmed_compromise=False,
    )

    (output_dir / "enriched_detections.json").write_text(json.dumps(enriched, indent=2) + "\n", encoding="utf-8")
    (output_dir / "response_decisions.json").write_text(json.dumps(responses, indent=2) + "\n", encoding="utf-8")
    (output_dir / "incident_report.md").write_text(report_md, encoding="utf-8")
    return {
        "detections": len(detections),
        "enriched": enriched,
        "responses": responses,
        "report_path": str(output_dir / "incident_report.md"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run offline dry-run E2E SSH Sentinel pipeline demo.")
    parser.add_argument(
        "--log-file",
        type=Path,
        default=REPO_ROOT / "datasets" / "synthetic_ssh_auth_samples.txt",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPO_ROOT / "runtime" / "e2e_demo",
    )
    args = parser.parse_args()
    summary = run_pipeline(args.log_file, args.output_dir)
    print(json.dumps({"detections": summary["detections"], "report_path": summary["report_path"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Generate structured Markdown SOC incident reports with timeline and MTTD/MTTR metrics."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _parse_ts(ts: str) -> datetime | None:
    cleaned = ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith(" UTC"):
        cleaned = cleaned[:-4].strip().replace(" ", "T") + "+00:00"
    elif cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_mttd_mttr(
    first_event_utc: str | None,
    detected_utc: str | None,
    responded_utc: str | None,
) -> dict[str, float | None]:
    """Compute detection latency (MTTD) and response latency (MTTR) in seconds."""
    mttd: float | None = None
    mttr: float | None = None
    t_first = _parse_ts(first_event_utc) if first_event_utc else None
    t_detect = _parse_ts(detected_utc) if detected_utc else None
    t_resp = _parse_ts(responded_utc) if responded_utc else None
    if t_first is not None and t_detect is not None:
        delta = round((t_detect - t_first).total_seconds(), 2)
        if delta >= 0:
            mttd = delta
    if t_detect is not None and t_resp is not None:
        delta = round((t_resp - t_detect).total_seconds(), 2)
        if delta >= 0:
            mttr = delta
    return {"mttd_seconds": mttd, "mttr_seconds": mttr}


def build_incident_report(
    enriched_events: list[dict[str, Any]],
    response_actions: list[dict[str, Any]] | None = None,
    incident_id: str = "INC-SSH-001",
    confirmed_compromise: bool = False,
) -> str:
    """Render a Markdown SOC incident report from enriched detections and response actions."""
    actions = response_actions or []
    sorted_events = sorted(
        enriched_events,
        key=lambda e: str(e.get("detected_at") or e.get("timestamp_utc") or ""),
    )

    first_event = next(
        (str(e["first_event_utc"]) for e in sorted_events if e.get("first_event_utc")),
        None,
    )
    first_detected = next(
        (str(e.get("detected_at") or e.get("timestamp_utc")) for e in sorted_events if e.get("detected_at") or e.get("timestamp_utc")),
        None,
    )
    first_responded = next(
        (str(a["timestamp_utc"]) for a in actions if a.get("timestamp_utc")),
        None,
    )
    metrics = compute_mttd_mttr(first_event, first_detected, first_responded)

    max_risk = max((int(e.get("risk_score", 0)) for e in sorted_events), default=0)
    mitre_rows = sorted(
        {
            (
                str(e.get("rule_id", "unknown")),
                str(e.get("mitre_technique_id", "T1110")),
                str(e.get("mitre_technique_name", "Brute Force")),
                str(e.get("mitre_tactic", "Credential Access")),
            )
            for e in sorted_events
        }
    )

    status_label = "Confirmed Compromise" if confirmed_compromise else "Unconfirmed Detection / Investigation"
    lines: list[str] = [
        f"# Incident Report: {incident_id}",
        "",
        f"- **Status**: {status_label}",
        f"- **Detections Correlated**: {len(sorted_events)}",
        f"- **Peak Risk Score**: {max_risk}/100",
        f"- **MTTD (seconds)**: {metrics['mttd_seconds'] if metrics['mttd_seconds'] is not None else 'Unavailable'}",
        f"- **MTTR (seconds)**: {metrics['mttr_seconds'] if metrics['mttr_seconds'] is not None else 'Unavailable'}",
        "",
        "## MITRE ATT&CK Mapping",
        "",
        "| Rule ID | Technique ID | Technique | Tactic |",
        "|---|---|---|---|",
    ]
    for rule_id, tid, tname, tactic in mitre_rows:
        lines.append(f"| {rule_id} | {tid} | {tname} | {tactic} |")

    lines.extend(["", "## Timeline Reconstruction", ""])
    timeline: list[tuple[str, str]] = []
    for e in sorted_events:
        ts = str(e.get("detected_at") or e.get("timestamp_utc") or "unknown")
        timeline.append(
            (
                ts,
                f"Detection `{e.get('rule_id', 'unknown')}` on `{e.get('src_ip', 'unknown')}` "
                f"(user=`{e.get('target_user', 'unknown')}`, risk={e.get('risk_score', 0)}, "
                f"priority={e.get('priority', 'unknown')})",
            )
        )
    for a in actions:
        ts = str(a.get("timestamp_utc") or "unknown")
        timeline.append(
            (
                ts,
                f"Response `{a.get('action', 'unknown')}` for `{a.get('src_ip', 'unknown')}` "
                f"(dry_run={a.get('dry_run', True)})",
            )
        )
    for ts, desc in sorted(timeline, key=lambda item: item[0]):
        lines.append(f"- **{ts}**: {desc}")

    lines.extend(
        [
            "",
            "## Analyst Notes",
            "",
            "- Automated detections and high-risk scores indicate investigation priority, not confirmed compromise.",
            "- Verify host login sessions, `sshd` logs, and authorized user activity before closing or escalating.",
            "",
        ]
    )
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a Markdown SOC incident report.")
    parser.add_argument("--enriched", type=Path, required=True, help="Enriched detections JSON file.")
    parser.add_argument("--responses", type=Path, default=None, help="Optional response actions JSON file.")
    parser.add_argument("--incident-id", default="INC-SSH-001")
    parser.add_argument("--confirmed-compromise", action="store_true")
    parser.add_argument("--output", type=Path, default=None, help="Output Markdown path (defaults to stdout).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    enriched = json.loads(args.enriched.read_text(encoding="utf-8"))
    responses = json.loads(args.responses.read_text(encoding="utf-8")) if args.responses else []
    report = build_incident_report(
        enriched_events=enriched if isinstance(enriched, list) else [enriched],
        response_actions=responses if isinstance(responses, list) else [responses],
        incident_id=args.incident_id,
        confirmed_compromise=args.confirmed_compromise,
    )
    if args.output is not None:
        args.output.write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())

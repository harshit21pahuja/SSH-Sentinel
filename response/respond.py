#!/usr/bin/env python3
"""CLI for SSH Sentinel automated incident response and TTL rollback."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from enrichment.threat_intel import DEFAULT_ALLOWLIST_PATH  # noqa: E402
from response.firewall import FirewallBackend  # noqa: E402
from response.responder import (  # noqa: E402
    DEFAULT_AUDIT_PATH,
    DEFAULT_AUTHORIZED_TARGETS,
    DEFAULT_STATE_PATH,
    ResponseEngine,
)


def _read_enriched_events(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    raise ValueError("Enriched input JSON must be an object or list of objects.")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Execute allowlist-guarded temporary SSH blocks and automatic TTL rollbacks."
    )
    parser.add_argument("--input", type=Path, help="Enriched detection JSON file.")
    parser.add_argument("--backend", choices=("ufw", "iptables"), default="ufw")
    parser.add_argument("--min-risk", type=int, default=70, help="Minimum risk_score to trigger block.")
    parser.add_argument("--ttl-seconds", type=int, default=900, help="Temporary block TTL in seconds.")
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST_PATH)
    parser.add_argument("--state-file", type=Path, default=DEFAULT_STATE_PATH)
    parser.add_argument("--audit-file", type=Path, default=DEFAULT_AUDIT_PATH)
    parser.add_argument(
        "--authorized-host",
        action="append",
        dest="authorized_hosts",
        help="Authorized target SSH host/IP (repeatable).",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Apply live firewall commands (default is dry-run; requires --confirm-live-firewall).",
    )
    parser.add_argument(
        "--confirm-live-firewall",
        action="store_true",
        help="Explicit approval flag required alongside --execute.",
    )
    parser.add_argument(
        "--rollback-expired",
        action="store_true",
        help="Roll back all expired temporary blocks.",
    )
    parser.add_argument("--unblock", help="Manually roll back a specific IP address.")
    parser.add_argument("--status", action="store_true", help="Print current tracked block state.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.execute and not args.confirm_live_firewall:
        print(
            "ERROR: Live firewall execution (--execute) requires explicit --confirm-live-firewall approval.",
            file=sys.stderr,
        )
        return 2

    authorized = tuple(args.authorized_hosts) if args.authorized_hosts else DEFAULT_AUTHORIZED_TARGETS
    firewall = FirewallBackend(backend=args.backend, dry_run=not args.execute)
    engine = ResponseEngine(
        firewall=firewall,
        allowlist_path=args.allowlist,
        state_path=args.state_file,
        audit_path=args.audit_file,
        min_risk_score=args.min_risk,
        default_ttl_seconds=args.ttl_seconds,
        authorized_target_hosts=authorized,
    )

    action_requested = bool(args.rollback_expired or args.unblock or args.input or args.status)
    if not action_requested:
        print("No action requested. Pass --input, --rollback-expired, --unblock, or --status.", file=sys.stderr)
        return 1

    outputs: list[Any] = []
    if args.rollback_expired:
        outputs.extend(engine.rollback_expired())
    if args.unblock:
        outputs.append(engine.rollback_ip(args.unblock, reason="manual_cli_unblock"))
    if args.input:
        for event in _read_enriched_events(args.input):
            outputs.append(engine.process_event(event))
    if args.status:
        outputs.append({"blocks": engine.list_blocks()})

    print(json.dumps(outputs, indent=2))
    failed_actions = {
        "block_failed",
        "rollback_failed",
        "rollback_refused_dry_run_isolation",
        "rollback_refused_unowned_rule",
    }
    if any(isinstance(item, dict) and item.get("action") in failed_actions for item in outputs):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

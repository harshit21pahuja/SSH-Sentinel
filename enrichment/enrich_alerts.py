#!/usr/bin/env python3
"""CLI to enrich and prioritize SSH Sentinel detection exports."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from enrichment.risk_scorer import score_detection  # noqa: E402
from enrichment.threat_intel import (  # noqa: E402
    DEFAULT_ALLOWLIST_PATH,
    DEFAULT_IOC_FEED_PATH,
    load_allowlist,
    load_ioc_feed,
)


def _read_events(input_path: Path | None, input_format: str) -> list[dict[str, Any]]:
    raw = sys.stdin.read() if input_path is None else input_path.read_text(encoding="utf-8")
    if input_format == "csv":
        return list(csv.DictReader(raw.splitlines()))
    parsed = json.loads(raw)
    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, dict):
        if "results" in parsed and isinstance(parsed["results"], list):
            return parsed["results"]
        return [parsed]
    raise ValueError("Input JSON must be an object, a list of objects, or a Splunk {'results': [...]} payload.")


def enrich_events(
    events: list[dict[str, Any]],
    allowlist_path: Path = DEFAULT_ALLOWLIST_PATH,
    ioc_feed_path: Path = DEFAULT_IOC_FEED_PATH,
) -> list[dict[str, Any]]:
    allowlist = load_allowlist(allowlist_path)
    iocs = load_ioc_feed(ioc_feed_path)
    enriched = [score_detection(evt, allowlist_entries=allowlist, ioc_indicators=iocs) for evt in events]
    enriched.sort(key=lambda item: item["risk_score"], reverse=True)
    return enriched


def _format_output(events: list[dict[str, Any]], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(events, indent=2) + "\n"
    if not events:
        return ""
    fieldnames = list(events[0].keys())
    from io import StringIO

    buf = StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in events:
        flat = dict(row)
        if isinstance(flat.get("score_breakdown"), list):
            flat["score_breakdown"] = "; ".join(flat["score_breakdown"])
        writer.writerow(flat)
    return buf.getvalue()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Enrich and risk-prioritize SSH Sentinel detection results."
    )
    parser.add_argument("--input", type=Path, default=None, help="Input JSON or CSV file (defaults to stdin).")
    parser.add_argument("--input-format", choices=("json", "csv"), default="json")
    parser.add_argument("--output", type=Path, default=None, help="Output file (defaults to stdout).")
    parser.add_argument("--output-format", choices=("json", "csv"), default="json")
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST_PATH)
    parser.add_argument("--ioc-feed", type=Path, default=DEFAULT_IOC_FEED_PATH)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    events = _read_events(args.input, args.input_format)
    enriched = enrich_events(events, allowlist_path=args.allowlist, ioc_feed_path=args.ioc_feed)
    rendered = _format_output(enriched, args.output_format)
    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Unit and end-to-end tests for SSH Sentinel incident report generation."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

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


def test_compute_mttd_mttr() -> None:
    metrics = generate_report.compute_mttd_mttr(
        first_event_utc="2026-12-19 15:40:01 UTC",
        detected_utc="2026-12-19 15:45:00 UTC",
        responded_utc="2026-12-19T15:45:12Z",
    )
    assert metrics["mttd_seconds"] == 299.0
    assert metrics["mttr_seconds"] == 12.0

    # Missing, malformed, or negative-delta timestamps report None (Unavailable), never fabricated
    bad = generate_report.compute_mttd_mttr(
        first_event_utc="2026-12-19T16:00:00Z",
        detected_utc="2026-12-19T15:00:00Z",
        responded_utc="not-a-timestamp",
    )
    assert bad["mttd_seconds"] is None
    assert bad["mttr_seconds"] is None


def test_end_to_end_enrichment_response_and_report(tmp_path: Path) -> None:
    raw_detection = {
        "rule_id": "SSH-SENTINEL-003",
        "src_ip": "198.51.100.42",
        "target_user": "root",
        "failed_attempts": 5,
        "first_event_utc": "2026-12-19T15:40:01Z",
        "detected_at": "2026-12-19 15:44:10 UTC",
    }
    enriched = score_detection(raw_detection)
    assert enriched["priority"] == "critical"

    fw = FirewallBackend(backend="ufw", dry_run=True)
    engine = ResponseEngine(
        firewall=fw,
        state_path=tmp_path / "blocks.json",
        audit_path=tmp_path / "audit.jsonl",
    )
    action = engine.process_event(enriched)

    enriched_file = tmp_path / "enriched.json"
    responses_file = tmp_path / "responses.json"
    out_md = tmp_path / "report.md"
    enriched_file.write_text(json.dumps([enriched]), encoding="utf-8")
    responses_file.write_text(json.dumps([action]), encoding="utf-8")

    rc = generate_report.main(
        [
            "--enriched",
            str(enriched_file),
            "--responses",
            str(responses_file),
            "--incident-id",
            "INC-TEST-001",
            "--output",
            str(out_md),
        ]
    )
    assert rc == 0
    md = out_md.read_text(encoding="utf-8")
    assert "# Incident Report: INC-TEST-001" in md
    assert "Unconfirmed Detection / Investigation" in md
    assert "T1078" in md
    assert "MTTD (seconds)**: 249.0" in md
    assert "temporary_block_dry_run" in md


def test_e2e_demo_script_pipeline(tmp_path: Path) -> None:
    demo_spec = importlib.util.spec_from_file_location(
        "run_e2e_demo",
        REPO_ROOT / "scripts" / "run_e2e_demo.py",
    )
    assert demo_spec and demo_spec.loader
    run_e2e_demo = importlib.util.module_from_spec(demo_spec)
    demo_spec.loader.exec_module(run_e2e_demo)

    summary = run_e2e_demo.run_pipeline(
        REPO_ROOT / "datasets" / "synthetic_ssh_auth_samples.txt",
        tmp_path / "e2e",
        incident_id="INC-E2E-TEST",
    )
    assert summary["detections"] == 3
    assert (tmp_path / "e2e" / "simulated_blocks.json").exists()
    assert not (tmp_path / "e2e" / "active_blocks.json").exists()
    assert (tmp_path / "e2e" / "response_audit.jsonl").exists()
    report_text = Path(summary["report_path"]).read_text(encoding="utf-8")
    assert "# Incident Report: INC-E2E-TEST" in report_text
    assert "SSH-SENTINEL-003" in report_text

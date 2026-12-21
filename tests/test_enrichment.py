"""Unit and CLI tests for SSH Sentinel threat-intel enrichment and risk scoring."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from enrichment import enrich_alerts  # noqa: E402
from enrichment.mitre_mapping import get_mitre_mapping  # noqa: E402
from enrichment.risk_scorer import score_detection  # noqa: E402
from enrichment.threat_intel import classify_ip_scope  # noqa: E402


def test_ip_scope_classification() -> None:
    assert classify_ip_scope("127.0.0.1") == "loopback"
    assert classify_ip_scope("192.168.43.1") == "private_rfc1918"
    assert classify_ip_scope("192.0.2.25") == "documentation_test_net"
    assert classify_ip_scope("198.51.100.42") == "documentation_test_net"
    assert classify_ip_scope("8.8.8.8") == "public"
    assert classify_ip_scope("not-an-ip") == "invalid"


def test_mitre_mapping_all_four_rules() -> None:
    assert get_mitre_mapping("SSH-SENTINEL-001")["technique_id"] == "T1110.001"
    assert get_mitre_mapping("SSH-SENTINEL-002")["technique_id"] == "T1110.003"
    assert get_mitre_mapping("SSH-SENTINEL-003")["technique_id"] == "T1078"
    assert get_mitre_mapping("SSH-SENTINEL-004")["technique_id"] == "T1110.001"


def test_risk_scoring_explainability_and_compromise_boundary() -> None:
    event = {
        "rule_id": "SSH-SENTINEL-003",
        "src_ip": "192.168.43.1",
        "target_user": "root",
        "failed_attempts": 5,
    }
    enriched = score_detection(event)
    # base 70 + volume(5) 5 + privileged(root) 10 = 85 -> critical
    # 192.168.43.1 is allowlisted against blocking (suppress_auto_block=True) with risk_delta=0 so visibility is preserved
    assert enriched["risk_score"] == 85
    assert enriched["priority"] == "critical"
    assert enriched["allowlisted"] is True
    assert enriched["suppress_auto_block"] is True
    assert enriched["confirmed_compromise"] is False
    assert enriched["mitre_technique_id"] == "T1078"
    assert any("privileged_target_user(root)" in item for item in enriched["score_breakdown"])


def test_malformed_inputs_and_score_clamping() -> None:
    malformed = {
        "rule_id": "SSH-SENTINEL-003",
        "src_ip": "198.51.100.42",
        "target_user": ["root", "ROOT", "admin", ""],
        "failed_attempts": "not-a-number",
    }
    enriched = score_detection(malformed)
    # base 70 + privileged(admin,root) 10 + ioc 20 = 100 (clamped)
    assert 0 <= enriched["risk_score"] <= 100
    assert enriched["risk_score"] == 100
    assert enriched["ioc_feed_type"] == "synthetic_test_ioc"
    assert enriched["confirmed_compromise"] is False

    empty_evt = score_detection({})
    assert empty_evt["ip_scope"] == "invalid"
    assert 0 <= empty_evt["risk_score"] <= 100


def test_ioc_match_and_allowlist_suppression() -> None:
    ioc_event = {
        "rule_id": "SSH-SENTINEL-001",
        "src_ip": "198.51.100.42",
        "target_user": "alice",
        "failed_attempts": 12,
    }
    enriched_ioc = score_detection(ioc_event)
    # base 40 + volume(12) 10 + ioc 20 = 70 -> high
    assert enriched_ioc["ioc_matched"] is True
    assert enriched_ioc["risk_score"] == 70
    assert enriched_ioc["priority"] == "high"

    loopback_event = {
        "rule_id": "SSH-SENTINEL-001",
        "src_ip": "127.0.0.1",
        "target_user": "harshit",
        "failed_attempts": 5,
    }
    enriched_loopback = score_detection(loopback_event)
    # base 40 + volume(5) 5 - allowlist 30 = 15 -> low
    assert enriched_loopback["allowlisted"] is True
    assert enriched_loopback["suppress_auto_block"] is True
    assert enriched_loopback["risk_score"] == 15
    assert enriched_loopback["priority"] == "low"
    assert enriched_loopback["recommended_action"] == "verify_allowlisted_host_activity"


def test_cli_enrichment_json_and_csv(tmp_path: Path) -> None:
    input_file = tmp_path / "detections.json"
    output_json = tmp_path / "enriched.json"
    output_csv = tmp_path / "enriched.csv"

    payload = {
        "results": [
            {"rule_id": "SSH-SENTINEL-001", "src_ip": "127.0.0.1", "target_user": "bob", "failed_attempts": 5},
            {"rule_id": "SSH-SENTINEL-004", "src_ip": "192.0.2.25", "target_user": "ubuntu", "failed_attempts": 8},
        ]
    }
    input_file.write_text(json.dumps(payload), encoding="utf-8")

    assert enrich_alerts.main(["--input", str(input_file), "--output", str(output_json)]) == 0
    enriched = json.loads(output_json.read_text(encoding="utf-8"))
    assert len(enriched) == 2
    # Sorted descending by risk_score: SSH-SENTINEL-004 (65) before loopback SSH-SENTINEL-001 (15)
    assert enriched[0]["rule_id"] == "SSH-SENTINEL-004"
    assert enriched[0]["risk_score"] == 65
    assert enriched[1]["risk_score"] == 15

    assert (
        enrich_alerts.main(
            ["--input", str(input_file), "--output", str(output_csv), "--output-format", "csv"]
        )
        == 0
    )
    csv_text = output_csv.read_text(encoding="utf-8")
    assert "mitre_technique_id" in csv_text
    assert "T1110.001" in csv_text

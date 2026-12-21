"""Unit and CLI tests for SSH Sentinel automated incident response and rollback."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from response import respond  # noqa: E402
from response.firewall import CommandResult, FirewallBackend, validate_blockable_ip  # noqa: E402
from response.responder import ResponseEngine  # noqa: E402


def test_validate_blockable_ip_rejects_protected_addresses() -> None:
    assert str(validate_blockable_ip("198.51.100.42")) == "198.51.100.42"
    for bad in ("127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "not-an-ip"):
        with pytest.raises(ValueError):
            validate_blockable_ip(bad)


def test_firewall_command_builders_for_ufw_and_iptables() -> None:
    ufw = FirewallBackend(backend="ufw", dry_run=True)
    assert ufw.build_block_command("198.51.100.42") == [
        "ufw", "insert", "1", "deny", "from", "198.51.100.42", "to", "any", "port", "22", "proto", "tcp"
    ]
    assert ufw.build_unblock_command("198.51.100.42") == [
        "ufw", "delete", "deny", "from", "198.51.100.42", "to", "any", "port", "22", "proto", "tcp"
    ]

    ipt = FirewallBackend(backend="iptables", dry_run=True)
    assert ipt.build_block_command("2001:db8::1")[0] == "ip6tables"
    assert ipt.build_block_command("198.51.100.42")[0] == "iptables"


def test_allowlist_and_risk_threshold_enforcement(tmp_path: Path) -> None:
    executed: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> CommandResult:
        executed.append(list(cmd))
        return CommandResult(returncode=0)

    fw = FirewallBackend(backend="ufw", dry_run=False, runner=fake_runner)
    engine = ResponseEngine(
        firewall=fw,
        state_path=tmp_path / "blocks.json",
        audit_path=tmp_path / "audit.jsonl",
        min_risk_score=70,
    )

    # Protected Ubuntu target (192.168.43.10) is in allowlist.json with suppress_auto_block=true
    res_allow = engine.process_event({"rule_id": "SSH-SENTINEL-003", "src_ip": "192.168.43.10", "risk_score": 95})
    assert res_allow["action"] == "skipped_allowlisted"
    assert executed == []

    # Below risk threshold
    res_low = engine.process_event({"rule_id": "SSH-SENTINEL-001", "src_ip": "198.51.100.42", "risk_score": 55})
    assert res_low["action"] == "skipped_below_threshold"
    assert executed == []


def test_temporary_block_idempotency_and_ttl_rollback(tmp_path: Path) -> None:
    executed: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> CommandResult:
        executed.append(list(cmd))
        return CommandResult(returncode=0)

    fw = FirewallBackend(backend="iptables", dry_run=False, runner=fake_runner)
    engine = ResponseEngine(
        firewall=fw,
        state_path=tmp_path / "blocks.json",
        audit_path=tmp_path / "audit.jsonl",
        min_risk_score=70,
        default_ttl_seconds=600,
    )

    t0 = datetime(2026, 12, 22, 4, 0, 0, tzinfo=timezone.utc)
    evt = {"rule_id": "SSH-SENTINEL-003", "src_ip": "198.51.100.42", "risk_score": 85}

    res1 = engine.process_event(evt, now=t0)
    assert res1["action"] == "temporary_block_applied"
    assert len(executed) == 1

    # Duplicate event while active is skipped
    res2 = engine.process_event(evt, now=t0 + timedelta(seconds=60))
    assert res2["action"] == "skipped_already_blocked"
    assert len(executed) == 1

    # Before TTL expires: no rollback
    assert engine.rollback_expired(now=t0 + timedelta(seconds=599)) == []

    # At/after TTL expiration: automatic rollback executes
    rolled = engine.rollback_expired(now=t0 + timedelta(seconds=600))
    assert len(rolled) == 1
    assert rolled[0]["action"] == "rollback_applied"
    assert rolled[0]["reason"] == "ttl_expired"
    assert len(executed) == 2
    assert executed[1][:2] == ["iptables", "-D"]

    # Audit log recorded every decision
    audit_lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(audit_lines) == 3


def test_cli_dry_run_and_rollback(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inp = tmp_path / "enriched.json"
    state = tmp_path / "blocks.json"
    audit = tmp_path / "audit.jsonl"
    inp.write_text(
        json.dumps([{"rule_id": "SSH-SENTINEL-003", "src_ip": "198.51.100.42", "risk_score": 85}]),
        encoding="utf-8",
    )

    rc = respond.main(
        ["--input", str(inp), "--state-file", str(state), "--audit-file", str(audit), "--status"]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out[0]["action"] == "temporary_block_dry_run"
    assert out[1]["blocks"]["198.51.100.42"]["status"] == "dry_run"

    rc2 = respond.main(
        ["--unblock", "198.51.100.42", "--state-file", str(state), "--audit-file", str(audit)]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2[0]["action"] == "rollback_dry_run"

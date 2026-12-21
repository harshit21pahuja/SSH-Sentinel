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
        "ufw", "insert", "1", "deny", "from", "198.51.100.42", "to", "any", "port", "22", "proto", "tcp",
        "comment", "ssh-sentinel-block",
    ]
    assert ufw.build_unblock_command("198.51.100.42") == [
        "ufw", "delete", "deny", "from", "198.51.100.42", "to", "any", "port", "22", "proto", "tcp",
        "comment", "ssh-sentinel-block",
    ]

    ipt = FirewallBackend(backend="iptables", dry_run=True)
    ipt_v6 = ipt.build_block_command("2001:db8::1")
    assert ipt_v6[0] == "ip6tables"
    assert "ssh-sentinel-block" in ipt_v6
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

    # Protected Kali management host (192.168.43.1) and Ubuntu target (192.168.43.10) are allowlisted
    for protected_ip in ("192.168.43.1", "192.168.43.10"):
        res_allow = engine.process_event(
            {"rule_id": "SSH-SENTINEL-003", "src_ip": protected_ip, "host": "ssh-sentinel-server", "risk_score": 95}
        )
        assert res_allow["action"] == "skipped_allowlisted"
    assert executed == []

    # Missing target host fails closed in live mode
    res_missing_host = engine.process_event({"rule_id": "SSH-SENTINEL-003", "src_ip": "198.51.100.42", "risk_score": 95})
    assert res_missing_host["action"] == "skipped_unauthorized_target_host"
    assert executed == []

    # Unauthorized target host is skipped
    res_unauth = engine.process_event(
        {"rule_id": "SSH-SENTINEL-003", "src_ip": "198.51.100.42", "host": "unknown-host", "risk_score": 95}
    )
    assert res_unauth["action"] == "skipped_unauthorized_target_host"
    assert executed == []

    # Below risk threshold
    res_low = engine.process_event(
        {"rule_id": "SSH-SENTINEL-001", "src_ip": "198.51.100.42", "host": "ssh-sentinel-server", "risk_score": 55}
    )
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
    evt = {
        "rule_id": "SSH-SENTINEL-003",
        "src_ip": "198.51.100.42",
        "host": "ssh-sentinel-server",
        "risk_score": 85,
    }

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

    # --execute without --confirm-live-firewall is rejected
    rc3 = respond.main(["--execute", "--status"])
    assert rc3 == 2


def test_dry_run_isolation_backend_consistency_and_rollback_failure(tmp_path: Path) -> None:
    live_state = tmp_path / "active_blocks.json"
    sim_state = tmp_path / "simulated_blocks.json"
    audit = tmp_path / "audit.jsonl"
    executed: list[list[str]] = []
    fail_unblock = True

    def runner(cmd: list[str]) -> CommandResult:
        executed.append(list(cmd))
        if fail_unblock and ("delete" in cmd or "-D" in cmd):
            return CommandResult(returncode=1, stderr="simulated firewall error")
        return CommandResult(returncode=0)

    # Create live block with ufw
    live_fw = FirewallBackend(backend="ufw", dry_run=False, runner=runner)
    live_engine = ResponseEngine(
        firewall=live_fw, state_path=live_state, simulated_state_path=sim_state, audit_path=audit
    )
    live_res = live_engine.process_event(
        {"rule_id": "SSH-SENTINEL-003", "src_ip": "198.51.100.42", "host": "ssh-sentinel-server", "risk_score": 90}
    )
    assert live_res["action"] == "temporary_block_applied"
    assert live_state.exists() and not sim_state.exists()

    # Dry-run rollback must NOT alter live_state
    dry_fw = FirewallBackend(backend="iptables", dry_run=True, runner=runner)
    dry_engine = ResponseEngine(
        firewall=dry_fw, state_path=live_state, simulated_state_path=sim_state, audit_path=audit
    )
    dry_rb = dry_engine.rollback_ip("198.51.100.42")
    assert dry_rb["action"] == "rollback_noop"
    assert json.loads(live_state.read_text(encoding="utf-8"))["blocks"]["198.51.100.42"]["status"] == "active"

    # Live rollback failure preserves active status and records failure
    fail_engine = ResponseEngine(
        firewall=FirewallBackend(backend="iptables", dry_run=False, runner=runner),
        state_path=live_state,
        simulated_state_path=sim_state,
        audit_path=audit,
    )
    rb_fail = fail_engine.rollback_ip("198.51.100.42")
    assert rb_fail["action"] == "rollback_failed"
    assert rb_fail["backend"] == "ufw"  # Uses original backend, not iptables
    assert json.loads(live_state.read_text(encoding="utf-8"))["blocks"]["198.51.100.42"]["status"] == "active"

    # Once firewall recovers, rollback succeeds using original ufw backend
    fail_unblock = False
    rb_ok = fail_engine.rollback_ip("198.51.100.42")
    assert rb_ok["action"] == "rollback_applied"
    assert rb_ok["backend"] == "ufw"
    assert executed[-1][0] == "ufw"


def test_systemd_units_exist_with_safety_flags() -> None:
    svc = (REPO_ROOT / "response" / "systemd" / "ssh-sentinel-rollback.service").read_text(encoding="utf-8")
    timer = (REPO_ROOT / "response" / "systemd" / "ssh-sentinel-rollback.timer").read_text(encoding="utf-8")
    assert "--rollback-expired --execute --confirm-live-firewall" in svc
    assert "Persistent=true" in timer


def test_cli_rollback_expired_noop_and_failure_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "blocks.json"
    audit = tmp_path / "audit.jsonl"

    # --rollback-expired with no expired entries returns exit code 0
    rc_noop = respond.main(["--rollback-expired", "--state-file", str(state), "--audit-file", str(audit)])
    assert rc_noop == 0
    assert json.loads(capsys.readouterr().out) == []

    # Live rollback rejects missing rule_tag
    live_state = tmp_path / "live_blocks.json"
    live_state.write_text(
        json.dumps({"blocks": {"198.51.100.42": {"src_ip": "198.51.100.42", "status": "active", "backend": "ufw"}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        respond,
        "FirewallBackend",
        lambda backend, dry_run: FirewallBackend(
            backend=backend,
            dry_run=dry_run,
            runner=lambda cmd: CommandResult(returncode=0),
        ),
    )
    rc_unowned = respond.main(
        [
            "--unblock",
            "198.51.100.42",
            "--execute",
            "--confirm-live-firewall",
            "--state-file",
            str(live_state),
            "--audit-file",
            str(audit),
        ]
    )
    assert rc_unowned == 1
    out_unowned = json.loads(capsys.readouterr().out)
    assert out_unowned[0]["action"] == "rollback_refused_unowned_rule"

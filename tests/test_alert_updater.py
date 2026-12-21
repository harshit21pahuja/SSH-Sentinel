"""Unit and regression tests for the Low-and-Slow Splunk saved alert updater."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "update_low_and_slow_alert",
    REPO_ROOT / "scripts" / "update_low_and_slow_alert.py",
)
assert _SPEC and _SPEC.loader
updater = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(updater)


def test_load_spl_query_rejects_makeresults(tmp_path: Path) -> None:
    bad = tmp_path / "bad.spl"
    bad.write_text("| makeresults count=5", encoding="utf-8")
    with pytest.raises(ValueError, match="makeresults"):
        updater.load_spl_query(bad)

    spl = updater.load_spl_query()
    assert "index=ssh_sentinel" in spl
    assert "failed_attempts >= 8" in spl


def test_parse_oneshot_results_counts_and_error_cases() -> None:
    assert updater.parse_oneshot_results(200, json.dumps({"results": []})) == []
    assert len(updater.parse_oneshot_results(200, json.dumps({"results": [{"host": "h1"}]}))) == 1
    assert len(updater.parse_oneshot_results(200, json.dumps({"results": [{"a": 1}, {"a": 2}]}))) == 2

    with pytest.raises(ValueError, match="Malformed JSON"):
        updater.parse_oneshot_results(200, "not-json")

    with pytest.raises(ValueError, match="missing 'results' list"):
        updater.parse_oneshot_results(200, json.dumps({"preview": False}))

    with pytest.raises(RuntimeError, match="HTTP 500"):
        updater.parse_oneshot_results(500, "Internal Server Error")


def test_updater_dry_run_and_mocked_docker_rest(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert updater.main(["--dry-run"]) == 0
    assert "[DRY-RUN] Validated 04_ssh_low_and_slow.spl" in capsys.readouterr().out

    expected_spl = updater.load_spl_query()

    class FakeProc:
        def __init__(self, stdout: str) -> None:
            self.returncode = 0
            self.stdout = stdout
            self.stderr = ""

    captured: dict[str, object] = {}

    def fake_run(cmd: list[str], **kw: object) -> FakeProc:
        captured["cmd"] = cmd
        captured["input"] = kw.get("input")
        return FakeProc(
            json.dumps(
                {
                    "ok": True,
                    "title": updater.DEFAULT_ALERT_NAME,
                    "cron_schedule": "5 * * * *",
                    "earliest_time": "-1h@h",
                    "latest_time": "@h",
                    "alert_severity": 3,
                    "actions": "email",
                    "saved_search_spl": expected_spl,
                    "contains_makeresults": False,
                    "oneshot_status": 200,
                    "oneshot_body": json.dumps({"results": [{"src_ip": "192.0.2.25"}]}),
                }
            )
        )

    monkeypatch.setattr(updater.subprocess, "run", fake_run)
    res = updater.update_alert_via_docker_rest(
        "ssh-sentinel-splunk",
        True,
        "admin",
        "search",
        updater.DEFAULT_ALERT_NAME,
        expected_spl,
        username="admin",
        password="secret",
    )
    assert res["contains_makeresults"] is False
    assert res["spl_matches_repo"] is True
    assert res["historical_matches_7d"] == 1
    assert captured["cmd"][:8] == [
        "sudo",
        "docker",
        "exec",
        "-i",
        "ssh-sentinel-splunk",
        "/opt/splunk/bin/splunk",
        "cmd",
        "python3",
    ]
    assert "secret" not in " ".join(captured["cmd"])  # type: ignore[arg-type]
    assert "secret" in str(captured["input"])

    # SPL mismatch raises RuntimeError
    def fake_run_mismatch(cmd: list[str], **kw: object) -> FakeProc:
        return FakeProc(
            json.dumps(
                {
                    "ok": True,
                    "saved_search_spl": "| makeresults count=16",
                    "contains_makeresults": True,
                    "oneshot_status": 200,
                    "oneshot_body": json.dumps({"results": []}),
                }
            )
        )

    monkeypatch.setattr(updater.subprocess, "run", fake_run_mismatch)
    with pytest.raises(RuntimeError, match="does not match"):
        updater.update_alert_via_docker_rest(
            "ssh-sentinel-splunk", True, "admin", "search", updater.DEFAULT_ALERT_NAME, expected_spl
        )

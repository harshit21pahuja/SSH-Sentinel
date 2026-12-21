"""Offline validation tests for the SSH Sentinel Dashboard Studio definition and deployer."""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_JSON = REPO_ROOT / "dashboards" / "ssh_sentinel_soc_overview.json"
DEPLOY_SCRIPT = REPO_ROOT / "dashboards" / "deploy_dashboard.py"

sys.path.insert(0, str(REPO_ROOT / "dashboards"))
import deploy_dashboard  # noqa: E402


def test_dashboard_json_valid_and_schema_complete() -> None:
    definition = deploy_dashboard.load_and_validate_definition(DASHBOARD_JSON)
    assert definition["inputs"]["input_global_trp"]["type"] == "input.timerange"
    assert definition["layout"]["type"] == "absolute"
    assert definition["layout"]["globalInputs"] == ["input_global_trp"]


def test_dashboard_required_visualizations_and_data_sources() -> None:
    definition = json.loads(DASHBOARD_JSON.read_text(encoding="utf-8"))
    expected_viz = {
        "viz_header_banner",
        "viz_kpi_failed_attempts",
        "viz_kpi_successful_logins",
        "viz_kpi_unique_src_ips",
        "viz_kpi_detection_matches",
        "viz_auth_timeline",
        "viz_severity_distribution",
        "viz_top_usernames",
        "viz_top_sources",
        "viz_triage_notice",
        "viz_detection_matches",
        "viz_triggered_alerts",
    }
    assert expected_viz.issubset(definition["visualizations"].keys())


def test_weighted_compressed_log_handling_and_all_four_rules() -> None:
    definition = json.loads(DASHBOARD_JSON.read_text(encoding="utf-8"))
    base_query = definition["dataSources"]["ds_ssh_auth_base"]["options"]["query"]
    assert "repeat_count" in base_query
    assert "failure_weight" in base_query
    assert "index=ssh_sentinel sourcetype=linux_secure" in base_query

    detections_query = definition["dataSources"]["ds_all_detections"]["options"]["query"]
    for rule_id in (
        "SSH-SENTINEL-001",
        "SSH-SENTINEL-002",
        "SSH-SENTINEL-003",
        "SSH-SENTINEL-004",
    ):
        assert rule_id in detections_query
    assert detections_query.count("tonumber(repeat_count)") == 4
    assert "addinfo" not in detections_query
    assert "info_max_time" not in detections_query


def test_triage_distinction_and_triggered_alerts() -> None:
    definition = json.loads(DASHBOARD_JSON.read_text(encoding="utf-8"))
    triage_md = definition["visualizations"]["viz_triage_notice"]["options"]["markdown"]
    assert "Detection Match" in triage_md
    assert "Triggered Alert" in triage_md
    assert "Confirmed Compromise" in triage_md

    alerts_query = definition["dataSources"]["ds_triggered_alerts"]["options"]["query"]
    assert "index=_audit" in alerts_query
    assert "alert_fired" in alerts_query
    assert 'strftime(_time, "%Y-%m-%d %H:%M:%S UTC")' in alerts_query
    for sev_label in ('"info"', '"low"', '"medium"', '"high"', '"critical"'):
        assert sev_label in alerts_query

    for table_id in (
        "viz_top_usernames",
        "viz_top_sources",
        "viz_detection_matches",
        "viz_triggered_alerts",
    ):
        assert "columnFormat" in definition["visualizations"][table_id]["options"]


def test_layout_blocks_do_not_overlap() -> None:
    definition = json.loads(DASHBOARD_JSON.read_text(encoding="utf-8"))
    canvas_w = definition["layout"]["options"]["width"]
    canvas_h = definition["layout"]["options"]["height"]
    boxes: list[tuple[str, int, int, int, int]] = []

    for block in definition["layout"]["structure"]:
        pos = block["position"]
        x, y, w, h = pos["x"], pos["y"], pos["w"], pos["h"]
        assert x >= 0 and y >= 0 and w > 0 and h > 0
        assert x + w <= canvas_w
        assert y + h <= canvas_h
        for other_id, ox, oy, ow, oh in boxes:
            overlaps_x = x < ox + ow and x + w > ox
            overlaps_y = y < oy + oh and y + h > oy
            assert not (overlaps_x and overlaps_y), (
                f"Layout overlap between '{block['item']}' and '{other_id}'"
            )
        boxes.append((block["item"], x, y, w, h))


def test_studio_xml_wrapper_and_dry_run(capsys: pytest.CaptureFixture[str]) -> None:
    definition = deploy_dashboard.load_and_validate_definition(DASHBOARD_JSON)
    xml_str = deploy_dashboard.build_studio_xml(definition, theme="dark")
    root = ET.fromstring(xml_str)
    assert root.tag == "dashboard"
    assert root.attrib["version"] == "2"
    assert root.attrib["theme"] == "dark"

    exit_code = deploy_dashboard.main(["--dry-run"])
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "[DRY-RUN] Validated ssh_sentinel_soc_overview.json" in out


def test_parse_version() -> None:
    assert deploy_dashboard.parse_version("9.3.1") == (9, 3, 1)
    assert deploy_dashboard.parse_version("9.3.1") >= deploy_dashboard.MIN_STUDIO_VERSION
    assert deploy_dashboard.parse_version("8.1.9") < deploy_dashboard.MIN_STUDIO_VERSION


def test_web_auth_401_raises_authentication_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeResponse:
        def __init__(self, status_code: int) -> None:
            self.status_code = status_code

        def raise_for_status(self) -> None:
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

    client = deploy_dashboard.SplunkClient("http://127.0.0.1:8000", mode="web")
    client.session.cookies.set("cval", "12345")
    monkeypatch.setattr(client.session, "get", lambda *a, **kw: FakeResponse(200))
    monkeypatch.setattr(client.session, "post", lambda *a, **kw: FakeResponse(401))

    with pytest.raises(deploy_dashboard.AuthenticationError, match="HTTP 401"):
        client.authenticate(username="admin", password="wrong")


def test_docker_rest_auth_and_permission_handling(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeProc:
        def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    # Permission denied on docker.sock raises PermissionError without leaking secrets
    monkeypatch.setattr(
        deploy_dashboard.subprocess,
        "run",
        lambda *a, **kw: FakeProc(1, stderr="permission denied while trying to connect to /var/run/docker.sock"),
    )
    with pytest.raises(PermissionError, match="--sudo"):
        deploy_dashboard.deploy_via_docker_rest(
            "ssh-sentinel-splunk", False, "nobody", "search", "v", "<dashboard/>", username="admin", password="secret"
        )

    # HTTP 401 from container REST helper raises AuthenticationError
    monkeypatch.setattr(
        deploy_dashboard.subprocess,
        "run",
        lambda *a, **kw: FakeProc(0, stdout=json.dumps({"ok": False, "status": 401, "stage": "auth", "detail": "Invalid"})),
    )
    with pytest.raises(deploy_dashboard.AuthenticationError, match="HTTP 401"):
        deploy_dashboard.deploy_via_docker_rest(
            "ssh-sentinel-splunk", True, "nobody", "search", "v", "<dashboard/>", username="admin", password="wrong"
        )

    # Success path passes --sudo in argv and keeps password only in stdin
    captured: dict[str, object] = {}

    def fake_run(cmd: list[str], **kw: object) -> FakeProc:
        captured["cmd"] = cmd
        captured["input"] = kw.get("input")
        return FakeProc(0, stdout=json.dumps({"ok": True, "version": "9.3.1", "serverName": "splunk", "action": "created"}))

    monkeypatch.setattr(deploy_dashboard.subprocess, "run", fake_run)
    res = deploy_dashboard.deploy_via_docker_rest(
        "ssh-sentinel-splunk", True, "nobody", "search", "v", "<dashboard/>", username="admin", password="secret"
    )
    assert res["action"] == "created"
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

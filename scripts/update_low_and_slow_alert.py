#!/usr/bin/env python3
"""Update the Splunk Low-and-Slow saved alert from detections/04_ssh_low_and_slow.spl.

Preserves schedule, permissions, thresholds, and alert actions while replacing
any synthetic makeresults test query with the production SPL rule, then verifies
that the saved SPL matches the repository rule and runs a read-only oneshot
search via servicesNS/.../search/jobs (exec_mode=oneshot).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SPL_PATH = REPO_ROOT / "detections" / "04_ssh_low_and_slow.spl"
DEFAULT_ALERT_NAME = "SSH Sentinel - Low-and-Slow Brute Force Detection"
DEFAULT_CONTAINER = "ssh-sentinel-splunk"

_CONTAINER_ALERT_SCRIPT = r"""
import base64
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

req_data = json.loads(sys.stdin.read())
ctx = ssl._create_unverified_context()
headers = {}
if req_data.get("token"):
    headers["Authorization"] = f"Bearer {req_data['token']}"
elif req_data.get("username") and req_data.get("password"):
    raw = f"{req_data['username']}:{req_data['password']}".encode("utf-8")
    headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")

def call(method, path, form=None):
    url = f"https://127.0.0.1:8089/{path.lstrip('/')}"
    data = urllib.parse.urlencode(form).encode("utf-8") if form is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")

alert_q = urllib.parse.quote(req_data["alert_name"])
owner = urllib.parse.quote(req_data["owner"])
app = urllib.parse.quote(req_data["app"])
saved_path = f"servicesNS/{owner}/{app}/saved/searches/{alert_q}?output_mode=json"

status, current_body = call("GET", saved_path)
if status in (401, 403):
    print(json.dumps({"ok": False, "status": status, "stage": "auth", "detail": "Invalid Splunk credentials or token."}))
    sys.exit(0)
if status != 200:
    print(json.dumps({"ok": False, "status": status, "stage": "get_saved_search", "detail": current_body}))
    sys.exit(0)

post_status, post_body = call("POST", saved_path, {"search": req_data["spl_query"]})
if post_status not in (200, 201):
    print(json.dumps({"ok": False, "status": post_status, "stage": "update_saved_search", "detail": post_body}))
    sys.exit(0)

ver_status, ver_body = call("GET", saved_path)
if ver_status != 200:
    print(json.dumps({"ok": False, "status": ver_status, "stage": "verify_saved_search", "detail": ver_body}))
    sys.exit(0)

verified = json.loads(ver_body)
content = (verified.get("entry") or [{}])[0].get("content", {})
saved_search_spl = str(content.get("search", "")).strip()

# Use documented search/jobs endpoint with exec_mode=oneshot for non-streaming historical SPL.
oneshot_status, oneshot_body = call(
    "POST",
    f"servicesNS/{owner}/{app}/search/jobs?output_mode=json",
    {
        "search": f"search {req_data['spl_query']}",
        "earliest_time": "-7d@h",
        "latest_time": "now",
        "exec_mode": "oneshot",
    },
)

print(
    json.dumps(
        {
            "ok": True,
            "title": req_data["alert_name"],
            "cron_schedule": content.get("cron_schedule"),
            "earliest_time": content.get("dispatch.earliest_time"),
            "latest_time": content.get("dispatch.latest_time"),
            "alert_severity": content.get("alert.severity"),
            "actions": content.get("actions"),
            "saved_search_spl": saved_search_spl,
            "contains_makeresults": "makeresults" in saved_search_spl.lower(),
            "oneshot_status": oneshot_status,
            "oneshot_body": oneshot_body,
        }
    )
)
"""


def load_spl_query(spl_path: Path = DEFAULT_SPL_PATH) -> str:
    """Load and validate the Low-and-Slow SPL detection rule."""
    spl = spl_path.read_text(encoding="utf-8").strip()
    if not spl:
        raise ValueError(f"SPL file is empty: {spl_path}")
    if "makeresults" in spl.lower():
        raise ValueError(f"SPL file must not contain synthetic makeresults: {spl_path}")
    if "index=ssh_sentinel" not in spl:
        raise ValueError(f"SPL file must query index=ssh_sentinel: {spl_path}")
    return spl


def parse_oneshot_results(status_code: int, body_text: str) -> list[dict[str, Any]]:
    """Parse and strictly validate a Splunk search/jobs (exec_mode=oneshot) JSON response."""
    if status_code not in (200, 201):
        raise RuntimeError(f"Splunk oneshot search failed (HTTP {status_code}): {body_text[:300]}")
    try:
        payload = json.loads(body_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON from Splunk oneshot search: {exc}") from exc
    if not isinstance(payload, dict) or "results" not in payload or not isinstance(payload["results"], list):
        raise ValueError("Unexpected Splunk oneshot response structure: missing 'results' list.")
    return payload["results"]


def validate_verification_payload(raw_result: dict[str, Any], expected_spl: str) -> dict[str, Any]:
    """Validate saved search content and parse oneshot results without silent fallbacks."""
    if not raw_result.get("ok"):
        raise RuntimeError(
            f"Splunk REST error ({raw_result.get('stage')}, HTTP {raw_result.get('status')}): {raw_result.get('detail')}"
        )

    saved_spl = str(raw_result.get("saved_search_spl", "")).strip()
    if saved_spl != expected_spl.strip():
        raise RuntimeError("Verified saved search SPL does not match detections/04_ssh_low_and_slow.spl.")

    if raw_result.get("contains_makeresults"):
        raise RuntimeError("Verified saved search still contains synthetic makeresults.")

    results = parse_oneshot_results(
        int(raw_result.get("oneshot_status", 0)),
        str(raw_result.get("oneshot_body", "")),
    )
    return {
        "ok": True,
        "title": raw_result.get("title"),
        "cron_schedule": raw_result.get("cron_schedule"),
        "earliest_time": raw_result.get("earliest_time"),
        "latest_time": raw_result.get("latest_time"),
        "alert_severity": raw_result.get("alert_severity"),
        "actions": raw_result.get("actions"),
        "contains_makeresults": False,
        "spl_matches_repo": True,
        "oneshot_status": int(raw_result["oneshot_status"]),
        "historical_matches_7d": len(results),
    }


def update_alert_via_docker_rest(
    container: str,
    use_sudo: bool,
    owner: str,
    app: str,
    alert_name: str,
    spl_query: str,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Update and verify the Splunk saved alert inside the Docker container."""
    cmd = ["sudo"] if use_sudo else []
    cmd.extend(
        [
            "docker",
            "exec",
            "-i",
            container,
            "/opt/splunk/bin/splunk",
            "cmd",
            "python3",
            "-c",
            _CONTAINER_ALERT_SCRIPT,
        ]
    )
    payload = json.dumps(
        {
            "owner": owner,
            "app": app,
            "alert_name": alert_name,
            "spl_query": spl_query,
            "token": token,
            "username": username,
            "password": password,
        }
    )
    proc = subprocess.run(cmd, input=payload, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Docker exec failed (exit {proc.returncode}): {proc.stderr.strip()}")
    try:
        raw_result = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON from container helper: {proc.stdout}") from exc
    return validate_verification_payload(raw_result, spl_query)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Replace synthetic Low-and-Slow Splunk alert with production SPL.")
    parser.add_argument("--spl-file", type=Path, default=DEFAULT_SPL_PATH)
    parser.add_argument("--alert-name", default=DEFAULT_ALERT_NAME)
    parser.add_argument("--owner", default="admin")
    parser.add_argument("--app", default="search")
    parser.add_argument("--container", default=os.environ.get("SPLUNK_CONTAINER", DEFAULT_CONTAINER))
    parser.add_argument("--sudo", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    spl_query = load_spl_query(args.spl_file)
    if args.dry_run:
        print(f"[DRY-RUN] Validated {args.spl_file.name} ({len(spl_query)} chars) for alert '{args.alert_name}'.")
        return 0

    token = os.environ.get("SPLUNK_TOKEN")
    username = os.environ.get("SPLUNK_USERNAME")
    password = os.environ.get("SPLUNK_PASSWORD")
    if not token and not username:
        username = input("Splunk username: ").strip()
    if not token and not password:
        password = getpass.getpass("Splunk password: ")

    res = update_alert_via_docker_rest(
        container=args.container,
        use_sudo=args.sudo,
        owner=args.owner,
        app=args.app,
        alert_name=args.alert_name,
        spl_query=spl_query,
        token=token,
        username=username,
        password=password,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

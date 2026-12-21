#!/usr/bin/env python3
"""Deploy a Splunk Dashboard Studio JSON definition via the official Splunk REST API.

Supported transports:
  - docker-rest (default): Runs against https://127.0.0.1:8089 *inside* the
    existing Splunk Docker container via `docker exec -i` (or `sudo docker exec -i`
    with --sudo), so port 8089 never needs to be exposed on the host and Docker
    group permissions do not need to be modified.
  - rest: Direct HTTPS connection to Splunk management port (e.g. 8089).
  - web: Splunk Web proxied REST API (e.g. http://127.0.0.1:8000).

Credentials are never hardcoded; provide SPLUNK_TOKEN or SPLUNK_USERNAME and
SPLUNK_PASSWORD via environment variables, or enter them interactively.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote
from xml.sax.saxutils import escape

import requests

REQUIRED_TOP_LEVEL_KEYS = ("title", "inputs", "dataSources", "visualizations", "layout")
MIN_STUDIO_VERSION = (8, 2)
DEFAULT_CONTAINER = "ssh-sentinel-splunk"

# Executed inside the Splunk container via stdin so credentials never appear in argv.
_CONTAINER_REST_SCRIPT = r"""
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
        with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, {"error": body}

status, info_payload = call("GET", "services/server/info?output_mode=json")
if status in (401, 403):
    print(json.dumps({"ok": False, "status": status, "stage": "auth", "detail": "Invalid Splunk credentials or token."}))
    sys.exit(0)
if status != 200:
    print(json.dumps({"ok": False, "status": status, "stage": "server_info", "detail": info_payload}))
    sys.exit(0)

content = (info_payload.get("entry") or [{}])[0].get("content", {})
version = str(content.get("version", "0.0"))
server_name = str(content.get("serverName", "unknown"))

owner = urllib.parse.quote(req_data["owner"])
app = urllib.parse.quote(req_data["app"])
view_name = urllib.parse.quote(req_data["view_name"])
base_views = f"servicesNS/{owner}/{app}/data/ui/views"
view_path = f"{base_views}/{view_name}?output_mode=json"

check_status, check_payload = call("GET", view_path)
if check_status == 200:
    post_status, post_payload = call("POST", view_path, {"eai:data": req_data["xml_payload"]})
    action = "updated"
elif check_status == 404:
    post_status, post_payload = call(
        "POST",
        f"{base_views}?output_mode=json",
        {"name": req_data["view_name"], "eai:data": req_data["xml_payload"]},
    )
    action = "created"
else:
    print(json.dumps({"ok": False, "status": check_status, "stage": "check_view", "detail": check_payload}))
    sys.exit(0)

if post_status not in (200, 201):
    print(json.dumps({"ok": False, "status": post_status, "stage": "deploy_view", "detail": post_payload}))
    sys.exit(0)

print(json.dumps({"ok": True, "version": version, "serverName": server_name, "action": action}))
"""


class AuthenticationError(RuntimeError):
    """Raised when Splunk rejects credentials or session authentication."""


def load_and_validate_definition(json_path: Path) -> dict[str, Any]:
    """Load a Dashboard Studio JSON file and validate its core structure."""
    raw = json_path.read_text(encoding="utf-8")
    if "]]>" in raw:
        raise ValueError("Dashboard JSON must not contain ']]>' (breaks XML CDATA wrapping).")

    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Dashboard definition root must be a JSON object.")

    missing = [key for key in REQUIRED_TOP_LEVEL_KEYS if key not in data]
    if missing:
        raise ValueError(f"Dashboard definition missing required keys: {', '.join(missing)}")

    data_sources = data["dataSources"]
    visualizations = data["visualizations"]
    layout = data["layout"]

    for ds_id, ds_cfg in data_sources.items():
        if ds_cfg.get("type") == "ds.chain":
            parent = ds_cfg.get("options", {}).get("extend")
            if not parent or parent not in data_sources:
                raise ValueError(f"Chained dataSource '{ds_id}' references missing parent '{parent}'.")

    for viz_id, viz_cfg in visualizations.items():
        primary = viz_cfg.get("dataSources", {}).get("primary")
        if primary and primary not in data_sources:
            raise ValueError(f"Visualization '{viz_id}' references missing dataSource '{primary}'.")

    for block in layout.get("structure", []):
        item_id = block.get("item")
        if item_id not in visualizations:
            raise ValueError(f"Layout block references missing visualization '{item_id}'.")

    return data


def build_studio_xml(definition: dict[str, Any], theme: str = "dark") -> str:
    """Wrap a Dashboard Studio JSON definition in Splunk v2 view XML."""
    label = escape(str(definition["title"]))
    description = escape(str(definition.get("description", "")))
    pretty_json = json.dumps(definition, indent=2)
    return (
        f'<dashboard version="2" theme="{escape(theme)}">\n'
        f"  <label>{label}</label>\n"
        f"  <description>{description}</description>\n"
        f"  <definition><![CDATA[\n{pretty_json}\n  ]]></definition>\n"
        f"  <assets><![CDATA[{{}}]]></assets>\n"
        f"</dashboard>\n"
    )


def parse_version(version_str: str) -> tuple[int, ...]:
    """Parse a dotted Splunk version string into a tuple of integers."""
    parts: list[int] = []
    for token in version_str.strip().split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


class SplunkClient:
    """Minimal Splunk REST client supporting direct 8089 and Splunk Web 8000 proxy."""

    def __init__(
        self,
        base_url: str,
        mode: str,
        verify_tls: bool | str = True,
        timeout: int = 15,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.mode = mode
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.session = requests.Session()
        self.token: str | None = None
        self.auth: tuple[str, str] | None = None

    def authenticate(
        self,
        token: str | None = None,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        if self.mode == "rest":
            if token:
                self.token = token
                self.session.headers["Authorization"] = f"Bearer {token}"
                return
            if username and password:
                self.auth = (username, password)
                return
            raise ValueError("REST mode requires SPLUNK_TOKEN or SPLUNK_USERNAME/SPLUNK_PASSWORD.")

        if self.mode == "web":
            if not (username and password):
                raise ValueError("Web proxy mode requires SPLUNK_USERNAME and SPLUNK_PASSWORD.")
            login_url = f"{self.base_url}/en-US/account/login"
            resp = self.session.get(login_url, verify=self.verify_tls, timeout=self.timeout)
            resp.raise_for_status()
            cval = self.session.cookies.get("cval")
            if not cval:
                raise AuthenticationError("Failed to obtain Splunk Web CSRF cookie (cval).")
            post_resp = self.session.post(
                login_url,
                data={
                    "username": username,
                    "password": password,
                    "cval": cval,
                    "return_to": "/en-US/",
                },
                headers={
                    "X-Requested-With": "XMLHttpRequest",
                    "Referer": login_url,
                    "Origin": self.base_url,
                },
                verify=self.verify_tls,
                timeout=self.timeout,
            )
            if post_resp.status_code in (401, 403):
                raise AuthenticationError(
                    f"Splunk Web authentication failed (HTTP {post_resp.status_code}) at {login_url}. "
                    "Verify credentials or use --mode docker-rest for official REST API deployment."
                )
            post_resp.raise_for_status()
            splunkweb_csrf = self.session.cookies.get("splunkweb_csrf_token_8000")
            if splunkweb_csrf:
                self.session.headers["X-Splunk-Form-Key"] = splunkweb_csrf
            return

        raise ValueError(f"Unsupported mode: {self.mode}")

    def _api_url(self, path: str) -> str:
        clean_path = path.lstrip("/")
        if self.mode == "web":
            return f"{self.base_url}/en-US/splunkd/__raw/{clean_path}"
        return f"{self.base_url}/{clean_path}"

    def _check_auth_status(self, resp: requests.Response) -> None:
        if resp.status_code in (401, 403):
            raise AuthenticationError(
                f"Splunk REST API authentication failed (HTTP {resp.status_code}). "
                "Verify your username/password or bearer token."
            )

    def get_server_info(self) -> dict[str, Any]:
        resp = self.session.get(
            self._api_url("services/server/info"),
            params={"output_mode": "json"},
            auth=self.auth,
            verify=self.verify_tls,
            timeout=self.timeout,
        )
        self._check_auth_status(resp)
        resp.raise_for_status()
        payload = resp.json()
        entries = payload.get("entry", [])
        if not entries:
            raise RuntimeError("Unexpected response from services/server/info.")
        return entries[0].get("content", {})

    def deploy_view(self, owner: str, app: str, view_name: str, xml_payload: str) -> str:
        base_views = f"servicesNS/{quote(owner)}/{quote(app)}/data/ui/views"
        view_url = self._api_url(f"{base_views}/{quote(view_name)}")
        check = self.session.get(
            view_url,
            params={"output_mode": "json"},
            auth=self.auth,
            verify=self.verify_tls,
            timeout=self.timeout,
        )
        self._check_auth_status(check)

        if check.status_code == 200:
            resp = self.session.post(
                view_url,
                params={"output_mode": "json"},
                data={"eai:data": xml_payload},
                auth=self.auth,
                verify=self.verify_tls,
                timeout=self.timeout,
            )
            self._check_auth_status(resp)
            resp.raise_for_status()
            return "updated"

        if check.status_code == 404:
            resp = self.session.post(
                self._api_url(base_views),
                params={"output_mode": "json"},
                data={"name": view_name, "eai:data": xml_payload},
                auth=self.auth,
                verify=self.verify_tls,
                timeout=self.timeout,
            )
            self._check_auth_status(resp)
            resp.raise_for_status()
            return "created"

        check.raise_for_status()
        return "unknown"


def deploy_via_docker_rest(
    container: str,
    use_sudo: bool,
    owner: str,
    app: str,
    view_name: str,
    xml_payload: str,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Deploy via the official Splunk 8089 REST API inside the Docker container."""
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
            _CONTAINER_REST_SCRIPT,
        ]
    )
    payload = json.dumps(
        {
            "owner": owner,
            "app": app,
            "view_name": view_name,
            "xml_payload": xml_payload,
            "token": token,
            "username": username,
            "password": password,
        }
    )
    proc = subprocess.run(cmd, input=payload, text=True, capture_output=True)
    if proc.returncode != 0:
        stderr = proc.stderr.strip()
        if "permission denied" in stderr.lower() and "docker.sock" in stderr.lower():
            raise PermissionError(
                "Permission denied accessing /var/run/docker.sock. "
                "Re-run with --sudo (without modifying Docker group permissions)."
            )
        raise RuntimeError(f"Docker exec failed (exit {proc.returncode}): {stderr}")

    try:
        result = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Unexpected output from container REST helper: {proc.stdout}") from exc

    if not result.get("ok"):
        status = result.get("status")
        if status in (401, 403):
            raise AuthenticationError(
                f"Splunk REST API authentication failed (HTTP {status}): {result.get('detail')}"
            )
        raise RuntimeError(f"Splunk REST API error ({result.get('stage')}, HTTP {status}): {result.get('detail')}")

    return result


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deploy an SSH Sentinel Dashboard Studio JSON file to Splunk."
    )
    parser.add_argument(
        "--dashboard-file",
        type=Path,
        default=Path(__file__).resolve().parent / "ssh_sentinel_soc_overview.json",
        help="Path to the Dashboard Studio JSON definition.",
    )
    parser.add_argument(
        "--view-name",
        default="ssh_sentinel_soc_overview",
        help="Splunk view ID (URL slug) to create or update.",
    )
    parser.add_argument("--app", default="search", help="Target Splunk app context.")
    parser.add_argument("--owner", default="nobody", help="Splunk knowledge object owner.")
    parser.add_argument(
        "--mode",
        choices=("docker-rest", "rest", "web"),
        default=os.environ.get("SPLUNK_API_MODE", "docker-rest"),
        help="Deployment transport: 'docker-rest' (official 8089 inside container), 'rest' (8089), or 'web' (8000 proxy).",
    )
    parser.add_argument(
        "--container",
        default=os.environ.get("SPLUNK_CONTAINER", DEFAULT_CONTAINER),
        help="Splunk Docker container name for --mode docker-rest.",
    )
    parser.add_argument(
        "--sudo",
        action="store_true",
        help="Prefix docker exec with sudo (avoids modifying Docker group permissions).",
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("SPLUNK_URL", "http://127.0.0.1:8000"),
        help="Splunk base URL for --mode rest or --mode web.",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification for self-signed lab certificates.",
    )
    parser.add_argument(
        "--ca-cert",
        default=os.environ.get("SPLUNK_CA_CERT"),
        help="Optional CA bundle path for TLS verification.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate dashboard JSON and render XML without contacting Splunk.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    definition = load_and_validate_definition(args.dashboard_file)
    xml_payload = build_studio_xml(definition, theme="dark")

    if args.dry_run:
        print(f"[DRY-RUN] Validated {args.dashboard_file.name} ({len(xml_payload)} bytes XML).")
        print(f"[DRY-RUN] Mode: {args.mode} | Target view: {args.owner}/{args.app}/data/ui/views/{args.view_name}")
        return 0

    token = os.environ.get("SPLUNK_TOKEN")
    username = os.environ.get("SPLUNK_USERNAME")
    password = os.environ.get("SPLUNK_PASSWORD")

    if not token and not username:
        username = input("Splunk username: ").strip()
    if not token and not password:
        password = getpass.getpass("Splunk password: ")

    try:
        if args.mode == "docker-rest":
            result = deploy_via_docker_rest(
                container=args.container,
                use_sudo=args.sudo,
                owner=args.owner,
                app=args.app,
                view_name=args.view_name,
                xml_payload=xml_payload,
                token=token,
                username=username,
                password=password,
            )
            version_str = result["version"]
            if parse_version(version_str) < MIN_STUDIO_VERSION:
                raise RuntimeError(
                    f"Splunk {version_str} does not support Dashboard Studio v2 (requires >= 8.2)."
                )
            print(f"Connected to Splunk {version_str} (serverName={result['serverName']})")
            print(f"Dashboard '{args.view_name}' successfully {result['action']} in app '{args.app}'.")
            return 0

        verify_tls: bool | str = False if args.insecure else (args.ca_cert or True)
        client = SplunkClient(args.url, mode=args.mode, verify_tls=verify_tls)
        client.authenticate(token=token, username=username, password=password)

        info = client.get_server_info()
        version_str = str(info.get("version", "0.0"))
        print(f"Connected to Splunk {version_str} (serverName={info.get('serverName', 'unknown')})")
        if parse_version(version_str) < MIN_STUDIO_VERSION:
            raise RuntimeError(
                f"Splunk {version_str} does not support Dashboard Studio v2 (requires >= 8.2)."
            )

        action = client.deploy_view(args.owner, args.app, args.view_name, xml_payload)
        print(f"Dashboard '{args.view_name}' successfully {action} in app '{args.app}'.")
        return 0
    except (AuthenticationError, PermissionError, requests.RequestException, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

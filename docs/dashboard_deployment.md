# SSH Sentinel - SOC Dashboard Deployment

## Overview

The SOC dashboard is defined using Splunk Dashboard Studio v2 (`<dashboard version="2" theme="dark">`) in [ssh_sentinel_soc_overview.json](file:///home/harshitpahuja/Desktop/SSH-Sentinel/dashboards/ssh_sentinel_soc_overview.json) and deployed via [deploy_dashboard.py](file:///home/harshitpahuja/Desktop/SSH-Sentinel/dashboards/deploy_dashboard.py).

## Included Panels

- **KPI Cards**: Weighted failed SSH password attempts, successful password logins, unique source IPs, and unconfirmed detection rule matches.
- **Authentication Activity Timeline**: Timechart comparing weighted failed attempts against successful logins (`minspan=5m`).
- **Detection Severity Distribution**: Breakdown of rule matches by severity (`high`, `medium`).
- **Most Targeted Usernames & Top Failure Sources**: Top 10 targets and source IPs ranked by weighted failed attempts, retaining raw log row counts.
- **Detection Results Across All Four Rules**: Unified view of `SSH-SENTINEL-001` through `SSH-SENTINEL-004` with weighted compressed-log counting. For historical dashboard queries, `SSH-SENTINEL-003` omits the scheduled-alert `addinfo`/`info_max_time` filter so matches across the selected time range remain visible.
- **Triggered Scheduled Alerts**: Queries `index=_audit action=alert_fired` to separate actual fired alerts from ad-hoc/historical detection matches and analyst-confirmed compromises.
- **Global Time Range Selector**: Bound to `$global_time.earliest$` and `$global_time.latest$`.

## Connectivity & Security Controls

- **Recommended (`--mode docker-rest`)**: Executes against the official Splunk REST API (`https://127.0.0.1:8089`) *inside* the existing `ssh-sentinel-splunk` container via `docker exec -i` using `/opt/splunk/bin/splunk cmd python3` (with `--sudo` if the host user is not in the `docker` group). Port `8089` is never exposed on the host and Docker group permissions are not modified.
- **Direct REST option (`--mode rest`)**: Use `--mode rest --url https://<splunk-mgmt-host>:8089` when port `8089` is already reachable on a trusted interface.
- **Splunk Web proxy (`--mode web`)**: Available as a fallback via `http://127.0.0.1:8000`, though `docker-rest` is more reliable across Splunk Web CSRF/session configurations.
- **No hardcoded credentials**: Supply `SPLUNK_TOKEN` or `SPLUNK_USERNAME`/`SPLUNK_PASSWORD` via environment variables, or enter them interactively (passed over stdin, never in CLI arguments).
- **Preserves existing alerts**: Only creates or updates the target `data/ui/views` object.

## Deployment Commands

1. Offline validation (`--dry-run`):

   ```bash
   python3 dashboards/deploy_dashboard.py --dry-run
   ```

2. Deploy via official Splunk REST API inside `ssh-sentinel-splunk` (recommended):

   ```bash
   python3 dashboards/deploy_dashboard.py --mode docker-rest --sudo
   ```

3. Deploy via direct Splunk REST API (if `8089` is reachable):

   ```bash
   export SPLUNK_TOKEN="your_bearer_token"
   python3 dashboards/deploy_dashboard.py --mode rest --url https://127.0.0.1:8089 --ca-cert /path/to/ca.pem
   ```

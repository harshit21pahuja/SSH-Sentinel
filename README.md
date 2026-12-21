# SSH Sentinel

### SSH Threat Detection and Automated Incident Response using Splunk

## Project Overview

SSH Sentinel is a cybersecurity project simulating a Security Operations Center (SOC) pipeline for detecting, prioritizing, investigating, and responding to SSH authentication attacks in an isolated lab environment.

## Architecture

```mermaid
flowchart LR
    U["Ubuntu SSH Server (192.168.43.10)"] -->|"Splunk UF (TCP 9997)"| S["Splunk Enterprise Docker (192.168.43.1)"]
    S -->|"index=ssh_sentinel / linux_secure"| D["SPL Detections (01-04)"]
    D -->|"Dashboard Studio v2"| UI["SOC Dashboard (127.0.0.1:8000)"]
    D -->|"Detection Export"| E["Enrichment & Risk Scorer (enrichment/)"]
    E -->|"Allowlist + Risk >= 70"| R["Automated Response & TTL Rollback (response/)"]
    E -->|"Timeline + MTTD/MTTR"| IR["Incident Reports (incident-reports/)"]
    R --> IR
```

See [architecture/ssh_sentinel_architecture.md](architecture/ssh_sentinel_architecture.md) for network and security boundaries.

## SOC Dashboard Preview

![SSH Sentinel SOC Overview](screenshots/01_soc_dashboard_overview.png)

![SSH Sentinel Detection Results and Triggered Alerts](screenshots/02_soc_detections_and_alerts.png)

## Detection Coverage & MITRE ATT&CK Mapping

| Rule ID | Detection | MITRE Technique | Tactic | Validation Status |
|---|---|---|---|---|
| `SSH-SENTINEL-001` | [SSH Brute Force](detections/01_ssh_bruteforce.spl) | `T1110.001` | Credential Access | Live lab & offline tested ([report](tests/01_ssh_bruteforce_validation.md)) |
| `SSH-SENTINEL-002` | [SSH Password Spraying](detections/02_ssh_password_spraying.spl) | `T1110.003` | Credential Access | Live lab & offline tested ([report](tests/02_ssh_password_spraying_validation.md)) |
| `SSH-SENTINEL-003` | [Successful Login After Failures](detections/03_ssh_success_after_failures.spl) | `T1078` | Credential Access / Initial Access | Live lab & offline tested ([report](tests/03_ssh_success_after_failures_validation.md)) |
| `SSH-SENTINEL-004` | [Low-and-Slow SSH Brute Force](detections/04_ssh_low_and_slow.spl) | `T1110.001` | Credential Access | Partially validated ([report](tests/04_ssh_low_and_slow_validation.md)) |

## Lab Environment

| System | Role | IP Address |
|---|---|---|
| Kali Linux | Host, Splunk Docker host, security testing | `192.168.43.1` |
| Ubuntu Server 24.04 LTS | Monitored SSH Server | `192.168.43.10` |
| Splunk Enterprise 10.6.2.5 (Docker) | SIEM (`index=ssh_sentinel`, `sourcetype=linux_secure`) | `192.168.43.1:9997` (Forwarder), `127.0.0.1:8000` (Web) |

Network: `192.168.43.0/24` (Host-only, DHCP disabled). All security testing is restricted to the authorized local laboratory environment.

## Quick Start & Reproducible Dry-Run Demo

1. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the offline test suite and Dashboard Studio validation:
   ```bash
   python3 -m pytest -v tests/
   python3 dashboards/deploy_dashboard.py --dry-run
   ```
3. Run the end-to-end dry-run pipeline (synthetic logs -> detection -> enrichment -> allowlist-guarded dry-run response -> incident report):
   ```bash
   python3 scripts/run_e2e_demo.py
   ```
4. Deploy the SOC dashboard to `ssh-sentinel-splunk` without exposing port `8089` (see [docs/dashboard_deployment.md](docs/dashboard_deployment.md)):
   ```bash
   python3 dashboards/deploy_dashboard.py --mode docker-rest --sudo
   ```

## Development Status & Validation Boundaries

- **Phase 1 — Infrastructure & NTP Sync**: **Live-validated** ([docs/time_synchronization.md](docs/time_synchronization.md)).
- **Phase 2 — SPL Detections & SOC Dashboard**:
  - `SSH-SENTINEL-001`–`003`: **Live-validated** in lab and offline-tested.
  - `SSH-SENTINEL-004` (Low-and-Slow): **Deployed** (`contains_makeresults=false`, `5 * * * *`, `-1h@h` to `@h` on 2026-12-22), **offline-tested**, and **partially live-validated** (`historical_matches_7d=0` reported prior to fixing `search/jobs` oneshot parsing; scheduled indexed positive test pending).
  - SOC Dashboard: **Deployed & live-verified** on Splunk `10.6.2.5` ([docs/dashboard_deployment.md](docs/dashboard_deployment.md)).
- **Phase 3 — Enrichment & Risk Scoring**: **Implemented & offline-tested** ([docs/enrichment_and_risk_scoring.md](docs/enrichment_and_risk_scoring.md)). Uses local synthetic IOCs (`feed_type: synthetic_test_ioc`), not live external threat feeds.
- **Phase 4 — Automated Response & TTL Rollback**: **Implemented & offline-tested** with mocked firewall runners ([docs/incident_response.md](docs/incident_response.md)). Live `ufw`/`iptables` execution and `systemd` timer activation are intentionally disabled pending explicit operator approval.
- **Phase 5 — Incident Reporting & CI**: **Implemented & offline-tested** ([incident-reports/generate_report.py](incident-reports/generate_report.py), [.github/workflows/ci.yml](.github/workflows/ci.yml); GitHub Actions passed 30/30 tests at `5f15eee`).

See [docs/final_validation_report.md](docs/final_validation_report.md) for the complete implemented / offline-tested / deployed / live-validated matrix and known limitations.

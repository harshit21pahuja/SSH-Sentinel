# SSH Sentinel

### SSH Threat Detection and Automated Incident Response using Splunk

## Project Overview

SSH Sentinel is a cybersecurity project designed to simulate
a Security Operations Center (SOC) environment for detecting,
investigating, and responding to SSH authentication attacks.

## Objectives

- Collect and analyze Linux SSH authentication logs.
- Detect brute-force and password-spraying attacks.
- Identify suspicious successful logins following failed attempts.
- Correlate security events using Splunk SPL.
- Implement explainable risk-based alert prioritization.
- Automate incident response with safety controls.
- Build an interactive SOC monitoring dashboard.
- Evaluate detection accuracy and response effectiveness.

## Planned Differentiating Features

- Multi-pattern SSH attack detection
- Low-and-slow attack detection
- Behavioral anomaly detection
- Risk-based incident prioritization
- Threat intelligence enrichment
- Automated incident response with IP allowlisting
- Temporary blocking and automatic rollback
- Incident timeline reconstruction
- MITRE ATT&CK mapping
- False-positive analysis
- MTTD and MTTR measurement
- Reproducible detection testing

## Technology Stack

- Splunk Enterprise
- Splunk Universal Forwarder
- Ubuntu Server 24.04 LTS
- Kali Linux
- Python
- Bash
- OpenSSH
- VirtualBox
- Docker
- Git and GitHub

## Lab Environment

| System | Role | IP Address |
|--------|------|------------|
| Kali Linux | Host and security testing | 192.168.43.1 |
| Ubuntu Server | SSH Server | 192.168.43.10 |
| Splunk Enterprise (Docker) | SIEM | 192.168.43.1:9997 |

Network: 192.168.43.0/24
Network Mode: Host-only
DHCP: Disabled

All security testing is restricted to the authorized
local laboratory environment.

## Development Status

- **Phase 1 — Infrastructure & Time Synchronization**: Completed ([time_synchronization.md](file:///home/harshitpahuja/Desktop/SSH-Sentinel/docs/time_synchronization.md))
- **Phase 2 — SPL Detection Rules & SOC Dashboard**: Implemented (`detections/01`–`04`, `dashboards/`); `01`–`03` validated, `04` pending scheduled positive verification, polished dashboard ready for redeploy
- **Phase 3 — Threat Intel Enrichment & Risk Scoring**: Implemented & offline-tested (`enrichment/`, [enrichment_and_risk_scoring.md](file:///home/harshitpahuja/Desktop/SSH-Sentinel/docs/enrichment_and_risk_scoring.md))
- **Phase 4 — Automated Incident Response & TTL Rollback**: Implemented & offline-tested (`response/`, [incident_response.md](file:///home/harshitpahuja/Desktop/SSH-Sentinel/docs/incident_response.md))
- **Phase 5 — Incident Reporting, MITRE ATT&CK & MTTD/MTTR**: Implemented & offline-tested (`incident-reports/`, `architecture/`)

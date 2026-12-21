# SSH Sentinel - System Architecture

## End-to-End Pipeline

```mermaid
flowchart LR
    U["Ubuntu SSH Server (192.168.43.10)"] -->|"Splunk Universal Forwarder (TCP 9997)"| S["Splunk Enterprise Docker (192.168.43.1)"]
    S -->|"index=ssh_sentinel / linux_secure"| D["SPL Detections (01-04)"]
    D -->|"Dashboard Studio v2"| UI["SOC Dashboard (127.0.0.1:8000)"]
    D -->|"Detection Export"| E["Enrichment & Risk Scorer (enrichment/)"]
    E -->|"Allowlist + Risk >= 70"| R["Automated Response & TTL Rollback (response/)"]
    E -->|"Timeline + MTTD/MTTR"| IR["Incident Reports (incident-reports/)"]
    R --> IR
```

## Network & Security Boundaries

- **Host-only lab network**: `192.168.43.0/24` (Kali `192.168.43.1`, Ubuntu `192.168.43.10`).
- **Time synchronization**: Kali Chrony NTP server (`UDP 123`) -> Ubuntu `systemd-timesyncd` ([time_synchronization.md](file:///home/harshitpahuja/Desktop/SSH-Sentinel/docs/time_synchronization.md)).
- **Splunk management API**: Port `8089` remains unexposed on the host; dashboard deployment uses `docker exec` via `/opt/splunk/bin/splunk cmd python3`.
- **Response safety**: Dry-run by default, strict `allowlist.json` enforcement, and TTL-based automatic rollback.

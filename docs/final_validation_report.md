# SSH Sentinel - Final Validation Report

Date: 2026-12-22

## Validation Matrix (Offline vs. Live)

| Component | Offline Validation | Live Lab Validation | Evidence / Notes |
|---|---|---|---|
| NTP Time Synchronization | N/A | **PASS** | Chrony (`192.168.43.1`) -> `systemd-timesyncd` (`192.168.43.10`), `-12 us` offset ([time_synchronization.md](time_synchronization.md)) |
| `SSH-SENTINEL-001` (Brute Force) | **PASS** | **PASS** | Weighted compressed-log counting verified ([01_ssh_bruteforce_validation.md](../tests/01_ssh_bruteforce_validation.md)) |
| `SSH-SENTINEL-002` (Password Spraying) | **PASS** | **PASS** | 5-user spray & compressed-log regression verified ([02_ssh_password_spraying_validation.md](../tests/02_ssh_password_spraying_validation.md)) |
| `SSH-SENTINEL-003` (Login After Failures) | **PASS** | **PASS** | Chronological `streamstats` correlation verified ([03_ssh_success_after_failures_validation.md](../tests/03_ssh_success_after_failures_validation.md)) |
| `SSH-SENTINEL-004` (Low-and-Slow) | **PASS** | **PARTIAL** | Synthetic & boundary tests pass; Splunk saved alert still uses `| makeresults` test query ([04_ssh_low_and_slow_validation.md](../tests/04_ssh_low_and_slow_validation.md)) |
| SOC Dashboard Studio v2 | **PASS** | **PASS** | Deployed via `--mode docker-rest --sudo` to Splunk `10.6.2.5`; live data verified on `Last 7 days` window ([dashboard_deployment.md](dashboard_deployment.md)) |
| Enrichment & Risk Scoring | **PASS** | **N/A (Offline)** | Tested against synthetic IOCs and malformed inputs; no external threat-intel API configured |
| Automated Response & TTL Rollback | **PASS** | **Pending Approval** | Tested with mocked `ufw`/`iptables` runners, state isolation, locking, and rollback failure handling; live firewall execution & systemd timer not activated |
| Incident Reporting & E2E Demo | **PASS** | **N/A (Offline)** | Verified timeline reconstruction, MTTD/MTTR (`Unavailable` when missing), and `scripts/run_e2e_demo.py` |

## Known Limitations

- **Detection vs. Compromise**: High-risk scores and `SSH-SENTINEL-003` matches indicate investigation priority, never confirmed compromise.
- **Compressed Log Timestamps**: `sshd` `message repeated N times` lines do not preserve individual attempt timestamps.
- **Live Firewall Execution**: Disabled by default (`dry_run=True`); requires explicit `--execute --confirm-live-firewall` and root privileges on the SSH server.

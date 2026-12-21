# SSH Sentinel - Final Validation Report

Date: 2026-12-22

## Validation Matrix (Implemented vs. Offline-Tested vs. Deployed vs. Live-Validated)

| Component | Implemented | Offline-Tested | Deployed | Live-Validated | Evidence / Notes |
|---|---|---|---|---|---|
| NTP Time Synchronization | Yes | N/A | Yes | **PASS** | Chrony (`192.168.43.1`) -> `systemd-timesyncd` (`192.168.43.10`), `-12 us` offset ([time_synchronization.md](time_synchronization.md)) |
| `SSH-SENTINEL-001` (Brute Force) | Yes | **PASS** | Yes | **PASS** | Weighted compressed-log counting verified ([01_ssh_bruteforce_validation.md](../tests/01_ssh_bruteforce_validation.md)) |
| `SSH-SENTINEL-002` (Password Spraying) | Yes | **PASS** | Yes | **PASS** | 5-user spray & compressed-log regression verified ([02_ssh_password_spraying_validation.md](../tests/02_ssh_password_spraying_validation.md)) |
| `SSH-SENTINEL-003` (Login After Failures) | Yes | **PASS** | Yes | **PASS** | Chronological `streamstats` correlation verified ([03_ssh_success_after_failures_validation.md](../tests/03_ssh_success_after_failures_validation.md)) |
| `SSH-SENTINEL-004` (Low-and-Slow) | Yes | **PASS** | Yes | **PARTIAL** | Saved alert updated on 2026-12-22 (`contains_makeresults=false`, `5 * * * *`, `-1h@h` to `@h`); `historical_matches_7d=0` reported prior to fixing `search/jobs` oneshot parsing. Previous 13 `alert_fired` records (`2026-12-19`–`20`) were synthetic `\| makeresults` test artifacts ([04_ssh_low_and_slow_validation.md](../tests/04_ssh_low_and_slow_validation.md)) |
| SOC Dashboard Studio v2 | Yes | **PASS** | Yes | **PASS** | Deployed via `--mode docker-rest --sudo` to Splunk `10.6.2.5`; live data verified on `Last 7 days` window ([dashboard_deployment.md](dashboard_deployment.md)) |
| Enrichment & Risk Scoring | Yes | **PASS** | Local CLI | **N/A (Offline)** | Tested against synthetic IOCs (`feed_type: synthetic_test_ioc`) and malformed inputs; no external threat-intel API configured |
| Automated Response & TTL Rollback | Yes | **PASS** | No | **Not Executed** | Tested with mocked `ufw`/`iptables` runners, state isolation, `fcntl` locking, fail-closed host auth, and `rule_tag` enforcement; live execution & `systemd` timer disabled |
| Incident Reporting & E2E Demo | Yes | **PASS** | Local CLI | **N/A (Offline)** | Verified timeline reconstruction, MTTD/MTTR (`Unavailable` when missing), and `scripts/run_e2e_demo.py` |
| GitHub Actions CI | Yes | **PASS** | Yes | N/A | Passed 30/30 tests on `main` at commit `5f15eee` |

## Known Limitations

- **Detection vs. Compromise**: High-risk scores and `SSH-SENTINEL-003` matches indicate investigation priority, never confirmed compromise.
- **Compressed Log Timestamps**: `sshd` `message repeated N times` lines do not preserve individual attempt timestamps.
- **Low-and-Slow Live Positive**: `SSH-SENTINEL-004` requires a live/indexed positive test and re-verification with the fixed `search/jobs` (`exec_mode=oneshot`) updater.
- **Live Firewall Execution**: Disabled by default (`dry_run=True`); requires explicit `--execute --confirm-live-firewall` and root privileges on the SSH server.

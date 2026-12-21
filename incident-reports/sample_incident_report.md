# Incident Report: INC-SYNTHETIC-SAMPLE-001

- **Status**: Unconfirmed Detection / Investigation
- **Detections Correlated**: 3
- **Peak Risk Score**: 95/100
- **MTTD (seconds)**: 19.0
- **MTTR (seconds)**: Unavailable

## MITRE ATT&CK Mapping

| Rule ID | Technique ID | Technique | Tactic |
|---|---|---|---|
| SSH-SENTINEL-001 | T1110.001 | Brute Force: Password Guessing | Credential Access |
| SSH-SENTINEL-002 | T1110.003 | Brute Force: Password Spraying | Credential Access |
| SSH-SENTINEL-003 | T1078 | Valid Accounts (post-failure login correlation) | Credential Access / Initial Access |

## Timeline Reconstruction

- **2026-12-19 15:40:20 UTC**: Detection `SSH-SENTINEL-003` on `198.51.100.42` (user=`harshit`, risk=95, priority=critical)
- **2026-12-19 15:45:00 UTC**: Detection `SSH-SENTINEL-001` on `198.51.100.42` (user=`harshit`, risk=65, priority=high)
- **2026-12-19 15:50:00 UTC**: Detection `SSH-SENTINEL-002` on `192.0.2.25` (user=`guest1, guest2, guest3, guest4, guest5`, risk=50, priority=medium)

## Analyst Notes

- Generated from sanitized synthetic dataset (`datasets/synthetic_ssh_auth_samples.txt`) in dry-run evaluation mode; MTTR is marked `Unavailable` because no live response timestamp was recorded.
- Automated detections and high-risk scores indicate investigation priority, not confirmed compromise.

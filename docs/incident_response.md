# SSH Sentinel - Automated Incident Response and Rollback

## Overview

Phase 4 implements allowlist-guarded temporary SSH IP blocking and automatic TTL-based rollback under `response/`.

## Components

- [firewall.py](file:///home/harshitpahuja/Desktop/SSH-Sentinel/response/firewall.py): `FirewallBackend` supporting `ufw` and `iptables`/`ip6tables` using argument lists (`shell=False`) and strict IP validation (`ipaddress`), refusing loopback, unspecified, and multicast addresses.
- [responder.py](file:///home/harshitpahuja/Desktop/SSH-Sentinel/response/responder.py): `ResponseEngine` enforcing `enrichment/allowlist.json` (`suppress_auto_block`), risk-score thresholding (`min_risk_score`, default `70`), duplicate-block idempotency, TTL expiration (`default_ttl_seconds=900`), automatic rollback, and JSONL audit logging (`runtime/response_audit.jsonl`).
- [respond.py](file:///home/harshitpahuja/Desktop/SSH-Sentinel/response/respond.py): CLI defaulting to **dry-run** unless `--execute` is explicitly passed.

## Safety Controls

1. **Dry-run by default**: No firewall rules are modified without `--execute`.
2. **Mandatory allowlist check**: Entries with `suppress_auto_block: true` (loopback, `192.168.43.10/32`) are never blocked regardless of risk score.
3. **Protected address refusal**: Loopback, multicast, unspecified, and malformed IPs are rejected before reaching the firewall backend.
4. **Automatic TTL rollback**: Every temporary block records `expires_at_utc` in `runtime/active_blocks.json` and is reverted by `--rollback-expired`.
5. **Audit trail**: Every skip, block, and rollback decision is appended to `runtime/response_audit.jsonl`.

## Usage

Dry-run evaluation against enriched detections:
```bash
python3 response/respond.py --input enriched.json
```

Roll back expired temporary blocks:
```bash
python3 response/respond.py --rollback-expired
```

Apply live `ufw` blocks (requires root/`sudo` on the SSH target host):
```bash
sudo python3 response/respond.py --input enriched.json --backend ufw --ttl-seconds 900 --execute
```

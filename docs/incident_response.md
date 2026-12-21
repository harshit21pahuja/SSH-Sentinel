# SSH Sentinel - Automated Incident Response and Rollback

## Overview

Phase 4 implements allowlist-guarded temporary SSH IP blocking and automatic TTL-based rollback under `response/`.

## Components

- [firewall.py](../response/firewall.py): `FirewallBackend` supporting `ufw` and `iptables`/`ip6tables` using argument lists (`shell=False`), strict IP validation (`ipaddress`), and `ssh-sentinel-block` rule tagging.
- [responder.py](../response/responder.py): `ResponseEngine` enforcing `enrichment/allowlist.json` (`suppress_auto_block`), isolated live (`runtime/active_blocks.json`) vs. simulated (`runtime/simulated_blocks.json`) state, atomic file writes with `fcntl` locking, target-host verification, original-backend rollback, and JSONL audit logging (`runtime/response_audit.jsonl`).
- [respond.py](../response/respond.py): CLI defaulting to **dry-run** (`--execute` additionally requires `--confirm-live-firewall`).
- [ssh-sentinel-rollback.service](../response/systemd/ssh-sentinel-rollback.service) & [ssh-sentinel-rollback.timer](../response/systemd/ssh-sentinel-rollback.timer): Periodic 60-second `Persistent=true` systemd timer for automatic TTL rollback (not activated by default).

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

Apply live `ufw` blocks (requires root/`sudo` and explicit `--confirm-live-firewall` approval):
```bash
sudo python3 response/respond.py --input enriched.json --backend ufw --ttl-seconds 900 --execute --confirm-live-firewall
```

## Periodic TTL Rollback (systemd)

Unit files are provided in `response/systemd/` (not activated automatically):
```bash
sudo cp response/systemd/ssh-sentinel-rollback.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ssh-sentinel-rollback.timer
```

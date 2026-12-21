# SSH Sentinel - Enrichment and Risk-Based Prioritization

## Overview

Phase 3 adds offline-first threat intelligence enrichment, MITRE ATT&CK mapping, IP allowlist safety checks, and explainable risk scoring under `enrichment/`.

## Components

- [allowlist.json](file:///home/harshitpahuja/Desktop/SSH-Sentinel/enrichment/allowlist.json): CIDR allowlist with `suppress_auto_block` and `risk_delta` controls. Loopback addresses and the monitored Ubuntu SSH target (`192.168.43.10/32`) are protected from auto-blocking, while the Kali testing host (`192.168.43.1`) is intentionally left un-suppressed so lab attack simulations remain detectable.
- [ioc_feeds.json](file:///home/harshitpahuja/Desktop/SSH-Sentinel/enrichment/ioc_feeds.json): Local threat-intelligence indicators (`cidr`, `source`, `category`, `confidence`).
- [mitre_mapping.py](file:///home/harshitpahuja/Desktop/SSH-Sentinel/enrichment/mitre_mapping.py): Maps `SSH-SENTINEL-001`..`004` to MITRE ATT&CK techniques (`T1110.001`, `T1110.003`, `T1078`).
- [threat_intel.py](file:///home/harshitpahuja/Desktop/SSH-Sentinel/enrichment/threat_intel.py): IP scope classification (`loopback`, `private_rfc1918`, `documentation_test_net`, `public`), allowlist lookup, and IOC matching.
- [risk_scorer.py](file:///home/harshitpahuja/Desktop/SSH-Sentinel/enrichment/risk_scorer.py): Computes a clamped `0`–`100` risk score with an explicit `score_breakdown` list, priority tier (`low`, `medium`, `high`, `critical`), and `recommended_action`. Sets `confirmed_compromise: false` on all rule matches because automated scoring indicates investigation priority, not confirmed compromise.
- [enrich_alerts.py](file:///home/harshitpahuja/Desktop/SSH-Sentinel/enrichment/enrich_alerts.py): CLI supporting JSON (including Splunk `{"results": [...]}` exports) and CSV input/output, sorted by descending `risk_score`.

## Explainable Risk Scoring Model

| Factor | Points |
|---|---|
| Base rule (`001` / `002` / `004` / `003`) | `+40` / `+45` / `+50` / `+70` |
| Weighted failures (`5-9` / `10-19` / `20+`) | `+5` / `+10` / `+15` |
| Privileged target username (`root`, `admin`, `ubuntu`, etc.) | `+10` |
| Local IOC match (`confidence >= 75` / `< 75`) | `+20` / `+10` |
| Allowlist risk modifier | `risk_delta` (e.g. `-30` for loopback) |

Priority tiers: `critical` (`>= 80`), `high` (`>= 60`), `medium` (`>= 35`), `low` (`< 35`).

## Usage

```bash
python3 enrichment/enrich_alerts.py --input detections.json --output-format json
```

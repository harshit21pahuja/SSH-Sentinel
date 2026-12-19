# Low-and-Slow SSH Brute Force - Validation

Date: 2026-12-19
Detection ID: SSH-SENTINEL-004
Status: PARTIALLY VALIDATED

## Test Results

- Historical negative test: PASS
- Synthetic positive test: PASS
- Synthetic short-burst negative test: PASS
- Scheduled alert configuration: Created and enabled
- Controlled lab positive test: Pending
- Scheduled positive alert validation: Pending

## Synthetic Evidence

- Source IP: 192.0.2.25
- Failed attempts: 8
- Active intervals: 4
- Maximum failures per interval: 2
- Duration: 31.17 minutes
- Severity: Medium

## Scheduling

- Cron: 5 * * * *
- Earliest: -1h@h
- Latest: @h

## Limitations

- Fixed one-hour windows
- Possible overlap with brute force detection
- Lab thresholds require production tuning
- Synthetic results do not demonstrate a real compromise

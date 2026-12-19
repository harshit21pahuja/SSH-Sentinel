# SSH Password Spraying Detection - Validation

Date: 2026-12-19
Detection ID: SSH-SENTINEL-002
Status: PASS

## Test Results

- Negative test: 6 failures against one username, no detection
- Synthetic positive test: 5 distinct usernames, detection triggered
- Controlled lab test: 5 failures across 5 usernames, detection triggered
- Scheduled alert test: PASS

## Alert Evidence

- Source IP: 192.168.43.1
- Target host: ssh-sentinel-server
- Failed attempts: 5
- Targeted users: 5
- Maximum attempts per user: 1
- Severity: Medium
- Event window: 15:05-15:10 UTC
- Alert triggered: 15:13:00 UTC

## Limitations

- Fixed 5-minute detection windows
- Baseline threshold of 5 distinct usernames
- Maximum 3 failures per username
- Possible false positives and missed mixed attack patterns
- Logs cannot confirm whether the same password was reused
- Controlled lab simulation, not a real compromise

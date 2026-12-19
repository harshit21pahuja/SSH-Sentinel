# SSH Brute Force Detection - Validation

Date: 2026-12-19
Detection ID: SSH-SENTINEL-001
Status: PASS

## Test Results

- Negative test: 2 failed attempts, no detection
- Synthetic positive test: 5 attempts, detection triggered
- Controlled lab test: 6 failed attempts, detection triggered
- Scheduled alert test: PASS

## Alert Evidence

- Source IP: 192.168.43.1
- Target host: ssh-sentinel-server
- Username: sentinel_test
- Failed attempts: 6
- Severity: Medium
- Alert triggered: 07:32:01 UTC

## Limitations

- Fixed 5-minute detection windows
- Baseline threshold of 5 failed attempts
- Possible false positives
- Controlled lab simulation, not a real compromise

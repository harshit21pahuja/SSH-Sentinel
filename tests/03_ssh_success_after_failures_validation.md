# Successful SSH Login After Repeated Failures - Validation

Date: 2026-12-19
Detection ID: SSH-SENTINEL-003
Status: PASS

## Test Results

- Historical correlation test: PASS
- Negative threshold test: PASS
- Synthetic correlation test: PASS
- Repeated successful login prevention: PASS
- Compressed authentication log handling: PASS
- Controlled lab test: PASS
- Scheduled alert: PASS

## Alert Evidence

- Source IP: 192.168.43.1
- Target host: ssh-sentinel-server
- Username: harshit
- Prior failures: 5
- Authentication result: Accepted
- Severity: High
- Login timestamp: 15:44:07 UTC
- Alert timestamp: 15:49:00 UTC
- Detection latency: approximately 293 seconds

## Engineering Improvements

- Chronological authentication correlation
- Rolling five-minute detection window
- Failure count reset after successful authentication
- Weighted counting of compressed log messages
- Non-overlapping alert result windows

## Scheduling

- Cron: 4,9,14,19,24,29,34,39,44,49,54,59 * * * *
- Earliest: -14m@m
- Latest: -4m@m

## Limitations

- Compressed logs do not preserve individual attempt timestamps.
- Threshold is a lab baseline, not a production baseline.
- High severity indicates investigation priority, not confirmed compromise.
- Delayed log ingestion or unavailable scheduler may cause missed detections.
- For historical searches, omit the addinfo and info_max_time filter.

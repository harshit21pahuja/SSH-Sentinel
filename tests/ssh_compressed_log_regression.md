# Compressed SSH Log Regression Testing

Date: 2026-12-19

## Root Cause

Repeated SSH authentication events were compressed into summary
messages. Counting log rows underestimated actual failed attempts.

## Fix

Extract repeated-message counts and use weighted aggregation.
Retain raw log row counts for investigation.

## Observed Results

Detection 01:
- Previous two detections retained.
- Two additional detections recovered.
- Four log rows correctly represented five failures.

Detection 02:
- Both previous password spraying detections retained.
- Five distinct usernames correctly identified.

## Validation Scope

- Historical log regression: PASS
- Fresh scheduled regression for patched rules: Pending
- Compressed-log spraying threshold edge cases: Pending

## Limitations

Individual timestamps of compressed attempts cannot be recovered.

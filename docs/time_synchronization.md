# SSH Sentinel - Time Synchronization

## Problem

Following host suspension, the Ubuntu VM clock drifted by
approximately 6 hours and 43 minutes.

Authentication events appeared outside the expected Splunk
search windows. Scheduler lag was also observed.

## Solution

Configure the Kali host as an NTP server using Chrony.
Configure the isolated Ubuntu VM to synchronize with Kali
through the host-only network.

## Architecture

External NTP Sources -> Kali Chrony -> Ubuntu systemd-timesyncd

- Kali host: 192.168.43.1
- Ubuntu VM: 192.168.43.10
- NTP transport: UDP 123
- Guest Internet access is not required.

## Configuration Files

- configs/time-sync/chrony.conf
- configs/time-sync/timesyncd.conf

## Deployment Paths

Kali:
/etc/chrony/conf.d/ssh-sentinel.conf

Ubuntu:
/etc/systemd/timesyncd.conf.d/ssh-sentinel.conf

## Security Controls

- Chrony listens on the host-only interface.
- NTP access is restricted to the Ubuntu VM.
- No public NTP service is intentionally exposed.

## Verification

Date: 2026-12-19

- Host Chrony leap status: Normal
- Guest clock synchronized: Yes
- Guest measured offset: -12 microseconds
- NTP packets received: 70
- Maximum guest polling interval: 64 seconds

## Limitations

- Historical incorrect timestamps are not automatically repaired.
- Post-configuration suspend/resume and reboot testing remain pending.
- Monitoring is unavailable while the host is suspended.
- Measured clock offset is not a guarantee of future accuracy.

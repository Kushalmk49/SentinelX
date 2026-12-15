# Phase 2: Linux Real-Time Authentication Log Monitoring

## Objective
Monitor Linux authentication logs in real time and detect
potential SSH brute-force login activity.

## Implementation

### 1. Authentication Log Collector
- Reads Linux authentication log entries from `/var/log/auth.log`.
- Extracts timestamps, usernames, source IP addresses and ports.
- Identifies failed login and invalid user events.
- Ignores unrelated log entries.

### 2. Real-Time Log Monitoring
- Continuously monitors authentication logs.
- Processes newly generated log entries.
- Displays structured authentication events.
- Handles permission errors and graceful shutdown.

### 3. Brute-Force Detection
- Tracks failed login attempts independently by source IP.
- Uses a rolling 5-minute detection window.
- Triggers a HIGH severity alert after 5 failed attempts.
- Implements a 5-minute per-IP alert cooldown.
- Ignores invalid-user events when counting failed attempts
  to avoid double-counting SSH authentication attempts.

## Validation

### Automated Testing
- Collector parsing tests passed.
- Live brute-force detector tests passed.
- Existing detection engine tests passed.
- Total: 17 automated tests passed.

### Live SSH Testing
- Generated controlled failed SSH login attempts against localhost.
- SentinelX detected 5 failed attempts from 127.0.0.1.
- Generated one HIGH severity brute-force alert.
- Generated another batch of 5 failed attempts.
- Confirmed that the cooldown suppressed a repeated alert.

## Result
The Linux authentication monitoring and real-time
brute-force detection functionality was implemented
and successfully tested in the WSL Ubuntu environment.

# Phase 3 – Suspicious IP and Network Activity Detection

## 1. Objective

The objective of Phase 3 was to extend SentinelX with network monitoring and detection capabilities to identify potentially suspicious connection activity.

## 2. Network Connection Collection

Implemented `src/network/network_collector.py` using the Python `psutil` library.

Features:
- Collects TCP connections visible on the local system.
- Processes only established connections.
- Captures source IP, source port, destination IP, destination port, timestamp, connection status and protocol.
- Handles permission and operating system errors.

**Limitation:** The collector takes snapshots of active connections. Short-lived connections and failed connection attempts may not be captured.

## 3. Repeated Connection Detection

Implemented `src/network/connection_detector.py`.

Detection rule:
- 15 or more connections from the same source IP within 60 seconds.
- Generates a HIGH-severity alert.
- Suppresses repeated alerts while the threshold remains reached.

## 4. Port Scan Detection

Implemented `src/network/port_scan_detector.py`.

Detection rule:
- 10 or more unique destination ports from the same source IP within 60 seconds.
- Generates a HIGH-severity alert.
- Suppresses repeated alerts while the threshold remains reached.

**Limitation:** Detection depends on connections visible to the collector. It does not currently detect every type of port scan, especially scans involving failed or very short-lived connections.

## 5. Network Analyzer

Implemented `src/network/network_analyzer.py`.

Features:
- Periodically collects active TCP connections.
- Compares snapshots to identify newly observed connections.
- Passes new events to both detection engines.
- Displays generated security alerts.
- Supports graceful shutdown using Ctrl+C.

## 6. Testing and Validation

Automated tests cover:
- Repeated connection detection.
- Port scan detection.
- Independent tracking of source IP addresses.
- Invalid and missing event data.
- Alert suppression.
- Network collector filtering.
- Permission-error handling.
- Network analyzer integration.

**Final test result: 35 tests passed.**

## 7. Phase 3 Outcome

Phase 3 established the initial network monitoring and detection layer of SentinelX. It extends the existing Linux authentication monitoring system with basic TCP connection analysis and suspicious activity alerts.

Future improvements can include packet-level monitoring, failed connection tracking, more advanced detection rules and integration with a centralized alert management system.

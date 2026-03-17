# Firewall Log Analyzer — CCNA/Security Study Tool

A Python tool that parses and analyzes firewall logs to detect suspicious traffic patterns. Demonstrates real-world security operations center (SOC) skills.

## Features

- Parse structured firewall log entries (timestamp, action, protocol, src, dst, reason)
- Summary report: permit/deny ratios, top IPs, protocol breakdown, deny reasons
- Threat detection: port scans, host sweeps, RDP brute force, Telnet use, SMB exposure
- Filter by PERMIT or DENY actions
- Load and analyze custom log files
- Pre-loaded realistic sample logs with embedded attack patterns

## Tech Stack

- Python 3
- `re` — log parsing with regex
- `collections.Counter` — traffic statistics
- Standard library only

## How to Run

```bash
python log_analyzer.py
```

## CCNA/Security Topics Covered

- Firewall ACL permit/deny logging
- Syslog format and log analysis
- Port scan and host sweep detection
- Brute force attack patterns
- Insecure protocols: Telnet (23), SMB (445), RDP without VPN (3389)
- Security Information and Event Management (SIEM) concepts
- Threat detection and incident response basics

## Sample Threats in Demo Logs

| Threat | Source IP | Description |
|--------|-----------|-------------|
| Telnet sweep | 203.0.113.5 | Scanning multiple hosts for Telnet |
| RDP brute force | 198.51.100.23 | Repeated RDP connection attempts |
| SMB exposure | 45.33.32.156 | External SMB access attempt |
| SSH scan | 203.0.113.99 | Unauthorized SSH attempt |

## What I Learned

- Regex-based log parsing
- Statistical analysis with Counter
- Network threat pattern recognition
- SOC analyst workflow simulation
- Real-world firewall log interpretation

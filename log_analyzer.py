"""
Firewall Log Analyzer — CCNA/Security Study Tool
Parses and analyzes simulated firewall logs to detect suspicious activity,
blocked connections, and traffic patterns. Demonstrates SIEM/log analysis concepts.
"""
import re
import random
from datetime import datetime, timedelta
from collections import Counter

# Simulated firewall log entry format:
# TIMESTAMP ACTION PROTOCOL SRC_IP:SRC_PORT -> DST_IP:DST_PORT REASON
SAMPLE_LOGS = """2024-03-15 08:01:23 PERMIT TCP 192.168.1.10:54123 -> 8.8.8.8:53 ACL_PERMIT
2024-03-15 08:01:45 PERMIT TCP 192.168.1.15:50234 -> 192.168.2.10:80 ACL_PERMIT
2024-03-15 08:02:01 DENY TCP 10.0.0.50:44321 -> 192.168.1.0:22 ACL_DENY_SSH
2024-03-15 08:02:15 PERMIT UDP 192.168.1.20:12345 -> 8.8.8.8:53 ACL_PERMIT
2024-03-15 08:03:00 DENY TCP 203.0.113.5:63421 -> 192.168.1.1:23 ACL_DENY_TELNET
2024-03-15 08:03:12 DENY TCP 203.0.113.5:63422 -> 192.168.1.2:23 ACL_DENY_TELNET
2024-03-15 08:03:14 DENY TCP 203.0.113.5:63423 -> 192.168.1.3:23 ACL_DENY_TELNET
2024-03-15 08:03:16 DENY TCP 203.0.113.5:63424 -> 192.168.1.4:23 ACL_DENY_TELNET
2024-03-15 08:03:18 DENY TCP 203.0.113.5:63425 -> 192.168.1.5:23 ACL_DENY_TELNET
2024-03-15 08:04:00 PERMIT TCP 192.168.1.30:55001 -> 10.10.0.5:443 ACL_PERMIT
2024-03-15 08:04:10 DENY ICMP 45.33.32.156:0 -> 192.168.1.1:0 ACL_DENY_ICMP
2024-03-15 08:04:45 PERMIT TCP 192.168.1.10:54124 -> 8.8.4.4:53 ACL_PERMIT
2024-03-15 08:05:00 DENY TCP 198.51.100.23:31337 -> 192.168.1.100:3389 ACL_DENY_RDP
2024-03-15 08:05:10 DENY TCP 198.51.100.23:31338 -> 192.168.1.101:3389 ACL_DENY_RDP
2024-03-15 08:05:20 DENY TCP 198.51.100.23:31339 -> 192.168.1.102:3389 ACL_DENY_RDP
2024-03-15 08:06:00 PERMIT TCP 192.168.1.50:60001 -> 172.16.0.10:8080 ACL_PERMIT
2024-03-15 08:06:30 DENY UDP 192.168.3.0:5353 -> 224.0.0.251:5353 ACL_DENY_MCAST
2024-03-15 08:07:00 PERMIT TCP 10.0.1.15:43210 -> 192.168.2.20:443 ACL_PERMIT
2024-03-15 08:07:15 DENY TCP 203.0.113.99:1337 -> 192.168.1.1:22 ACL_DENY_SSH
2024-03-15 08:08:00 PERMIT ICMP 192.168.1.1:0 -> 8.8.8.8:0 ACL_PERMIT
2024-03-15 08:08:30 DENY TCP 203.0.113.5:63430 -> 192.168.1.6:23 ACL_DENY_TELNET
2024-03-15 08:09:00 PERMIT TCP 192.168.1.10:54200 -> 93.184.216.34:80 ACL_PERMIT
2024-03-15 08:09:45 DENY TCP 45.33.32.156:44321 -> 192.168.1.50:445 ACL_DENY_SMB
2024-03-15 08:10:00 PERMIT UDP 192.168.1.1:123 -> 129.6.15.28:123 ACL_PERMIT
"""

LOG_PATTERN = re.compile(
    r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+'
    r'(PERMIT|DENY)\s+'
    r'(\w+)\s+'
    r'([\d.]+):(\d+)\s+->\s+([\d.]+):(\d+)\s+'
    r'(\S+)'
)

def parse_logs(log_text):
    """Parse firewall log lines into structured records."""
    entries = []
    for line in log_text.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        match = LOG_PATTERN.match(line)
        if match:
            entries.append({
                "timestamp": match.group(1),
                "action": match.group(2),
                "protocol": match.group(3),
                "src_ip": match.group(4),
                "src_port": int(match.group(5)),
                "dst_ip": match.group(6),
                "dst_port": int(match.group(7)),
                "reason": match.group(8),
            })
        else:
            print(f"  [WARN] Could not parse: {line}")
    return entries

def summary_report(entries):
    """Print overall traffic summary."""
    total = len(entries)
    permits = sum(1 for e in entries if e["action"] == "PERMIT")
    denies = total - permits

    print(f"\n  {'='*50}")
    print(f"  FIREWALL LOG SUMMARY")
    print(f"  {'='*50}")
    print(f"  Total entries    : {total}")
    print(f"  Permitted        : {permits} ({permits/total*100:.1f}%)")
    print(f"  Denied           : {denies} ({denies/total*100:.1f}%)")

    # Protocol breakdown
    proto_count = Counter(e["protocol"] for e in entries)
    print(f"\n  Protocol Breakdown:")
    for proto, count in proto_count.most_common():
        print(f"    {proto:<8} {count}")

    # Top source IPs
    src_ips = Counter(e["src_ip"] for e in entries)
    print(f"\n  Top 5 Source IPs:")
    for ip, count in src_ips.most_common(5):
        print(f"    {ip:<20} {count} connections")

    # Top deny reasons
    deny_reasons = Counter(e["reason"] for e in entries if e["action"] == "DENY")
    print(f"\n  Top Deny Reasons:")
    for reason, count in deny_reasons.most_common(5):
        print(f"    {reason:<25} {count}")

def detect_threats(entries):
    """Detect suspicious patterns in the logs."""
    print(f"\n  {'='*50}")
    print(f"  THREAT DETECTION")
    print(f"  {'='*50}")

    threats_found = False

    # Port scan detection: same src, many different dst IPs in short time
    denied_by_src = {}
    for e in entries:
        if e["action"] == "DENY":
            src = e["src_ip"]
            if src not in denied_by_src:
                denied_by_src[src] = []
            denied_by_src[src].append(e)

    for src_ip, events in denied_by_src.items():
        if len(events) >= 3:
            dst_ips = set(e["dst_ip"] for e in events)
            ports = set(e["dst_port"] for e in events)
            if len(dst_ips) >= 3:
                print(f"\n  [ALERT] Possible HOST SWEEP from {src_ip}")
                print(f"    Denied {len(events)} times targeting {len(dst_ips)} different IPs")
                threats_found = True
            elif len(ports) >= 3:
                print(f"\n  [ALERT] Possible PORT SCAN from {src_ip}")
                print(f"    Denied {len(events)} times on {len(ports)} different ports")
                threats_found = True

    # Telnet detection (insecure protocol)
    telnet_attempts = [e for e in entries if e["dst_port"] == 23]
    if telnet_attempts:
        print(f"\n  [WARN] Telnet (port 23) activity detected — {len(telnet_attempts)} attempts")
        print(f"    Telnet is unencrypted. Use SSH (port 22) instead!")
        threats_found = True

    # RDP brute force detection
    rdp_denied = [e for e in entries if e["dst_port"] == 3389 and e["action"] == "DENY"]
    if rdp_denied:
        rdp_sources = Counter(e["src_ip"] for e in rdp_denied)
        for src, count in rdp_sources.items():
            if count >= 2:
                print(f"\n  [ALERT] Possible RDP BRUTE FORCE from {src} ({count} attempts denied)")
                threats_found = True

    # SMB access attempts from external
    smb_denied = [e for e in entries if e["dst_port"] == 445 and e["action"] == "DENY"]
    if smb_denied:
        print(f"\n  [WARN] SMB (port 445) access denied from external — {len(smb_denied)} attempt(s)")
        print(f"    SMB should never be exposed to the internet!")
        threats_found = True

    if not threats_found:
        print("\n  No obvious threats detected in this log set.")

def filter_by_action(entries, action):
    """Filter logs by PERMIT or DENY."""
    filtered = [e for e in entries if e["action"] == action]
    print(f"\n  {action} entries ({len(filtered)} total):")
    print(f"  {'Timestamp':<22} {'Proto':<6} {'Source':<22} {'Destination':<22} {'Reason'}")
    print("  " + "-" * 90)
    for e in filtered[:30]:
        src = f"{e['src_ip']}:{e['src_port']}"
        dst = f"{e['dst_ip']}:{e['dst_port']}"
        print(f"  {e['timestamp']:<22} {e['protocol']:<6} {src:<22} {dst:<22} {e['reason']}")
    if len(filtered) > 30:
        print(f"  ... and {len(filtered) - 30} more entries")

def main():
    print("=" * 55)
    print("  FIREWALL LOG ANALYZER — CCNA/Security Study Tool")
    print("=" * 55)

    entries = parse_logs(SAMPLE_LOGS)
    print(f"  Loaded {len(entries)} log entries.")

    while True:
        print("\n1. Summary Report")
        print("2. Threat Detection")
        print("3. Show DENIED traffic")
        print("4. Show PERMITTED traffic")
        print("5. Analyze custom log file")
        print("6. Exit")
        choice = input("\nChoose: ").strip()

        if choice == "1":
            summary_report(entries)

        elif choice == "2":
            detect_threats(entries)

        elif choice == "3":
            filter_by_action(entries, "DENY")

        elif choice == "4":
            filter_by_action(entries, "PERMIT")

        elif choice == "5":
            filepath = input("Log file path: ").strip()
            try:
                with open(filepath, 'r') as f:
                    custom_entries = parse_logs(f.read())
                if custom_entries:
                    entries = custom_entries
                    print(f"  Loaded {len(entries)} entries from {filepath}")
                else:
                    print("  No valid entries parsed.")
            except FileNotFoundError:
                print(f"  File not found: {filepath}")

        elif choice == "6":
            print("Goodbye!")
            break
        else:
            print("Invalid option.")

if __name__ == "__main__":
    main()

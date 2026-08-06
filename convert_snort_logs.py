import os
import json
import re
import subprocess

log_directory = "/var/log/snort"
output_file = "/home/hacker/snort_logs.json"

log_entries = []

# Match alert lines with {PROTOCOL}
alert_pattern = re.compile(
    r"(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[.*?\]\s+(?P<message>.*?)\s+\[\*\*\].*?\{(?P<protocol>\w+)\}\s+(?P<src_ip>\d+\.\d+\.\d+\.\d+):?\d*\s+->\s+(?P<dst_ip>\d+\.\d+\.\d+\.\d+):?\d*"
)

# Match raw packet lines (no Snort alert, just packets)
packet_pattern = re.compile(
    r"(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+(?P<src_ip>\d+\.\d+\.\d+\.\d+):\d+\s+->\s+(?P<dst_ip>\d+\.\d+\.\d+\.\d+):\d+"
)

# Detect protocol from packet content
def detect_protocol_from_block(block_lines):
    protocol_keywords = ["TCP", "UDP", "ICMP", "ARP", "HTTP", "HTTPS", "DNS", "FTP", "SSH", "SMTP", "HPING3"]
    for line in block_lines:
        for proto in protocol_keywords:
            if proto.lower() in line.lower():
                return proto.upper()
    return "UNKNOWN"

for log_filename in sorted(os.listdir(log_directory)):
    if log_filename.startswith("snort.log."):
        log_path = os.path.join(log_directory, log_filename)
        print(f"📄 Processing {log_path}...")

        try:
            result = subprocess.run(["snort", "-r", log_path], capture_output=True, text=True)
            lines = result.stdout.split("\n")

            i = 0
            while i < len(lines):
                line = lines[i]

                # Match Snort alert
                alert_match = alert_pattern.search(line)
                if alert_match:
                    block = lines[i:i+4]
                    log_entries.append({
                        "timestamp": alert_match.group("timestamp"),
                        "source_ip": alert_match.group("src_ip"),
                        "destination_ip": alert_match.group("dst_ip"),
                        "protocol": alert_match.group("protocol").upper(),
                        "message": alert_match.group("message"),
                        "raw_log": " | ".join(block).strip()
                    })
                    i += 4
                    continue

                # Match raw packet
                packet_match = packet_pattern.search(line)
                if packet_match:
                    block = lines[i:i+3]
                    protocol = detect_protocol_from_block(block)

                    log_entries.append({
                        "timestamp": packet_match.group("timestamp"),
                        "source_ip": packet_match.group("src_ip"),
                        "destination_ip": packet_match.group("dst_ip"),
                        "protocol": protocol,
                        "message": "Packet log",
                        "raw_log": " | ".join(block).strip()
                    })
                    i += 3
                    continue

                # Not a match, move on
                i += 1

        except Exception as e:
            print(f"❌ Error processing {log_path}: {e}")

# Save to JSON
try:
    with open(output_file, "w") as json_file:
        json.dump(log_entries, json_file, indent=4)
    print(f"✅ Logs saved to: {output_file}")
except PermissionError:
    print(f"❌ Permission denied: Cannot write to {output_file}. Use sudo or fix permissions.")


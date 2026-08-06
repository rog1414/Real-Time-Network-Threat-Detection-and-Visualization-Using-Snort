
import os
import json
import re
import subprocess

log_directory = "/var/log/snort"
output_file = "/home/hacker/snort_log.json"

log_entries = []

log_pattern = re.compile(
    r"(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+(?P<src_ip>\d+\.\d+\.\d+\.\d+)\s+->\s+(?P<dst_ip>\d+\.\d+\.\d+\.\d+)"
)

def detect_protocol_from_block(block_lines):
    protocol_keywords = ["TCP", "UDP", "ICMP", "ARP", "HTTP", "HTTPS", "DNS", "FTP", "SSH", "SMTP","hping3"]
    for line in block_lines:
        for proto in protocol_keywords:
            if proto.lower() in line.lower():
                return proto
    return "Unknown"

for log_filename in sorted(os.listdir(log_directory)):
    if log_filename.startswith("snort.log."):
        log_path = os.path.join(log_directory, log_filename)
        print(f"Processing {log_path}...")

        try:
            result = subprocess.run(["snort", "-r", log_path], capture_output=True, text=True)
            lines = result.stdout.split("\n")

            i = 0
            while i < len(lines):
                line = lines[i]
                match = log_pattern.search(line)
                if match:
                    # Capture next 3 lines (usually contain protocol)
                    block = lines[i:i+4]
                    protocol = detect_protocol_from_block(block)

                    log_entries.append({
                        "timestamp": match.group("timestamp"),
                        "source_ip": match.group("src_ip"),
                        "destination_ip": match.group("dst_ip"),
                        "protocol": protocol,
                        "raw_log": " | ".join(block).strip()
                    })
                    i += 4  # skip the block
                else:
                    i += 1

        except Exception as e:
            print(f"Error processing {log_path}: {e}")

# Save to JSON
try:
    with open(output_file, "w") as json_file:
        json.dump(log_entries, json_file, indent=4)
    print(f"✅ Protocols extracted and logs saved to: {output_file}")
except PermissionError:
    print(f"❌ Permission denied: Cannot write to {output_file}. Use sudo or change permissions.")

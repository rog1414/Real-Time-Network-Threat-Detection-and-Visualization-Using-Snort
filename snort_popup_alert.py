import time
import os

ALERT_FILE = "/var/log/snort/alert"
last_size = 0

print("🖥️ Monitoring Snort alerts for desktop pop-ups...")

while True:
    size = os.path.getsize(ALERT_FILE)
    if size > last_size:
        with open(ALERT_FILE, "r") as f:
            f.seek(last_size)
            new_data = f.read()
            if "TCP packet detected" in new_data:
                os.system(f'notify-send "⚠️ Snort Alert" "{new_data.strip()[-300:]}"')
        last_size = size
    time.sleep(2)

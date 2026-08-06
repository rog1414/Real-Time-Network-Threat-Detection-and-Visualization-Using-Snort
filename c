from flask import Flask, jsonify
import re

app = Flask(__name__)

# Path to Snort logs
SNORT_LOG_PATH = "/var/log/snort/alert"

def parse_snort_logs():
    """ Read and parse Snort alert logs """
    alerts = []
    
    try:
        with open(SNORT_LOG_PATH, "r") as file:
            for line in file:
                match = re.match(r"(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+) \[\*\*\] (.*?) \[\*\*\] \[.*?\] (\d+\.\d+\.\d+\.\d+) -> (\d+\.\d+\.\d+\.\d+)", line)
                if match:
                    timestamp, alert_msg, src_ip, dest_ip = match.groups()
                    alerts.append({
                        "timestamp": timestamp,
                        "alert": alert_msg,
                        "source": src_ip,
                        "dest": dest_ip,
                        "protocol": "N/A"  # Snort logs may not always specify protocol
                    })
    except Exception as e:
        print(f"Error reading Snort logs: {e}")

    return alerts

@app.route('/alerts')
def get_alerts():
    """ API endpoint to get Snort alerts in JSON format """
    return jsonify(parse_snort_logs())

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=5000, debug=True)


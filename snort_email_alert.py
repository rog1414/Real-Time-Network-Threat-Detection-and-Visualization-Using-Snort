import smtplib
import time
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

ALERT_FILE = "/var/log/snort/alert"
EMAIL_SENDER = "rogerg@karunya.edu.in"
EMAIL_PASSWORD = "flph zqcy cdly yuoq"
EMAIL_RECEIVER = "rogergnoel2004@gmail.com"

class AlertHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if event.src_path == ALERT_FILE:
            with open(ALERT_FILE, 'r') as file:
                lines = file.readlines()
                last_alert = lines[-1]
                if "TCP packet detected" in last_alert:
                    send_email_alert(last_alert)

def send_email_alert(alert_msg):
    subject = "Snort Alert Detected"
    body = f"Snort detected suspicious activity:\n\n{alert_msg}"
    msg = f"Subject: {subject}\n\n{body}"

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(EMAIL_SENDER, EMAIL_PASSWORD)
        server.sendmail(EMAIL_SENDER, EMAIL_RECEIVER, msg)
        print("✅ Email alert sent!")

if __name__ == "__main__":
    print("📡 Monitoring Snort alerts...")
    observer = Observer()
    observer.schedule(AlertHandler(), path="/var/log/snort", recursive=False)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()

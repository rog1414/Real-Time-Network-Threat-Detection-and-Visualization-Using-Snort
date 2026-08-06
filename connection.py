from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import json

app = Flask(__name__)
app.secret_key = "your_secret_key"

# Mock User Database (Replace with actual user DB)
USERS = {"hacker": "cyber14"}

# Load Snort Logs (Replace with actual log parsing logic)
def load_snort_logs():
    try:
        with open("/home/hacker/snort_logs.json", "r") as file1:
            logs1 = json.load(file1)
            
        with open("/home/hacker/snort_log.json", "r") as file2:
            logs2 = json.load(file2)
        all_logs = logs1 + logs2
        return all_logs
    except Exception as e:
        print("Error loading logs:", e)
        return []


@app.route("/")
def index():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return render_template("login.html")

@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    if USERS.get(username) == password:
        session["user"] = username
        return redirect(url_for("dashboard"))
    return render_template("login.html", error="Invalid Credentials")

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("index"))
    return render_template("dashboard.html")

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("index"))

@app.route("/logs")
def get_logs():
    logs = load_snort_logs()
    return jsonify(logs)

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)


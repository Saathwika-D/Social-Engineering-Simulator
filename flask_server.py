from flask import Flask, render_template, request, redirect, url_for, send_file
import os
import hashlib
import io
from datetime import datetime

app = Flask(__name__)
current_dir = os.path.dirname(os.path.abspath(__file__))

# --- Data File Locations ---
USER_FILE = os.path.join(current_dir, 'users.txt')
LOG_FILE = os.path.join(current_dir, 'activity_log.txt')

def analyze_phishing_risks(url, host, template_type):
    """Defensive Detection Engine: Evaluates the request for phishing indicators."""
    risks = []
    
    # 1. Detect Suspicious Domains or Localhost deployments
    if "localhost" in host or "127.0.0.1" in host:
        risks.append({
            "type": "Suspicious Domain Detected",
            "desc": "The application is running locally or via an unverified IP address rather than an official domain like 'google.com'."
        })
        
    # 2. Detect URL parameters used to mask redirects
    shorteners = ['bit.ly', 't.co', 'tinyurl', 'is.gd', 'click?']
    if any(s in url.lower() for s in shorteners):
        risks.append({
            "type": "URL Masking / Query Tracking",
            "desc": "The link uses tracking arguments or custom route parameters to obscure the landing path."
        })
        
    # 3. Detect simulated generic authentication boxes
    if template_type in ['gmail', 'facebook', 'bank', 'login']:
        risks.append({
            "type": "Fake Authentication Interface",
            "desc": "The portal serves a replicated interface built to capture text input instead of processing valid protocol authentication."
        })
        
    return risks

def log_event(event_type, email):
    """Logs timeline metrics by grouping actions under a single user session line."""
    timestamp = datetime.now().strftime("%I:%M:%S %p")
    new_activity = f" -> {event_type} at {timestamp}"
    
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'w') as f: pass

    with open(LOG_FILE, 'r') as f:
        lines = f.readlines()

    user_found = False
    for idx, line in enumerate(lines):
        if line.startswith(f"User: {email}"):
            lines[idx] = line.strip() + new_activity + "\n"
            user_found = True
            break

    if user_found:
        with open(LOG_FILE, 'w') as f:
            f.writelines(lines)
    else:
        with open(LOG_FILE, 'a') as f:
            f.write(f"User: {email} | {event_type} at {timestamp}\n")

def write_user_data(username, password, ip, user_agent):
    current_time = datetime.now().strftime("%I:%M:%S %p")
    sha256_hash = hashlib.sha256(password.encode()).hexdigest()
    
    browser_info = "Unknown"
    if "Chrome" in user_agent: browser_info = "Chrome"
    elif "Firefox" in user_agent: browser_info = "Firefox"
    elif "Safari" in user_agent: browser_info = "Safari"
    
    os_info = "Unknown"
    if "Windows" in user_agent: os_info = "Windows"
    elif "Macintosh" in user_agent: os_info = "macOS"
    elif "iPhone" in user_agent: os_info = "iOS"
    elif "Android" in user_agent: os_info = "Android"

    with open(USER_FILE, 'a') as file:
        file.write(f"email: {username}\n")
        file.write(f"password: {password}\n")
        file.write(f"sha256: {sha256_hash}\n")
        file.write(f"IP Address: {ip}\n")
        file.write(f"Browser: {browser_info}\n")
        file.write(f"OS: {os_info}\n")
        file.write(f"Time: {current_time}\n")
        file.write("-" * 30 + "\n")

# --- Routes ---

@app.route('/track_open')
def track_open():
    email = request.args.get('email', 'Unknown')
    log_event("EMAIL OPENED", email)
    pixel = io.BytesIO(b'\x47\x49\x46\x38\x39\x61\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00\x21\xf9\x04\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b')
    return send_file(pixel, mimetype='image/gif')

@app.route('/click')
def track_click():
    email = request.args.get('email', 'Unknown')
    log_event("LINK CLICKED", email)
    return redirect(url_for('index', type='gmail', email=email))

@app.route('/')
def index():
    return render_template('index.html', type=request.args.get('type', 'gmail'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user_ip = request.remote_addr
        user_agent = request.headers.get('User-Agent')
        
        log_event("CREDENTIALS SUBMITTED", username)
        write_user_data(username, password, user_ip, user_agent)
        return redirect(url_for('awareness'))
    
    return render_template('login.html', type=request.args.get('type', 'gmail'))

@app.route('/awareness')
def awareness():
    return render_template('awareness.html')

@app.route('/project-info')
def project_info():
    return render_template('project_info.html')

@app.route('/admin-dashboard')
def admin_dashboard():
    captured_data = []
    stats = {
        "sent": 4, 
        "opened": 0,
        "clicked": 0,
        "captured": 0,
        "success_rate": 0
    }

    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r') as f:
            log_content = f.read()
            stats["opened"] = log_content.count("EMAIL OPENED")
            stats["clicked"] = log_content.count("LINK CLICKED")

    if os.path.exists(USER_FILE):
        with open(USER_FILE, 'r') as file:
            lines = [l.strip() for l in file.readlines()]
            for i in range(0, len(lines), 8):
                if i + 6 < len(lines):
                    stats["captured"] += 1
                    captured_data.append({
                        'username': lines[i].replace("email: ", ""),
                        'password': lines[i+1].replace("password: ", ""),
                        'sha256': lines[i+2].replace("sha256: ", ""),
                        'ip': lines[i+3].replace("IP Address: ", ""),
                        'browser': lines[i+4].replace("Browser: ", ""),
                        'os': lines[i+5].replace("OS: ", ""),
                        'time': lines[i+6].replace("Time: ", "")
                    })

    if stats["sent"] > 0:
        stats["success_rate"] = round((stats["captured"] / stats["sent"]) * 100, 1)

    live_logs = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r') as f:
            live_logs = f.readlines()

    # --- Run Anti-Phishing Characteristics Check ---
    detection_reports = analyze_phishing_risks(request.url, request.host, request.args.get('type', 'gmail'))

    return render_template(
        'admin_dashboard.html', 
        data=captured_data, 
        stats=stats, 
        logs=live_logs, 
        detections=detection_reports
    )

if __name__ == '__main__':
    if os.path.exists(USER_FILE): os.remove(USER_FILE)
    if os.path.exists(LOG_FILE): os.remove(LOG_FILE)
    app.run(host='0.0.0.0', port=5000, debug=True)
    #app.run(port=5000, debug=True)
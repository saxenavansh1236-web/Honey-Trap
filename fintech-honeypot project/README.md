# 🍯 HoneyShield — FinTech API Security & Honeypot Platform

A full-stack **honeypot, monitoring, and threat detection platform** designed to protect FinTech-style API environments through attack detection, intelligent blocking, alerting, and security analytics.

HoneyShield combines **deception technology, real-time monitoring, automated response workflows, and administrative controls** into a single web-based platform.

---

## 🚀 Highlights

✔ Multi-endpoint honeypot system
✔ Real-time attack monitoring
✔ Threat detection and alerting
✔ IP intelligence and geolocation
✔ Admin dashboard with 2FA
✔ Automatic response actions
✔ Telegram and Email notifications
✔ CLI-based management utilities

---

## 📷 Screenshots

Add screenshots after deployment.

```text
docs/
├── dashboard.png
├── attack-log.png
├── alerts.png
├── admin-panel.png
├── analytics.png
```

Example:

```md
![Dashboard](docs/dashboard.png)
```

---

## ✨ Features

### 🍯 Honeypot Engine

* Multiple honeypot trap endpoints
* Fake API exposure for attacker interaction
* Suspicious request logging
* Attack fingerprint collection
* Decoy response generation

---

### 🛡️ Security Controls

* Rate limiting and abuse prevention
* SQL injection detection
* IP block management
* Auto IP unblocking
* Threat classification
* Secure administrator authentication

---

### 📊 Monitoring & Analytics

* Real-time dashboard
* Attack history tracking
* IP geolocation
* Incident visibility
* Traffic monitoring
* Activity statistics

---

### 🔔 Alerting System

* Email notifications
* Telegram notifications
* Incident alerts
* Automated event reporting

---

### ⚙️ Administration

* Admin login with optional 2FA
* CLI management tools
* Configuration controls
* Monitoring dashboard

---

## 🖥️ Technology Stack

| Layer          | Technology            |
| -------------- | --------------------- |
| Backend        | Python                |
| Framework      | Flask                 |
| Authentication | Session-based         |
| Monitoring     | Custom event logger   |
| Alerts         | SMTP + Telegram       |
| Security       | Rate limiting         |
| Frontend       | HTML, CSS, JavaScript |
| Deployment     | Local / Cloud         |

---

## 📁 Project Structure

```text
honeyshield/

app.py
honeypot.py
real_api.py
dashboard.py
auth.py
blocklist.py
logger.py
rate_limiter.py
email_alert.py
telegram_alert.py
geolocate.py
threat_detector.py
auto_unblock.py
cli.py
attack_simulator.py

config.example.py
requirements.txt
README.md
```

---

## ⚙️ Installation

### 1. Clone Repository

```bash
git clone https://github.com/your-username/honeyshield.git
cd honeyshield
```

---

### 2. Create Virtual Environment

```bash
python -m venv venv
```

Windows:

```bash
venv\Scripts\activate
```

Linux/macOS:

```bash
source venv/bin/activate
```

---

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

---

### 4. Configure Environment

Create configuration:

```bash
cp config.example.py config.py
```

Update values:

```python
SECRET_KEY="your_secret"

MAIL_USERNAME="your_email"

MAIL_PASSWORD="your_password"

TELEGRAM_TOKEN="your_bot_token"

TELEGRAM_CHAT_ID="your_chat_id"
```

---

### 5. Start Application

```bash
python app.py
```

---

### 6. Open Dashboard

```text
http://localhost:5000/admin/login
```

---

## 🧠 System Workflow

```text
Incoming Request
        ↓
Request Inspection
        ↓
Honeypot Interaction
        ↓
Threat Detection
        ↓
Logging
        ↓
Alert Generation
        ↓
IP Response
        ↓
Dashboard Monitoring
```

---

## 🔐 Security Features

| Feature          | Description                  |
| ---------------- | ---------------------------- |
| Rate Limiting    | Prevent excessive requests   |
| Threat Detection | Detect suspicious patterns   |
| Geolocation      | Identify source regions      |
| Alerting         | Notify administrators        |
| Authentication   | Protected administration     |
| Logging          | Centralized incident history |

---

## 📊 Dashboard Metrics

* Attack frequency
* Top attacker IPs
* Alert statistics
* Request distribution
* Blocked activity
* Threat summaries

---

## 🧪 Testing

Use the simulator:

```bash
python attack_simulator.py
```

Use CLI:

```bash
python cli.py
```

---

## ⚠️ Limitations

* Educational and demonstration focused
* Not a replacement for enterprise SOC tooling
* Detection quality depends on configuration
* Geolocation accuracy may vary

---

## 🚀 Future Roadmap

* Docker deployment
* Machine-learning anomaly detection
* Cloud logging
* Multi-admin support
* SIEM integration
* Analytics expansion

---

## ⚖️ Legal Notice

This project is intended for **educational and authorised security testing only**.

Deploy only on systems and environments you own or are permitted to monitor.

---

## 👨‍💻 Author

**Vansh Saxena**

Cybersecurity • Security Engineering • Web Development

GitHub:
https://github.com/saxenavansh1236-web

Portfolio:
https://saxenavansh1236-web.github.io/Portfolio-site/

---

⭐ If this project helped you, consider starring the repository.

# email_alert.py
# Sends email when attack is detected
# Like having a security alarm that
# calls you on phone when triggered!
import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import datetime

# ============================================
# YOUR EMAIL SETTINGS
# Change these to your own Gmail!
# ============================================
EMAIL_CONFIG = {
    'sender_email'   : 'EMAIL_SENDER',
    'sender_password': 'EMAIL_PASSWORD',
    'admin_email'    : 'EMAIL_ADMIN',
    'smtp_server'    : 'smtp.gmail.com',
    'smtp_port'      : 587
}


def send_attack_alert(ip, endpoint, trap_type, severity):
    """
    Sends email when honeypot is triggered
    
    Example:
    send_attack_alert(
        ip       = "1.2.3.4",
        endpoint = "/api/admin/users",
        trap_type= "HONEYPOT",
        severity = "CRITICAL"
    )
    → Admin gets email instantly!
    """

    # Color based on severity
    colors = {
        'CRITICAL': '#f85149',
        'HIGH'    : '#e3b341',
        'MEDIUM'  : '#58a6ff',
        'LOW'     : '#3fb950'
    }
    color = colors.get(severity, '#8b949e')

    now = datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    # Build beautiful HTML email
    html = f"""
    <html>
    <body style="background:#0d1117;
                 font-family:Arial,sans-serif;
                 padding:20px;">

        <div style="max-width:600px;
                    margin:0 auto;
                    background:#161b22;
                    border-radius:12px;
                    border:1px solid #30363d;
                    overflow:hidden;">

            <!-- Header -->
            <div style="background:linear-gradient(135deg,#f85149,#da3633);
                        padding:25px;
                        text-align:center;">
                <h1 style="color:white;margin:0;font-size:1.5rem;">
                    🚨 SECURITY ALERT
                </h1>
                <p style="color:rgba(255,255,255,0.8);
                           margin:5px 0 0;">
                    HoneyShield - Attack Detected
                </p>
            </div>

            <!-- Content -->
            <div style="padding:30px;">

                <div style="background:#21262d;
                            border-radius:8px;
                            padding:20px;
                            margin-bottom:20px;">
                    <table style="width:100%;
                                  color:#c9d1d9;">
                        <tr>
                            <td style="padding:8px 0;
                                       color:#8b949e;
                                       width:140px;">
                                🌐 IP Address:
                            </td>
                            <td style="color:#58a6ff;
                                       font-family:monospace;
                                       font-weight:bold;">
                                {ip}
                            </td>
                        </tr>
                        <tr>
                            <td style="padding:8px 0;
                                       color:#8b949e;">
                                🎯 Endpoint:
                            </td>
                            <td style="color:#3fb950;
                                       font-family:monospace;">
                                {endpoint}
                            </td>
                        </tr>
                        <tr>
                            <td style="padding:8px 0;
                                       color:#8b949e;">
                                🍯 Trap Type:
                            </td>
                            <td style="color:#c9d1d9;">
                                {trap_type}
                            </td>
                        </tr>
                        <tr>
                            <td style="padding:8px 0;
                                       color:#8b949e;">
                                ⚠️ Severity:
                            </td>
                            <td>
                                <span style="background:{color};
                                             color:white;
                                             padding:3px 12px;
                                             border-radius:20px;
                                             font-size:0.8rem;
                                             font-weight:bold;">
                                    {severity}
                                </span>
                            </td>
                        </tr>
                        <tr>
                            <td style="padding:8px 0;
                                       color:#8b949e;">
                                🕐 Time:
                            </td>
                            <td style="color:#c9d1d9;">
                                {now}
                            </td>
                        </tr>
                    </table>
                </div>

                <div style="text-align:center;">
                    <a href="http://localhost:5000/admin"
                       style="background:linear-gradient(135deg,#58a6ff,#1f6feb);
                              color:white;
                              padding:12px 30px;
                              border-radius:8px;
                              text-decoration:none;
                              font-weight:bold;
                              display:inline-block;">
                        🛡️ Open Dashboard
                    </a>
                </div>

            </div>

            <!-- Footer -->
            <div style="padding:15px 30px;
                        border-top:1px solid #30363d;
                        text-align:center;
                        color:#8b949e;
                        font-size:0.8rem;">
                HoneyShield Security System •
                Automated Alert
            </div>

        </div>
    </body>
    </html>
    """

    try:
        # Create email
        msg = MIMEMultipart('alternative')
        msg['Subject'] = (
            f"🚨 [{severity}] Attack Detected - "
            f"{ip} → {endpoint}"
        )
        msg['From'] = EMAIL_CONFIG['sender_email']
        msg['To']   = EMAIL_CONFIG['admin_email']

        msg.attach(MIMEText(html, 'html'))

        # Send via Gmail
        with smtplib.SMTP(
            EMAIL_CONFIG['smtp_server'],
            EMAIL_CONFIG['smtp_port']
        ) as server:
            server.starttls()
            server.login(
                EMAIL_CONFIG['sender_email'],
                EMAIL_CONFIG['sender_password']
            )
            server.send_message(msg)

        print(f"📧 Alert email sent for {ip}")

    except Exception as e:
        print(f"❌ Email failed: {e}")


def send_daily_report(total, blocked, critical):
    """
    Sends daily summary email
    
    Call this once per day with a scheduler
    """

    now = datetime.datetime.now().strftime("%Y-%m-%d")

    html = f"""
    <html>
    <body style="background:#0d1117;
                 font-family:Arial,sans-serif;
                 padding:20px;">
        <div style="max-width:600px;
                    margin:0 auto;
                    background:#161b22;
                    border-radius:12px;
                    border:1px solid #30363d;
                    overflow:hidden;">

            <div style="background:linear-gradient(135deg,#58a6ff,#1f6feb);
                        padding:25px;text-align:center;">
                <h1 style="color:white;margin:0;">
                    📊 Daily Security Report
                </h1>
                <p style="color:rgba(255,255,255,0.8);margin:5px 0 0;">
                    {now}
                </p>
            </div>

            <div style="padding:30px;">
                <div style="display:flex;gap:15px;
                            justify-content:center;
                            flex-wrap:wrap;">

                    <div style="background:#21262d;
                                border-radius:10px;
                                padding:20px;
                                text-align:center;
                                min-width:150px;
                                border-top:3px solid #f85149;">
                        <div style="font-size:2.5rem;
                                    font-weight:900;
                                    color:#f85149;">
                            {total}
                        </div>
                        <div style="color:#8b949e;
                                    font-size:0.8rem;">
                            Total Attacks
                        </div>
                    </div>

                    <div style="background:#21262d;
                                border-radius:10px;
                                padding:20px;
                                text-align:center;
                                min-width:150px;
                                border-top:3px solid #e3b341;">
                        <div style="font-size:2.5rem;
                                    font-weight:900;
                                    color:#e3b341;">
                            {blocked}
                        </div>
                        <div style="color:#8b949e;
                                    font-size:0.8rem;">
                            IPs Blocked
                        </div>
                    </div>

                    <div style="background:#21262d;
                                border-radius:10px;
                                padding:20px;
                                text-align:center;
                                min-width:150px;
                                border-top:3px solid #f85149;">
                        <div style="font-size:2.5rem;
                                    font-weight:900;
                                    color:#f85149;">
                            {critical}
                        </div>
                        <div style="color:#8b949e;
                                    font-size:0.8rem;">
                            Critical Attacks
                        </div>
                    </div>

                </div>
            </div>

        </div>
    </body>
    </html>
    """

    try:
        msg = MIMEMultipart('alternative')
        msg['Subject'] = f"📊 Daily Security Report - {now}"
        msg['From'] = EMAIL_CONFIG['sender_email']
        msg['To']   = EMAIL_CONFIG['admin_email']
        msg.attach(MIMEText(html, 'html'))

        with smtplib.SMTP(
            EMAIL_CONFIG['smtp_server'],
            EMAIL_CONFIG['smtp_port']
        ) as server:
            server.starttls()
            server.login(
                EMAIL_CONFIG['sender_email'],
                EMAIL_CONFIG['sender_password']
            )
            server.send_message(msg)

        print("📧 Daily report sent!")

    except Exception as e:
        print(f"❌ Daily report failed: {e}")
        # ADD THIS at the very bottom of email_alert.py

def test_email():
    print("Testing email...")
    try:
        import smtplib
        # Just test connection first
        with smtplib.SMTP('smtp.gmail.com', 587) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(
                EMAIL_CONFIG['sender_email'],
                EMAIL_CONFIG['sender_password']
            )
            print("✅ Login successful!")

        # Now send test email
        result = send_attack_alert(
            ip        = "192.168.1.100",
            endpoint  = "/api/admin/users",
            trap_type = "HONEYPOT TEST",
            severity  = "HIGH"
        )
        print("✅ Email sent! Check Gmail!")

    except smtplib.SMTPAuthenticationError:
        print("❌ Wrong App Password!")
        print("Go to: myaccount.google.com/apppasswords")
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == '__main__':
    test_email()
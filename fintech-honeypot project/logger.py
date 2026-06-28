# logger.py - FIXED WITH EMAIL INTEGRATION
# Records ALL attacks AND sends email alerts

import sqlite3
import datetime
from colorama import Fore, Style, init

init()  # Initialize colorama

DB_PATH = 'honeypot.db'


def log_trap(ip, endpoint, trap_type,
             severity, method="GET", data=""):
    """
    Records attack AND sends email alert

    This is called every time a trap is triggered
    """

    now = datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    # ============================================
    # STEP 1: Save to database
    # ============================================
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute('''
            CREATE TABLE IF NOT EXISTS trap_logs (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                endpoint   TEXT NOT NULL,
                method     TEXT,
                trap_type  TEXT,
                severity   TEXT,
                data_sent  TEXT,
                timestamp  TEXT
            )
        ''')

        c.execute('''
            INSERT INTO trap_logs
            (ip_address, endpoint, method,
             trap_type, severity, data_sent, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (ip, endpoint, method,
              trap_type, severity, data, now))

        conn.commit()
        conn.close()

    except Exception as e:
        print(f"DB Error: {e}")

    # ============================================
    # STEP 2: Print colored alert in terminal
    # ============================================
    if severity == 'CRITICAL':
        color = Fore.RED
        emoji = "🔴"
    elif severity == 'HIGH':
        color = Fore.YELLOW
        emoji = "🟡"
    elif severity == 'MEDIUM':
        color = Fore.BLUE
        emoji = "🔵"
    else:
        color = Fore.GREEN
        emoji = "🟢"

    print(f"\n{color}{'='*50}")
    print(f"{emoji} TRAP TRIGGERED!")
    print(f"   IP       : {ip}")
    print(f"   Endpoint : {endpoint}")
    print(f"   Type     : {trap_type}")
    print(f"   Severity : {severity}")
    print(f"   Time     : {now}")
    print(f"{'='*50}{Style.RESET_ALL}\n")

    # ============================================
    # STEP 3: Send EMAIL alert
    # Only for CRITICAL and HIGH attacks
    # ============================================
    if severity in ['CRITICAL', 'HIGH']:
        try:
            from email_alert import send_attack_alert
            print(f"📧 Sending email alert...")
            send_attack_alert(
                ip        = ip,
                endpoint  = endpoint,
                trap_type = trap_type,
                severity  = severity
            )
        except ImportError:
            print("⚠️ email_alert.py not found")
        except Exception as e:
            print(f"⚠️ Email error: {e}")

    # ============================================
    # STEP 4: Send TELEGRAM alert (if configured)
    # ============================================
    if severity in ['CRITICAL', 'HIGH']:
        try:
            from telegram_alert import send_telegram_alert
            send_telegram_alert(
                ip        = ip,
                endpoint  = endpoint,
                trap_type = trap_type,
                severity  = severity
            )
        except ImportError:
            pass  # Telegram not set up yet
        except Exception as e:
            print(f"⚠️ Telegram error: {e}")


def log_rate_violation(ip, endpoint):
    """
    Records rate limit violations
    """
    now = datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute('''
            CREATE TABLE IF NOT EXISTS rate_violations (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                endpoint   TEXT,
                timestamp  TEXT
            )
        ''')

        c.execute('''
            INSERT INTO rate_violations
            (ip_address, endpoint, timestamp)
            VALUES (?, ?, ?)
        ''', (ip, endpoint, now))

        conn.commit()
        conn.close()

    except Exception as e:
        print(f"Rate log error: {e}")

    print(f"\n{Fore.YELLOW}⚡ RATE LIMIT VIOLATION!")
    print(f"   IP: {ip}")
    print(f"   Endpoint: {endpoint}")
    print(f"   Time: {now}{Style.RESET_ALL}\n")


def get_violation_count(ip):
    """
    Counts violations for an IP address
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute('''
            SELECT COUNT(*) FROM rate_violations
            WHERE ip_address = ?
        ''', (ip,))

        count = c.fetchone()[0]
        conn.close()
        return count

    except Exception:
        return 0


def get_all_logs():
    """
    Gets all trap logs
    Used by admin dashboard
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute('''
            SELECT ip_address, endpoint,
                   trap_type, severity, timestamp
            FROM trap_logs
            ORDER BY id DESC
            LIMIT 50
        ''')

        logs = c.fetchall()
        conn.close()
        return logs

    except Exception:
        return []
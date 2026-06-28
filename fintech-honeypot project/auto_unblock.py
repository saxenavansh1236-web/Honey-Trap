# auto_unblock.py
# Automatically unblocks IPs after time expires
# Like a temporary ban that lifts itself!

import sqlite3
import datetime
import threading
import time

DB_PATH = 'honeypot.db'


def setup_temp_blocks():
    """Creates temp_blocks table"""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS temp_blocks (
            id           INTEGER PRIMARY KEY,
            ip_address   TEXT UNIQUE,
            reason       TEXT,
            blocked_at   TEXT,
            unblock_at   TEXT,
            duration_min INTEGER
        )
    ''')
    conn.commit()
    conn.close()


def temp_block_ip(ip, reason, duration_minutes=60):
    """
    Temporarily blocks an IP

    Example:
    temp_block_ip("1.2.3.4", "Rate abuse", 30)
    → Blocked for 30 minutes
    → Auto-unblocked after 30 minutes

    duration_minutes options:
    30   = 30 minutes
    60   = 1 hour
    1440 = 24 hours (1 day)
    """

    now = datetime.datetime.now()
    unblock_at = now + datetime.timedelta(
        minutes=duration_minutes
    )

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    try:
        c.execute('''
            INSERT OR REPLACE INTO temp_blocks
            (ip_address, reason, blocked_at,
             unblock_at, duration_min)
            VALUES (?, ?, ?, ?, ?)
        ''', (
            ip,
            reason,
            now.isoformat(),
            unblock_at.isoformat(),
            duration_minutes
        ))
        conn.commit()
        print(
            f"⏰ Temp blocked {ip} "
            f"for {duration_minutes} minutes"
        )
    except Exception as e:
        print(f"Temp block error: {e}")
    finally:
        conn.close()


def is_temp_blocked(ip):
    """
    Checks if IP is temporarily blocked

    Returns:
    True  = Still blocked
    False = Block expired or not blocked
    """
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute('''
        SELECT unblock_at FROM temp_blocks
        WHERE ip_address = ?
    ''', (ip,))

    result = c.fetchone()
    conn.close()

    if not result:
        return False

    unblock_at = datetime.datetime.fromisoformat(
        result[0]
    )
    return datetime.datetime.now() < unblock_at


def auto_unblock_checker():
    """
    Runs in background
    Checks every minute for expired blocks
    Auto-removes them!
    """
    while True:
        try:
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            now = datetime.datetime.now().isoformat()

            # Find expired blocks
            c.execute('''
                SELECT ip_address FROM temp_blocks
                WHERE unblock_at <= ?
            ''', (now,))

            expired = c.fetchall()

            for (ip,) in expired:
                # Remove from temp blocks
                c.execute('''
                    DELETE FROM temp_blocks
                    WHERE ip_address = ?
                ''', (ip,))

                # Also remove from main blocklist
                c.execute('''
                    DELETE FROM blocked_ips
                    WHERE ip_address = ?
                ''', (ip,))

                print(f"✅ Auto-unblocked: {ip}")

            conn.commit()
            conn.close()

        except Exception as e:
            print(f"Auto-unblock error: {e}")

        # Check every 60 seconds
        time.sleep(60)


def start_auto_unblock():
    """
    Starts the auto-unblock background thread
    Call this once when app starts
    """
    setup_temp_blocks()
    thread = threading.Thread(
        target=auto_unblock_checker,
        daemon=True
    )
    thread.start()
    print("⏰ Auto-unblock system started!")
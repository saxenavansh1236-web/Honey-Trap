# blocklist.py - FIXED VERSION
# Localhost IPs are NEVER blocked!

import sqlite3
import datetime

DB_PATH = 'honeypot.db'

# These IPs can NEVER be blocked
SAFE_IPS = [
    '127.0.0.1',
    'localhost',
    '::1',
    '0.0.0.0',
    '10.122.77.1',
]


def get_clean_ip(ip):
    """Remove port from IP if present"""
    if not ip:
        return '127.0.0.1'
    if ':' in ip and not ip.startswith('['):
        ip = ip.split(':')[0]
    return ip.strip()


def is_safe_ip(ip):
    """
    Returns True if IP should never be blocked

    Checks:
    1. Exact match in SAFE_IPS list
    2. Loopback range (127.x.x.x)
    3. Local network (192.168.x.x)
    4. Local network (10.x.x.x)
    """
    clean = get_clean_ip(ip)

    if clean in SAFE_IPS:
        return True
    if clean.startswith('127.'):
        return True
    if clean.startswith('192.168.'):
        return True
    if clean.startswith('10.'):
        return True
    if clean.startswith('172.16.'):
        return True

    return False


def block_ip(ip, reason="Suspicious activity"):
    """
    Adds IP to blocked list
    SKIPS if IP is safe/whitelisted
    """

    clean_ip = get_clean_ip(ip)

    # NEVER block safe IPs!
    if is_safe_ip(clean_ip):
        print(
            f"⚠️  Skipping block for "
            f"safe IP: {clean_ip}"
        )
        return False

    now = datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()

    try:
        # Create table if not exists
        c.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reason     TEXT,
                blocked_at TEXT
            )
        ''')

        c.execute('''
            INSERT OR REPLACE INTO blocked_ips
            (ip_address, reason, blocked_at)
            VALUES (?, ?, ?)
        ''', (clean_ip, reason, now))

        conn.commit()
        print(f"🚫 IP BLOCKED  : {clean_ip}")
        print(f"   Reason      : {reason}")
        return True

    except Exception as e:
        print(f"Block error: {e}")
        return False

    finally:
        conn.close()


def is_blocked(ip):
    """
    Checks if IP is blocked

    Returns:
    True  = IP is blocked
    False = IP is allowed
    """

    clean_ip = get_clean_ip(ip)

    # Safe IPs are NEVER blocked
    if is_safe_ip(clean_ip):
        return False

    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()

    try:
        c.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reason     TEXT,
                blocked_at TEXT
            )
        ''')

        c.execute(
            'SELECT id FROM blocked_ips WHERE ip_address = ?',
            (clean_ip,)
        )
        result = c.fetchone()
        return result is not None

    except Exception:
        return False

    finally:
        conn.close()


def unblock_ip(ip):
    """Removes IP from blocked list"""

    clean_ip = get_clean_ip(ip)

    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()

    try:
        c.execute(
            'DELETE FROM blocked_ips WHERE ip_address = ?',
            (clean_ip,)
        )
        conn.commit()
        print(f"✅ IP UNBLOCKED : {clean_ip}")
        return True

    except Exception as e:
        print(f"Unblock error: {e}")
        return False

    finally:
        conn.close()


def get_all_blocked():
    """Returns all blocked IPs"""

    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()

    try:
        c.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reason     TEXT,
                blocked_at TEXT
            )
        ''')

        c.execute('''
            SELECT ip_address, reason, blocked_at
            FROM blocked_ips
            ORDER BY id DESC
        ''')
        return c.fetchall()

    except Exception:
        return []

    finally:
        conn.close()


def unblock_all():
    """Removes ALL IPs from blocked list"""

    conn = sqlite3.connect(DB_PATH)
    c    = conn.cursor()

    try:
        c.execute('DELETE FROM blocked_ips')
        conn.commit()
        print("✅ ALL IPs UNBLOCKED!")
        return True

    except Exception as e:
        print(f"Unblock all error: {e}")
        return False

    finally:
        conn.close()
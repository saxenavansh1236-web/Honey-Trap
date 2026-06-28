import sqlite3
import datetime
import json

DB_PATH = 'database/traps.db'

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS traps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            endpoint TEXT,
            trap_type TEXT,
            severity TEXT,
            extra_data TEXT,
            timestamp TEXT
        )
    ''')
    conn.commit()
    conn.close()

def log_trap(ip, endpoint, trap_type, severity, extra_data=""):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    timestamp = datetime.datetime.now().isoformat()
    
    c.execute('''
        INSERT INTO traps (ip, endpoint, trap_type, severity, extra_data, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (ip, endpoint, trap_type, severity, extra_data, timestamp))
    
    conn.commit()
    conn.close()
    
    # Print alert in console
    print(f"🚨 TRAP TRIGGERED!")
    print(f"   IP: {ip}")
    print(f"   Endpoint: {endpoint}")
    print(f"   Type: {trap_type}")
    print(f"   Severity: {severity}")
    print(f"   Time: {timestamp}")

def get_violation_count(ip):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(*) FROM traps WHERE ip = ?', (ip,))
    count = c.fetchone()[0]
    conn.close()
    return count

# Initialize DB on import
init_db()
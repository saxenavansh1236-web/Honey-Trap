import sqlite3

DB_PATH = 'honeypot.db'

def create_database():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    c.execute('''CREATE TABLE IF NOT EXISTS trap_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT,
        endpoint TEXT,
        method TEXT,
        trap_type TEXT,
        severity TEXT,
        data_sent TEXT,
        timestamp TEXT
    )''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS blocked_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT UNIQUE,
        reason TEXT,
        blocked_at TEXT
    )''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS rate_violations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT,
        endpoint TEXT,
        timestamp TEXT
    )''')
    
    conn.commit()
    conn.close()
    print("Database ready!")

create_database()

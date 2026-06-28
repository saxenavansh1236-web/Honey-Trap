# auth.py
# Handles admin login and logout
# Like a security guard checking ID cards
import os

from flask import (
    Blueprint, request, session,
    redirect, url_for, render_template
)
from functools import wraps
from logger import log_trap
from blocklist import block_ip, is_blocked
import datetime
import sqlite3

auth = Blueprint('auth', __name__)

# ============================================
# ADMIN CREDENTIALS
# Change these to your own!
# ============================================
ADMIN_USERNAME = os.getenv('ADMIN_USERNAME')
ADMIN_PASSWORD = os.getenv('ADMIN_PASSWORD')

# Track failed login attempts per IP
# Format: {"1.2.3.4": {"count": 3, "locked_until": timestamp}}
login_attempts = {}

DB_PATH = 'honeypot.db'


# ============================================
# LOGIN REQUIRED DECORATOR
# Add @login_required to protect any route
# ============================================
def login_required(f):
    """
    Decorator to protect admin routes
    
    Usage:
    @dashboard.route('/admin')
    @login_required
    def admin_panel():
        ...
    
    If not logged in → redirects to login page
    If logged in → shows the page
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return redirect(url_for('auth.login_page'))
        return f(*args, **kwargs)
    return decorated


# ============================================
# LOGIN PAGE - GET (show the form)
# ============================================
@auth.route('/admin/login', methods=['GET'])
def login_page():
    """
    Shows the login page
    If already logged in → go to dashboard
    """
    if session.get('admin_logged_in'):
        return redirect('/admin')

    return render_template('login.html')


# ============================================
# LOGIN PAGE - POST (check credentials)
# ============================================
@auth.route('/admin/login', methods=['POST'])
def do_login():
    """
    Checks if username + password are correct
    
    Correct → Login success → Go to dashboard
    Wrong   → Show error message
    """

    ip = request.remote_addr
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()

    # Initialize attempt tracking for this IP
    if ip not in login_attempts:
        login_attempts[ip] = {'count': 0, 'locked_until': None}

    attempt_data = login_attempts[ip]

    # Check if IP is temporarily locked
    if attempt_data['locked_until']:
        now = datetime.datetime.now()
        if now < attempt_data['locked_until']:
            remaining = (attempt_data['locked_until'] - now).seconds
            return render_template('login.html',
                error=f"Too many attempts! Try again in {remaining} seconds.")

    # Check credentials
    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:

        # ✅ CORRECT! Set session
        session['admin_logged_in'] = True
        session['admin_user'] = username
        session['login_time'] = datetime.datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        # Reset failed attempts
        login_attempts[ip] = {'count': 0, 'locked_until': None}

        # Log successful login
        log_login(ip, username, success=True)

        print(f"✅ Admin login: {username} from {ip}")

        return redirect('/admin')

    else:

        # ❌ WRONG credentials
        attempt_data['count'] += 1

        # Log failed attempt
        log_login(ip, username, success=False)

        print(f"❌ Failed login: '{username}' from {ip} "
              f"(attempt {attempt_data['count']})")

        # Too many failed attempts → LOCK
        if attempt_data['count'] >= 5:
            lock_until = (
                datetime.datetime.now() +
                datetime.timedelta(seconds=30)
            )
            attempt_data['locked_until'] = lock_until

            # Log as security event
            log_trap(
                ip=ip,
                endpoint='/admin/login',
                trap_type='BRUTE FORCE ATTEMPT',
                severity='CRITICAL',
                data=f"username tried: {username}"
            )

            return render_template('login.html',
                error="Account locked for 30 seconds due to too many failed attempts!")

        remaining = 5 - attempt_data['count']

        return render_template('login.html',
            error=f"Wrong username or password! "
                  f"{remaining} attempts remaining.")


# ============================================
# LOGOUT
# ============================================
@auth.route('/admin/logout', methods=['GET'])
def logout():
    """
    Logs out the admin
    Clears the session
    """
    ip = request.remote_addr
    user = session.get('admin_user', 'unknown')

    # Clear session
    session.clear()

    print(f"👋 Admin logged out: {user} from {ip}")

    return redirect('/admin/login')


# ============================================
# LOG LOGIN ATTEMPTS TO DATABASE
# ============================================
def log_login(ip, username, success=False):
    """
    Saves login attempt to database
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        # Create login_logs table if not exists
        c.execute('''
            CREATE TABLE IF NOT EXISTS login_logs (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ip        TEXT,
                username  TEXT,
                success   INTEGER,
                timestamp TEXT
            )
        ''')

        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        c.execute('''
            INSERT INTO login_logs
            (ip, username, success, timestamp)
            VALUES (?, ?, ?, ?)
        ''', (ip, username, 1 if success else 0, now))

        conn.commit()
        conn.close()

    except Exception as e:
        print(f"Login log error: {e}")
        # Add 2FA to the login flow

@auth.route('/admin/setup-2fa', methods=['GET'])
def setup_2fa_page():
    """
    Shows QR code page for 2FA setup
    Visit: http://localhost:5000/admin/setup-2fa
    """
    from two_factor import setup_2fa
    qr_image, secret = setup_2fa()
    
    return f"""
    <html>
    <body style="background:#0d1117;
                 color:#c9d1d9;
                 font-family:Arial;
                 text-align:center;
                 padding:50px;">
        
        <h1 style="color:#58a6ff;">
            🔑 Setup Two Factor Auth
        </h1>
        
        <p>Scan this QR code with Google Authenticator:</p>
        
        <img src="data:image/png;base64,{qr_image}"
             style="border:10px solid white;
                    border-radius:10px;
                    margin:20px;">
        
        <p style="color:#8b949e;">
            Secret Key: 
            <code style="color:#3fb950;">{secret}</code>
        </p>
        
        <p>After scanning, test your code:</p>
        
        <form method="POST" action="/admin/verify-2fa">
            <input type="text"
                   name="code"
                   placeholder="Enter 6-digit code"
                   style="padding:10px;
                          font-size:1.2rem;
                          border-radius:8px;
                          border:1px solid #30363d;
                          background:#21262d;
                          color:white;
                          text-align:center;
                          width:200px;">
            <br><br>
            <button type="submit"
                    style="background:#58a6ff;
                           color:white;
                           padding:10px 30px;
                           border:none;
                           border-radius:8px;
                           cursor:pointer;">
                Verify Code
            </button>
        </form>
    </body>
    </html>
    """


@auth.route('/admin/verify-2fa', methods=['POST'])
def verify_2fa():
    """Verifies the 2FA code"""
    from two_factor import verify_2fa_code
    code = request.form.get('code', '')
    
    if verify_2fa_code(code):
        return """
        <html><body 
            style="background:#0d1117;color:#3fb950;
                   font-family:Arial;text-align:center;
                   padding:50px;">
            <h1>✅ Code Correct! 2FA Working!</h1>
            <a href="/admin/login" 
               style="color:#58a6ff;">Go to Login</a>
        </body></html>
        """
    else:
        return """
        <html><body 
            style="background:#0d1117;color:#f85149;
                   font-family:Arial;text-align:center;
                   padding:50px;">
            <h1>❌ Wrong Code! Try Again</h1>
            <a href="/admin/setup-2fa"
               style="color:#58a6ff;">Go Back</a>
        </body></html>
        """
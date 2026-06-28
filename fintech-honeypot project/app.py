# app.py - FIXED VERSION
# Your own IP will NEVER be blocked!

from flask import Flask, jsonify, request, render_template
import database

from honeypot import honeypot as honeypot_bp
from real_api import real_api as real_api_bp
from dashboard import dashboard as dashboard_bp
from auth import auth as auth_bp
from rate_limiter import limiter, handle_rate_limit_exceeded
from blocklist import is_blocked
from auto_unblock import start_auto_unblock

app = Flask(__name__)
app.config['SECRET_KEY'] = 'honeypot-super-secret-2026'

limiter.init_app(app)

from flask_limiter.errors import RateLimitExceeded
app.register_error_handler(
    RateLimitExceeded,
    handle_rate_limit_exceeded
)

app.register_blueprint(honeypot_bp)
app.register_blueprint(real_api_bp)
app.register_blueprint(dashboard_bp)
app.register_blueprint(auth_bp)

# Start auto unblock system
start_auto_unblock()

# ============================================
# IPs that will NEVER be blocked
# Add YOUR IP here!
# ============================================
WHITELIST_IPS = [
    '127.0.0.1',      # Localhost
    'localhost',       # Localhost name
    '::1',            # IPv6 localhost
    '0.0.0.0',        # All interfaces
    '10.122.77.1',    # Your local network IP
    '192.168.1.1',    # Common router IP
]


def get_clean_ip(ip):
    """
    Cleans IP address
    Removes port number if present

    Example:
    "127.0.0.1:5000" → "127.0.0.1"
    "192.168.1.1"    → "192.168.1.1"
    """
    if not ip:
        return '127.0.0.1'

    # Remove port if exists
    # "127.0.0.1:5000" → "127.0.0.1"
    if ':' in ip and not ip.startswith('['):
        ip = ip.split(':')[0]

    return ip.strip()


def is_whitelisted(ip):
    """
    Checks if IP is in whitelist
    Whitelisted IPs are NEVER blocked

    Returns True = safe IP (never block)
    Returns False = unknown IP (check blocklist)
    """
    clean_ip = get_clean_ip(ip)

    # Check exact match
    if clean_ip in WHITELIST_IPS:
        return True

    # Check local network ranges
    if clean_ip.startswith('127.'):    # Loopback
        return True
    if clean_ip.startswith('192.168.'):# Local network
        return True
    if clean_ip.startswith('10.'):     # Local network
        return True
    if clean_ip.startswith('172.16.'): # Local network
        return True

    return False


@app.before_request
def security_checks():
    """
    Runs before EVERY request
    Checks if IP should be blocked
    """

    # Get clean IP
    ip   = get_clean_ip(request.remote_addr)
    path = request.path

    # ✅ ALWAYS allow admin paths
    if path.startswith('/admin'):
        return None

    # ✅ ALWAYS allow whitelisted IPs
    # (Your own IP will never be blocked!)
    if is_whitelisted(ip):
        return None

    # 🚫 Check if IP is blocked
    if is_blocked(ip):
        print(f"🚫 Blocked IP tried: {ip} → {path}")
        return jsonify({
            "error"  : "Access Denied",
            "message": "Your IP has been blocked"
        }), 403

    # 🔍 Scan for SQL injection / XSS
    try:
        from threat_detector import scan_request
        data    = request.get_data(as_text=True)
        headers = dict(request.headers)
        threat  = scan_request(ip, path, data, headers)

        if threat:
            return jsonify({
                "error": f"Malicious request detected: {threat}"
            }), 400
    except ImportError:
        pass  # threat_detector not set up yet
    except Exception as e:
        print(f"Threat scan error: {e}")


@app.route('/', methods=['GET'])
def home():
    return render_template('home.html')


@app.errorhandler(404)
def not_found(e):
    ip   = get_clean_ip(request.remote_addr)
    path = request.path

    # Don't log admin paths
    if not path.startswith('/admin'):
        try:
            from logger import log_trap
            log_trap(ip, path, '404 PROBE', 'LOW')
        except Exception:
            pass

    return jsonify({"error": "Not found"}), 404


if __name__ == '__main__':
    print("=" * 45)
    print("🍯 HoneyShield Starting...")
    print("=" * 45)
    print("🔐 Login  : http://127.0.0.1:5000/admin/login")
    print("🛡️  Panel  : http://127.0.0.1:5000/admin")
    print("🏠 Home   : http://127.0.0.1:5000/")
    print("=" * 45)
    print("✅ Localhost is WHITELISTED (never blocked)")
    print("=" * 45)
    app.run(
        debug = True,
        host  = '0.0.0.0',
        port  = 5000
    )
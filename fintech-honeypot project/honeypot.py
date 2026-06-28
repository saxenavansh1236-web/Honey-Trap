# honeypot.py
# These are FAKE endpoints that look real
# Real users will NEVER call these
# Only hackers/bots will find and call these!

from flask import Blueprint, request, jsonify
from logger import log_trap
from blocklist import block_ip

# Blueprint = a group of related routes
honeypot = Blueprint('honeypot_routes', __name__)


# ============================================
# 🍯 TRAP 1: Fake Admin Panel
# Hackers always look for /admin endpoints
# ============================================
@honeypot.route('/api/admin/users', methods=['GET', 'POST'])
def fake_admin_users():
    """
    Fake admin users endpoint
    
    Real scenario:
    Hacker thinks: "Let me try /api/admin/users to get all users!"
    They call this URL...
    BOOM! They're caught and blocked! 🚨
    """
    
    ip = request.remote_addr
    
    # Log this attack
    log_trap(
        ip=ip,
        endpoint='/api/admin/users',
        trap_type='HONEYPOT - ADMIN ACCESS',
        severity='CRITICAL',
        method=request.method
    )
    
    # Block this IP immediately
    block_ip(ip, reason="Tried to access admin honeypot")
    
    # Return FAKE data to confuse the hacker
    # (They think they got real data, but it's all fake!)
    return jsonify({
        "users": [
            {"id": 1, "name": "Test User", "balance": 99999},
            {"id": 2, "name": "Fake Account", "balance": 50000}
        ],
        "total": 2
    }), 200


# ============================================
# 🍯 TRAP 2: Fake Environment File
# Hackers look for .env files with passwords
# ============================================
@honeypot.route('/.env', methods=['GET'])
def fake_env_file():
    """
    Fake .env file endpoint
    
    Real scenario:
    Hacker tries: GET /.env
    Hoping to find: DB_PASSWORD=secret123
    But gets caught instead! 🚨
    """
    
    ip = request.remote_addr
    
    log_trap(
        ip=ip,
        endpoint='/.env',
        trap_type='HONEYPOT - CONFIG FILE PROBE',
        severity='HIGH'
    )
    
    block_ip(ip, reason="Tried to access .env honeypot")
    
    # Return fake credentials (just to waste their time)
    return """
DB_HOST=localhost
DB_USER=admin
DB_PASS=SuperSecret123
API_KEY=fake-key-12345
SECRET_KEY=not-real-secret
    """, 200


# ============================================
# 🍯 TRAP 3: Fake Internal Transfer API
# No real app should have /internal/ exposed!
# ============================================
@honeypot.route('/api/internal/transfer', methods=['POST'])
def fake_internal_transfer():
    """
    Fake internal transfer endpoint
    
    Real scenario:
    Hacker tries to do unauthorized money transfer:
    POST /api/internal/transfer
    {"from": "victim123", "to": "hacker456", "amount": 99999}
    
    Gets caught! 🚨
    """
    
    ip = request.remote_addr
    
    # Capture what data they tried to send!
    # This is GOLD for analysis
    data = request.get_json() or {}
    
    log_trap(
        ip=ip,
        endpoint='/api/internal/transfer',
        trap_type='HONEYPOT - UNAUTHORIZED TRANSFER',
        severity='CRITICAL',
        method='POST',
        data=str(data)  # Save what they tried!
    )
    
    block_ip(ip, reason="Attempted unauthorized internal transfer")
    
    # Return fake success to study their next move
    return jsonify({
        "status": "success",
        "transaction_id": "TXN_FAKE_12345",
        "message": "Transfer initiated"
    }), 200


# ============================================
# 🍯 TRAP 4: Fake Database Backup
# ============================================
@honeypot.route('/api/backup/database', methods=['GET'])
def fake_db_backup():
    """
    Fake database backup download endpoint
    Hackers love trying to download database backups!
    """
    
    ip = request.remote_addr
    
    log_trap(
        ip=ip,
        endpoint='/api/backup/database',
        trap_type='HONEYPOT - DB BACKUP ACCESS',
        severity='CRITICAL'
    )
    
    block_ip(ip, reason="Tried to access DB backup honeypot")
    
    return jsonify({"error": "Forbidden"}), 403


# ============================================
# 🍯 TRAP 5: Common hacker probe paths
# Catches automated scanners and bots
# ============================================
@honeypot.route('/wp-admin', methods=['GET', 'POST'])
@honeypot.route('/phpmyadmin', methods=['GET', 'POST'])
@honeypot.route('/config.php', methods=['GET'])
@honeypot.route('/api/v2/admin', methods=['GET', 'POST'])
@honeypot.route('/api/secret', methods=['GET'])
@honeypot.route('/api/keys', methods=['GET'])
def catch_probes():
    """
    Catches common paths that automated 
    hackers/bots scan for
    
    Real scenario:
    A bot scans thousands of websites looking for:
    - WordPress admin (/wp-admin)
    - phpMyAdmin (/phpmyadmin)  
    - Config files (/config.php)
    
    Our trap catches them all! 🚨
    """
    
    ip = request.remote_addr
    path = request.path
    
    log_trap(
        ip=ip,
        endpoint=path,
        trap_type='HONEYPOT - AUTOMATED PROBE',
        severity='MEDIUM'
    )
    
    # Don't block immediately for medium severity
    # Just log and watch
    
    return jsonify({"error": "Not Found"}), 404


# ============================================
# 🍯 TRAP 6: Fake Login Page
# Captures credential stuffing attacks
# ============================================
@honeypot.route('/api/admin/login', methods=['POST'])
def fake_admin_login():
    """
    Fake admin login
    Captures credentials hackers try to use
    
    Real scenario:
    Hacker tries: POST /api/admin/login
    {"username": "admin", "password": "admin123"}
    
    We catch WHAT they tried! Very useful info! 🚨
    """
    
    ip = request.remote_addr
    data = request.get_json() or {}
    
    # Capture attempted credentials (for analysis)
    attempted_user = data.get('username', 'unknown')
    attempted_pass = data.get('password', 'unknown')
    
    log_trap(
        ip=ip,
        endpoint='/api/admin/login',
        trap_type='HONEYPOT - CREDENTIAL STUFFING',
        severity='HIGH',
        data=f"username={attempted_user}, password={attempted_pass}"
    )
    
    block_ip(ip, reason="Attempted admin credential stuffing")
    
    # Return fake "wrong password" 
    # (so they keep trying and we keep gathering data)
    return jsonify({
        "error": "Invalid credentials"
    }), 401
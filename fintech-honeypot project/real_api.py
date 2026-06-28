# real_api.py
# These are the REAL endpoints that legitimate users use
# They have rate limiting protection

from flask import Blueprint, request, jsonify
from blocklist import is_blocked
from rate_limiter import limiter
import datetime

real_api = Blueprint('real_api_routes', __name__)


def check_blocked():
    """
    Helper: Check if requesting IP is blocked
    Called at start of every real endpoint
    """
    ip = request.remote_addr
    if is_blocked(ip):
        return jsonify({
            "error": "Access denied",
            "message": "Your IP has been blocked due to suspicious activity"
        }), 403
    return None


# ============================================
# ✅ REAL Endpoint 1: Check Balance
# Rate limit: 10 per minute (reasonable)
# ============================================
@real_api.route('/api/v1/balance', methods=['GET'])
@limiter.limit("10 per minute")
def get_balance():
    """
    Real balance check endpoint
    
    Normal usage: User checks balance once or twice
    Suspicious: Bot checks balance 100 times/minute
    """
    
    # Check if IP is blocked first
    blocked = check_blocked()
    if blocked:
        return blocked
    
    # Fake user authentication check
    token = request.headers.get('Authorization')
    if not token:
        return jsonify({"error": "No token provided"}), 401
    
    # Return fake balance (demo purposes)
    return jsonify({
        "status": "success",
        "account": "ACC****1234",
        "balance": "₹50,000.00",
        "timestamp": datetime.datetime.now().isoformat()
    }), 200


# ============================================
# ✅ REAL Endpoint 2: Transfer Money
# Rate limit: 3 per minute (strict - money!)
# ============================================
@real_api.route('/api/v1/transfer', methods=['POST'])
@limiter.limit("3 per minute")
def transfer_money():
    """
    Real money transfer endpoint
    Very strict rate limit because it's financial!
    
    Normal usage: Transfer money 1-2 times
    Suspicious: Transfer 50 times/minute = fraud attempt
    """
    
    blocked = check_blocked()
    if blocked:
        return blocked
    
    data = request.get_json()
    
    if not data:
        return jsonify({"error": "No data provided"}), 400
    
    amount = data.get('amount', 0)
    to_account = data.get('to_account', '')
    
    # Basic validation
    if amount <= 0:
        return jsonify({"error": "Invalid amount"}), 400
    
    if not to_account:
        return jsonify({"error": "No recipient account"}), 400
    
    # Return fake success (demo)
    return jsonify({
        "status": "success",
        "transaction_id": "TXN_" + str(datetime.datetime.now().timestamp()),
        "amount": amount,
        "to_account": to_account,
        "message": "Transfer successful"
    }), 200


# ============================================
# ✅ REAL Endpoint 3: Login
# Rate limit: 5 per minute (prevent brute force)
# ============================================
@real_api.route('/api/v1/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    """
    Real login endpoint
    Rate limited to prevent password guessing
    
    Normal: Type wrong password 1-2 times
    Attack: Try 1000 passwords automatically
    """
    
    blocked = check_blocked()
    if blocked:
        return blocked
    
    data = request.get_json()
    username = data.get('username', '')
    password = data.get('password', '')
    
    # Demo: only accept specific credentials
    if username == "user@bank.com" and password == "password123":
        return jsonify({
            "status": "success",
            "token": "demo-jwt-token-12345",
            "message": "Login successful"
        }), 200
    
    return jsonify({
        "status": "error",
        "message": "Invalid credentials"
    }), 401


# ============================================
# ✅ REAL Endpoint 4: Transaction History
# Rate limit: 5 per minute
# ============================================
@real_api.route('/api/v1/transactions', methods=['GET'])
@limiter.limit("5 per minute")
def get_transactions():
    
    blocked = check_blocked()
    if blocked:
        return blocked
    
    # Return fake transactions (demo)
    return jsonify({
        "status": "success",
        "transactions": [
            {
                "id": "TXN001",
                "type": "credit",
                "amount": 5000,
                "date": "2026-06-01",
                "description": "Salary"
            },
            {
                "id": "TXN002", 
                "type": "debit",
                "amount": 1200,
                "date": "2026-06-02",
                "description": "Shopping"
            }
        ]
    }), 200
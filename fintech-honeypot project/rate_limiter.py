# rate_limiter.py
# Controls how fast people can use our API
# Like a speed limit on a highway

from flask import request, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from logger import log_rate_violation, get_violation_count
from blocklist import block_ip, is_blocked

# Create the limiter object
# get_remote_address = tracks by IP address
limiter = Limiter(
    key_func=get_remote_address,
    
    # Default limits for ALL endpoints
    # "100 per hour" = max 100 requests per hour
    # "20 per minute" = max 20 requests per minute
    default_limits=["100 per hour", "20 per minute"],
    
    # Store counts in memory
    # For production, use Redis instead
    storage_uri="memory://"
)


def handle_rate_limit_exceeded(e):
    """
    Called when someone exceeds rate limit
    
    Example:
    Normal user: 5 requests/minute ✅
    Bot/Hacker: 500 requests/minute ❌ → CAUGHT!
    """
    
    ip = request.remote_addr
    endpoint = request.path
    
    # Log this violation
    log_rate_violation(ip, endpoint)
    
    # Count total violations for this IP
    violations = get_violation_count(ip)
    
    print(f"⚡ Rate limit hit by {ip}")
    print(f"   Total violations: {violations}")
    
    # If violated 3+ times → PERMANENTLY BLOCK
    if violations >= 3:
        block_ip(
            ip, 
            reason=f"Repeated rate limit violations ({violations} times)"
        )
        return jsonify({
            "error": "Too many requests",
            "message": "Your IP has been permanently blocked",
            "violations": violations
        }), 429
    
    # First/second violation → just slow them down
    return jsonify({
        "error": "Rate limit exceeded",
        "message": f"Too fast! You have {3 - violations} warnings left",
        "retry_after": "60 seconds",
        "violations": violations
    }), 429
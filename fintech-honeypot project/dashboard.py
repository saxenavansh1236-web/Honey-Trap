# dashboard.py - PROTECTED VERSION

from flask import Blueprint, jsonify, render_template
from blocklist import get_all_blocked, unblock_ip
from auth import login_required
import sqlite3

dashboard = Blueprint('dashboard_routes', __name__)
DB_PATH = 'honeypot.db'


@dashboard.route('/admin', methods=['GET'])
@login_required
def admin_panel():
    return render_template('admin.html')


@dashboard.route('/api/stats', methods=['GET'])  # PUBLIC - no login required
def public_stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute('SELECT COUNT(*) FROM trap_logs')
    total_attacks = c.fetchone()[0]

    c.execute('SELECT COUNT(*) FROM blocked_ips')
    blocked_ips = c.fetchone()[0]

    conn.close()

    return jsonify({
        'total_attacks': total_attacks,
        'blocked_ips': blocked_ips
    }), 200


@dashboard.route('/admin/stats', methods=['GET'])
@login_required
def get_stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute('SELECT COUNT(*) FROM trap_logs')
    total_traps = c.fetchone()[0]

    c.execute('SELECT COUNT(*) FROM blocked_ips')
    total_blocked = c.fetchone()[0]

    c.execute('SELECT COUNT(*) FROM rate_violations')
    rate_violations = c.fetchone()[0]

    c.execute('''
        SELECT severity, COUNT(*)
        FROM trap_logs GROUP BY severity
    ''')
    by_severity = dict(c.fetchall())

    conn.close()

    return jsonify({
        "total_attacks": total_traps,
        "blocked_ips": total_blocked,
        "rate_violations": rate_violations,
        "by_severity": by_severity,
        "status": "System Active"
    }), 200


@dashboard.route('/admin/logs', methods=['GET'])
@login_required
def get_logs():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute('''
        SELECT ip_address, endpoint, trap_type,
               severity, timestamp
        FROM trap_logs
        ORDER BY id DESC LIMIT 50
    ''')
    logs = c.fetchall()
    conn.close()

    formatted = []
    for log in logs:
        formatted.append({
            "ip":       log[0],
            "endpoint": log[1],
            "type":     log[2],
            "severity": log[3],
            "time":     log[4]
        })

    return jsonify({
        "total": len(formatted),
        "logs":  formatted
    }), 200


@dashboard.route('/admin/blocked', methods=['GET'])
@login_required
def get_blocked():
    blocked = get_all_blocked()

    formatted = []
    for b in blocked:
        formatted.append({
            "ip":         b[0],
            "reason":     b[1],
            "blocked_at": b[2]
        })

    return jsonify({
        "total_blocked": len(formatted),
        "blocked_ips":   formatted
    }), 200


@dashboard.route('/admin/unblock/<ip>', methods=['DELETE'])
@login_required
def remove_block(ip):
    unblock_ip(ip)
    return jsonify({
        "message": f"IP {ip} unblocked",
        "status":  "success"
    }), 200


@dashboard.route('/admin/ip-info/<ip>', methods=['GET'])
@login_required
def get_ip_info(ip):
    from geolocate import get_ip_location
    location = get_ip_location(ip)
    return jsonify(location)
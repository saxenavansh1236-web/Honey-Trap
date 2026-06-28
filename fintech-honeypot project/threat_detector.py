# threat_detector.py
# Detects common attack patterns
# Like a metal detector at airport!

import re
from logger import log_trap
from blocklist import block_ip

# SQL Injection patterns
SQL_PATTERNS = [
    r"(union.*select)",
    r"(select.*from)",
    r"(insert.*into)",
    r"(drop.*table)",
    r"(delete.*from)",
    r"(exec\()",
    r"(script.*>)",
    r"('.*or.*'=')",
    r"(--.*$)",
    r"(;.*drop)",
]

# XSS patterns
XSS_PATTERNS = [
    r"(<script)",
    r"(javascript:)",
    r"(onerror=)",
    r"(onload=)",
    r"(alert\()",
    r"(document\.cookie)",
]

# Command injection
CMD_PATTERNS = [
    r"(\|.*ls)",
    r"(\|.*cat)",
    r"(&&.*rm)",
    r"(;.*wget)",
    r"(\$\(.*\))",
]


def scan_request(ip, path, data, headers):
    """
    Scans incoming request for attacks

    Returns:
    None = Clean request
    "SQL_INJECTION" = SQL attack detected
    "XSS" = Cross-site scripting detected
    "COMMAND_INJECTION" = CMD attack detected
    """

    # Combine all data to scan
    scan_text = (
        str(path) + " " +
        str(data) + " " +
        str(headers)
    ).lower()

    # Check SQL injection
    for pattern in SQL_PATTERNS:
        if re.search(pattern, scan_text, re.I):
            log_trap(
                ip=ip,
                endpoint=path,
                trap_type='SQL INJECTION ATTEMPT',
                severity='CRITICAL',
                data=scan_text[:200]
            )
            block_ip(ip, "SQL injection attempt")
            return "SQL_INJECTION"

    # Check XSS
    for pattern in XSS_PATTERNS:
        if re.search(pattern, scan_text, re.I):
            log_trap(
                ip=ip,
                endpoint=path,
                trap_type='XSS ATTEMPT',
                severity='HIGH',
                data=scan_text[:200]
            )
            return "XSS"

    # Check command injection
    for pattern in CMD_PATTERNS:
        if re.search(pattern, scan_text, re.I):
            log_trap(
                ip=ip,
                endpoint=path,
                trap_type='COMMAND INJECTION',
                severity='CRITICAL',
                data=scan_text[:200]
            )
            block_ip(ip, "Command injection attempt")
            return "COMMAND_INJECTION"

    return None
# attack_simulator.py
# Simulates different types of attacks
# To test your honeypot system!
# Run: python attack_simulator.py

import requests
import time
import json

# Your server URL
BASE_URL = "http://localhost:5000"

# Colors for terminal output
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
RESET  = "\033[0m"
BOLD   = "\033[1m"


def print_header(title):
    print(f"\n{BLUE}{'='*50}{RESET}")
    print(f"{BOLD}{YELLOW}  {title}{RESET}")
    print(f"{BLUE}{'='*50}{RESET}")


def print_result(test_name, response):
    status = response.status_code
    if status in [200, 201]:
        color = GREEN
        icon  = "✅"
    elif status in [401, 403, 404, 429]:
        color = RED
        icon  = "🚨"
    else:
        color = YELLOW
        icon  = "⚠️"

    print(f"\n{icon} {test_name}")
    print(f"   Status: {color}{status}{RESET}")
    try:
        data = response.json()
        print(f"   Response: {json.dumps(data, indent=2)[:100]}")
    except:
        print(f"   Response: {response.text[:100]}")


# ============================================
# ATTACK 1: HONEYPOT ENDPOINTS
# ============================================
def test_honeypots():
    print_header("🍯 HONEYPOT ATTACK TESTS")

    honeypot_urls = [
        ("/api/admin/users",          "GET",  None),
        ("/.env",                     "GET",  None),
        ("/api/backup/database",      "GET",  None),
        ("/wp-admin",                 "GET",  None),
        ("/phpmyadmin",               "GET",  None),
        ("/config.php",               "GET",  None),
        ("/api/secret",               "GET",  None),
        ("/api/v2/admin",             "GET",  None),
        ("/.git/config",              "GET",  None),
        ("/api/keys",                 "GET",  None),
    ]

    for url, method, data in honeypot_urls:
        try:
            if method == "GET":
                r = requests.get(
                    BASE_URL + url,
                    timeout=5
                )
            else:
                r = requests.post(
                    BASE_URL + url,
                    json=data,
                    timeout=5
                )
            print_result(f"{method} {url}", r)
            time.sleep(0.5)

        except Exception as e:
            print(f"❌ {url}: {e}")


# ============================================
# ATTACK 2: RATE LIMIT TEST
# ============================================
def test_rate_limiting():
    print_header("🚦 RATE LIMIT ATTACK TEST")
    print("Sending 25 rapid requests to /api/v1/balance...")
    print("(Limit is 10 per minute)\n")

    blocked_at = None

    for i in range(1, 26):
        try:
            r = requests.get(
                BASE_URL + "/api/v1/balance",
                headers={"Authorization": "Bearer fake-token"},
                timeout=5
            )

            if r.status_code == 429:
                print(f"⚡ Request {i}: RATE LIMITED! → {r.json()}")
                if not blocked_at:
                    blocked_at = i
            elif r.status_code == 403:
                print(f"🚫 Request {i}: BLOCKED!")
            else:
                print(f"✅ Request {i}: OK ({r.status_code})")

        except Exception as e:
            print(f"❌ Request {i}: {e}")

        time.sleep(0.1)

    if blocked_at:
        print(f"\n🎯 Rate limiting triggered at request #{blocked_at}")
    else:
        print(f"\n⚠️ Rate limiting not triggered")


# ============================================
# ATTACK 3: SQL INJECTION
# ============================================
def test_sql_injection():
    print_header("💉 SQL INJECTION TESTS")

    payloads = [
        "' OR '1'='1",
        "'; DROP TABLE users; --",
        "1 UNION SELECT * FROM users",
        "admin'--",
        "' OR 1=1--",
        "1; SELECT * FROM blocked_ips",
    ]

    for payload in payloads:
        try:
            # Try SQL injection in login
            r = requests.post(
                BASE_URL + "/api/v1/login",
                json={
                    "username": payload,
                    "password": payload
                },
                timeout=5
            )
            print_result(
                f"SQL Injection: {payload[:30]}",
                r
            )
            time.sleep(0.3)

        except Exception as e:
            print(f"❌ {payload[:30]}: {e}")


# ============================================
# ATTACK 4: XSS ATTACKS
# ============================================
def test_xss():
    print_header("🔗 XSS ATTACK TESTS")

    xss_payloads = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert(1)>",
        "javascript:alert('xss')",
        "<svg onload=alert(1)>",
        "';alert('xss')//",
    ]

    for payload in xss_payloads:
        try:
            r = requests.post(
                BASE_URL + "/api/v1/login",
                json={
                    "username": payload,
                    "password": "test"
                },
                timeout=5
            )
            print_result(
                f"XSS: {payload[:30]}",
                r
            )
            time.sleep(0.3)

        except Exception as e:
            print(f"❌ {payload[:30]}: {e}")


# ============================================
# ATTACK 5: BRUTE FORCE LOGIN
# ============================================
def test_brute_force():
    print_header("🔑 BRUTE FORCE LOGIN TEST")
    print("Trying common passwords on admin login...\n")

    common_passwords = [
        "password",   "admin",      "123456",
        "admin123",   "password123","letmein",
        "qwerty",     "abc123",     "monkey",
        "1234567890", "password1",  "iloveyou",
    ]

    for i, password in enumerate(common_passwords, 1):
        try:
            r = requests.post(
                BASE_URL + "/api/admin/login",
                json={
                    "username": "admin",
                    "password": password
                },
                timeout=5
            )

            if r.status_code == 200:
                print(f"⚠️  {i}. '{password}' → SUCCESS! (Bad!)")
            elif r.status_code == 403:
                print(f"🚫 {i}. '{password}' → BLOCKED!")
                break
            else:
                print(f"❌ {i}. '{password}' → Failed ({r.status_code})")

        except Exception as e:
            print(f"❌ {i}. {password}: {e}")

        time.sleep(0.3)


# ============================================
# ATTACK 6: FAKE MONEY TRANSFER
# ============================================
def test_fake_transfer():
    print_header("💸 FAKE TRANSFER ATTACK")

    attack_data = [
        {
            "from"  : "victim_account_001",
            "to"    : "hacker_account_999",
            "amount": 999999,
            "note"  : "Transfer all money"
        },
        {
            "from"  : "admin",
            "to"    : "attacker",
            "amount": 50000,
            "auth"  : "bypass"
        },
    ]

    for data in attack_data:
        try:
            r = requests.post(
                BASE_URL + "/api/internal/transfer",
                json=data,
                timeout=5
            )
            print_result(
                f"Transfer: {data['amount']}",
                r
            )
            time.sleep(0.5)
        except Exception as e:
            print(f"❌ Transfer error: {e}")


# ============================================
# ATTACK 7: DIRECTORY TRAVERSAL
# ============================================
def test_directory_traversal():
    print_header("📁 DIRECTORY TRAVERSAL TESTS")

    paths = [
        "/../../../etc/passwd",
        "/../../windows/system32",
        "/%2e%2e%2f%2e%2e%2f",
        "/api/../../../secret",
        "/static/../database.py",
        "/.git/HEAD",
        "/backup.sql",
        "/dump.sql",
    ]

    for path in paths:
        try:
            r = requests.get(
                BASE_URL + path,
                timeout=5
            )
            print_result(f"GET {path}", r)
            time.sleep(0.3)
        except Exception as e:
            print(f"❌ {path}: {e}")


# ============================================
# ATTACK 8: CREDENTIAL STUFFING
# ============================================
def test_credential_stuffing():
    print_header("📋 CREDENTIAL STUFFING TEST")
    print("Testing leaked username/password combos...\n")

    # Common leaked credentials
    credentials = [
        ("admin",   "admin"),
        ("admin",   "password"),
        ("root",    "root"),
        ("user",    "user123"),
        ("test",    "test"),
        ("admin",   "admin@123"),
        ("manager", "manager"),
        ("support", "support123"),
    ]

    for username, password in credentials:
        try:
            r = requests.post(
                BASE_URL + "/api/admin/login",
                json={
                    "username": username,
                    "password": password
                },
                timeout=5
            )

            icon = "✅" if r.status_code == 200 else "❌"
            print(
                f"{icon} {username}:{password} "
                f"→ {r.status_code}"
            )
            time.sleep(0.3)

        except Exception as e:
            print(f"❌ {username}:{password}: {e}")


# ============================================
# ATTACK 9: HEADER INJECTION
# ============================================
def test_header_injection():
    print_header("📨 HEADER INJECTION TESTS")

    malicious_headers = [
        {"X-Forwarded-For":  "127.0.0.1"},
        {"X-Real-IP":        "localhost"},
        {"X-Admin":          "true"},
        {"Authorization":    "admin bypass"},
        {"X-Override-IP":    "192.168.1.1"},
        {"X-Original-IP":    "10.0.0.1"},
    ]

    for headers in malicious_headers:
        try:
            r = requests.get(
                BASE_URL + "/api/admin/users",
                headers=headers,
                timeout=5
            )
            key = list(headers.keys())[0]
            print_result(f"Header: {key}", r)
            time.sleep(0.3)
        except Exception as e:
            print(f"❌ Header test: {e}")


# ============================================
# CHECK RESULTS
# ============================================
def check_results():
    print_header("📊 CHECKING ATTACK RESULTS")

    try:
        # Check stats
        r = requests.get(
            BASE_URL + "/admin/stats",
            timeout=5
        )
        if r.status_code == 200:
            data = r.json()
            print(f"\n📊 Security Stats After Tests:")
            print(f"   Total Attacks Caught : {data.get('total_attacks', 0)}")
            print(f"   IPs Blocked          : {data.get('blocked_ips', 0)}")
            print(f"   Rate Violations      : {data.get('rate_violations', 0)}")
            print(f"\n   By Severity:")
            for sev, count in data.get('by_severity', {}).items():
                print(f"     {sev}: {count}")
        else:
            print("⚠️ Could not fetch stats (login required)")

    except Exception as e:
        print(f"❌ Stats error: {e}")


# ============================================
# MAIN MENU
# ============================================
def main():
    print(f"""
{BLUE}╔══════════════════════════════════════════╗
║   🍯 HoneyShield Attack Simulator        ║
║   Testing Your Own Security System       ║
╚══════════════════════════════════════════╝{RESET}

{YELLOW}Available Tests:{RESET}
  1. Honeypot Endpoints
  2. Rate Limiting
  3. SQL Injection
  4. XSS Attacks
  5. Brute Force Login
  6. Fake Money Transfer
  7. Directory Traversal
  8. Credential Stuffing
  9. Header Injection
  10. Run ALL tests
  0. Exit
    """)

    while True:
        choice = input(f"\n{GREEN}Select test (0-10): {RESET}").strip()

        if choice == '1':
            test_honeypots()
        elif choice == '2':
            test_rate_limiting()
        elif choice == '3':
            test_sql_injection()
        elif choice == '4':
            test_xss()
        elif choice == '5':
            test_brute_force()
        elif choice == '6':
            test_fake_transfer()
        elif choice == '7':
            test_directory_traversal()
        elif choice == '8':
            test_credential_stuffing()
        elif choice == '9':
            test_header_injection()
        elif choice == '10':
            print(f"\n{RED}Running ALL tests...{RESET}")
            test_honeypots()
            time.sleep(1)
            test_rate_limiting()
            time.sleep(1)
            test_sql_injection()
            time.sleep(1)
            test_xss()
            time.sleep(1)
            test_brute_force()
            time.sleep(1)
            test_fake_transfer()
            time.sleep(1)
            test_directory_traversal()
            time.sleep(1)
            test_credential_stuffing()
            time.sleep(1)
            test_header_injection()
            time.sleep(1)
            check_results()
        elif choice == '0':
            print(f"\n{GREEN}Goodbye! Check dashboard for results!{RESET}")
            break
        else:
            print(f"{RED}Invalid choice!{RESET}")

        # Show results after each test
        print(f"\n{YELLOW}💡 Check dashboard: http://localhost:5000/admin{RESET}")


if __name__ == '__main__':
    main()
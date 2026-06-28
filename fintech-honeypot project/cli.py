# cli.py
# Control your honeypot from terminal
# Like having a remote control!

import sys
import sqlite3
import datetime
import requests

BASE_URL = "http://localhost:5000"
DB_PATH  = "honeypot.db"


def print_header():
    print("""
\033[94m╔══════════════════════════════════════╗
║   🍯 HoneyShield CLI Tool            ║
║   Control your security system       ║
╚══════════════════════════════════════╝\033[0m
    """)


def cmd_stats():
    """Show security statistics"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute('SELECT COUNT(*) FROM trap_logs')
        total = c.fetchone()[0]

        c.execute('SELECT COUNT(*) FROM blocked_ips')
        blocked = c.fetchone()[0]

        c.execute('SELECT COUNT(*) FROM rate_violations')
        rate = c.fetchone()[0]

        c.execute('''
            SELECT severity, COUNT(*)
            FROM trap_logs GROUP BY severity
        ''')
        by_sev = dict(c.fetchall())
        conn.close()

        print("\n\033[93m📊 SECURITY STATISTICS\033[0m")
        print(f"{'─'*35}")
        print(f"  Total Attacks    : \033[91m{total}\033[0m")
        print(f"  Blocked IPs      : \033[93m{blocked}\033[0m")
        print(f"  Rate Violations  : \033[94m{rate}\033[0m")
        print(f"\n  By Severity:")
        for sev, count in by_sev.items():
            colors = {
                'CRITICAL': '\033[91m',
                'HIGH'    : '\033[93m',
                'MEDIUM'  : '\033[94m',
                'LOW'     : '\033[92m'
            }
            c = colors.get(sev, '')
            print(f"    {c}{sev}: {count}\033[0m")

    except Exception as e:
        print(f"❌ Error: {e}")


def cmd_logs(limit=10):
    """Show recent attack logs"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute(f'''
            SELECT ip_address, endpoint,
                   trap_type, severity, timestamp
            FROM trap_logs
            ORDER BY id DESC
            LIMIT {limit}
        ''')
        logs = c.fetchall()
        conn.close()

        print(f"\n\033[93m📋 RECENT ATTACK LOGS (Last {limit})\033[0m")
        print(f"{'─'*70}")

        if not logs:
            print("  No attacks yet!")
            return

        for log in logs:
            ip, endpoint, type_, sev, time_ = log
            colors = {
                'CRITICAL': '\033[91m',
                'HIGH'    : '\033[93m',
                'MEDIUM'  : '\033[94m',
                'LOW'     : '\033[92m'
            }
            color = colors.get(sev, '')
            print(
                f"  {color}[{sev}]\033[0m "
                f"\033[94m{ip}\033[0m → "
                f"\033[92m{endpoint}\033[0m "
                f"({time_})"
            )

    except Exception as e:
        print(f"❌ Error: {e}")


def cmd_blocked():
    """Show all blocked IPs"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute('''
            SELECT ip_address, reason, blocked_at
            FROM blocked_ips
            ORDER BY id DESC
        ''')
        blocked = c.fetchall()
        conn.close()

        print("\n\033[93m🚫 BLOCKED IPs\033[0m")
        print(f"{'─'*60}")

        if not blocked:
            print("  No blocked IPs!")
            return

        for b in blocked:
            ip, reason, time_ = b
            print(
                f"  \033[91m{ip}\033[0m "
                f"→ {reason} "
                f"(\033[90m{time_}\033[0m)"
            )

    except Exception as e:
        print(f"❌ Error: {e}")


def cmd_block(ip):
    """Block an IP address"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        now = datetime.datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        c.execute('''
            INSERT OR REPLACE INTO blocked_ips
            (ip_address, reason, blocked_at)
            VALUES (?, ?, ?)
        ''', (ip, "Manual block via CLI", now))

        conn.commit()
        conn.close()

        print(f"\n\033[91m🚫 IP BLOCKED: {ip}\033[0m")

    except Exception as e:
        print(f"❌ Error: {e}")


def cmd_unblock(ip):
    """Unblock an IP address"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        if ip == 'all':
            c.execute('DELETE FROM blocked_ips')
            print("\n\033[92m✅ ALL IPs UNBLOCKED!\033[0m")
        else:
            c.execute(
                'DELETE FROM blocked_ips WHERE ip_address = ?',
                (ip,)
            )
            print(f"\n\033[92m✅ UNBLOCKED: {ip}\033[0m")

        conn.commit()
        conn.close()

    except Exception as e:
        print(f"❌ Error: {e}")


def cmd_clear():
    """Clear all attack logs"""
    confirm = input(
        "⚠️  Clear ALL logs? (yes/no): "
    )
    if confirm.lower() == 'yes':
        try:
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            c.execute('DELETE FROM trap_logs')
            c.execute('DELETE FROM rate_violations')
            conn.commit()
            conn.close()
            print("\n\033[92m✅ All logs cleared!\033[0m")
        except Exception as e:
            print(f"❌ Error: {e}")
    else:
        print("Cancelled.")


def cmd_top(limit=5):
    """Show top attacker IPs"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()

        c.execute(f'''
            SELECT ip_address, COUNT(*) as count
            FROM trap_logs
            GROUP BY ip_address
            ORDER BY count DESC
            LIMIT {limit}
        ''')
        top = c.fetchall()
        conn.close()

        print(f"\n\033[93m🏆 TOP {limit} ATTACKERS\033[0m")
        print(f"{'─'*40}")

        for i, (ip, count) in enumerate(top, 1):
            bar = "█" * min(count, 20)
            print(
                f"  #{i} \033[91m{ip}\033[0m"
                f" → {count} attacks "
                f"\033[91m{bar}\033[0m"
            )

    except Exception as e:
        print(f"❌ Error: {e}")


def cmd_test():
    """Send test alert"""
    print("\n🧪 Sending test alerts...")
    try:
        from email_alert import send_attack_alert
        send_attack_alert(
            "CLI-TEST", "/test",
            "CLI TEST", "HIGH"
        )
        print("📧 Test email sent!")
    except Exception as e:
        print(f"❌ Email error: {e}")

    try:
        from telegram_alert import send_telegram_alert
        send_telegram_alert(
            "CLI-TEST", "/test",
            "CLI TEST", "HIGH"
        )
        print("📱 Test Telegram sent!")
    except Exception as e:
        print(f"❌ Telegram error: {e}")


def show_help():
    print("""
\033[93mAvailable Commands:\033[0m
  stats              → Show statistics
  logs               → Show last 10 logs
  logs 20            → Show last 20 logs
  blocked            → Show blocked IPs
  block <ip>         → Block an IP
  unblock <ip>       → Unblock an IP
  unblock all        → Unblock all IPs
  top                → Top 5 attackers
  top 10             → Top 10 attackers
  clear              → Clear all logs
  test               → Send test alerts
  help               → Show this menu
  exit               → Quit
    """)


def main():
    print_header()
    show_help()

    while True:
        try:
            cmd = input(
                "\n\033[94m🍯 HoneyShield>\033[0m "
            ).strip().split()

            if not cmd:
                continue

            command = cmd[0].lower()

            if command == 'stats':
                cmd_stats()
            elif command == 'logs':
                limit = int(cmd[1]) if len(cmd) > 1 else 10
                cmd_logs(limit)
            elif command == 'blocked':
                cmd_blocked()
            elif command == 'block' and len(cmd) > 1:
                cmd_block(cmd[1])
            elif command == 'unblock' and len(cmd) > 1:
                cmd_unblock(cmd[1])
            elif command == 'top':
                limit = int(cmd[1]) if len(cmd) > 1 else 5
                cmd_top(limit)
            elif command == 'clear':
                cmd_clear()
            elif command == 'test':
                cmd_test()
            elif command == 'help':
                show_help()
            elif command in ['exit', 'quit', 'q']:
                print("\n\033[92mGoodbye! Stay secure! 🛡️\033[0m\n")
                break
            else:
                print(
                    f"\033[91m❌ Unknown command: "
                    f"{command}\033[0m"
                )
                print("Type 'help' for commands")

        except KeyboardInterrupt:
            print(
                "\n\033[92mGoodbye! Stay secure! 🛡️\033[0m\n"
            )
            break
        except Exception as e:
            print(f"\033[91m❌ Error: {e}\033[0m")


if __name__ == '__main__':
    main()
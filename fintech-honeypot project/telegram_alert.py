# telegram_alert.py - FIXED VERSION

import requests
import datetime

# ============================================
# YOUR TELEGRAM SETTINGS
# ============================================
TELEGRAM_TOKEN   = os.getenv('TELEGRAM_TOKEN')
TELEGRAM_CHAT_ID = os.getenv('TELEGRAM_CHAT_ID')


def send_message(text):
    """
    Base function to send any message
    Returns True if sent, False if failed
    """
    url = (
        f"https://api.telegram.org/"
        f"bot{TELEGRAM_TOKEN}/sendMessage"
    )

    # Try with Markdown first
    try:
        response = requests.post(
            url,
            data={
                'chat_id'   : TELEGRAM_CHAT_ID,
                'text'      : text,
                'parse_mode': 'Markdown'
            },
            timeout=10
        )

        result = response.json()

        if result.get('ok'):
            return True
        else:
            # Markdown failed, try plain text
            print(f"Markdown failed, trying plain text...")
            response2 = requests.post(
                url,
                data={
                    'chat_id': TELEGRAM_CHAT_ID,
                    'text'   : text
                },
                timeout=10
            )
            result2 = response2.json()
            return result2.get('ok', False)

    except requests.Timeout:
        print("❌ Telegram timeout!")
        return False
    except requests.RequestException as e:
        print(f"❌ Telegram connection error: {e}")
        return False
    except Exception as e:
        print(f"❌ Telegram error: {e}")
        return False


def send_telegram_alert(ip, endpoint,
                        trap_type, severity):
    """
    Sends attack alert to Telegram
    """

    emojis = {
        'CRITICAL': '🔴',
        'HIGH'    : '🟡',
        'MEDIUM'  : '🔵',
        'LOW'     : '🟢'
    }
    emoji = emojis.get(severity, '⚪')
    now   = datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    message = (
        f"🚨 *ATTACK DETECTED!*\n\n"
        f"🌐 *IP:* `{ip}`\n"
        f"🎯 *Endpoint:* `{endpoint}`\n"
        f"🍯 *Type:* {trap_type}\n"
        f"{emoji} *Severity:* {severity}\n"
        f"🕐 *Time:* {now}"
    )

    success = send_message(message)

    if success:
        print(f"📱 Telegram alert sent! IP: {ip}")
    else:
        print(f"❌ Telegram alert failed for {ip}")

    return success


def send_telegram_blocked(ip, reason):
    """
    Sends notification when IP is blocked
    """
    now = datetime.datetime.now().strftime(
        "%H:%M:%S"
    )

    message = (
        f"🚫 *IP BLOCKED!*\n\n"
        f"🌐 *IP:* `{ip}`\n"
        f"📝 *Reason:* {reason}\n"
        f"🕐 *Time:* {now}"
    )

    send_message(message)


def test_telegram():
    """
    Tests Telegram connection
    Run: python telegram_alert.py
    """

    print("=" * 40)
    print("Testing Telegram Bot")
    print("=" * 40)
    print(f"Token   : {TELEGRAM_TOKEN[:20]}...")
    print(f"Chat ID : {TELEGRAM_CHAT_ID}")
    print()

    # Step 1: Check bot info
    print("Step 1: Checking bot...")
    try:
        url = (
            f"https://api.telegram.org/"
            f"bot{TELEGRAM_TOKEN}/getMe"
        )
        r    = requests.get(url, timeout=5)
        data = r.json()

        if data.get('ok'):
            bot = data['result']
            print(f"✅ Bot found!")
            print(f"   Name    : {bot.get('first_name')}")
            print(f"   Username: @{bot.get('username')}")
        else:
            print(f"❌ Bot error: {data}")
            print("   Check your TOKEN!")
            return

    except Exception as e:
        print(f"❌ Cannot reach Telegram: {e}")
        print("   Check internet connection!")
        return

    # Step 2: Check if chat exists
    print("\nStep 2: Checking chat ID...")
    try:
        url = (
            f"https://api.telegram.org/"
            f"bot{TELEGRAM_TOKEN}/getUpdates"
        )
        r    = requests.get(url, timeout=5)
        data = r.json()

        if data.get('ok'):
            results = data.get('result', [])
            if not results:
                print("⚠️  No messages found!")
                print(
                    "   → Open Telegram\n"
                    "   → Find your bot\n"
                    "   → Click START\n"
                    "   → Send any message\n"
                    "   → Run this test again"
                )
            else:
                print("✅ Chat history found!")
                for msg in results[-3:]:
                    chat = msg.get(
                        'message', {}
                    ).get('chat', {})
                    cid = chat.get('id')
                    print(f"   Found Chat ID: {cid}")
                    if str(cid) == str(TELEGRAM_CHAT_ID):
                        print("   ✅ Matches your CHAT_ID!")
                    else:
                        print(
                            f"   ⚠️  Different from "
                            f"your CHAT_ID ({TELEGRAM_CHAT_ID})"
                        )
                        print(
                            f"   → Update TELEGRAM_CHAT_ID "
                            f"to: {cid}"
                        )

    except Exception as e:
        print(f"❌ Update check error: {e}")

    # Step 3: Send test message
    print("\nStep 3: Sending test message...")
    success = send_telegram_alert(
        ip        = "TEST-192.168.1.1",
        endpoint  = "/api/admin/users",
        trap_type = "HONEYPOT TEST",
        severity  = "CRITICAL"
    )

    if success:
        print("\n✅ SUCCESS! Check Telegram app!")
        print("   You should see the alert message!")
    else:
        print("\n❌ FAILED! Check errors above!")


# Run test when executed directly
if __name__ == '__main__':
    test_telegram()
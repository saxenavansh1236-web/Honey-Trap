# geolocate.py - FIXED VERSION
# Finds where attacker is located
# Like GPS tracking for hackers!

import requests
import sqlite3
import json
import datetime

DB_PATH = 'honeypot.db'


def get_ip_location(ip):
    """
    Gets location info for an IP address

    Example:
    get_ip_location("8.8.8.8")
    Returns:
    {
        "country": "United States",
        "city": "Mountain View",
        "region": "California",
        "isp": "Google LLC",
        "flag": "🇺🇸",
        "lat": 37.4056,
        "lon": -122.0775
    }
    """

    # Skip local/private IPs
    local_ips = [
        '127.0.0.1', 'localhost',
        '::1', '0.0.0.0'
    ]
    if ip in local_ips or ip.startswith('192.168.') \
       or ip.startswith('10.') \
       or ip.startswith('172.'):
        return {
            "country" : "Local Network",
            "city"    : "Localhost",
            "region"  : "Private IP",
            "isp"     : "Local",
            "flag"    : "🏠",
            "lat"     : 0,
            "lon"     : 0,
            "timezone": "Local"
        }

    # Check cache first (avoid API spam)
    cached = get_cached_location(ip)
    if cached:
        print(f"📍 Location from cache: {ip}")
        return cached

    try:
        # Free API — no key needed!
        response = requests.get(
            f"http://ip-api.com/json/{ip}"
            f"?fields=status,country,countryCode,"
            f"regionName,city,isp,lat,lon,timezone",
            timeout=5
        )

        if response.status_code != 200:
            raise Exception(
                f"API returned {response.status_code}"
            )

        data = response.json()

        if data.get('status') == 'success':
            location = {
                "country" : data.get('country', 'Unknown'),
                "city"    : data.get('city', 'Unknown'),
                "region"  : data.get('regionName', 'Unknown'),
                "isp"     : data.get('isp', 'Unknown'),
                "flag"    : get_flag(
                    data.get('countryCode', '')
                ),
                "lat"     : data.get('lat', 0),
                "lon"     : data.get('lon', 0),
                "timezone": data.get('timezone', 'Unknown')
            }

            # Save to cache for future use
            save_location_cache(ip, location)
            print(
                f"📍 Location found: {ip} → "
                f"{location['flag']} "
                f"{location['city']}, "
                f"{location['country']}"
            )
            return location

        else:
            print(f"📍 API returned fail for {ip}")

    except requests.Timeout:
        print(f"📍 Geo timeout for {ip}")
    except requests.RequestException as e:
        print(f"📍 Geo request error: {e}")
    except Exception as e:
        print(f"📍 Geo error: {e}")

    # Return unknown if all fails
    return {
        "country" : "Unknown",
        "city"    : "Unknown",
        "region"  : "Unknown",
        "isp"     : "Unknown",
        "flag"    : "🌍",
        "lat"     : 0,
        "lon"     : 0,
        "timezone": "Unknown"
    }


def get_flag(country_code):
    """
    Converts country code to flag emoji

    Example:
    get_flag("US") → "🇺🇸"
    get_flag("IN") → "🇮🇳"
    get_flag("GB") → "🇬🇧"
    """
    if not country_code or len(country_code) != 2:
        return "🌍"

    try:
        return (
            chr(ord(country_code[0].upper()) + 127397) +
            chr(ord(country_code[1].upper()) + 127397)
        )
    except Exception:
        return "🌍"


def get_cached_location(ip):
    """
    Gets location from database cache
    Returns None if not cached
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        c    = conn.cursor()

        # Create table if not exists
        c.execute('''
            CREATE TABLE IF NOT EXISTS ip_locations (
                ip        TEXT PRIMARY KEY,
                data      TEXT NOT NULL,
                cached_at TEXT NOT NULL
            )
        ''')
        conn.commit()

        c.execute(
            'SELECT data FROM ip_locations WHERE ip = ?',
            (ip,)
        )
        result = c.fetchone()
        conn.close()

        if result:
            return json.loads(result[0])

    except json.JSONDecodeError as e:
        print(f"Cache decode error: {e}")
    except sqlite3.Error as e:
        print(f"Cache DB error: {e}")
    except Exception as e:
        print(f"Cache error: {e}")

    return None


def save_location_cache(ip, location):
    """
    Saves location data to database cache
    So we don't call API again for same IP
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        c    = conn.cursor()

        # Create table if not exists
        c.execute('''
            CREATE TABLE IF NOT EXISTS ip_locations (
                ip        TEXT PRIMARY KEY,
                data      TEXT NOT NULL,
                cached_at TEXT NOT NULL
            )
        ''')

        now = datetime.datetime.now().isoformat()

        c.execute('''
            INSERT OR REPLACE INTO ip_locations
            (ip, data, cached_at)
            VALUES (?, ?, ?)
        ''', (
            ip,
            json.dumps(location),
            now
        ))

        conn.commit()
        conn.close()

    except sqlite3.Error as e:
        print(f"Save cache DB error: {e}")
    except Exception as e:
        print(f"Save cache error: {e}")


def test_geolocation():
    """
    Tests geolocation with sample IPs
    Run: python geolocate.py
    """
    test_ips = [
        "8.8.8.8",       # Google USA
        "1.1.1.1",       # Cloudflare Australia
        "49.36.0.1",     # India
        "127.0.0.1",     # Local
    ]

    print("Testing Geolocation...\n")

    for ip in test_ips:
        result = get_ip_location(ip)
        print(f"IP: {ip}")
        print(f"   {result['flag']} {result['city']}, "
              f"{result['country']}")
        print(f"   ISP: {result['isp']}")
        print(f"   Coords: {result['lat']}, {result['lon']}")
        print()


# Run test when executed directly
if __name__ == '__main__':
    test_geolocation()
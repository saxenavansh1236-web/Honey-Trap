# two_factor.py
# Adds extra security to admin login
# Like a bank OTP on your phone!

import pyotp
import qrcode
import base64
from io import BytesIO

# Secret key for 2FA
# In production, store this securely!
TOTP_SECRET = pyotp.random_base32()


def setup_2fa():
    """
    Creates QR code for Google Authenticator
    Admin scans this once to set up 2FA
    """
    totp = pyotp.TOTP(TOTP_SECRET)

    # Create provisioning URI
    uri = totp.provisioning_uri(
        name="admin@honeypot",
        issuer_name="HoneyShield"
    )

    # Generate QR code
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(uri)
    qr.make(fit=True)

    img = qr.make_image(
        fill_color="black",
        back_color="white"
    )

    # Convert to base64 for HTML display
    buffer = BytesIO()
    img.save(buffer, format='PNG')
    img_str = base64.b64encode(
        buffer.getvalue()
    ).decode()

    return img_str, TOTP_SECRET


def verify_2fa_code(code):
    """
    Checks if the 6-digit code is correct

    Example:
    verify_2fa_code("123456")
    → True (correct code)
    → False (wrong code)

    Code changes every 30 seconds!
    """
    totp = pyotp.TOTP(TOTP_SECRET)
    return totp.verify(code, valid_window=1)


def get_current_code():
    """Gets current valid code (for testing)"""
    totp = pyotp.TOTP(TOTP_SECRET)
    return totp.now()
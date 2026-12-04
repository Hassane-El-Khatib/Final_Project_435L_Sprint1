"""Print the current 6-digit code for a TOTP secret (stands in for an authenticator app in demos).

Usage: python -m tools.totp_code <BASE32_SECRET>
"""

import sys
import time

import pyotp


def main():
    """Print the current code and how long it stays valid."""
    if len(sys.argv) != 2:
        sys.exit("Usage: python -m tools.totp_code <BASE32_SECRET>")
    totp = pyotp.TOTP(sys.argv[1])
    remaining = totp.interval - int(time.time()) % totp.interval
    print(f"{totp.now()}  (valid for {remaining} more seconds)")


if __name__ == "__main__":
    main()

"""Time-based one-time passwords (TOTP, RFC 6238) for privileged accounts.

Professional enhancement: Multi-Factor Authentication.
Developed by: Hassane El Khatib
"""

import time

import pyotp

from common.base_repository import BaseRepository

ISSUER = "SIDRMS"
VALID_WINDOW_STEPS = 1


class MfaRecord:
    """The TOTP enrolment of one user."""

    def __init__(self, user_id, secret, enabled, created_at=None, enabled_at=None, last_used_step=None):
        self.user_id = user_id
        self.secret = secret
        self.enabled = bool(enabled)
        self.created_at = created_at
        self.enabled_at = enabled_at
        self.last_used_step = last_used_step

    @classmethod
    def from_row(cls, row):
        """Build an MfaRecord from a database row."""
        return cls(**{key: row[key] for key in row.keys()})

    def to_dict(self):
        """Return the enrolment status without the secret."""
        return {"user_id": self.user_id, "mfa_enabled": self.enabled, "created_at": self.created_at,
                "enabled_at": self.enabled_at}


class MfaRepository(BaseRepository):
    """Queries on the user_mfa table."""

    table = "user_mfa"
    id_column = "user_id"
    columns = ("user_id", "secret", "enabled", "enabled_at", "last_used_step")
    model = MfaRecord

    def start_enrolment(self, user_id, secret):
        """Store a new, not yet enabled secret for the user (replacing an unfinished one)."""
        if self.exists(user_id):
            self.update(user_id, {"secret": secret, "enabled": 0, "enabled_at": None, "last_used_step": None})
        else:
            self.insert({"user_id": user_id, "secret": secret, "enabled": 0})

    def enable(self, user_id, step):
        """Mark the enrolment as active and remember the step of the code that confirmed it."""
        now = self.fetch_value("SELECT datetime('now', 'localtime')")
        self.update(user_id, {"enabled": 1, "enabled_at": now, "last_used_step": step})

    def is_enabled(self, user_id):
        """Return True if the user has an active second factor."""
        record = self.get_by_id(user_id)
        return bool(record and record.enabled)


def new_secret():
    """Return a random base32 secret (160 bits)."""
    return pyotp.random_base32(32)


def provisioning_uri(secret, username):
    """Return the otpauth:// URI that authenticator apps read from a QR code."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def matching_step(secret, code, last_used_step=None, now=None):
    """Return the time step the code belongs to, or None if it is wrong, expired or replayed."""
    if not isinstance(code, str) or not code.isdigit() or len(code) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now = time.time() if now is None else now
    current = int(now // totp.interval)
    for offset in range(-VALID_WINDOW_STEPS, VALID_WINDOW_STEPS + 1):
        step = current + offset
        if totp.generate_otp(step) == code:
            if last_used_step is not None and step <= last_used_step:
                return None
            return step
    return None

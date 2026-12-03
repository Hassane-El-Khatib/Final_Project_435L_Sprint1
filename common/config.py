"""Central configuration shared by every service.

Every value can be overridden with an environment variable (or a .env file), so the
same code runs on a laptop, inside Docker containers and under pytest without edits.
Secrets have no usable default in production: APP_ENV=production refuses to start
with the development placeholders.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

DEV_JWT_SECRET = "sidrms-435l-jwt-secret-change-this-to-a-long-random-value"
DEV_SERVICE_KEY = "sidrms-435l-internal-service-key-change-this-too"

APP_ENV = os.getenv("APP_ENV", "development")
JWT_SECRET = os.getenv("JWT_SECRET", DEV_JWT_SECRET)
SERVICE_KEY = os.getenv("SERVICE_KEY", DEV_SERVICE_KEY)
DB_PATH = str(BASE_DIR / os.getenv("DB_PATH", "database/sidrms.db"))
DB_TIMEOUT_SECONDS = float(os.getenv("DB_TIMEOUT_SECONDS", "5"))
JWT_EXPIRY_MINUTES = int(os.getenv("JWT_EXPIRY_MINUTES", "60"))
SERVICE_TIMEOUT_SECONDS = float(os.getenv("SERVICE_TIMEOUT_SECONDS", "3"))
FAULT_INJECTION = os.getenv("FAULT_INJECTION", "false").lower() == "true"

HOST = os.getenv("SERVICE_HOST", "127.0.0.1")

PORTS = {
    "users": 5001,
    "assets": 5002,
    "incidents": 5003,
    "threats": 5004,
    "logs": 5005,
    "reports": 5006,
    "vulnerabilities": 5007,
    "notifications": 5008,
    "playbooks": 5009,
}

URLS = {
    name: os.getenv(f"{name.upper()}_URL", f"http://127.0.0.1:{port}")
    for name, port in PORTS.items()
}

if APP_ENV == "production" and (JWT_SECRET == DEV_JWT_SECRET or SERVICE_KEY == DEV_SERVICE_KEY):
    raise RuntimeError("JWT_SECRET and SERVICE_KEY must be set to real secrets when APP_ENV=production")

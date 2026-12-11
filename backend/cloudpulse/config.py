"""All settings come from environment variables (App Settings on Azure).

Secrets such as the database password or the email connection string are
never hard-coded: on Azure they are Key Vault references in App Settings.
"""

import os


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _int(name: str, default: int) -> int:
    return int(_env(name, str(default)))


def _bool(name: str, default: bool = False) -> bool:
    return (_env(name, "true" if default else "false") or "").lower() in ("1", "true", "yes")


# Storage
DATABASE_URL = _env("DATABASE_URL", "sqlite:////tmp/cloudpulse.db")

# Where this copy of the checker runs (e.g. "centralindia"). Stored on every result.
REGION = _env("CLOUDPULSE_REGION", "local")

# Public address of the website, used to build status-page and manage links.
PUBLIC_BASE_URL = (_env("PUBLIC_BASE_URL", "http://localhost:8090") or "").rstrip("/")

# Checks
CHECK_TIMEOUT_SECONDS = float(_env("CHECK_TIMEOUT_SECONDS", "10"))
MAX_REDIRECTS = _int("MAX_REDIRECTS", 5)
DEFAULT_INTERVAL_SECONDS = _int("DEFAULT_INTERVAL_SECONDS", 60)
MIN_INTERVAL_SECONDS = 60
ALLOWED_INTERVALS = (60, 300, 600, 1800, 3600)

# An incident opens only after this many failed checks in a row (avoids false alarms).
FAILURES_TO_OPEN_INCIDENT = _int("FAILURES_TO_OPEN_INCIDENT", 2)

# Abuse protection
INSTANT_CHECKS_PER_MINUTE = _int("INSTANT_CHECKS_PER_MINUTE", 10)
MONITOR_CREATES_PER_HOUR = _int("MONITOR_CREATES_PER_HOUR", 5)
MAX_MONITORS_PER_CLIENT = _int("MAX_MONITORS_PER_CLIENT", 5)
MAX_ALERT_CHANNELS = _int("MAX_ALERT_CHANNELS", 3)
IP_HASH_SALT = _env("IP_HASH_SALT", "change-me-in-production")

# Never turn this on in the cloud: it disables SSRF protection.
ALLOW_PRIVATE_TARGETS = _bool("ALLOW_PRIVATE_TARGETS", False)

# Data retention
RETENTION_DAYS = _int("RETENTION_DAYS", 31)

# Email (Azure Communication Services). If unset, emails are printed to the log.
ACS_CONNECTION_STRING = _env("ACS_CONNECTION_STRING")
ACS_SENDER_ADDRESS = _env("ACS_SENDER_ADDRESS")

USER_AGENT = "CloudPulse/0.1 (+uptime monitor)"

import os
from datetime import timedelta

# Values that must never survive into a running deployment.
_REJECTED_SECRET_KEYS = {"", "dev-secret-change-me", "changeme", "secret"}


def _bool(name, default="false"):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


def _int(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return int(default)


def _require_secret_key() -> str:
    """SECRET_KEY, refusing to start on a missing or placeholder value.

    A weak key means forgeable session cookies, and a silent default is how one
    ships to production. ALLOW_INSECURE_SECRET_KEY=true bypasses this for local
    development only.
    """
    key = os.environ.get("SECRET_KEY", "")
    if key.strip().lower() in _REJECTED_SECRET_KEYS or len(key) < 32:
        if _bool("ALLOW_INSECURE_SECRET_KEY"):
            return key or "insecure-development-key-do-not-deploy"
        raise RuntimeError(
            "SECRET_KEY is missing, a known placeholder, or shorter than 32 characters. "
            "Generate one with: openssl rand -hex 32\n"
            "For local development only, set ALLOW_INSECURE_SECRET_KEY=true."
        )
    return key


def _require_database_url() -> str:
    """DATABASE_URL, refusing to start without a PostgreSQL one.

    Tests pass their own SQLite URL straight into create_app(); a running
    deployment does not get a silent SQLite fallback.
    """
    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        raise RuntimeError(
            "DATABASE_URL is not set. Fettle requires PostgreSQL, e.g.:\n"
            "  DATABASE_URL=postgresql://fettle_app:password@postgres/fettle"
        )
    return url


def _list(name, default=""):
    return [p.strip() for p in os.environ.get(name, default).split(",") if p.strip()]


class Config:
    """Read once at import. create_app(overrides) replaces any of these for tests."""

    @classmethod
    def load(cls):
        c = {}
        c["SECRET_KEY"] = _require_secret_key()
        c["SQLALCHEMY_DATABASE_URI"] = _require_database_url()
        c["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
        c["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True, "pool_recycle": 300}

        # ── Sessions ─────────────────────────────────────────────────────────
        # Stile serves Fettle over TLS, so Secure is safe to require. Cookie
        # names are unique because browsers scope cookies by host, not port:
        # Cairn and Skerry on the same host would otherwise share one.
        c["SESSION_COOKIE_SECURE"] = _bool("SESSION_COOKIE_SECURE", "true")
        c["SESSION_COOKIE_HTTPONLY"] = True
        c["SESSION_COOKIE_SAMESITE"] = "Lax"
        c["SESSION_COOKIE_NAME"] = "fettle_session"
        c["REMEMBER_COOKIE_NAME"] = "fettle_remember"
        c["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=_int("SESSION_LIFETIME_MINUTES", 480))
        c["SESSION_REFRESH_EACH_REQUEST"] = True
        c["PREFERRED_URL_SCHEME"] = os.environ.get("PREFERRED_URL_SCHEME", "https")
        c["WTF_CSRF_ENABLED"] = True
        c["BASE_URL"] = os.environ.get("BASE_URL", "https://localhost:5443")
        c["AUTO_UPGRADE_DB"] = _bool("AUTO_UPGRADE_DB", "true")

        # ── Sign-in: Entra ID (OIDC) ────────────────────────────────────────
        # Its own app registration, separate from the one that sends mail.
        c["OIDC_CLIENT_ID"] = os.environ.get("OIDC_CLIENT_ID", "")
        c["OIDC_CLIENT_SECRET"] = os.environ.get("OIDC_CLIENT_SECRET", "")
        c["OIDC_DISCOVERY_URL"] = os.environ.get("OIDC_DISCOVERY_URL", "")
        # Entra group object IDs. A user in none of them cannot sign in.
        c["OIDC_ADMIN_GROUP"] = os.environ.get("OIDC_ADMIN_GROUP", "")
        c["OIDC_ANALYST_GROUP"] = os.environ.get("OIDC_ANALYST_GROUP", "")
        c["OIDC_SERVICEDESK_GROUP"] = os.environ.get("OIDC_SERVICEDESK_GROUP", "")
        c["OIDC_VIEWER_GROUP"] = os.environ.get("OIDC_VIEWER_GROUP", "")
        # Break-glass admin, for when Entra sign-in is down. The account only
        # exists if someone creates it on the host (`flask breakglass create`);
        # this switch turns the page off entirely even then.
        c["BREAKGLASS_ENABLED"] = _bool("BREAKGLASS_ENABLED", "true")
        c["BREAKGLASS_SESSION_MINUTES"] = _int("BREAKGLASS_SESSION_MINUTES", 60)
        # Who is emailed when it is used or locked. Defaults to DRY_RUN_TO.
        c["BREAKGLASS_ALERT_TO"] = _list("BREAKGLASS_ALERT_TO")
        c["LOGIN_MAX_ATTEMPTS"] = _int("LOGIN_MAX_ATTEMPTS", 5)
        c["LOGIN_LOCKOUT_MINUTES"] = _int("LOGIN_LOCKOUT_MINUTES", 15)
        # Local development only: sign in as an admin without Entra. Refused at
        # startup unless ALLOW_INSECURE_SECRET_KEY is also set.
        c["DEV_LOGIN"] = _bool("FETTLE_DEV_LOGIN")

        # ── CrowdStrike Falcon (read scopes only) ───────────────────────────
        c["FALCON_CLIENT_ID"] = os.environ.get("FALCON_CLIENT_ID", "")
        c["FALCON_CLIENT_SECRET"] = os.environ.get("FALCON_CLIENT_SECRET", "")
        c["FALCON_CLOUD_REGION"] = os.environ.get("FALCON_CLOUD_REGION", "us-1")
        c["FALCON_BASE_URL"] = os.environ.get("FALCON_BASE_URL", "")
        c["FALCON_HTTP_TIMEOUT"] = _int("FALCON_HTTP_TIMEOUT", 60)
        c["SPOTLIGHT_PAGE_SIZE"] = _int("SPOTLIGHT_PAGE_SIZE", 1000)
        c["SPOTLIGHT_MAX_PAGES"] = _int("SPOTLIGHT_MAX_PAGES", 500)
        # What decides High and Critical once an admin widens the scope beyond
        # KEV: "cvss" (Spotlight's cve.severity, as Skerry uses) or "exprt".
        c["SEVERITY_SOURCE"] = os.environ.get("SEVERITY_SOURCE", "cvss").strip().lower()
        # Platforms in scope. Blank means every platform Falcon reports.
        c["SCOPE_PLATFORMS"] = _list("SCOPE_PLATFORMS", "Windows,Mac,Linux")
        # Workstations only by default. "Server" and "Domain Controller" are the
        # other product types Falcon reports. Servers usually have no single
        # owner and would land in the Unmatched queue.
        c["SCOPE_PRODUCT_TYPES"] = _list("SCOPE_PRODUCT_TYPES", "Workstation")

        # ── Oomnitza (read-only) ────────────────────────────────────────────
        c["OOMNITZA_URL"] = os.environ.get("OOMNITZA_URL", "").rstrip("/")
        c["OOMNITZA_API_TOKEN"] = os.environ.get("OOMNITZA_API_TOKEN", "")
        c["OOMNITZA_PAGE_SIZE"] = _int("OOMNITZA_PAGE_SIZE", 500)
        # Field names differ per tenant. Check them in Oomnitza's Swagger page.
        c["OOMNITZA_FIELD_AID"] = os.environ.get("OOMNITZA_FIELD_AID", "crowdstrike_aid")
        c["OOMNITZA_FIELD_SERIAL"] = os.environ.get("OOMNITZA_FIELD_SERIAL", "serial_number")
        c["OOMNITZA_FIELD_ASSET_ID"] = os.environ.get("OOMNITZA_FIELD_ASSET_ID", "barcode")
        c["OOMNITZA_FIELD_OWNER_EMAIL"] = os.environ.get("OOMNITZA_FIELD_OWNER_EMAIL", "assigned_to_email")
        c["OOMNITZA_FIELD_OWNER_NAME"] = os.environ.get("OOMNITZA_FIELD_OWNER_NAME", "assigned_to_full_name")
        c["OOMNITZA_FIELD_DEPARTMENT"] = os.environ.get("OOMNITZA_FIELD_DEPARTMENT", "department")

        # ── Microsoft Graph: mail and manager lookup ────────────────────────
        c["GRAPH_TENANT_ID"] = os.environ.get("GRAPH_TENANT_ID", "")
        c["GRAPH_CLIENT_ID"] = os.environ.get("GRAPH_CLIENT_ID", "")
        # PEM with the private key and certificate. Preferred over a secret.
        c["GRAPH_CERT_PATH"] = os.environ.get("GRAPH_CERT_PATH", "")
        c["GRAPH_CLIENT_SECRET"] = os.environ.get("GRAPH_CLIENT_SECRET", "")
        c["MAIL_FROM"] = os.environ.get("MAIL_FROM", "")
        c["MAIL_FROM_NAME"] = os.environ.get("MAIL_FROM_NAME", "IT Security Notices")
        c["MAIL_REPLY_TO"] = os.environ.get("MAIL_REPLY_TO", "")
        # Where dry-run notices and the weekly Service Desk list go.
        c["DRY_RUN_TO"] = _list("DRY_RUN_TO")
        c["SERVICEDESK_LIST_TO"] = _list("SERVICEDESK_LIST_TO")
        c["SERVICEDESK_NAME"] = os.environ.get("SERVICEDESK_NAME", "the Service Desk")
        # Off by default: nothing leaves the building until someone turns it on.
        c["MAIL_ENABLED"] = _bool("MAIL_ENABLED")

        # ── Workflow ─────────────────────────────────────────────────────────
        c["REVIEW_DAYS"] = _int("REVIEW_DAYS", 7)
        # A device Falcon has not seen for this many days cannot prove a fix.
        c["STALE_DEVICE_DAYS"] = _int("STALE_DEVICE_DAYS", 7)
        c["TIMEZONE"] = os.environ.get("TIMEZONE", "America/New_York")
        c["SCHEDULER_ENABLED"] = _bool("SCHEDULER_ENABLED", "true")
        c["INGEST_HOUR"] = _int("INGEST_HOUR", 6)
        c["INGEST_MINUTE"] = _int("INGEST_MINUTE", 0)
        # Day 7 and day 14 reviews run this many minutes after the ingest.
        c["REVIEW_DELAY_MINUTES"] = _int("REVIEW_DELAY_MINUTES", 45)
        c["SERVICEDESK_LIST_DAY"] = os.environ.get("SERVICEDESK_LIST_DAY", "mon")
        c["SERVICEDESK_LIST_HOUR"] = _int("SERVICEDESK_LIST_HOUR", 6)
        c["SERVICEDESK_LIST_MINUTE"] = _int("SERVICEDESK_LIST_MINUTE", 30)
        return c

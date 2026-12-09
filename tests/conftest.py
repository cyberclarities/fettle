import os
from datetime import timedelta

import pytest

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("ALLOW_INSECURE_SECRET_KEY", "true")
os.environ["SCHEDULER_ENABLED"] = "false"
os.environ["AUTO_UPGRADE_DB"] = "false"
os.environ["FETTLE_DEV_LOGIN"] = "true"

from app import create_app  # noqa: E402
from app.models import Device, Finding, db, utcnow  # noqa: E402


@pytest.fixture
def app():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "WTF_CSRF_ENABLED": False,
        "SESSION_COOKIE_SECURE": False,
        "MAIL_ENABLED": False,
        "MAIL_FROM": "security-notices@example.org",
        "MAIL_REPLY_TO": "servicedesk@example.org",
        "DRY_RUN_TO": ["security-team@example.org"],
        "SERVICEDESK_LIST_TO": ["servicedesk@example.org"],
    })
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def admin(client):
    client.post("/auth/dev-login")
    return client


_n = [0]


def make_device(owner="jordan.ellis@example.org", name="Jordan Ellis", manager="priya.shah@example.org",
                hostname=None, seen_days_ago=0, platform="Windows", product_type="Workstation"):
    _n[0] += 1
    dev = Device(aid=f"aid{_n[0]:04d}", hostname=hostname or f"LT-{_n[0]:04d}", platform=platform,
                 product_type=product_type, serial=f"SER{_n[0]:04d}",
                 falcon_last_seen=utcnow() - timedelta(days=seen_days_ago),
                 match_method="aid" if owner else None, owner_email=owner, owner_name=name,
                 manager_email=manager, manager_name="Priya Shah" if manager else None, in_scope=True)
    db.session.add(dev)
    db.session.flush()
    return dev


def make_finding(dev, cve="CVE-2023-4863", age_days=130, step="Update Google Chrome to the latest version",
                 status="open", fix=True, kev=True, severity="HIGH", exprt=None):
    _n[0] += 1
    f = Finding(spotlight_id=f"sid{_n[0]}", device=dev, cve_id=cve, product="Google Chrome",
                remediation=step if fix else None, fix_available=fix, status=status, is_kev=kev,
                severity=severity, exprt_rating=exprt,
                first_detected=utcnow() - timedelta(days=age_days))
    db.session.add(f)
    db.session.flush()
    return f

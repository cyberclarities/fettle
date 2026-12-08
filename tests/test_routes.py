import os

import pytest

from app.models import User, db
from tests.conftest import make_device, make_finding

PAGES = ["/", "/findings", "/findings?view=device", "/findings?age=120%2B", "/waves/", "/queues/",
         "/queues/?tab=unverified", "/queues/?tab=unmatched", "/queues/?tab=exceptions", "/reports/",
         "/reports/leadership", "/admin/"]


def test_pages_need_sign_in(client):
    for p in PAGES:
        r = client.get(p)
        assert r.status_code == 302 and "/login" in r.headers["Location"], p


@pytest.mark.parametrize("page", PAGES)
def test_pages_render_with_data(admin, page):
    dev = make_device()
    make_finding(dev, age_days=130)
    make_finding(make_device(owner=None), age_days=40)
    db.session.commit()
    r = admin.get(page)
    assert r.status_code == 200, page
    assert b"Content-Security-Policy" not in r.data
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]


def test_full_flow_through_the_pages(admin):
    dev = make_device(hostname="LT-ATL-0412")
    make_finding(dev, age_days=130)
    db.session.commit()
    r = admin.post("/waves/prepare", data={"bucket": "120+"}, follow_redirects=True)
    assert b"Wave 1 dry run is ready" in r.data
    r = admin.post("/waves/1/release", data={}, follow_redirects=True)
    assert b"Tick the box" in r.data
    r = admin.post("/waves/1/release", data={"confirm": "yes"}, follow_redirects=True)
    assert b"Wave 1 released: 1 notices" in r.data
    r = admin.get(f"/devices/{dev.id}")
    assert b"View first notice" in r.data
    assert admin.get("/waves/notices/2/body").headers["Content-Security-Policy"].startswith("default-src 'none'")


def test_viewer_cannot_prepare_or_release(admin):
    u = User.query.one()
    u.role = "viewer"
    db.session.commit()
    assert admin.post("/waves/prepare", data={"bucket": "120+"}).status_code == 403
    assert admin.post("/waves/1/release", data={"confirm": "yes"}).status_code == 403
    assert admin.post("/admin/run/ingest").status_code == 403


def test_exception_validation(admin):
    dev = make_device()
    make_finding(dev)
    db.session.commit()
    r = admin.post("/queues/exceptions", data={"device_id": dev.id, "cve_id": "CVE-2023-4863", "reason": "x",
                                               "approved_by": "y", "expires_on": "2099-01-01"}, follow_redirects=True)
    assert b"180 days at most" in r.data
    r = admin.post("/queues/exceptions", data={"device_id": dev.id, "cve_id": "CVE-2023-4863", "reason": "x",
                                               "approved_by": "y", "expires_on": "2026-01-01",
                                               "back": "https://evil.example/"}, follow_redirects=False)
    assert r.headers["Location"].startswith("/queues")


def test_csv_neutralises_formulas(admin):
    dev = make_device(name="=HYPERLINK(\"http://x\")")
    make_finding(dev)
    db.session.commit()
    body = admin.get("/reports/findings.csv").data.decode()
    assert "'=HYPERLINK" in body


def test_dev_login_refused_in_a_real_deployment(monkeypatch):
    from app import create_app
    monkeypatch.setenv("ALLOW_INSECURE_SECRET_KEY", "false")
    monkeypatch.setenv("SECRET_KEY", "x" * 40)
    with pytest.raises(RuntimeError, match="FETTLE_DEV_LOGIN"):
        create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://"})
    assert os.environ["FETTLE_DEV_LOGIN"] == "true"


def test_role_comes_from_entra_groups(app):
    from app.routes.auth import resolve_role
    cfg = {"OIDC_ADMIN_GROUP": "g-admin", "OIDC_ANALYST_GROUP": "g-an", "OIDC_SERVICEDESK_GROUP": "g-sd",
           "OIDC_VIEWER_GROUP": "g-view"}
    assert resolve_role(["g-view", "g-an"], cfg) == "analyst"
    assert resolve_role(["g-sd"], cfg) == "servicedesk"
    assert resolve_role(["other"], cfg) is None

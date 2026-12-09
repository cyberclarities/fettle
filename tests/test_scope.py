from app.ingest import ingest_spotlight
from app.models import AuditLog, Finding, Notice, User, db
from app.scope import finding_class, fql_scope, get_scope, set_scope
from app.views import open_findings
from app.workflow import eligible_people, prepare_wave, release_wave
from tests.conftest import make_device, make_finding
from tests.test_ingest import FakeFalcon, rec


def non_kev(sid, severity, exprt=None, **kw):
    r = rec(sid, **kw)
    r["cve"]["cisa_info"] = {"is_cisa_kev": False}
    r["cve"]["severity"] = severity
    if exprt:
        r["cve"]["exprt_rating"] = exprt
    return r


def test_scope_starts_at_kev_only(app):
    assert get_scope() == "kev"
    assert fql_scope() == "cve.is_cisa_kev:true"


def test_widened_filter_uses_cvss_by_default_or_exprt(app):
    set_scope("kev_high_critical", "admin@example.org")
    assert fql_scope() == "(cve.is_cisa_kev:true,cve.severity:['CRITICAL','HIGH'])"
    app.config["SEVERITY_SOURCE"] = "exprt"
    assert fql_scope() == "(cve.is_cisa_kev:true,cve.exprt_rating:['CRITICAL','HIGH'])"


def test_kev_comes_only_from_crowdstrikes_flag(app):
    ingest_spotlight(FakeFalcon([rec("k1"), non_kev("c1", "CRITICAL", aid="AID2")]), app.config)
    # KEV-only scope: the Critical non-KEV record is not stored at all.
    assert [f.spotlight_id for f in Finding.query] == ["k1"]
    assert Finding.query.one().is_kev


def test_widened_ingest_keeps_high_and_critical_but_not_medium(app):
    set_scope("kev_high_critical", "admin@example.org")
    ingest_spotlight(FakeFalcon([rec("k1"), non_kev("c1", "CRITICAL", aid="AID2"),
                                 non_kev("h1", "HIGH", aid="AID3"), non_kev("m1", "MEDIUM", aid="AID4")]), app.config)
    got = {f.spotlight_id: finding_class(f) for f in Finding.query}
    assert got == {"k1": "kev", "c1": "critical", "h1": "high"}


def test_narrowing_back_does_not_mark_high_findings_not_seen(app):
    set_scope("kev_high_critical", "admin@example.org")
    ingest_spotlight(FakeFalcon([rec("k1"), non_kev("h1", "HIGH", aid="AID3")]), app.config)
    set_scope("kev", "admin@example.org")
    ingest_spotlight(FakeFalcon([rec("k1")]), app.config)
    h = Finding.query.filter_by(spotlight_id="h1").one()
    assert h.status == "open", "out of scope is left alone, never turned into 'not seen'"
    assert [f.spotlight_id for f in open_findings()] == ["k1"]


def test_only_kev_is_notified_until_the_scope_widens(app):
    make_finding(make_device(owner="crit@example.org"), kev=False, severity="CRITICAL")
    make_finding(make_device(owner="med@example.org"), kev=False, severity="MEDIUM")
    db.session.commit()
    assert eligible_people() == {}
    set_scope("kev_high_critical", "admin@example.org")
    assert set(eligible_people()) == {"crit@example.org"}


def _first_notice(app):
    wave = prepare_wave("120+", "a")
    release_wave(wave, "b")
    return Notice.query.filter_by(kind="first").one()


def test_mixed_notice_puts_kev_first_and_marks_it(app):
    set_scope("kev_high_critical", "admin@example.org")
    dev = make_device(hostname="LT-ATL-0412")
    make_finding(dev, "CVE-2026-1111", age_days=130, step="Update Adobe Reader", kev=False, severity="CRITICAL")
    make_finding(dev, "CVE-2023-4863", age_days=20, step="Update Google Chrome", kev=True)
    db.session.commit()
    n = _first_notice(app)
    text = n.body_text
    assert text.index("ACTIVELY EXPLOITED: Update Google Chrome") < text.index("Update Adobe Reader")
    assert "Some of them fix weaknesses that attackers are using right now" in text
    assert "<strong>Actively exploited:</strong> Update Google Chrome" in n.body_html


def test_notice_without_kev_does_not_claim_active_exploitation(app):
    set_scope("kev_high_critical", "admin@example.org")
    make_finding(make_device(), kev=False, severity="HIGH", age_days=130)
    db.session.commit()
    n = _first_notice(app)
    assert "attackers" not in n.body_text and "ACTIVELY" not in n.body_text
    assert "serious security weaknesses" in n.body_text


def test_all_kev_notice_is_unchanged(app):
    make_finding(make_device(), kev=True, age_days=130)
    db.session.commit()
    n = _first_notice(app)
    assert "They fix weaknesses that attackers are using right now" in n.body_text
    assert "ACTIVELY EXPLOITED" not in n.body_text


def test_admin_switch_needs_confirmation_and_the_right_role(admin):
    r = admin.post("/admin/scope", data={"scope": "kev_high_critical"}, follow_redirects=True)
    assert b"Tick the box" in r.data and get_scope() == "kev"
    r = admin.post("/admin/scope", data={"scope": "kev_high_critical", "confirm": "yes"}, follow_redirects=True)
    assert b"Scope widened" in r.data and get_scope() == "kev_high_critical"
    assert AuditLog.query.filter_by(action="scope_changed").count() == 1
    u = User.query.one()
    u.role = "analyst"
    db.session.commit()
    assert admin.post("/admin/scope", data={"scope": "kev", "confirm": "yes"}).status_code == 403


def test_pages_render_in_the_widened_scope(admin):
    set_scope("kev_high_critical", "admin@example.org")
    dev = make_device()
    make_finding(dev, kev=True)
    make_finding(dev, "CVE-2026-2222", kev=False, severity="CRITICAL")
    db.session.commit()
    for page in ("/", "/findings", "/findings?cls=critical", "/findings?view=device&cls=kev",
                 f"/devices/{dev.id}", "/reports/leadership", "/reports/findings.csv", "/admin/"):
        r = admin.get(page)
        assert r.status_code == 200, page
    assert b"CVE-2026-2222" in admin.get("/findings?cls=critical").data
    assert b"CVE-2026-2222" not in admin.get("/findings?cls=kev").data

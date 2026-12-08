from datetime import timedelta

import pytest

from app.ingest import in_scope, ingest_managers, ingest_spotlight, match_device
from app.models import Device, Finding, SyncRun, db, utcnow
from app.services.oomnitza import norm_serial
from app.services.spotlight import SpotlightError
from tests.conftest import make_device, make_finding


def rec(sid, aid="AID1", cve="CVE-2023-4863", status="open", created="2026-07-18T10:00:00Z", **host):
    return {
        "id": sid, "aid": aid, "status": status, "created_timestamp": created,
        "updated_timestamp": "2026-12-01T00:00:00Z",
        "cve": {"id": cve, "severity": "HIGH", "cisa_info": {"is_cisa_kev": True, "due_date": "2023-10-04T00:00:00Z"}},
        "apps": [{"product_name_version": "Google Chrome 116"}],
        "remediation": {"entities": [{"action": "Update Google Chrome to version 117.0.5938.132"}]},
        "host_info": {"hostname": host.get("hostname", "LT-ATL-0412"), "platform": "Windows",
                      "product_type_desc": "Workstation", "last_seen_timestamp": "2026-12-07T05:00:00Z"},
    }


class FakeFalcon:
    def __init__(self, open_recs, closed_recs=(), fail=False):
        self.open_recs, self.closed_recs, self.fail = list(open_recs), list(closed_recs), fail

    def iter_vulnerabilities(self, fql, limit, pages):
        if self.fail:
            yield from self.open_recs[:1]
            raise SpotlightError("Stopped at SPOTLIGHT_MAX_PAGES")
        yield from (self.closed_recs if "'closed'" in fql else self.open_recs)

    def get_hosts(self, aids):
        return {a: {"device_id": a, "serial_number": "5cg-3214 xyz", "product_type_desc": "Workstation",
                    "platform_name": "Windows"} for a in aids}


def test_ingest_creates_devices_findings_and_serials(app):
    ok = ingest_spotlight(FakeFalcon([rec("s1"), rec("s2", cve="CVE-2023-36884")]), app.config)
    assert ok
    dev = Device.query.one()
    assert dev.aid == "aid1" and dev.serial == "5CG3214XYZ"
    f = Finding.query.filter_by(spotlight_id="s1").one()
    assert f.remediation == "Update Google Chrome to version 117.0.5938.132"
    assert f.product == "Google Chrome 116" and f.is_kev and f.cisa_due_date.year == 2023


def test_complete_pull_marks_missing_findings_not_seen_and_applies_closures(app):
    ingest_spotlight(FakeFalcon([rec("s1"), rec("s2"), rec("s3")]), app.config)
    ingest_spotlight(FakeFalcon([rec("s1")], closed_recs=[rec("s2", status="closed")]), app.config)
    status = {f.spotlight_id: f.status for f in Finding.query}
    assert status == {"s1": "open", "s2": "closed", "s3": "not_seen"}


def test_cut_short_pull_marks_nothing(app):
    ingest_spotlight(FakeFalcon([rec("s1"), rec("s2")]), app.config)
    assert not ingest_spotlight(FakeFalcon([rec("s1"), rec("s2")], fail=True), app.config)
    assert {f.status for f in Finding.query} == {"open"}
    assert SyncRun.query.filter_by(ok=False).one().message.startswith("Stopped")


def test_match_aid_first_then_serial_and_flag_stale_aid(app):
    by_aid = {"aid1": {"aid": "aid1", "serial": "S1", "owner_email": "a@example.org", "owner_name": "A",
                       "asset_id": "X1", "department": "Finance"}}
    by_serial = {"S2": {"aid": "oldaid", "serial": "S2", "owner_email": "b@example.org", "owner_name": "B",
                        "asset_id": "X2", "department": None}}
    d1 = Device(aid="aid1", serial="S1")
    d2 = Device(aid="newaid", serial="S2")
    d3 = Device(aid="zzz", serial="S3")
    assert match_device(d1, by_aid, by_serial) and d1.match_method == "aid" and not d1.stale_aid
    assert match_device(d2, by_aid, by_serial) and d2.match_method == "serial" and d2.stale_aid
    assert not match_device(d3, by_aid, by_serial) and d3.owner_email is None


def test_serials_compare_loosely():
    assert norm_serial(" 5cg-3214 xyz ") == norm_serial("5CG3214XYZ") == "5CG3214XYZ"


@pytest.mark.parametrize("platform,ptype,expected", [
    ("Windows", "Workstation", True), ("Windows", "Server", False), ("Linux", None, True), ("Android", "Workstation", False)])
def test_scope(app, platform, ptype, expected):
    assert in_scope(Device(aid="x", platform=platform, product_type=ptype), app.config) is expected


def test_managers_are_looked_up_once_per_person(app):
    d1 = make_device(manager=None)
    d2 = make_device(manager=None)
    make_finding(d1)
    make_finding(d2)
    db.session.commit()
    calls = []

    def lookup(email):
        calls.append(email)
        return "boss@example.org", "The Boss"

    assert ingest_managers(app.config, lookup=lookup, now=utcnow() + timedelta(seconds=1))
    assert calls == ["jordan.ellis@example.org"]
    assert {d.manager_email for d in Device.query} == {"boss@example.org"}

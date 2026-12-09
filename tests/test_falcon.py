import pytest

from app.ingest import ingest_spotlight
from app.models import Device, Finding, SyncRun
from app.services.spotlight import FalconClient, SpotlightError
from tests.test_ingest import FakeFalcon, rec


class Resp:
    def __init__(self, status, body=None):
        self.status_code, self._body, self.headers = status, body or {}, {}

    def json(self):
        return self._body


class FakeHTTP:
    """Stands in for requests.Session: a token, then whatever each path is set to answer."""

    def __init__(self, answers):
        self.answers = answers

    def post(self, url, data=None, timeout=None):
        return Resp(201, {"access_token": "t", "expires_in": 1799})

    def get(self, url, params=None, headers=None, timeout=None):
        for path, status in self.answers.items():
            if path in url:
                return Resp(status, {"meta": {"pagination": {"total": 42}}, "resources": [],
                                     "errors": [{"message": "access denied, scope not permitted"}]})
        return Resp(404)


def client(answers):
    return FalconClient("id", "secret", session=FakeHTTP(answers))


def test_connection_test_passes_with_both_permissions():
    msg = client({"/spotlight/": 200, "/devices/": 200}).test_connection()
    assert "Vulnerabilities: Read and Hosts: Read both work" in msg and "42" in msg


def test_connection_test_names_the_missing_hosts_permission():
    with pytest.raises(SpotlightError, match="missing Hosts: Read"):
        client({"/spotlight/": 200, "/devices/": 403}).test_connection()


def test_connection_test_names_both_when_both_are_missing():
    with pytest.raises(SpotlightError, match="missing Vulnerabilities: Read and Hosts: Read"):
        client({"/spotlight/": 403, "/devices/": 403}).test_connection()


def test_a_403_on_hosts_says_which_permission_in_words():
    with pytest.raises(SpotlightError, match="missing Hosts: Read") as e:
        client({"/devices/": 403}).get_hosts(["aid1"])
    assert e.value.status == 403


class NoHostsFalcon(FakeFalcon):
    def get_hosts(self, aids):
        raise SpotlightError("The Falcon API client is missing Hosts: Read (/devices/entities/devices/v2 "
                             "answered HTTP 403).", status=403)


def test_ingest_keeps_findings_when_the_hosts_lookup_is_refused(app):
    assert ingest_spotlight(NoHostsFalcon([rec("s1"), rec("s2", cve="CVE-2023-36884")]), app.config)
    assert Finding.query.count() == 2
    assert Device.query.one().serial is None
    run = SyncRun.query.filter_by(job="spotlight").one()
    assert run.ok and run.message.startswith("Warning: serial numbers not refreshed")
    assert "Hosts: Read" in run.message


def test_a_hosts_failure_never_marks_findings_not_seen(app):
    ingest_spotlight(FakeFalcon([rec("s1"), rec("s2")]), app.config)
    ingest_spotlight(NoHostsFalcon([rec("s1"), rec("s2")]), app.config)
    assert {f.status for f in Finding.query} == {"open"}


def test_warning_shows_on_admin_and_dashboard(admin, app):
    ingest_spotlight(NoHostsFalcon([rec("s1")]), app.config)
    assert b'pill warn">Warning<' in admin.get("/admin/").data
    assert b'pill warn">warning<' in admin.get("/").data

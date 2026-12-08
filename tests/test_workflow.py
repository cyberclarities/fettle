from datetime import date, timedelta

import pytest

from app.models import Cycle, FindingException, Notice, db, utcnow
from app.workflow import (WorkflowError, eligible_people, people_for_bucket, prepare_wave, release_wave,
                          run_reviews, send_servicedesk_list)
from tests.conftest import make_device, make_finding


def _release(bucket="120+"):
    wave = prepare_wave(bucket, "analyst@example.org")
    release_wave(wave, "admin@example.org")
    return wave


def test_oldest_finding_sets_the_wave_and_the_notice_lists_everything(app):
    d1 = make_device()
    make_finding(d1, "CVE-2023-4863", age_days=140)
    make_finding(d1, "CVE-2024-38112", age_days=20, step="Install pending Windows updates, then restart")
    d2 = make_device(owner="sam.patel@example.org", name="Sam Patel")
    make_finding(d2, age_days=70)
    db.session.commit()

    assert set(people_for_bucket("120+")) == {"jordan.ellis@example.org"}
    assert set(people_for_bucket("60-90")) == {"sam.patel@example.org"}

    wave = prepare_wave("120+", "analyst@example.org")
    cycle = wave.cycles.one()
    assert len(cycle.items) == 2, "every KEV finding the person has, not just the old one"
    assert cycle.stage == "awaiting_release"


def test_prepare_sends_only_a_dry_run(app):
    make_finding(make_device(), age_days=130)
    db.session.commit()
    prepare_wave("120+", "analyst@example.org")
    kinds = [n.kind for n in Notice.query]
    assert kinds == ["dry_run"]
    n = Notice.query.one()
    assert n.to_addrs == "security-team@example.org"
    assert "jordan.ellis@example.org" in n.subject
    assert n.status == "skipped"  # MAIL_ENABLED is off in tests


def test_only_one_prepared_wave_at_a_time(app):
    make_finding(make_device(), age_days=130)
    make_finding(make_device(owner="b@example.org"), age_days=100)
    db.session.commit()
    prepare_wave("120+", "a")
    with pytest.raises(WorkflowError):
        prepare_wave("90-120", "a")


def test_people_in_a_cycle_are_not_picked_up_again(app):
    make_finding(make_device(), age_days=130)
    db.session.commit()
    _release()
    assert eligible_people() == {}


def test_no_fix_out_of_scope_and_unowned_findings_are_not_notified(app):
    make_finding(make_device(owner="nofix@example.org"), fix=False)
    out = make_device(owner="server@example.org")
    out.in_scope = False
    make_finding(out)
    make_finding(make_device(owner=None))
    db.session.commit()
    assert eligible_people() == {}


def test_day7_still_open_sends_second_notice_to_user_and_manager(app):
    dev = make_device()
    make_finding(dev, age_days=130)
    db.session.commit()
    _release()
    c = Cycle.query.one()
    dev.falcon_last_seen = c.day7_due  # the device checks in daily
    run_reviews(now=c.day7_due + timedelta(minutes=1))
    assert c.stage == "manager_notified"
    second = Notice.query.filter_by(kind="second").one()
    assert second.to_addrs == "jordan.ellis@example.org"
    assert second.cc_addrs == "priya.shah@example.org"
    assert c.items[0].day7_outcome == "open"


def test_day14_still_open_goes_to_security_queue(app):
    dev = make_device()
    make_finding(dev, age_days=130)
    db.session.commit()
    _release()
    c = Cycle.query.one()
    dev.falcon_last_seen = c.day7_due
    run_reviews(now=c.day7_due + timedelta(minutes=1))
    dev.falcon_last_seen = c.day14_due  # still checking in
    run_reviews(now=c.day14_due + timedelta(minutes=1))
    assert c.stage == "security_queue"


def test_remediated_closes_the_cycle(app):
    f = make_finding(make_device(), age_days=130)
    db.session.commit()
    _release()
    f.status = "closed"
    c = Cycle.query.one()
    run_reviews(now=c.day7_due + timedelta(minutes=1))
    assert c.stage == "closed"
    assert c.items[0].day7_outcome == "remediated"
    assert Notice.query.filter_by(kind="second").count() == 0


@pytest.mark.parametrize("status,seen_days_ago", [("expired", 0), ("not_seen", 0), ("open", 12)])
def test_cant_verify_is_never_counted_as_fixed(app, status, seen_days_ago):
    dev = make_device()
    f = make_finding(dev, age_days=130)
    db.session.commit()
    _release()
    f.status = status
    c = Cycle.query.one()
    dev.falcon_last_seen = c.day7_due - timedelta(days=seen_days_ago)
    run_reviews(now=c.day7_due + timedelta(minutes=1))
    assert c.stage == "unverified"
    assert c.items[0].day7_outcome == "unverified"


def test_unverified_device_that_comes_back_still_vulnerable_gets_second_notice(app):
    dev = make_device()
    make_finding(dev, age_days=130)
    db.session.commit()
    _release()
    c = Cycle.query.one()
    dev.falcon_last_seen = c.day7_due - timedelta(days=12)
    run_reviews(now=c.day7_due + timedelta(minutes=1))
    assert c.stage == "unverified"
    dev.falcon_last_seen = c.day7_due + timedelta(days=2)
    run_reviews(now=c.day7_due + timedelta(days=2, minutes=5))
    assert c.stage == "manager_notified"
    assert Notice.query.filter_by(kind="second").count() == 1


def test_active_exception_stops_escalation(app):
    dev = make_device()
    make_finding(dev, cve="CVE-2023-36884", age_days=130)
    db.session.commit()
    _release()
    db.session.add(FindingException(device_id=dev.id, cve_id="CVE-2023-36884", reason="vendor fix due",
                                    approved_by="Director of IT", expires_on=date.today() + timedelta(days=60)))
    c = Cycle.query.one()
    run_reviews(now=c.day7_due + timedelta(minutes=1))
    assert c.stage == "closed"
    assert c.items[0].day7_outcome == "excepted"


def test_release_drops_people_who_fixed_everything_after_the_dry_run(app):
    f = make_finding(make_device(), age_days=130)
    db.session.commit()
    wave = prepare_wave("120+", "a")
    f.status = "closed"
    sent, dropped = release_wave(wave, "b")
    assert (sent, dropped) == (0, 1)
    assert Notice.query.filter_by(kind="first").count() == 0


def test_notice_groups_steps_and_never_asks_for_a_click(app):
    dev = make_device(hostname="LT-ATL-0412")
    make_finding(dev, "CVE-2023-4863", age_days=130, step="Update Google Chrome to the latest version")
    make_finding(dev, "CVE-2024-4947", age_days=10, step="Update Google Chrome to the latest version")
    make_finding(dev, "CVE-2023-36884", age_days=120, step="Install pending Windows updates, then restart")
    db.session.commit()
    _release()
    n = Notice.query.filter_by(kind="first").one()
    assert n.subject == "Updates needed on LT-ATL-0412"
    assert n.body_text.count("Update Google Chrome") == 1, "one step per fix, not one per CVE"
    assert "Install pending Windows updates" in n.body_text
    assert "http" not in n.body_html and "<a " not in n.body_html
    assert "Hi Jordan," in n.body_text
    assert "Restart when" not in n.body_text, "no extra restart step when a step already says restart"


def test_servicedesk_list_covers_the_week(app):
    make_finding(make_device(), age_days=130)
    db.session.commit()
    _release()
    assert send_servicedesk_list(now=utcnow() + timedelta(minutes=5)) == 1
    lst = Notice.query.filter_by(kind="servicedesk_list").one()
    assert "jordan.ellis@example.org" in lst.body_html

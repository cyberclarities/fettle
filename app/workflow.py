"""Waves, notices and the day 7 / day 14 reviews.

    prepare_wave  -> a Cycle per person, a dry-run copy of each notice to the
                     security team. Nothing reaches users.
    release_wave  -> the real first notices. Day 0.
    run_reviews   -> daily. Day 7: still open -> second notice, manager copied.
                     Day 14: still open -> security queue.

Each finding in a cycle gets one of four outcomes at each review:
    remediated  Spotlight says closed.
    excepted    An approved exception covers it today.
    unverified  Expired, not seen, suppressed, or the device has not checked
                in recently. Never counted as fixed.
    open        Still there, on a device Falcon can see.
"""

import logging
from collections import OrderedDict
from datetime import timedelta

from flask import current_app, render_template

from .models import (ACTIVE_STAGES, OPEN_STATUSES, Cycle, CycleFinding, Device, Finding,
                     FindingException, Notice, SyncRun, Wave, audit, db, utcnow)
from .services import graph

log = logging.getLogger(__name__)

# Age buckets, oldest first. The rollout order is waves 1-5; "all" is the
# steady state once the backlog is through.
BUCKETS = OrderedDict([
    ("120+", (120, None, "120+ days")),
    ("90-120", (90, 120, "90–120 days")),
    ("60-90", (60, 90, "60–90 days")),
    ("30-60", (30, 60, "30–60 days")),
    ("<30", (0, 30, "Under 30 days")),
    ("all", (0, None, "Any age")),
])
AGE_FILTERS = [k for k in BUCKETS if k != "all"]


def bucket_of(age):
    for key, (lo, hi, _) in BUCKETS.items():
        if key == "all":
            continue
        if age >= lo and (hi is None or age < hi):
            return key
    return "<30"


def bucket_label(key):
    return BUCKETS.get(key, (0, None, key))[2]


# ── Who is eligible ──────────────────────────────────────────────────────────
def active_exception(device_id, cve_id, day):
    return (FindingException.query
            .filter_by(device_id=device_id, cve_id=cve_id, revoked_at=None)
            .filter(FindingException.expires_on >= day).first())


def notifiable_findings_query():
    """Open, fixable findings in the current scope (KEV, or KEV plus High and
    Critical) on in-scope devices that have an owner."""
    from .scope import in_scope_clause
    return (Finding.query.join(Device)
            .filter(Finding.status.in_(OPEN_STATUSES), Finding.suppressed.is_(False),
                    in_scope_clause(), Finding.fix_available.is_(True),
                    Device.in_scope.is_(True), Device.owner_email.isnot(None)))


def eligible_people(now=None):
    """{owner_email: {"findings": [...], "oldest": days}} for people with no
    active cycle. Excepted findings are left out."""
    now = now or utcnow()
    today = now.date()
    busy = {e for (e,) in db.session.query(Cycle.user_email).filter(Cycle.stage.in_(ACTIVE_STAGES))}
    people = {}
    for f in notifiable_findings_query():
        email = f.device.owner_email
        if email in busy or active_exception(f.device_id, f.cve_id, today):
            continue
        p = people.setdefault(email, {"findings": [], "oldest": 0})
        p["findings"].append(f)
        p["oldest"] = max(p["oldest"], f.age_days(now))
    return people


def people_for_bucket(bucket, now=None):
    lo, hi, _ = BUCKETS[bucket]
    return {e: p for e, p in eligible_people(now).items()
            if p["oldest"] >= lo and (hi is None or p["oldest"] < hi)}


# ── Notices ──────────────────────────────────────────────────────────────────
def steps_for(findings):
    """Group findings by device, and each device's findings by the step that
    fixes them, so one Chrome update is one step however many CVEs it closes.
    Steps that fix a KEV finding come first and are marked: those are the
    weaknesses attackers are using now."""
    devices = OrderedDict()
    for f in sorted(findings, key=lambda x: (x.device.hostname or "", x.cve_id)):
        dev = devices.setdefault(f.device_id, {"device": f.device, "steps": OrderedDict()})
        step = (f.remediation or "Install the latest updates, then restart").strip().rstrip(".")
        dev["steps"].setdefault(step, []).append(f)
    for dev in devices.values():
        kev = {step for step, items in dev["steps"].items() if any(i.is_kev for i in items)}
        order = sorted(dev["steps"].items(), key=lambda kv: kv[0] not in kev)  # stable: KEV first
        dev["steps"] = OrderedDict(order)
        dev["kev_steps"] = kev
        dev["says_restart"] = any("restart" in s.lower() for s in dev["steps"])
    return list(devices.values())


def _first_name(cycle):
    name = (cycle.user_name or "").strip()
    return name.split()[0] if name else "there"


def build_notice(cycle, kind, findings, fixed=None, recheck_on=None):
    """Render a notice. kind: first, second."""
    cfg = current_app.config
    groups = steps_for(findings)
    hosts = [g["device"].hostname or "your device" for g in groups]
    host_text = hosts[0] if len(hosts) == 1 else f"{len(hosts)} of your devices"
    if kind == "first":
        subject = f"Updates needed on {host_text}"
    else:
        subject = f"Second notice: updates still needed on {host_text}"
    ctx = dict(cycle=cycle, kind=kind, groups=groups, fixed=fixed or [], first_name=_first_name(cycle),
               has_kev=any(f.is_kev for f in findings), all_kev=all(f.is_kev for f in findings),
               recheck_on=recheck_on, servicedesk=cfg.get("SERVICEDESK_NAME", "the Service Desk"),
               reply_to=cfg.get("MAIL_REPLY_TO"))
    html = render_template("email/notice.html", **ctx)
    text = render_template("email/notice.txt", **ctx)
    to = [cycle.user_email]
    cc = [cycle.manager_email] if kind == "second" and cycle.manager_email else []
    # Not attached to the cycle here: a dry run keeps only its copy, so the
    # caller attaches whichever notice it actually stores.
    return Notice(kind=kind, to_addrs=", ".join(to), cc_addrs=", ".join(cc) or None,
                  subject=subject, body_html=html, body_text=text)


def dry_run_copy(notice, cycle):
    cfg = current_app.config
    banner = render_template("email/dry_run_banner.html", notice=notice)
    return Notice(cycle=cycle, kind="dry_run",
                  to_addrs=", ".join(cfg.get("DRY_RUN_TO") or []) or "(DRY_RUN_TO not set)",
                  subject=f"[DRY RUN] {notice.subject} ({notice.to_addrs})",
                  body_html=banner + notice.body_html,
                  body_text=f"DRY RUN: would go to {notice.to_addrs}\n\n{notice.body_text}")


def deliver(notice):
    """Send a notice if mail is on. Never raises: the outcome is on the row."""
    cfg = current_app.config
    db.session.add(notice)
    if not cfg.get("MAIL_ENABLED"):
        notice.status = "skipped"
        notice.error = "MAIL_ENABLED is false. Built and logged, not sent."
        return notice
    to = [a.strip() for a in notice.to_addrs.split(",") if "@" in a]
    cc = [a.strip() for a in (notice.cc_addrs or "").split(",") if "@" in a]
    if not to:
        notice.status = "failed"
        notice.error = "No recipient address."
        return notice
    try:
        graph.send_mail(cfg, to, notice.subject, notice.body_html, cc=cc)
        notice.status, notice.sent_at = "sent", utcnow()
    except graph.GraphError as exc:
        notice.status, notice.error = "failed", str(exc)[:1000]
        log.warning("Notice %s to %s failed: %s", notice.kind, notice.to_addrs, exc)
    return notice


# ── Waves ────────────────────────────────────────────────────────────────────
class WorkflowError(Exception):
    pass


def open_wave():
    return Wave.query.filter_by(status="prepared").first()


def prepare_wave(bucket, actor, now=None):
    now = now or utcnow()
    if bucket not in BUCKETS:
        raise WorkflowError("Unknown age bucket.")
    if open_wave():
        raise WorkflowError("A prepared wave is already waiting. Release or cancel it first.")
    people = people_for_bucket(bucket, now)
    if not people:
        raise WorkflowError(f"Nobody is waiting in the {bucket_label(bucket)} bucket.")
    number = (db.session.query(db.func.max(Wave.number)).scalar() or 0) + 1
    wave = Wave(number=number, bucket=bucket, prepared_by=actor, prepared_at=now)
    db.session.add(wave)
    for email, p in sorted(people.items()):
        first = p["findings"][0].device
        managed = next((f.device for f in p["findings"] if f.device.manager_email), first)
        cycle = Cycle(wave=wave, user_email=email, user_name=first.owner_name,
                      manager_email=managed.manager_email, manager_name=managed.manager_name)
        db.session.add(cycle)
        for f in p["findings"]:
            db.session.add(CycleFinding(cycle=cycle, finding=f))
        notice = build_notice(cycle, "first", p["findings"],
                              recheck_on=(now + timedelta(days=current_app.config["REVIEW_DAYS"])).date())
        deliver(dry_run_copy(notice, cycle))
    audit("wave_prepared", f"Wave {number} ({bucket_label(bucket)}): {len(people)} people", actor=actor)
    db.session.commit()
    return wave


def cancel_wave(wave, actor):
    if wave.status != "prepared":
        raise WorkflowError("Only a prepared wave can be cancelled.")
    wave.status = "cancelled"
    for c in wave.cycles:
        c.stage, c.closed_at = "cancelled", utcnow()
    audit("wave_cancelled", f"Wave {wave.number}", actor=actor)
    db.session.commit()


def release_wave(wave, actor, now=None):
    """Send the real first notices. Findings fixed since the dry run drop out."""
    now = now or utcnow()
    if wave.status != "prepared":
        raise WorkflowError("This wave is not waiting for release.")
    days = current_app.config["REVIEW_DAYS"]
    sent = dropped = 0
    for cycle in wave.cycles.filter_by(stage="awaiting_release"):
        live = [i.finding for i in cycle.items if i.finding.is_open
                and not active_exception(i.finding.device_id, i.finding.cve_id, now.date())]
        if not live:
            cycle.stage, cycle.closed_at = "closed", now
            dropped += 1
            continue
        cycle.notified_at = now
        cycle.day7_due = now + timedelta(days=days)
        cycle.stage = "notified"
        notice = build_notice(cycle, "first", live, recheck_on=cycle.day7_due.date())
        notice.cycle = cycle
        deliver(notice)
        sent += 1
    wave.status, wave.released_at, wave.released_by = "released", now, actor
    audit("wave_released", f"Wave {wave.number}: {sent} notices; {dropped} already fixed", actor=actor)
    db.session.commit()
    return sent, dropped


# ── Reviews ──────────────────────────────────────────────────────────────────
def outcome_for(finding, now=None):
    now = now or utcnow()
    cfg = current_app.config
    if active_exception(finding.device_id, finding.cve_id, now.date()):
        return "excepted"
    if finding.status == "closed":
        return "remediated"
    if finding.status in ("expired", "not_seen") or finding.suppressed:
        return "unverified"
    seen = finding.device.falcon_last_seen
    if seen is None or seen < now - timedelta(days=cfg["STALE_DEVICE_DAYS"]):
        return "unverified"
    return "open"


def _evaluate(cycle, field, now):
    results = {}
    for item in cycle.items:
        o = outcome_for(item.finding, now)
        if field:
            setattr(item, field, o)
        results.setdefault(o, []).append(item.finding)
    return results


def _second_notice(cycle, results, now):
    days = current_app.config["REVIEW_DAYS"]
    cycle.stage = "manager_notified"
    cycle.day14_due = now + timedelta(days=days)
    notice = build_notice(cycle, "second", results["open"], fixed=results.get("remediated", []),
                          recheck_on=cycle.day14_due.date())
    notice.cycle = cycle
    deliver(notice)


def review_cycle(cycle, now=None):
    """Apply whichever review is due. Returns a short word for the summary."""
    now = now or utcnow()
    if cycle.stage == "notified" and cycle.day7_due and cycle.day7_due <= now:
        r = _evaluate(cycle, "day7_outcome", now)
        cycle.day7_done_at = now
        if r.get("open"):
            _second_notice(cycle, r, now)
            return "second_notice"
        return _settle(cycle, r, now)

    if cycle.stage == "manager_notified" and cycle.day14_due and cycle.day14_due <= now:
        r = _evaluate(cycle, "day14_outcome", now)
        cycle.day14_done_at = now
        if r.get("open"):
            cycle.stage = "security_queue"
            return "security_queue"
        return _settle(cycle, r, now)

    if cycle.stage == "unverified":
        r = _evaluate(cycle, None, now)
        if r.get("open"):
            # The device came back and is still vulnerable. Pick up where it left off.
            if cycle.day14_done_at or cycle.day14_due:
                cycle.stage = "security_queue" if cycle.day14_done_at else "manager_notified"
                return cycle.stage
            _second_notice(cycle, r, now)
            return "second_notice"
        return _settle(cycle, r, now) if not r.get("unverified") else None

    if cycle.stage == "security_queue":
        r = _evaluate(cycle, None, now)
        if not r.get("open") and not r.get("unverified"):
            cycle.stage, cycle.closed_at = "closed", now
            return "closed"
    return None


def _settle(cycle, r, now):
    if r.get("unverified"):
        cycle.stage = "unverified"
        return "unverified"
    cycle.stage, cycle.closed_at = "closed", now
    return "closed"


def run_reviews(triggered_by="scheduler", now=None):
    now = now or utcnow()
    run = SyncRun(job="review", triggered_by=triggered_by)
    db.session.add(run)
    db.session.commit()
    summary = {}
    try:
        for cycle in Cycle.query.filter(Cycle.stage.in_(("notified", "manager_notified", "unverified", "security_queue"))):
            word = review_cycle(cycle, now)
            if word:
                summary[word] = summary.get(word, 0) + 1
        for wave in Wave.query.filter_by(status="released"):
            if not wave.cycles.filter(Cycle.stage.in_(ACTIVE_STAGES)).count():
                wave.status = "complete"
        run.ok, run.records = True, sum(summary.values())
        run.message = ", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in sorted(summary.items())) or "Nothing due."
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        log.exception("Review run failed")
        run = db.session.merge(run)
        run.ok, run.message = False, str(exc)[:1000]
    run.finished_at = utcnow()
    db.session.commit()
    return summary


# ── Service Desk weekly list ─────────────────────────────────────────────────
def send_servicedesk_list(triggered_by="scheduler", now=None):
    now = now or utcnow()
    cfg = current_app.config
    since = now - timedelta(days=7)
    notices = (Notice.query.filter(Notice.kind.in_(("first", "second")), Notice.status.in_(("sent", "skipped")),
                                   Notice.created_at >= since).order_by(Notice.created_at).all())
    rows = []
    for n in notices:
        c = n.cycle
        findings = [i.finding for i in c.items] if c else []
        rows.append({"notice": n, "cycle": c, "groups": steps_for(findings)})
    html = render_template("email/servicedesk_list.html", rows=rows, since=since, now=now)
    notice = Notice(kind="servicedesk_list", to_addrs=", ".join(cfg.get("SERVICEDESK_LIST_TO") or []) or "(SERVICEDESK_LIST_TO not set)",
                    subject=f"Fettle: security notices sent in the last 7 days ({len(rows)})",
                    body_html=html, body_text=f"{len(rows)} notices. Open the HTML version for the list.")
    deliver(notice)
    db.session.add(SyncRun(job="servicedesk_list", triggered_by=triggered_by, ok=notice.status != "failed",
                           finished_at=utcnow(), records=len(rows), message=notice.error or f"{len(rows)} notices listed."))
    db.session.commit()
    return len(rows)

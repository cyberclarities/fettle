from datetime import timedelta

from flask import Blueprint, abort, render_template, request
from flask_login import login_required

from ..models import (ACTIVE_STAGES, OPEN_STATUSES, Cycle, CycleFinding, Device, Finding,
                      FindingException, Wave, db, utcnow)
from ..views import (AGE_CLASS, active_cycle_for, age_counts, filter_age, last_runs, latest_wave_results,
                     open_findings, today_bounds, top_cves)
from ..workflow import AGE_FILTERS, bucket_label, outcome_for

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
@login_required
def dashboard():
    now = utcnow()
    q = open_findings()
    end_today = today_bounds(now)
    reviews_due = Cycle.query.filter(
        db.or_(db.and_(Cycle.stage == "notified", Cycle.day7_due < end_today),
               db.and_(Cycle.stage == "manager_notified", Cycle.day14_due < end_today))).count()
    unmatched = (Device.query.join(Finding).filter(Device.in_scope.is_(True), Device.owner_email.is_(None),
                                                   Finding.status.in_(OPEN_STATUSES)).distinct().count())
    kpis = {
        "open": q.count(),
        "devices": q.with_entities(Finding.device_id).distinct().count(),
        "notified": db.session.query(Cycle.user_email).filter(Cycle.stage.in_(ACTIVE_STAGES),
                                                              Cycle.notified_at.isnot(None)).distinct().count(),
        "reviews_due": reviews_due,
        "security": Cycle.query.filter_by(stage="security_queue").count(),
        "unmatched": unmatched,
    }
    counts = age_counts(now)
    peak = max(counts.values()) or 1
    buckets = [{"key": k, "label": bucket_label(k), "n": n, "pct": round(n * 100 / peak), "cls": AGE_CLASS[k]}
               for k, n in counts.items()]
    waves = Wave.query.filter(Wave.status != "cancelled").order_by(Wave.number.desc()).limit(6).all()
    return render_template("dashboard.html", kpis=kpis, buckets=buckets, waves=waves,
                           results=latest_wave_results(), cves=top_cves(), runs=last_runs())


@main_bp.route("/findings")
@login_required
def findings():
    now = utcnow()
    view = request.args.get("view", "cve")
    age = request.args.get("age", "")
    platform = request.args.get("platform", "")
    term = (request.args.get("q") or "").strip()
    q = filter_age(open_findings(), age, now)
    if platform:
        q = q.filter(Device.platform == platform)
    if term:
        like = f"%{term}%"
        q = q.filter(db.or_(Finding.cve_id.ilike(like), Finding.product.ilike(like),
                            Device.hostname.ilike(like), Device.owner_email.ilike(like),
                            Device.owner_name.ilike(like)))
    platforms = [p for (p,) in db.session.query(Device.platform).filter(Device.platform.isnot(None)).distinct()]

    if view == "device":
        rows = (q.with_entities(Device, db.func.count(Finding.id), db.func.min(Finding.first_detected))
                .group_by(Device.id).order_by(db.func.min(Finding.first_detected)).limit(1000).all())
        devices = [{"device": d, "count": n, "oldest": (now - first).days if first else 0,
                    "cycle": active_cycle_for(d.owner_email)} for d, n, first in rows]
        return render_template("findings.html", view=view, devices=devices, age=age, ages=AGE_FILTERS,
                               platform=platform, platforms=platforms, term=term)

    rows = (q.with_entities(Finding.cve_id, db.func.count(db.distinct(Finding.device_id)),
                            db.func.count(db.distinct(Device.owner_email)), db.func.min(Finding.first_detected),
                            db.func.max(Finding.product), db.func.max(Finding.remediation),
                            db.func.max(db.case((Finding.fix_available, 1), else_=0)),
                            db.func.min(Finding.cisa_due_date))
            .group_by(Finding.cve_id).order_by(db.func.count(db.distinct(Finding.device_id)).desc()).all())
    cves = [{"cve": r[0], "devices": r[1], "users": r[2], "oldest": (now - r[3]).days if r[3] else 0,
             "product": r[4], "step": r[5], "fix": bool(r[6]), "due": r[7]} for r in rows]
    return render_template("findings.html", view=view, cves=cves, age=age, ages=AGE_FILTERS,
                           platform=platform, platforms=platforms, term=term)


@main_bp.route("/devices/<int:device_id>")
@login_required
def device(device_id):
    dev = db.session.get(Device, device_id) or abort(404)
    now = utcnow()
    findings = (dev.findings.filter(Finding.status.in_(OPEN_STATUSES + ("expired", "not_seen")))
                .order_by(Finding.first_detected).all())
    for f in findings:
        f.outcome_now = outcome_for(f, now)
    cycles = (Cycle.query.join(CycleFinding).join(Finding).filter(Finding.device_id == dev.id)
              .distinct().order_by(Cycle.id.desc()).all())
    exceptions = (FindingException.query.filter_by(device_id=dev.id)
                  .order_by(FindingException.created_at.desc()).all())
    stale = dev.falcon_last_seen is None or dev.falcon_last_seen < now - timedelta(days=7)
    return render_template("device.html", dev=dev, findings=findings, cycles=cycles,
                           exceptions=exceptions, stale=stale, today=now.date())

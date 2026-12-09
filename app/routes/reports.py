import csv
import io
from datetime import timedelta

from flask import Blueprint, Response, render_template
from flask_login import login_required

from ..models import AuditLog, Cycle, Finding, Notice, SyncRun, utcnow
from ..scope import finding_class
from ..views import age_counts, latest_wave_results, open_findings, scope_info, top_cves
from ..workflow import bucket_label

reports_bp = Blueprint("reports", __name__, url_prefix="/reports")


def _csv(name, header, rows):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(header)
    for r in rows:
        # Neutralise spreadsheet formulas in values that came from outside.
        w.writerow([("'" + v) if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v for v in r])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@reports_bp.route("/")
@login_required
def index():
    return render_template("reports.html")


@reports_bp.route("/leadership")
@login_required
def leadership():
    """One page, no individual names. Print it, or save as PDF from the browser."""
    now = utcnow()
    open_now = open_findings().count()
    # Trend from the daily ingest history: open count recorded by each good run.
    runs = (SyncRun.query.filter_by(job="spotlight", ok=True).filter(SyncRun.started_at >= now - timedelta(days=35))
            .order_by(SyncRun.started_at).all())
    weekly = {}
    for r in runs:
        weekly[r.started_at.isocalendar()[:2]] = (r.started_at, r.records)
    trend = [{"label": f"{d.strftime('%b')} {d.day}", "n": n} for d, n in list(weekly.values())[-5:]]
    peak = max([t["n"] for t in trend] or [1]) or 1
    for t in trend:
        t["h"] = round(t["n"] * 90 / peak)
    counts = age_counts(now)
    week_ago = now - timedelta(days=7)
    stats = {
        "open": open_now,
        "devices": open_findings().with_entities(Finding.device_id).distinct().count(),
        "oldest_bucket": counts.get("120+", 0),
        "notices_week": Notice.query.filter(Notice.kind.in_(("first", "second")), Notice.created_at >= week_ago).count(),
        "security": Cycle.query.filter_by(stage="security_queue").count(),
        "unverified": Cycle.query.filter_by(stage="unverified").count(),
        "kev": open_findings().filter(Finding.is_kev.is_(True)).count(),
        "expanded": scope_info()["expanded"],
        "source": scope_info()["source"],
    }
    return render_template("leadership.html", now=now, stats=stats, trend=trend,
                           buckets=[(bucket_label(k), n) for k, n in counts.items()],
                           results=latest_wave_results(), cves=top_cves(5))


@reports_bp.route("/findings.csv")
@login_required
def findings_csv():
    now = utcnow()
    rows = []
    for f in open_findings().order_by(Finding.first_detected):
        d = f.device
        rows.append([f.cve_id, finding_class(f), f.severity or "", f.exprt_rating or "", f.product, f.remediation, d.hostname, d.platform, d.owner_name, d.owner_email,
                     d.manager_name, d.manager_email, d.match_method or "unmatched", f.status,
                     f.first_detected.date() if f.first_detected else "", f.age_days(now),
                     f.cisa_due_date or ""])
    return _csv("fettle-open-findings.csv",
                ["cve", "class", "cvss_severity", "exprt_rating", "product", "step", "device", "platform", "owner", "owner_email", "manager",
                 "manager_email", "matched_by", "status", "first_detected", "age_days", "cisa_due_date"], rows)


@reports_bp.route("/notices.csv")
@login_required
def notices_csv():
    rows = [[n.id, n.kind, n.created_at, n.sent_at or "", n.status, n.to_addrs, n.cc_addrs or "",
             n.subject, n.error or ""] for n in Notice.query.order_by(Notice.created_at)]
    return _csv("fettle-notice-log.csv",
                ["id", "kind", "built_at_utc", "sent_at_utc", "status", "to", "cc", "subject", "error"], rows)


@reports_bp.route("/audit.csv")
@login_required
def audit_csv():
    rows = [[a.at, a.actor, a.action, a.detail or "", a.ip or ""] for a in AuditLog.query.order_by(AuditLog.at)]
    rows += [[r.started_at, r.triggered_by or "", f"job:{r.job}", f"ok={r.ok} records={r.records} {r.message or ''}", ""]
             for r in SyncRun.query.order_by(SyncRun.started_at)]
    rows.sort(key=lambda r: r[0])
    return _csv("fettle-audit-evidence.csv", ["at_utc", "actor", "action", "detail", "ip"], rows)

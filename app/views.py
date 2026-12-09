"""Shared query helpers and template filters for the portal pages."""

from collections import OrderedDict
from datetime import datetime, timedelta

from flask_login import current_user
from markupsafe import Markup, escape

from .models import (ACTIVE_STAGES, OPEN_STATUSES, OUTCOMES, Cycle, Device, Finding, Wave,
                     db, utcnow)
from .workflow import AGE_FILTERS, BUCKETS, bucket_label, bucket_of

AGE_CLASS = {"<30": "age0", "30-60": "age1", "60-90": "age2", "90-120": "age3", "120+": "age4"}


def register_filters(app):
    @app.template_filter("md")
    def md(value):
        if not value:
            return ""
        return f"{value.strftime('%B')} {value.day}"

    @app.template_filter("mdshort")
    def mdshort(value):
        if not value:
            return ""
        return f"{value.strftime('%b')} {value.day}"

    from datetime import timezone as _tz
    from zoneinfo import ZoneInfo

    local = ZoneInfo(app.config.get("TIMEZONE") or "UTC")

    @app.template_filter("dt")
    def dt(value):
        """Stored times are UTC; people read them in TIMEZONE."""
        if not value:
            return "—"
        v = value.replace(tzinfo=_tz.utc).astimezone(local)
        return f"{v.strftime('%b')} {v.day}, {v.strftime('%Y %H:%M %Z')}"

    @app.template_filter("d")
    def d(value):
        if not value:
            return "—"
        return f"{value.strftime('%b')} {value.day}, {value.year}"

    @app.template_filter("num")
    def num(value):
        try:
            return f"{int(value):,}"
        except (TypeError, ValueError):
            return value

    @app.template_filter("age_pill")
    def age_pill(days):
        if days is None:
            return ""
        key = bucket_of(days)
        return Markup(f'<span class="pill {AGE_CLASS[key]}">{int(days)} d</span>')

    @app.template_filter("cls_pill")
    def cls_pill(cls):
        label, css = {"kev": ("KEV", "bad"), "critical": ("Critical", "warn"),
                      "high": ("High", "muted")}.get(cls, (str(cls or "—").title(), "muted"))
        return Markup(f'<span class="pill {css}">{escape(label)}</span>')

    @app.template_filter("bucket_label")
    def _bucket_label(key):
        return bucket_label(key)

    @app.template_filter("outcome")
    def outcome(key):
        if not key:
            return ""
        cls = {"remediated": "ok", "open": "warn", "unverified": "muted", "excepted": "info"}.get(key, "muted")
        return Markup(f'<span class="pill {cls}">{escape(OUTCOMES.get(key, key))}</span>')

    @app.template_filter("stage")
    def stage(cycle):
        if not cycle:
            return ""
        cls = {"awaiting_release": "warn", "notified": "info", "manager_notified": "info",
               "security_queue": "bad", "unverified": "muted", "closed": "ok", "cancelled": "muted"}.get(cycle.stage, "muted")
        return Markup(f'<span class="pill {cls}">{escape(cycle.stage_label)}</span>')

    @app.template_filter("match")
    def match(device):
        if device.match_method == "aid":
            return Markup('<span class="pill info">Falcon AID</span>')
        if device.match_method == "serial" and device.stale_aid:
            return Markup('<span class="pill warn">Serial (stale AID)</span>')
        if device.match_method == "serial":
            return Markup('<span class="pill info">Serial</span>')
        return Markup('<span class="pill bad">Unmatched</span>')


def nav_counts():
    """Small badges in the sidebar. Cheap counts only."""
    try:
        if not current_user.is_authenticated:
            return {}
    except Exception:
        return {}
    return {
        "security": Cycle.query.filter_by(stage="security_queue").count(),
        "prepared": Wave.query.filter_by(status="prepared").count(),
    }


def open_findings():
    """Open findings in the current scope on in-scope devices, suppressed ones
    left out. KEV only until an admin widens the scope."""
    from .scope import in_scope_clause
    return (Finding.query.join(Device)
            .filter(Finding.status.in_(OPEN_STATUSES), Finding.suppressed.is_(False),
                    in_scope_clause(), Device.in_scope.is_(True)))


def scope_info():
    from .scope import SCOPES, expanded, get_scope, source_label
    return {"key": get_scope(), "label": SCOPES[get_scope()], "expanded": expanded(),
            "source": source_label()}


def filter_class(query, cls):
    """kev, critical or high, as the Findings page filters them."""
    from .scope import rating_column
    if cls == "kev":
        return query.filter(Finding.is_kev.is_(True))
    if cls in ("critical", "high"):
        return query.filter(Finding.is_kev.is_(False), db.func.upper(rating_column()) == cls.upper())
    return query


def age_cutoffs(key, now):
    lo, hi, _ = BUCKETS[key]
    newest = now - timedelta(days=lo)          # first_detected <= newest
    oldest = now - timedelta(days=hi) if hi else None  # first_detected > oldest
    return newest, oldest


def filter_age(query, key, now):
    if not key or key not in AGE_FILTERS:
        return query
    newest, oldest = age_cutoffs(key, now)
    query = query.filter(Finding.first_detected <= newest)
    if oldest is not None:
        query = query.filter(Finding.first_detected > oldest)
    return query


def age_counts(now=None):
    now = now or utcnow()
    counts = OrderedDict((k, 0) for k in AGE_FILTERS)
    for (first,) in open_findings().with_entities(Finding.first_detected):
        counts[bucket_of(max(0, (now - first).days) if first else 0)] += 1
    return counts


def active_cycle_for(email):
    if not email:
        return None
    return (Cycle.query.filter(Cycle.user_email == email, Cycle.stage.in_(ACTIVE_STAGES))
            .order_by(Cycle.id.desc()).first())


def latest_wave_results():
    """Outcome counts for the most recent wave that has had its day 14."""
    wave = (Wave.query.filter(Wave.status.in_(("released", "complete")))
            .order_by(Wave.number.desc()).all())
    for w in wave:
        cycles = w.cycles.all()
        if any(c.day7_done_at for c in cycles):
            out = {"wave": w, "people": len(cycles), "closed": 0, "security_queue": 0,
                   "unverified": 0, "in_progress": 0}
            for c in cycles:
                if c.stage in out:
                    out[c.stage] += 1
                else:
                    out["in_progress"] += 1
            return out
    return None


def top_cves(limit=5):
    rows = (open_findings()
            .with_entities(Finding.cve_id, db.func.count(db.distinct(Finding.device_id)),
                           db.func.min(Finding.first_detected), db.func.max(Finding.product),
                           db.func.max(db.case((Finding.fix_available, 1), else_=0)),
                           db.func.max(db.case((Finding.is_kev, 1), else_=0)))
            .group_by(Finding.cve_id)
            .order_by(db.func.max(db.case((Finding.is_kev, 1), else_=0)).desc(),
                      db.func.count(db.distinct(Finding.device_id)).desc())
            .limit(limit).all())
    now = utcnow()
    return [{"cve": r[0], "devices": r[1], "oldest": (now - r[2]).days if r[2] else None,
             "product": r[3], "fix": bool(r[4]), "kev": bool(r[5])} for r in rows]


def last_runs():
    from .models import SyncRun
    out = {}
    for job in ("spotlight", "oomnitza", "entra", "review", "servicedesk_list"):
        out[job] = SyncRun.query.filter_by(job=job).order_by(SyncRun.started_at.desc()).first()
    return out


def today_bounds(now=None):
    now = now or utcnow()
    end = datetime(now.year, now.month, now.day) + timedelta(days=1)
    return end

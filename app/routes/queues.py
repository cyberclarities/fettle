from datetime import date

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..models import (OPEN_STATUSES, Cycle, Device, Finding, FindingException, User, audit, db, utcnow)
from ..workflow import outcome_for
from . import requires, safe_back

queues_bp = Blueprint("queues", __name__, url_prefix="/queues")


@queues_bp.route("/")
@login_required
def index():
    tab = request.args.get("tab", "security")
    now = utcnow()
    counts = {
        "security": Cycle.query.filter_by(stage="security_queue").count(),
        "unverified": Cycle.query.filter_by(stage="unverified").count(),
        "unmatched": _unmatched().count(),
        "exceptions": FindingException.query.filter(FindingException.revoked_at.is_(None),
                                                    FindingException.expires_on >= now.date()).count(),
    }
    ctx = {"tab": tab, "counts": counts}
    if tab == "security":
        ctx["cycles"] = Cycle.query.filter_by(stage="security_queue").order_by(Cycle.day14_done_at).all()
        ctx["analysts"] = User.query.filter(User.role.in_(("admin", "analyst")), User.active.is_(True)).all()
    elif tab == "unverified":
        cycles = Cycle.query.filter_by(stage="unverified").order_by(Cycle.notified_at).all()
        for c in cycles:
            c.unverified_items = [i.finding for i in c.items if outcome_for(i.finding, now) == "unverified"]
        ctx["cycles"] = cycles
    elif tab == "unmatched":
        ctx["devices"] = _unmatched().order_by(Device.hostname).all()
        ctx["stale"] = Device.query.filter(Device.stale_aid.is_(True)).order_by(Device.hostname).all()
    else:
        ctx["exceptions"] = (FindingException.query.order_by(FindingException.revoked_at.isnot(None),
                                                            FindingException.expires_on).all())
    ctx["today"] = now.date()
    return render_template("queues.html", **ctx)


def _unmatched():
    return (Device.query.join(Finding)
            .filter(Device.in_scope.is_(True), Device.owner_email.is_(None),
                    Finding.status.in_(OPEN_STATUSES))
            .distinct())


@queues_bp.route("/cycles/<int:cycle_id>/assign", methods=["POST"])
@requires("work_queue")
def assign(cycle_id):
    c = db.session.get(Cycle, cycle_id) or abort(404)
    c.assigned_to = request.form.get("assigned_to") or None
    audit("cycle_assigned", f"cycle {c.id} ({c.user_email}) -> {c.assigned_to}")
    db.session.commit()
    return redirect(url_for("queues.index", tab="security"))


@queues_bp.route("/cycles/<int:cycle_id>/note", methods=["POST"])
@requires("work_queue")
def note(cycle_id):
    c = db.session.get(Cycle, cycle_id) or abort(404)
    text = (request.form.get("note") or "").strip()
    if not text:
        flash("Write what was agreed before saving.", "error")
        return redirect(url_for("queues.index", tab="security"))
    stamp = utcnow()
    c.conversation_note = ((c.conversation_note + "\n\n") if c.conversation_note else "") + \
        f"{stamp:%Y-%m-%d %H:%M} {current_user.email}: {text}"
    c.conversation_at = stamp
    audit("conversation_logged", f"cycle {c.id} ({c.user_email})")
    db.session.commit()
    flash("Conversation logged.", "ok")
    return redirect(url_for("queues.index", tab="security"))


@queues_bp.route("/exceptions", methods=["POST"])
@requires("exception")
def add_exception():
    form = request.form
    dev = db.session.get(Device, int(form.get("device_id") or 0)) or abort(404)
    cve = (form.get("cve_id") or "").strip().upper()
    reason = (form.get("reason") or "").strip()
    approved_by = (form.get("approved_by") or "").strip()
    try:
        expires = date.fromisoformat(form.get("expires_on") or "")
    except ValueError:
        expires = None
    back = safe_back(form.get("back"), url_for("queues.index", tab="exceptions"))
    if not (cve and reason and approved_by and expires):
        flash("An exception needs the CVE, a reason, who approved it, and an end date.", "error")
        return redirect(back)
    if expires < utcnow().date():
        flash("The end date is in the past.", "error")
        return redirect(back)
    if (expires - utcnow().date()).days > 180:
        flash("Exceptions run for 180 days at most. Record a new one when it ends.", "error")
        return redirect(back)
    db.session.add(FindingException(device_id=dev.id, cve_id=cve, reason=reason, approved_by=approved_by,
                                    expires_on=expires, created_by=current_user.email))
    audit("exception_added", f"{dev.hostname} {cve} until {expires} approved by {approved_by}")
    db.session.commit()
    flash(f"Exception recorded for {cve} on {dev.hostname} until {expires}.", "ok")
    return redirect(back)


@queues_bp.route("/exceptions/<int:exc_id>/revoke", methods=["POST"])
@requires("exception")
def revoke_exception(exc_id):
    e = db.session.get(FindingException, exc_id) or abort(404)
    e.revoked_at, e.revoked_by = utcnow(), current_user.email
    audit("exception_revoked", f"{e.device.hostname} {e.cve_id}")
    db.session.commit()
    flash("Exception revoked. The finding escalates normally from the next review.", "ok")
    return redirect(safe_back(request.form.get("back"), url_for("queues.index", tab="exceptions")))

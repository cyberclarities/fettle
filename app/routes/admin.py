from flask import Blueprint, abort, current_app, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from ..models import AuditLog, Notice, SyncRun, User, audit, db
from ..services import graph
from ..services.oomnitza import OomnitzaClient, OomnitzaError
from ..services.spotlight import FalconClient, SpotlightError
from . import requires

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def _status():
    cfg = current_app.config
    return [
        ("CrowdStrike Falcon", bool(cfg.get("FALCON_CLIENT_ID") and cfg.get("FALCON_CLIENT_SECRET")),
         f"Region {cfg.get('FALCON_BASE_URL') or cfg.get('FALCON_CLOUD_REGION')}"),
        ("Oomnitza", bool(cfg.get("OOMNITZA_URL") and cfg.get("OOMNITZA_API_TOKEN")), cfg.get("OOMNITZA_URL") or "not set"),
        ("Graph (mail, managers)", graph.problem(cfg) is None, graph.problem(cfg) or f"Sends as {cfg.get('MAIL_FROM')}"),
        ("Mail sending", bool(cfg.get("MAIL_ENABLED")),
         "On: notices go out" if cfg.get("MAIL_ENABLED") else "Off: notices are built and logged, not sent"),
        ("Dry-run recipients", bool(cfg.get("DRY_RUN_TO")), ", ".join(cfg.get("DRY_RUN_TO") or []) or "DRY_RUN_TO not set"),
        ("Scope", True, f"Platforms: {', '.join(cfg.get('SCOPE_PLATFORMS') or ['all'])}; "
                        f"types: {', '.join(cfg.get('SCOPE_PRODUCT_TYPES') or ['all'])}"),
    ]


@admin_bp.route("/")
@login_required
def index():
    from ..scheduler import next_runs
    runs = SyncRun.query.order_by(SyncRun.started_at.desc()).limit(40).all()
    events = AuditLog.query.order_by(AuditLog.at.desc()).limit(50).all()
    failed = Notice.query.filter_by(status="failed").order_by(Notice.created_at.desc()).limit(20).all()
    users = User.query.order_by(User.email).all()
    return render_template("admin.html", status=_status(), runs=runs, events=events, failed=failed,
                           users=users, next_runs=next_runs())


@admin_bp.route("/test/<name>", methods=["POST"])
@requires("settings")
def test(name):
    cfg = current_app.config
    try:
        if name == "falcon":
            msg = FalconClient.from_config(cfg).test_connection()
        elif name == "oomnitza":
            msg = OomnitzaClient.from_config(cfg).test_connection()
        elif name == "graph":
            msg = graph.test_connection(cfg)
        elif name == "mail":
            graph.send_mail(cfg, [current_user.email], "Fettle test notice",
                            "<p>This is a test from Fettle. If you can read it, Fettle can send "
                            f"as {cfg.get('MAIL_FROM')}.</p>")
            msg = f"Test notice sent to {current_user.email}."
        else:
            abort(404)
        flash(msg, "ok")
    except (SpotlightError, OomnitzaError, graph.GraphError) as exc:
        flash(str(exc), "error")
    audit("connection_test", name)
    db.session.commit()
    return redirect(url_for("admin.index"))


@admin_bp.route("/run/<job>", methods=["POST"])
@requires("ingest")
def run(job):
    if job == "ingest":
        from ..ingest import run_full_ingest
        res = run_full_ingest(triggered_by=current_user.email)
        bad = [k for k, ok in res.items() if not ok]
        flash("Ingest finished." if not bad else f"Ingest finished with problems in: {', '.join(bad)}. See the runs below.",
              "ok" if not bad else "error")
    elif job == "review":
        from ..workflow import run_reviews
        res = run_reviews(triggered_by=current_user.email)
        flash("Reviews run: " + (", ".join(f"{k.replace('_', ' ')} {v}" for k, v in res.items()) or "nothing was due."), "ok")
    elif job == "servicedesk":
        from ..workflow import send_servicedesk_list
        n = send_servicedesk_list(triggered_by=current_user.email)
        flash(f"Service Desk list built with {n} notices.", "ok")
    else:
        abort(404)
    return redirect(url_for("admin.index"))


@admin_bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@requires("settings")
def toggle_user(user_id):
    u = db.session.get(User, user_id) or abort(404)
    if u.id == current_user.id:
        flash("You can't deactivate yourself.", "error")
        return redirect(url_for("admin.index"))
    u.active = not u.active
    audit("user_" + ("activated" if u.active else "deactivated"), u.email)
    db.session.commit()
    return redirect(url_for("admin.index"))


@admin_bp.route("/notices/<int:notice_id>/retry", methods=["POST"])
@requires("settings")
def retry(notice_id):
    from ..workflow import deliver
    n = db.session.get(Notice, notice_id) or abort(404)
    if n.status != "failed":
        abort(400)
    n.error = None
    deliver(n)
    audit("notice_retried", f"notice {n.id} -> {n.status}")
    db.session.commit()
    flash(f"Retry: {n.status}.", "ok" if n.status == "sent" else "error")
    return redirect(url_for("admin.index"))


@admin_bp.app_errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="Your role can't do that."), 403


@admin_bp.app_errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Nothing here."), 404


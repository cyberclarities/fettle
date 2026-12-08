import csv
import io

from flask import Blueprint, Response, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..models import Cycle, Notice, Wave, db
from ..workflow import BUCKETS, WorkflowError, bucket_label, cancel_wave, eligible_people, open_wave, prepare_wave, release_wave
from . import requires

waves_bp = Blueprint("waves", __name__, url_prefix="/waves")


@waves_bp.route("/")
@login_required
def index():
    people = eligible_people()
    waiting = {k: 0 for k in BUCKETS}
    for p in people.values():
        for key, (lo, hi, _) in BUCKETS.items():
            if p["oldest"] >= lo and (hi is None or p["oldest"] < hi):
                waiting[key] += 1
    # Suggest the oldest bucket that still has people waiting.
    suggested = next((k for k in BUCKETS if k != "all" and waiting[k]), "all")
    prepared = open_wave()
    cycles = prepared.cycles.order_by(Cycle.user_email).all() if prepared else []
    waves = Wave.query.order_by(Wave.number.desc()).all()
    return render_template("waves.html", waiting=waiting, suggested=suggested, prepared=prepared,
                           cycles=cycles, waves=waves, buckets=BUCKETS)


@waves_bp.route("/prepare", methods=["POST"])
@requires("prepare")
def prepare():
    try:
        wave = prepare_wave(request.form.get("bucket", ""), current_user.email)
        flash(f"Wave {wave.number} prepared. Dry-run copies went to the security team.", "ok")
    except WorkflowError as exc:
        flash(str(exc), "error")
    return redirect(url_for("waves.index"))


@waves_bp.route("/<int:wave_id>/release", methods=["POST"])
@requires("release")
def release(wave_id):
    wave = db.session.get(Wave, wave_id) or abort(404)
    if request.form.get("confirm") != "yes":
        flash("Tick the box to confirm you've checked the dry run.", "error")
        return redirect(url_for("waves.index"))
    try:
        sent, dropped = release_wave(wave, current_user.email)
        msg = f"Wave {wave.number} released: {sent} notices."
        if dropped:
            msg += f" {dropped} people had already fixed everything and were left out."
        flash(msg, "ok")
    except WorkflowError as exc:
        flash(str(exc), "error")
    return redirect(url_for("waves.index"))


@waves_bp.route("/<int:wave_id>/cancel", methods=["POST"])
@requires("prepare")
def cancel(wave_id):
    wave = db.session.get(Wave, wave_id) or abort(404)
    try:
        cancel_wave(wave, current_user.email)
        flash(f"Wave {wave.number} cancelled. Nothing was sent to users.", "ok")
    except WorkflowError as exc:
        flash(str(exc), "error")
    return redirect(url_for("waves.index"))


@waves_bp.route("/<int:wave_id>/recipients.csv")
@login_required
def recipients(wave_id):
    wave = db.session.get(Wave, wave_id) or abort(404)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["person", "email", "manager", "manager_email", "device", "cve", "step", "first_detected"])
    for c in wave.cycles.order_by(Cycle.user_email):
        for i in c.items:
            f = i.finding
            w.writerow([c.user_name, c.user_email, c.manager_name, c.manager_email, f.device.hostname,
                        f.cve_id, f.remediation, f.first_detected.date() if f.first_detected else ""])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=fettle-wave-{wave.number}.csv"})


@waves_bp.route("/notices/<int:notice_id>")
@login_required
def notice(notice_id):
    n = db.session.get(Notice, notice_id) or abort(404)
    return render_template("notice.html", notice=n)


@waves_bp.route("/notices/<int:notice_id>/body")
@login_required
def notice_body(notice_id):
    """The email exactly as built, for the preview frame. Email HTML needs
    inline styles, so this one response gets its own narrow policy: no script,
    no network, framed only by Fettle itself."""
    n = db.session.get(Notice, notice_id) or abort(404)
    resp = Response(n.body_html, mimetype="text/html")
    resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    return resp


def wave_label(w):
    return f"Wave {w.number} · {bucket_label(w.bucket)}"

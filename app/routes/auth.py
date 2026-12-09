"""Sign-in through Entra ID. Roles come from group membership at every sign-in,
so removing someone from a group takes effect the next time they sign in, and
deactivating them in Fettle takes effect on their next request."""

from datetime import timedelta
from urllib.parse import urlparse

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from ..models import User, audit, db, utcnow

auth_bp = Blueprint("auth", __name__)


def init_oauth(app):
    if not app.config.get("OIDC_CLIENT_ID"):
        return
    from authlib.integrations.flask_client import OAuth
    oauth = OAuth(app)
    oauth.register(
        name="entra",
        client_id=app.config["OIDC_CLIENT_ID"],
        client_secret=app.config["OIDC_CLIENT_SECRET"],
        server_metadata_url=app.config["OIDC_DISCOVERY_URL"],
        client_kwargs={"scope": "openid email profile"},
    )
    app.extensions["fettle_oauth"] = oauth


def _safe_next(target):
    if not target:
        return url_for("main.dashboard")
    parts = urlparse(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return url_for("main.dashboard")
    return target


def resolve_role(groups, cfg):
    groups = set(groups or [])
    for role, key in (("admin", "OIDC_ADMIN_GROUP"), ("analyst", "OIDC_ANALYST_GROUP"),
                      ("servicedesk", "OIDC_SERVICEDESK_GROUP"), ("viewer", "OIDC_VIEWER_GROUP")):
        gid = (cfg.get(key) or "").strip()
        if gid and gid in groups:
            return role
    return None


def _sign_in(email, name, role):
    email = email.lower()
    user = User.query.filter(db.func.lower(User.email) == email).first()
    if user is None:
        user = User(email=email, name=name, role=role)
        db.session.add(user)
        db.session.flush()
        audit("user_created", f"{email} role={role}", actor=email)
    elif user.is_breakglass:
        # The break-glass account only ever signs in through its own page.
        audit("sign_in_refused", f"{email}: Entra sign-in to the break-glass account", actor=email)
        db.session.commit()
        return None
    elif not user.active:
        audit("sign_in_refused", f"{email} is deactivated", actor=email)
        db.session.commit()
        return None
    elif user.role != role:
        audit("role_changed", f"{email}: {user.role} -> {role}", actor=email)
        user.role = role
    user.name = name or user.name
    user.last_login = utcnow()
    audit("sign_in", email, actor=email)
    db.session.commit()
    session.permanent = True
    login_user(user)
    return user


@auth_bp.route("/login")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    session["next"] = _safe_next(request.args.get("next"))
    return render_template("login.html", sso=bool(current_app.extensions.get("fettle_oauth")),
                           dev=current_app.config.get("DEV_LOGIN"), breakglass=breakglass_available())


@auth_bp.route("/auth/oidc/login")
def oidc_login():
    oauth = current_app.extensions.get("fettle_oauth")
    if not oauth:
        abort(404)
    return oauth.entra.authorize_redirect(url_for("auth.oidc_callback", _external=True))


@auth_bp.route("/auth/oidc/callback")
def oidc_callback():
    oauth = current_app.extensions.get("fettle_oauth")
    if not oauth:
        abort(404)
    token = oauth.entra.authorize_access_token()
    info = token.get("userinfo") or {}
    email = (info.get("email") or info.get("preferred_username") or "").strip()
    if not email:
        flash("Entra did not send an email address for this account.", "error")
        return redirect(url_for("auth.login"))
    role = resolve_role(info.get("groups"), current_app.config)
    if role is None:
        audit("sign_in_refused", f"{email}: in no Fettle group", actor=email)
        db.session.commit()
        return render_template("login.html", sso=True, refused=True), 403
    if not _sign_in(email, info.get("name"), role):
        return render_template("login.html", sso=True, refused=True), 403
    return redirect(_safe_next(session.pop("next", None)))


# ── Break-glass ──────────────────────────────────────────────────────────────
def breakglass_available():
    if not current_app.config.get("BREAKGLASS_ENABLED"):
        return False
    return User.query.filter_by(is_breakglass=True, active=True).count() > 0


def breakglass_alert(event, detail):
    """Audit it, log it, and email the security team. Mail may be the thing
    that is broken, so a failed send is recorded and never blocks sign-in."""
    from ..models import Notice
    from ..workflow import deliver
    cfg = current_app.config
    current_app.logger.warning("BREAK-GLASS %s: %s", event, detail)
    to = cfg.get("BREAKGLASS_ALERT_TO") or cfg.get("DRY_RUN_TO") or []
    when = utcnow().strftime("%Y-%m-%d %H:%M UTC")
    subject = f"Fettle break-glass {event.replace('_', ' ')}"
    text = (f"Fettle break-glass account: {event.replace('_', ' ')} at {when}.\n{detail}\n\n"
            "If this was not expected, deactivate the account on Admin, or on the host: "
            "docker compose exec web flask breakglass disable")
    html = "<p>" + text.replace("\n\n", "</p><p>").replace("\n", "<br>") + "</p>"
    deliver(Notice(kind="breakglass_alert", to_addrs=", ".join(to) or "(BREAKGLASS_ALERT_TO not set)",
                   subject=subject, body_html=html, body_text=text))


@auth_bp.route("/auth/break-glass", methods=["GET", "POST"])
def break_glass():
    """Emergency sign-in when Entra is down: username, password and an
    authenticator code. Same lockout rules as Cairn's local login."""
    from .. import totp
    if not breakglass_available():
        abort(404)
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    if request.method == "GET":
        return render_template("break_glass.html")

    cfg = current_app.config
    ip = request.remote_addr or "unknown"
    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password") or ""
    code = request.form.get("code") or ""
    user = User.query.filter_by(username=username, is_breakglass=True).first() if username else None

    if user and user.is_locked_out():
        audit("breakglass_blocked_locked", f"ip={ip}", actor=f"breakglass:{username}")
        db.session.commit()
        flash("This account is locked after repeated failed attempts. Wait, or reset it on the host.", "error")
        return render_template("break_glass.html"), 429

    step = None
    if user and user.active and user.check_password(password):
        step = totp.verify(user.totp_secret, code, last_step=user.totp_last_step)
    if step is not None:
        user.failed_login_count, user.locked_until = 0, None
        user.totp_last_step, user.last_login = step, utcnow()
        audit("breakglass_sign_in", f"ip={ip}", actor=f"breakglass:{username}")
        db.session.commit()
        breakglass_alert("sign_in", f"Account: {username}\nFrom: {ip}")
        db.session.commit()
        session.clear()
        session.permanent = True
        session["breakglass_at"] = utcnow().isoformat()
        login_user(user)
        return redirect(url_for("main.dashboard"))

    # One message for every failure: never says which part was wrong.
    if user:
        user.failed_login_count = (user.failed_login_count or 0) + 1
        if user.failed_login_count >= cfg["LOGIN_MAX_ATTEMPTS"]:
            user.locked_until = utcnow() + timedelta(minutes=cfg["LOGIN_LOCKOUT_MINUTES"])
            user.failed_login_count = 0
            audit("breakglass_lockout", f"ip={ip}", actor=f"breakglass:{username}")
            db.session.commit()
            breakglass_alert("lockout", f"Account: {username}\nFrom: {ip}\n"
                                        f"{cfg['LOGIN_MAX_ATTEMPTS']} failed attempts; locked for "
                                        f"{cfg['LOGIN_LOCKOUT_MINUTES']} minutes.")
        else:
            audit("breakglass_failed", f"ip={ip} attempt={user.failed_login_count}", actor=f"breakglass:{username}")
    else:
        audit("breakglass_failed_unknown", f"ip={ip} username={username[:64]}", actor="anonymous")
    db.session.commit()
    flash("Those details didn't work.", "error")
    return render_template("break_glass.html"), 401


@auth_bp.route("/auth/dev-login", methods=["POST"])
def dev_login():
    """Local development only; create_app refuses to start with this on in a
    deployment that has a real SECRET_KEY."""
    if not current_app.config.get("DEV_LOGIN"):
        abort(404)
    _sign_in("dev@localhost", "Local developer", "admin")
    return redirect(url_for("main.dashboard"))


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("sign_out", current_user.email)
    db.session.commit()
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))

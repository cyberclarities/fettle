"""Sign-in through Entra ID. Roles come from group membership at every sign-in,
so removing someone from a group takes effect the next time they sign in, and
deactivating them in Fettle takes effect on their next request."""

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
                           dev=current_app.config.get("DEV_LOGIN"))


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

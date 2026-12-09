import logging
import os

from flask import Flask, jsonify
from flask_login import LoginManager
from flask_migrate import Migrate
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Config
from .models import User, db

csrf = CSRFProtect()
migrate = Migrate()

VERSION_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION")
MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "migrations")


def read_version(path=VERSION_FILE):
    """The release version from the VERSION file. See CLAUDE.md for the scheme.

    A file rather than git: .git stays out of the Docker image.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip() or "unknown"
    except OSError:
        return "unknown"


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.update(Config.load())
    if overrides:
        app.config.update(overrides)
    app.config["FETTLE_VERSION"] = read_version()

    if app.config.get("DEV_LOGIN") and not os.environ.get("ALLOW_INSECURE_SECRET_KEY", "").lower() == "true":
        raise RuntimeError(
            "FETTLE_DEV_LOGIN is on in what looks like a real deployment. It signs anyone in "
            "as an admin. Turn it off, or set ALLOW_INSECURE_SECRET_KEY=true to confirm this "
            "is a local development copy."
        )

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    # Stile terminates TLS and forwards plain HTTP over stile_net. Exactly one
    # proxy in front, so the OIDC redirect URI is built as https and the audit
    # log records the real client address.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=0)

    db.init_app(app)
    migrate.init_app(app, db, directory=MIGRATIONS_DIR)
    csrf.init_app(app)

    login_manager = LoginManager(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = None
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id):
        try:
            user = db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None
        # Stated here, not inherited from a mixin: a deactivated account is
        # refused on its very next request.
        if user is None or not user.is_active:
            return None
        return user

    from .routes.auth import auth_bp, init_oauth
    from .routes.main import main_bp
    from .routes.waves import waves_bp
    from .routes.queues import queues_bp
    from .routes.reports import reports_bp
    from .routes.admin import admin_bp

    init_oauth(app)
    for bp in (auth_bp, main_bp, waves_bp, queues_bp, reports_bp, admin_bp):
        app.register_blueprint(bp)

    @app.route("/health")
    def health():
        return jsonify({"status": "ok"})

    # Shown under the logo to signed-in users only. Not on /health: the exact
    # version of a security tool is not for anyone who can reach the server.
    @app.context_processor
    def inject_globals():
        from .scope import finding_class
        from .views import nav_counts, scope_info
        return {"fettle_version": app.config["FETTLE_VERSION"], "nav_counts": nav_counts,
                "scope_info": scope_info, "finding_class": finding_class}

    @app.before_request
    def end_breakglass_session():
        """Break-glass sessions last BREAKGLASS_SESSION_MINUTES, whatever the
        normal session length is."""
        from datetime import datetime, timedelta

        from flask import flash, redirect, request, session, url_for
        from flask_login import current_user, logout_user

        from .models import utcnow
        if request.endpoint in ("static", "health") or not current_user.is_authenticated:
            return None
        if not getattr(current_user, "is_breakglass", False):
            return None
        started = session.get("breakglass_at")
        limit = timedelta(minutes=app.config["BREAKGLASS_SESSION_MINUTES"])
        try:
            expired = started is None or utcnow() - datetime.fromisoformat(started) > limit
        except ValueError:
            expired = True
        if expired:
            logout_user()
            session.clear()
            flash("The break-glass session has ended. Sign in again if you still need it.", "error")
            return redirect(url_for("auth.login"))
        return None

    from .views import register_filters
    register_filters(app)
    _register_security_headers(app)
    _register_cli(app)

    if app.config.get("AUTO_UPGRADE_DB") and not app.config.get("TESTING"):
        with app.app_context():
            _upgrade_db(app)

    if app.config.get("SCHEDULER_ENABLED") and not app.config.get("TESTING"):
        from .scheduler import start_scheduler
        start_scheduler(app)

    return app


def _upgrade_db(app):
    from flask_migrate import upgrade
    try:
        upgrade(directory=MIGRATIONS_DIR)
    except Exception:
        app.logger.exception("Database upgrade failed; Fettle will not start on a stale schema.")
        raise


def _register_security_headers(app):
    @app.after_request
    def headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        # Everything is served from Fettle itself: no CDN, no inline script.
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        if resp.mimetype == "text/html":
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp


def _register_cli(app):
    import click

    @app.cli.command("ingest")
    def ingest_cmd():
        """Run the Spotlight, Oomnitza and Entra ingest now."""
        from .ingest import run_full_ingest
        result = run_full_ingest(triggered_by="cli")
        click.echo(result)

    @app.cli.command("review")
    def review_cmd():
        """Run the day 7 and day 14 reviews now."""
        from .workflow import run_reviews
        click.echo(run_reviews(triggered_by="cli"))

    import getpass

    breakglass = click.Group("breakglass", help="The emergency admin account, for when Entra sign-in is down.")
    app.cli.add_command(breakglass)

    def _bg(username=None):
        from .models import User
        q = User.query.filter_by(is_breakglass=True)
        return q.filter_by(username=username).first() if username else q.first()

    def _ask_password():
        while True:
            pw = getpass.getpass("New password (at least 16 characters): ")
            if len(pw) < 16:
                click.echo("Too short.")
                continue
            if getpass.getpass("Again: ") != pw:
                click.echo("They don't match.")
                continue
            return pw

    def _enrol(user):
        from . import totp
        secret = totp.new_secret()
        click.echo("\nAdd this to an authenticator app (manual entry, time-based, 6 digits):")
        click.echo(f"  Secret: {secret}")
        click.echo(f"  Or URI: {totp.provisioning_uri(secret, user.username)}\n")
        for _ in range(3):
            step = totp.verify(secret, click.prompt("Code from the app, to confirm"))
            if step is not None:
                user.totp_secret, user.totp_last_step = secret, step
                return True
            click.echo("That code didn't match. Check the app's clock and try again.")
        return False

    @breakglass.command("create")
    @click.argument("username")
    def bg_create(username):
        """Create the break-glass admin. Run on the host, in the web container."""
        from .models import User, audit
        username = username.strip().lower()
        if _bg():
            click.echo("A break-glass account already exists. Use reset-password or reset-totp.")
            return
        user = User(email=f"{username}@breakglass.local", name="Break-glass admin", role="admin",
                    is_breakglass=True, username=username)
        user.set_password(_ask_password())
        if not _enrol(user):
            click.echo("Not created: the authenticator code never matched.")
            return
        db.session.add(user)
        audit("breakglass_created", username, actor="cli")
        db.session.commit()
        click.echo(f"Break-glass account '{username}' created. Store the password and the authenticator "
                   "where two people can reach them in an outage (a sealed envelope, a shared vault).")

    @breakglass.command("reset-password")
    def bg_reset_password():
        from .models import audit
        user = _bg() or click.echo("No break-glass account.")
        if not user:
            return
        user.set_password(_ask_password())
        user.failed_login_count, user.locked_until = 0, None
        audit("breakglass_password_reset", user.username, actor="cli")
        db.session.commit()
        click.echo("Password changed and lockout cleared.")

    @breakglass.command("reset-totp")
    def bg_reset_totp():
        from .models import audit
        user = _bg() or click.echo("No break-glass account.")
        if not user:
            return
        if _enrol(user):
            audit("breakglass_totp_reset", user.username, actor="cli")
            db.session.commit()
            click.echo("Authenticator replaced. The old one no longer works.")

    @breakglass.command("disable")
    def bg_disable():
        from .models import audit
        user = _bg() or click.echo("No break-glass account.")
        if not user:
            return
        user.active = False
        audit("breakglass_disabled", user.username, actor="cli")
        db.session.commit()
        click.echo("Disabled. Any session it has ends on its next request.")

    @breakglass.command("enable")
    def bg_enable():
        from .models import audit
        user = _bg() or click.echo("No break-glass account.")
        if not user:
            return
        user.active, user.failed_login_count, user.locked_until = True, 0, None
        audit("breakglass_enabled", user.username, actor="cli")
        db.session.commit()
        click.echo("Enabled, lockout cleared.")

    @breakglass.command("status")
    def bg_status():
        user = _bg()
        if not user:
            click.echo("No break-glass account.")
            return
        state = "active" if user.active else "disabled"
        lock = f", locked until {user.locked_until:%Y-%m-%d %H:%M} UTC" if user.is_locked_out() else ""
        last = f"{user.last_login:%Y-%m-%d %H:%M} UTC" if user.last_login else "never"
        click.echo(f"{user.username}: {state}{lock}; last used {last}.")

    @app.cli.command("servicedesk-list")
    def servicedesk_cmd():
        """Send the weekly Service Desk notice list now."""
        from .workflow import send_servicedesk_list
        click.echo(send_servicedesk_list(triggered_by="cli"))

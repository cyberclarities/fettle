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

    @app.cli.command("servicedesk-list")
    def servicedesk_cmd():
        """Send the weekly Service Desk notice list now."""
        from .workflow import send_servicedesk_list
        click.echo(send_servicedesk_list(triggered_by="cli"))

"""Fettle's tables.

The shape, start to finish:

    Device ──< Finding            what Spotlight says is open, per host and CVE
      │
      └── owner (from Oomnitza), manager (from Entra)

    Wave ──< Cycle ──< CycleFinding    one person, one digest, one clock
                 └──< Notice           every email, dry run or real

    FindingException                   "can't patch yet, approved by X, until Y"
    SyncRun, AuditLog                  what ran, who did what
    AppSetting                         the finding scope an admin switches
"""

from datetime import datetime, timezone

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# ── People who sign in to Fettle ─────────────────────────────────────────────
ROLES = ("admin", "analyst", "servicedesk", "viewer")


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    name = db.Column(db.String(255))
    # admin: everything, including releasing waves and settings.
    # analyst: works the queues, records exceptions, prepares waves.
    # servicedesk: reads everything, records exceptions.
    # viewer: reads everything.
    role = db.Column(db.String(20), nullable=False, default="viewer")
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=utcnow)
    last_login = db.Column(db.DateTime)

    # Break-glass: the one local account, for when Entra sign-in is down.
    # Created only with `flask breakglass create` on the host. Password and an
    # authenticator code, both required. Entra sign-in never touches it.
    is_breakglass = db.Column(db.Boolean, nullable=False, default=False)
    username = db.Column(db.String(64), unique=True)
    password_hash = db.Column(db.String(255))
    totp_secret = db.Column(db.String(64))
    totp_last_step = db.Column(db.BigInteger)
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime)

    @property
    def is_active(self):
        return bool(self.active)

    def is_locked_out(self):
        return bool(self.locked_until and self.locked_until > utcnow())

    def set_password(self, password):
        from werkzeug.security import generate_password_hash
        self.password_hash = generate_password_hash(password, method="scrypt")

    def check_password(self, password):
        from werkzeug.security import check_password_hash
        return bool(self.password_hash) and check_password_hash(self.password_hash, password)

    def can(self, action):
        allowed = {
            "release": ("admin",),
            "settings": ("admin",),
            "prepare": ("admin", "analyst"),
            "work_queue": ("admin", "analyst"),
            "exception": ("admin", "analyst", "servicedesk"),
            "ingest": ("admin", "analyst"),
        }
        return self.role in allowed.get(action, ())


# ── Devices and findings ─────────────────────────────────────────────────────
class Device(db.Model):
    __tablename__ = "devices"
    id = db.Column(db.Integer, primary_key=True)
    aid = db.Column(db.String(64), unique=True, nullable=False, index=True)
    hostname = db.Column(db.String(255), index=True)
    serial = db.Column(db.String(128), index=True)
    platform = db.Column(db.String(64))
    os_version = db.Column(db.String(255))
    product_type = db.Column(db.String(64))
    falcon_last_seen = db.Column(db.DateTime)

    # From Oomnitza. match_method: "aid", "serial" or None (unmatched).
    match_method = db.Column(db.String(16))
    stale_aid = db.Column(db.Boolean, nullable=False, default=False)
    oomnitza_aid = db.Column(db.String(64))
    oomnitza_asset_id = db.Column(db.String(128))
    owner_email = db.Column(db.String(255), index=True)
    owner_name = db.Column(db.String(255))
    department = db.Column(db.String(255))
    # From Entra ID.
    manager_email = db.Column(db.String(255))
    manager_name = db.Column(db.String(255))
    manager_checked_at = db.Column(db.DateTime)

    in_scope = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    findings = db.relationship("Finding", back_populates="device", lazy="dynamic")

    @property
    def matched(self):
        return bool(self.match_method and self.owner_email)


OPEN_STATUSES = ("open", "reopen")


class Finding(db.Model):
    """One Spotlight vulnerability record: one CVE on one host."""
    __tablename__ = "findings"
    id = db.Column(db.Integer, primary_key=True)
    spotlight_id = db.Column(db.String(255), unique=True, nullable=False)
    device_id = db.Column(db.Integer, db.ForeignKey("devices.id"), nullable=False, index=True)
    cve_id = db.Column(db.String(32), nullable=False, index=True)
    product = db.Column(db.String(500))
    # The step the user is asked to take, from Spotlight's remediation facet.
    remediation = db.Column(db.Text)
    fix_available = db.Column(db.Boolean, nullable=False, default=True)
    # CVSS severity from Spotlight (CRITICAL, HIGH, ...) and CrowdStrike's ExPRT
    # rating. SEVERITY_SOURCE picks which one decides High and Critical.
    severity = db.Column(db.String(16))
    exprt_rating = db.Column(db.String(16))
    # CrowdStrike's cve.cisa_info.is_cisa_kev flag, set from CISA's catalog.
    is_kev = db.Column(db.Boolean, nullable=False, default=False)
    cisa_due_date = db.Column(db.Date)
    # Spotlight: open, reopen, closed, expired. Fettle adds "not_seen" for a
    # finding that stopped coming back without Spotlight saying it closed.
    status = db.Column(db.String(16), nullable=False, index=True)
    suppressed = db.Column(db.Boolean, nullable=False, default=False)
    first_detected = db.Column(db.DateTime, index=True)
    closed_at = db.Column(db.DateTime)
    spotlight_updated = db.Column(db.DateTime)
    last_ingest_seen = db.Column(db.DateTime)

    device = db.relationship("Device", back_populates="findings")

    @property
    def is_open(self):
        return self.status in OPEN_STATUSES and not self.suppressed

    def age_days(self, now=None):
        if not self.first_detected:
            return 0
        return max(0, ((now or utcnow()) - self.first_detected).days)


class FindingException(db.Model):
    """An approved reason not to escalate one CVE on one device, until a date."""
    __tablename__ = "finding_exceptions"
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("devices.id"), nullable=False, index=True)
    cve_id = db.Column(db.String(32), nullable=False)
    reason = db.Column(db.Text, nullable=False)
    approved_by = db.Column(db.String(255), nullable=False)
    expires_on = db.Column(db.Date, nullable=False)
    created_by = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=utcnow)
    revoked_at = db.Column(db.DateTime)
    revoked_by = db.Column(db.String(255))

    device = db.relationship("Device")

    def active_on(self, day):
        return self.revoked_at is None and self.expires_on >= day


# ── Waves, cycles and notices ────────────────────────────────────────────────
class Wave(db.Model):
    """A batch of people notified together. Waves 1-5 are the age buckets,
    oldest first; after that, steady-state waves take any age."""
    __tablename__ = "waves"
    id = db.Column(db.Integer, primary_key=True)
    number = db.Column(db.Integer, nullable=False)
    bucket = db.Column(db.String(16), nullable=False)
    # prepared (dry run sent) -> released -> complete, or cancelled
    status = db.Column(db.String(16), nullable=False, default="prepared")
    prepared_at = db.Column(db.DateTime, default=utcnow)
    prepared_by = db.Column(db.String(255))
    released_at = db.Column(db.DateTime)
    released_by = db.Column(db.String(255))

    cycles = db.relationship("Cycle", back_populates="wave", lazy="dynamic")


# Where a cycle stands.
STAGES = {
    "awaiting_release": "Dry run, awaiting release",
    "notified": "Notified, day 7 pending",
    "manager_notified": "Manager notified, day 14 pending",
    "security_queue": "In security queue",
    "unverified": "Can't verify",
    "closed": "Closed",
    "cancelled": "Cancelled",
}
ACTIVE_STAGES = ("awaiting_release", "notified", "manager_notified", "security_queue", "unverified")


class Cycle(db.Model):
    """One person's notice cycle: day 0 notice, day 7 review, day 14 review."""
    __tablename__ = "cycles"
    id = db.Column(db.Integer, primary_key=True)
    wave_id = db.Column(db.Integer, db.ForeignKey("waves.id"), nullable=False, index=True)
    user_email = db.Column(db.String(255), nullable=False, index=True)
    user_name = db.Column(db.String(255))
    manager_email = db.Column(db.String(255))
    manager_name = db.Column(db.String(255))
    stage = db.Column(db.String(24), nullable=False, default="awaiting_release", index=True)
    notified_at = db.Column(db.DateTime)
    day7_due = db.Column(db.DateTime, index=True)
    day7_done_at = db.Column(db.DateTime)
    day14_due = db.Column(db.DateTime, index=True)
    day14_done_at = db.Column(db.DateTime)
    closed_at = db.Column(db.DateTime)
    # Security queue work.
    assigned_to = db.Column(db.String(255))
    conversation_note = db.Column(db.Text)
    conversation_at = db.Column(db.DateTime)

    wave = db.relationship("Wave", back_populates="cycles")
    items = db.relationship("CycleFinding", back_populates="cycle", cascade="all, delete-orphan")
    notices = db.relationship("Notice", back_populates="cycle", order_by="Notice.created_at")

    @property
    def stage_label(self):
        return STAGES.get(self.stage, self.stage)


# Per finding, what each review found.
OUTCOMES = {
    "remediated": "Remediated",
    "open": "Still open",
    "unverified": "Can't verify",
    "excepted": "Exception",
}


class CycleFinding(db.Model):
    __tablename__ = "cycle_findings"
    id = db.Column(db.Integer, primary_key=True)
    cycle_id = db.Column(db.Integer, db.ForeignKey("cycles.id"), nullable=False, index=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("findings.id"), nullable=False, index=True)
    day7_outcome = db.Column(db.String(16))
    day14_outcome = db.Column(db.String(16))

    cycle = db.relationship("Cycle", back_populates="items")
    finding = db.relationship("Finding")


class Notice(db.Model):
    """Every email Fettle builds, sent or not. This is the audit evidence."""
    __tablename__ = "notices"
    id = db.Column(db.Integer, primary_key=True)
    cycle_id = db.Column(db.Integer, db.ForeignKey("cycles.id"), index=True)
    # first, second (day 7, manager copied), dry_run, servicedesk_list
    kind = db.Column(db.String(24), nullable=False)
    to_addrs = db.Column(db.Text, nullable=False)
    cc_addrs = db.Column(db.Text)
    subject = db.Column(db.String(255), nullable=False)
    body_html = db.Column(db.Text, nullable=False)
    body_text = db.Column(db.Text, nullable=False)
    # queued, sent, failed, skipped (mail disabled)
    status = db.Column(db.String(16), nullable=False, default="queued")
    error = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utcnow)
    sent_at = db.Column(db.DateTime)

    cycle = db.relationship("Cycle", back_populates="notices")


# ── Operations ───────────────────────────────────────────────────────────────
class AppSetting(db.Model):
    """Settings an admin changes in the portal (today: the finding scope)."""
    __tablename__ = "app_settings"
    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.String(255), nullable=False)
    updated_by = db.Column(db.String(255))
    updated_at = db.Column(db.DateTime, default=utcnow)



class SyncRun(db.Model):
    __tablename__ = "sync_runs"
    id = db.Column(db.Integer, primary_key=True)
    # spotlight, oomnitza, entra, review, servicedesk_list
    job = db.Column(db.String(32), nullable=False, index=True)
    started_at = db.Column(db.DateTime, default=utcnow)
    finished_at = db.Column(db.DateTime)
    ok = db.Column(db.Boolean)
    records = db.Column(db.Integer, default=0)
    message = db.Column(db.Text)
    triggered_by = db.Column(db.String(255))


class AuditLog(db.Model):
    __tablename__ = "audit_log"
    id = db.Column(db.Integer, primary_key=True)
    at = db.Column(db.DateTime, default=utcnow, index=True)
    actor = db.Column(db.String(255))
    action = db.Column(db.String(64), nullable=False)
    detail = db.Column(db.Text)
    ip = db.Column(db.String(64))


def audit(action, detail=None, actor=None):
    """Record an action. The caller commits."""
    from flask import has_request_context, request
    from flask_login import current_user

    if actor is None:
        try:
            actor = current_user.email if current_user and current_user.is_authenticated else "system"
        except Exception:
            actor = "system"
    ip = request.remote_addr if has_request_context() else None
    db.session.add(AuditLog(actor=actor, action=action, detail=detail, ip=ip))

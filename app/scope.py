"""Which findings Fettle works on.

Two scopes, switched by an admin on the Admin page:

    kev                 CISA KEV only. The starting point.
    kev_high_critical   KEV, plus High and Critical findings that are not KEV.

KEV is never Fettle's judgement: it is CrowdStrike's `cve.cisa_info.is_cisa_kev`
flag on each Spotlight record, set from CISA's catalog. High and Critical come
from SEVERITY_SOURCE: "cvss" (Spotlight's `cve.severity`, the same rating
Skerry uses, so the two apps count alike) or "exprt" (CrowdStrike's ExPRT
rating).
"""

from flask import current_app

from .models import AppSetting, Finding, audit, db, utcnow

SCOPES = {
    "kev": "CISA KEV only",
    "kev_high_critical": "CISA KEV, plus High and Critical",
}
RATINGS = ("CRITICAL", "HIGH")


def get_scope():
    row = db.session.get(AppSetting, "scope")
    return row.value if row and row.value in SCOPES else "kev"


def set_scope(value, actor):
    if value not in SCOPES:
        raise ValueError("Unknown scope.")
    row = db.session.get(AppSetting, "scope")
    old = row.value if row else "kev"
    if row is None:
        row = AppSetting(key="scope")
        db.session.add(row)
    row.value, row.updated_by, row.updated_at = value, actor, utcnow()
    audit("scope_changed", f"{SCOPES.get(old, old)} -> {SCOPES[value]}", actor=actor)
    db.session.commit()


def expanded():
    return get_scope() == "kev_high_critical"


def source():
    return (current_app.config.get("SEVERITY_SOURCE") or "cvss").lower()


def source_label():
    return "ExPRT rating" if source() == "exprt" else "CVSS severity"


def rating_column():
    return Finding.exprt_rating if source() == "exprt" else Finding.severity


def rating_of(finding):
    value = finding.exprt_rating if source() == "exprt" else finding.severity
    return (value or "").upper()


def in_scope_clause():
    """SQL condition for a finding Fettle works on under the current scope."""
    if not expanded():
        return Finding.is_kev.is_(True)
    return db.or_(Finding.is_kev.is_(True), db.func.upper(rating_column()).in_(RATINGS))


def in_scope(finding):
    if finding.is_kev:
        return True
    return expanded() and rating_of(finding) in RATINGS


def record_in_scope(rec):
    """The same test on a raw Spotlight record, before it is stored."""
    cve = rec.get("cve") or {}
    if (cve.get("cisa_info") or {}).get("is_cisa_kev"):
        return True
    if not expanded():
        return False
    value = cve.get("exprt_rating") if source() == "exprt" else cve.get("severity")
    return (value or "").upper() in RATINGS


def finding_class(finding):
    """kev, critical or high: how the portal and the notice label a finding."""
    if finding.is_kev:
        return "kev"
    return rating_of(finding).lower() or "other"


def fql_scope():
    """The FQL that selects in-scope findings, without the status part."""
    if not expanded():
        return "cve.is_cisa_kev:true"
    field = "cve.exprt_rating" if source() == "exprt" else "cve.severity"
    return f"(cve.is_cisa_kev:true,{field}:['CRITICAL','HIGH'])"

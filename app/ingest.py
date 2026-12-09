"""The daily ingest: Spotlight findings, Falcon hosts, Oomnitza owners, Entra managers.

Each source is its own step with its own SyncRun row, so an Oomnitza outage
does not throw away a good Spotlight pull, and the Admin page says which part
failed.

The rule that matters most: a finding is only marked "not_seen" after a
complete Spotlight pull. A pull cut short by the page cap raises, and nothing
is marked, because a missing finding must never read as a fixed one.
"""

import logging
from datetime import timedelta

from flask import current_app

from .models import Device, Finding, SyncRun, db, utcnow
from .services import graph
from .services.oomnitza import OomnitzaClient, OomnitzaError, norm_aid, norm_serial
from .scope import fql_scope, in_scope as finding_in_scope, record_in_scope
from .services.spotlight import FalconClient, SpotlightError, closed_filter, open_filter, parse_ts

log = logging.getLogger(__name__)


def _start(job, triggered_by):
    run = SyncRun(job=job, triggered_by=triggered_by)
    db.session.add(run)
    db.session.commit()
    return run


def _finish(run, ok, records=0, message=None):
    run.finished_at = utcnow()
    run.ok = ok
    run.records = records
    run.message = message
    db.session.commit()


# ── Spotlight ────────────────────────────────────────────────────────────────
def _join(values, limit=500):
    out = []
    for v in values:
        v = (v or "").strip()
        if v and v not in out:
            out.append(v)
    return "; ".join(out)[:limit] or None


def _upsert_device(rec, devices):
    aid = norm_aid(rec.get("aid"))
    if not aid:
        return None
    dev = devices.get(aid)
    if dev is None:
        dev = Device.query.filter_by(aid=aid).first()
        if dev is None:
            dev = Device(aid=aid)
            db.session.add(dev)
        devices[aid] = dev
    info = rec.get("host_info") or {}
    dev.hostname = info.get("hostname") or dev.hostname
    dev.platform = info.get("platform") or info.get("platform_name") or dev.platform
    dev.os_version = info.get("os_version") or dev.os_version
    dev.product_type = info.get("product_type_desc") or dev.product_type
    seen = parse_ts(info.get("last_seen_timestamp"))
    if seen and (not dev.falcon_last_seen or seen > dev.falcon_last_seen):
        dev.falcon_last_seen = seen
    return dev


def apply_record(rec, dev, now, existing=None):
    """Write one Spotlight record onto its Finding row. Returns the row."""
    sid = rec.get("id")
    f = existing if existing is not None else Finding.query.filter_by(spotlight_id=sid).first()
    if f is None:
        f = Finding(spotlight_id=sid, device=dev)
        db.session.add(f)
    cve = rec.get("cve") or {}
    apps = rec.get("apps") or []
    rem = (rec.get("remediation") or {}).get("entities") or []
    f.device = dev
    f.cve_id = (cve.get("id") or rec.get("cve_id") or "").upper()
    f.product = _join(a.get("product_name_version") for a in apps) or f.product
    f.remediation = _join((e.get("action") or e.get("title")) for e in rem) or f.remediation
    f.fix_available = bool(rem) or bool(f.remediation)
    f.severity = (cve.get("severity") or f.severity or "").upper() or None
    f.exprt_rating = (cve.get("exprt_rating") or f.exprt_rating or "").upper() or None
    # KEV is CrowdStrike's flag, set from CISA's catalog. Never inferred here.
    cisa = cve.get("cisa_info") or {}
    f.is_kev = bool(cisa.get("is_cisa_kev"))
    due = parse_ts(cisa.get("due_date"))
    f.cisa_due_date = due.date() if due else f.cisa_due_date
    f.status = (rec.get("status") or "open").lower()
    f.suppressed = bool((rec.get("suppression_info") or {}).get("is_suppressed"))
    f.first_detected = parse_ts(rec.get("created_timestamp")) or f.first_detected or now
    f.spotlight_updated = parse_ts(rec.get("updated_timestamp")) or f.spotlight_updated
    if f.status == "closed":
        f.closed_at = parse_ts(rec.get("closed_timestamp")) or f.spotlight_updated or now
    else:
        f.closed_at = None
    f.last_ingest_seen = now
    return f


def ingest_spotlight(client, cfg, triggered_by="scheduler", now=None):
    now = now or utcnow()
    run = _start("spotlight", triggered_by)
    devices, seen_ids, count = {}, set(), 0
    try:
        last_ok = (SyncRun.query.filter_by(job="spotlight", ok=True)
                   .order_by(SyncRun.started_at.desc()).first())
        scope_fql = fql_scope()
        for rec in client.iter_vulnerabilities(open_filter(scope_fql), cfg["SPOTLIGHT_PAGE_SIZE"], cfg["SPOTLIGHT_MAX_PAGES"]):
            # The filter already asks Spotlight for the scope; this guards
            # against a filter Spotlight reads more widely than intended.
            if not record_in_scope(rec):
                continue
            dev = _upsert_device(rec, devices)
            if dev is None or not rec.get("id"):
                continue
            apply_record(rec, dev, now)
            seen_ids.add(rec["id"])
            count += 1
            if count % 500 == 0:
                db.session.flush()

        # Closed since the last good run, with a day of overlap for clock skew.
        since = (last_ok.started_at if last_ok else now - timedelta(days=30)) - timedelta(days=1)
        closed = 0
        for rec in client.iter_vulnerabilities(closed_filter(since, scope_fql), cfg["SPOTLIGHT_PAGE_SIZE"], cfg["SPOTLIGHT_MAX_PAGES"]):
            existing = Finding.query.filter_by(spotlight_id=rec.get("id")).first()
            if existing is None:
                continue  # never open while Fettle was watching; nothing to close
            dev = _upsert_device(rec, devices) or existing.device
            apply_record(rec, dev, now, existing=existing)
            seen_ids.add(rec["id"])
            closed += 1

        # Complete pull: anything in scope still marked live that did not come
        # back is "not seen". Not closed, not fixed: the review treats it as
        # can't verify. Findings outside the current scope were not asked
        # for, so they are left exactly as they were: narrowing the scope back
        # to KEV must not turn every High into "not seen".
        stale = Finding.query.filter(Finding.status.in_(("open", "reopen", "expired")))
        not_seen = 0
        for f in stale:
            if f.spotlight_id not in seen_ids and finding_in_scope(f):
                f.status = "not_seen"
                not_seen += 1

        # Serial numbers and product type from the Hosts API. Serials are only
        # the fallback match, so a failure here costs the fallback, never the
        # findings: the pull is kept and the run carries a warning.
        warning = None
        try:
            hosts = client.get_hosts(list(devices))
        except SpotlightError as exc:
            hosts, warning = {}, str(exc)
            log.warning("Hosts lookup skipped: %s", exc)
        for aid, h in hosts.items():
            dev = devices.get(norm_aid(aid))
            if not dev:
                continue
            dev.serial = norm_serial(h.get("serial_number")) or dev.serial
            dev.product_type = h.get("product_type_desc") or dev.product_type
            dev.platform = h.get("platform_name") or dev.platform
            dev.hostname = h.get("hostname") or dev.hostname
            seen = parse_ts(h.get("last_seen"))
            if seen and (not dev.falcon_last_seen or seen > dev.falcon_last_seen):
                dev.falcon_last_seen = seen

        for dev in devices.values():
            dev.in_scope = in_scope(dev, cfg)
        db.session.commit()
        summary = (f"{count} open findings in scope on {len(devices)} devices; "
                   f"{closed} closed since last run; {not_seen} not seen.")
        if warning:
            summary = (f"Warning: serial numbers not refreshed, so devices whose AID isn't in Oomnitza "
                       f"can't be matched by serial. {warning} | {summary}")
        _finish(run, True, count, summary)
        return True
    except (SpotlightError, Exception) as exc:  # noqa: BLE001 - recorded, not swallowed
        db.session.rollback()
        log.exception("Spotlight ingest failed")
        _finish(run, False, count, str(exc)[:1000])
        return False


def in_scope(dev, cfg):
    plats = [p.lower() for p in cfg.get("SCOPE_PLATFORMS") or []]
    types = [t.lower() for t in cfg.get("SCOPE_PRODUCT_TYPES") or []]
    if plats and dev.platform and dev.platform.lower() not in plats:
        return False
    if types and dev.product_type and dev.product_type.lower() not in types:
        return False
    return True


# ── Oomnitza matching ────────────────────────────────────────────────────────
def match_device(dev, by_aid, by_serial):
    """Falcon AID first, then serial. Sets owner fields and the stale-AID flag."""
    asset = by_aid.get(norm_aid(dev.aid))
    method = "aid" if asset else None
    if asset is None and dev.serial:
        asset = by_serial.get(norm_serial(dev.serial))
        method = "serial" if asset else None
    if asset is None:
        dev.match_method = None
        dev.stale_aid = False
        dev.owner_email = dev.owner_name = dev.department = None
        dev.oomnitza_asset_id = dev.oomnitza_aid = None
        return False
    dev.match_method = method
    dev.oomnitza_aid = asset.get("aid")
    # Serial matched, but Oomnitza holds a different AID: the sensor was
    # reinstalled or the machine reimaged. Notify anyway; flag it for fixing.
    dev.stale_aid = method == "serial" and asset.get("aid") not in (None, norm_aid(dev.aid))
    dev.oomnitza_asset_id = asset.get("asset_id")
    dev.owner_email = asset.get("owner_email")
    dev.owner_name = asset.get("owner_name")
    dev.department = asset.get("department")
    return bool(dev.owner_email)


def ingest_oomnitza(client, triggered_by="scheduler"):
    run = _start("oomnitza", triggered_by)
    try:
        by_aid, by_serial = client.load_index()
        matched = total = 0
        for dev in Device.query.all():
            total += 1
            matched += 1 if match_device(dev, by_aid, by_serial) else 0
        db.session.commit()
        _finish(run, True, len(by_aid) + len(by_serial),
                f"{matched} of {total} devices matched to an owner; {total - matched} unmatched.")
        return True
    except (OomnitzaError, Exception) as exc:  # noqa: BLE001
        db.session.rollback()
        log.exception("Oomnitza sync failed")
        _finish(run, False, 0, str(exc)[:1000])
        return False


# ── Entra managers ───────────────────────────────────────────────────────────
def ingest_managers(cfg, triggered_by="scheduler", lookup=None, now=None):
    """Refresh the manager for each owner with an open KEV finding, daily."""
    now = now or utcnow()
    run = _start("entra", triggered_by)
    lookup = lookup or (lambda email: graph.get_manager(cfg, email))
    try:
        owners = (db.session.query(Device.owner_email).join(Finding)
                  .filter(Device.owner_email.isnot(None), Finding.status.in_(("open", "reopen")))
                  .distinct().all())
        done, cache = 0, {}
        for (email,) in owners:
            if email not in cache:
                cache[email] = lookup(email)
                done += 1
            m_email, m_name = cache[email]
            for dev in Device.query.filter_by(owner_email=email):
                dev.manager_email, dev.manager_name, dev.manager_checked_at = m_email, m_name, now
        db.session.commit()
        missing = sum(1 for v in cache.values() if not v[0])
        _finish(run, True, done, f"Managers checked for {done} people; {missing} have no manager in Entra.")
        return True
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        log.exception("Manager lookup failed")
        _finish(run, False, 0, str(exc)[:1000])
        return False


def run_full_ingest(triggered_by="scheduler"):
    cfg = current_app.config
    results = {}
    try:
        results["spotlight"] = ingest_spotlight(FalconClient.from_config(cfg), cfg, triggered_by)
    except SpotlightError as exc:
        _finish(_start("spotlight", triggered_by), False, 0, str(exc))
        results["spotlight"] = False
    try:
        results["oomnitza"] = ingest_oomnitza(OomnitzaClient.from_config(cfg), triggered_by)
    except OomnitzaError as exc:
        _finish(_start("oomnitza", triggered_by), False, 0, str(exc))
        results["oomnitza"] = False
    if graph.problem(cfg):
        _finish(_start("entra", triggered_by), False, 0, graph.problem(cfg))
        results["entra"] = False
    else:
        results["entra"] = ingest_managers(cfg, triggered_by)
    return results

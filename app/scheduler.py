"""Background jobs, in the single Gunicorn worker (as in Cairn).

    daily  INGEST_HOUR:INGEST_MINUTE      Spotlight, Oomnitza, Entra
    daily  ingest + REVIEW_DELAY_MINUTES  day 7 / day 14 reviews
    weekly SERVICEDESK_LIST_DAY           the Service Desk notice list

Reviews run on their own schedule rather than chained to the ingest, so a
failed ingest still lets due reviews run. They read whatever the last good
ingest left, and a stale device reads as "can't verify", never as fixed.
"""

import logging
from datetime import datetime, timedelta

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

log = logging.getLogger(__name__)
scheduler = None


def start_scheduler(app):
    global scheduler
    if scheduler is not None:
        return scheduler
    cfg = app.config
    tz = cfg.get("TIMEZONE", "UTC")
    scheduler = BackgroundScheduler(daemon=True, timezone=tz)

    def job(fn_name):
        def run():
            with app.app_context():
                try:
                    if fn_name == "ingest":
                        from .ingest import run_full_ingest
                        run_full_ingest("scheduler")
                    elif fn_name == "review":
                        from .workflow import run_reviews
                        run_reviews("scheduler")
                    elif fn_name == "servicedesk":
                        from .workflow import send_servicedesk_list
                        send_servicedesk_list("scheduler")
                except Exception:  # noqa: BLE001
                    log.exception("Scheduled job %s failed", fn_name)
        return run

    ingest_at = datetime(2000, 1, 1, cfg["INGEST_HOUR"], cfg["INGEST_MINUTE"])
    review_at = ingest_at + timedelta(minutes=cfg["REVIEW_DELAY_MINUTES"])
    scheduler.add_job(job("ingest"), CronTrigger(hour=ingest_at.hour, minute=ingest_at.minute, timezone=tz),
                      id="ingest", coalesce=True, max_instances=1, misfire_grace_time=3600)
    scheduler.add_job(job("review"), CronTrigger(hour=review_at.hour, minute=review_at.minute, timezone=tz),
                      id="review", coalesce=True, max_instances=1, misfire_grace_time=3600)
    scheduler.add_job(job("servicedesk"),
                      CronTrigger(day_of_week=cfg["SERVICEDESK_LIST_DAY"], hour=cfg["SERVICEDESK_LIST_HOUR"],
                                  minute=cfg["SERVICEDESK_LIST_MINUTE"], timezone=tz),
                      id="servicedesk", coalesce=True, max_instances=1, misfire_grace_time=3600)
    scheduler.start()
    log.info("Scheduler started (%s): ingest %02d:%02d, reviews %02d:%02d",
             tz, ingest_at.hour, ingest_at.minute, review_at.hour, review_at.minute)
    return scheduler


def next_runs():
    if scheduler is None:
        return {}
    return {j.id: j.next_run_time for j in scheduler.get_jobs()}

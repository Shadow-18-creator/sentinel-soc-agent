from __future__ import annotations

from celery import Celery
from .config import settings

celery_app = Celery(
    "sentinel",
    broker=settings.REDIS_URL or "redis://localhost:6379/0",
    backend=settings.REDIS_URL or "redis://localhost:6379/1",
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
)


@celery_app.task(name="sentinel.process_log_event")
def process_log_event_task(event_id: str) -> dict:
    """Async Celery worker task for processing ingested logs in distributed mode."""
    from .database import SessionLocal
    from .models import LogEvent
    from .threat_intel import check_ip_reputation
    from .detection import evaluate_event
    from .correlation import correlate_hits

    with SessionLocal() as db:
        event = db.get(LogEvent, event_id)
        if not event:
            return {"status": "missing", "event_id": event_id}
        intel = check_ip_reputation(db, event.source_ip)
        hits = evaluate_event(db, event, intel)
        incidents = correlate_hits(db, event, hits, intel)
        return {
            "status": "processed",
            "event_id": event_id,
            "hits": len(hits),
            "incidents": [i.id for i in incidents],
        }

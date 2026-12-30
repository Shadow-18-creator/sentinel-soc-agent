from __future__ import annotations

from .config import settings
from .models import LogEvent


class OpenSearchAdapter:
    """
    Indexes LogEvent records into OpenSearch when OPENSEARCH_URL is configured.
    Falls back cleanly to SQLite/PostgreSQL search in local mode.
    """

    def __init__(self) -> None:
        self._client = None
        if settings.OPENSEARCH_URL:
            try:
                from opensearchpy import OpenSearch

                self._client = OpenSearch(
                    hosts=[settings.OPENSEARCH_URL],
                    use_ssl=settings.OPENSEARCH_URL.startswith("https"),
                    verify_certs=False,
                    timeout=3,
                )
            except Exception:
                self._client = None

    @property
    def enabled(self) -> bool:
        return self._client is not None

    def index_event(self, event: LogEvent) -> bool:
        if not self._client:
            return False
        try:
            doc = {
                "id": event.id,
                "timestamp": event.timestamp.isoformat() if event.timestamp else None,
                "source": event.source,
                "event_type": event.event_type,
                "severity": event.severity,
                "source_ip": event.source_ip,
                "username": event.username,
                "endpoint": event.endpoint,
                "status_code": event.status_code,
                "geo_country": event.geo_country,
                "geo_city": event.geo_city,
                "message": event.message,
            }
            self._client.index(index=settings.OPENSEARCH_INDEX, id=event.id, body=doc)
            return True
        except Exception:
            return False


search_adapter = OpenSearchAdapter()

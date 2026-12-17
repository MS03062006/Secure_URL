"""Temporary scan storage (in memory only).

The rest of the application talks to a ScanStore, never to a list directly.
To add a database later, write a new class (for example SQLiteScanStore) that
implements the same four methods and use it in app.py. No route or template
needs to change.

Everything here is lost when the server restarts.
"""
import threading
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

DISPLAY_URL_LIMIT = 120


@dataclass(frozen=True)
class ScanRecord:
    scan_id: int
    url: str
    classification: str
    risk_level: str
    phishing_probability: float
    scanned_at: str  # ISO 8601, UTC

    def to_dict(self):
        return asdict(self)


class ScanStore(ABC):
    """Interface every storage backend must implement."""

    @abstractmethod
    def add_scan(self, url, classification, risk_level, phishing_probability, scanned_at=None):
        """Save one scan and return its ScanRecord."""

    @abstractmethod
    def get_recent(self, limit=10):
        """Return the newest scans first, as a list of ScanRecord."""

    @abstractmethod
    def get_stats(self):
        """Return totals: total, phishing, legitimate and a risk-level breakdown."""

    @abstractmethod
    def clear(self):
        """Remove every stored scan."""


class InMemoryScanStore(ScanStore):
    def __init__(self, max_items=500):
        self._records = deque(maxlen=max_items)
        self._next_id = 1
        self._lock = threading.Lock()

    def add_scan(self, url, classification, risk_level, phishing_probability, scanned_at=None):
        # Long URLs (which may hold tokens in the query string) are shortened.
        shown = url if len(url) <= DISPLAY_URL_LIMIT else url[: DISPLAY_URL_LIMIT - 3] + "..."
        stamp = scanned_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            record = ScanRecord(self._next_id, shown, classification, risk_level,
                                round(float(phishing_probability), 4), stamp)
            self._next_id += 1
            self._records.append(record)
        return record

    def get_recent(self, limit=10):
        with self._lock:
            return list(self._records)[::-1][:limit]

    def get_stats(self):
        with self._lock:
            records = list(self._records)
        phishing = sum(1 for r in records if r.classification == "Potentially Phishing")
        risk = {"Low": 0, "Medium": 0, "High": 0}
        for r in records:
            risk[r.risk_level] = risk.get(r.risk_level, 0) + 1
        return {
            "total": len(records),
            "phishing": phishing,
            "legitimate": len(records) - phishing,
            "risk": risk,
        }

    def clear(self):
        with self._lock:
            self._records.clear()

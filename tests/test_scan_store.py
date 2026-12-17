from services.scan_store import InMemoryScanStore


def add(store, kind="Legitimate", risk="Low", url="https://example.com"):
    return store.add_scan(url, kind, risk, 0.1 if kind == "Legitimate" else 0.9)


def test_add_assigns_increasing_ids():
    store = InMemoryScanStore()
    assert add(store).scan_id == 1
    assert add(store).scan_id == 2


def test_recent_returns_newest_first_and_respects_limit():
    store = InMemoryScanStore()
    for i in range(5):
        add(store, url=f"https://site{i}.com")
    recent = store.get_recent(limit=3)
    assert [r.scan_id for r in recent] == [5, 4, 3]


def test_stats_count_each_class_and_risk():
    store = InMemoryScanStore()
    add(store, "Legitimate", "Low")
    add(store, "Potentially Phishing", "High")
    add(store, "Potentially Phishing", "Medium")
    stats = store.get_stats()
    assert stats == {"total": 3, "phishing": 2, "legitimate": 1,
                     "risk": {"Low": 1, "Medium": 1, "High": 1}}


def test_store_is_capped():
    store = InMemoryScanStore(max_items=3)
    for i in range(10):
        add(store)
    assert store.get_stats()["total"] == 3


def test_clear_and_long_url_shortening():
    store = InMemoryScanStore()
    record = add(store, url="https://example.com/" + "a" * 500)
    assert len(record.url) <= 120
    store.clear()
    assert store.get_stats()["total"] == 0

import pytest

from app import create_app


def test_pages_load(client):
    for path in ("/", "/dashboard", "/about"):
        response = client.get(path)
        assert response.status_code == 200
        assert b"Phishing URL Detector" in response.data


def test_unknown_page_returns_404_page(client):
    response = client.get("/nope")
    assert response.status_code == 404
    assert b"Page not found" in response.data


def test_analyze_returns_full_result(client):
    response = client.post("/api/analyze", json={"url": "http://secure-login-verify.account-update.xyz/login/confirm.php?id=1"})
    assert response.status_code == 200
    data = response.get_json()
    for key in ("scan_id", "url", "classification", "phishing_probability", "risk_level",
                "scanned_at", "indicators", "features", "disclaimer"):
        assert key in data
    assert data["classification"] in ("Legitimate", "Potentially Phishing")
    assert "guarantee" in data["disclaimer"].lower()


def test_analyze_adds_scheme_and_note(client):
    data = client.post("/api/analyze", json={"url": "example.com/about"}).get_json()
    assert data["url"] == "http://example.com/about"
    assert data["notes"]


@pytest.mark.parametrize("body", [{}, {"url": ""}, {"url": "javascript:alert(1)"}, {"url": 42}, {"url": "http://exa mple.com"}, []])
def test_analyze_rejects_bad_input(client, body):
    response = client.post("/api/analyze", json=body)
    assert response.status_code == 400
    assert response.get_json()["error"]


def test_analyze_rejects_non_json(client):
    assert client.post("/api/analyze", data="url=example.com").status_code == 400


def test_analyze_rejects_oversized_body(client):
    response = client.post("/api/analyze", json={"url": "http://example.com/" + "a" * 20000})
    assert response.status_code == 413
    assert response.get_json()["error"]


def test_get_not_allowed_on_analyze(client):
    assert client.get("/api/analyze").status_code == 405


def test_dashboard_data_reflects_scans(client):
    assert client.get("/api/dashboard-data").get_json()["stats"]["total"] == 0
    client.post("/api/analyze", json={"url": "https://www.example.com"})
    client.post("/api/analyze", json={"url": "http://login-verify.example.xyz/confirm"})
    data = client.get("/api/dashboard-data").get_json()
    assert data["stats"]["total"] == 2
    assert data["stats"]["phishing"] + data["stats"]["legitimate"] == 2
    assert len(data["recent"]) == 2 and data["recent"][0]["scan_id"] == 2


def test_rejected_urls_are_not_stored(client):
    client.post("/api/analyze", json={"url": "javascript:alert(1)"})
    assert client.get("/api/dashboard-data").get_json()["stats"]["total"] == 0


def test_model_info_reports_real_metrics(client, trained_paths):
    info = client.get("/api/model-info").get_json()
    assert info["model_ready"] is True
    assert info["report"]["metrics"] == trained_paths["report"]["metrics"]


def test_security_headers_present(client):
    response = client.get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


def test_app_works_without_a_trained_model(tmp_path):
    app = create_app({"TESTING": True, "MODEL_PATH": tmp_path / "none.pkl", "METRICS_PATH": tmp_path / "none.json"})
    client = app.test_client()
    page = client.get("/")
    assert page.status_code == 200 and b"model is not ready" in page.data
    response = client.post("/api/analyze", json={"url": "https://example.com"})
    assert response.status_code == 503
    assert "ml.train_model" in response.get_json()["error"]
    assert client.get("/api/model-info").get_json()["report"] is None


def test_defanged_link_is_accepted_and_lookalike_is_flagged(client):
    response = client.post("/api/analyze", json={"url": "hxxps://www.flipkart.cm"})
    assert response.status_code == 200
    data = response.get_json()
    assert data["url"] == "https://www.flipkart.cm"
    assert data["classification"] == "Potentially Phishing"
    assert data["decision_note"]
    assert any("defanged" in note for note in data["notes"])

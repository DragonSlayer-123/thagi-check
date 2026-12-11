from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_analyze_returns_the_agreed_shape():
    response = client.post("/analyze", json={"text": "You won Rs. 10,00,000! Pay a fee at http://prize-claim.top"})
    assert response.status_code == 200
    body = response.json()
    for key in ("verdict", "score", "scam_type", "reasons", "urls", "advice", "engines", "language", "notes"):
        assert key in body
    assert set(body["engines"]) == {"rules", "url", "llm"}
    assert 0.0 <= body["score"] <= 1.0


def test_analyze_reports_language_and_links():
    response = client.post("/analyze", json={"text": "तपाईंको खाता बन्द हुनेछ http://nepal-bank-update.xyz"})
    body = response.json()
    assert body["language"] == "ne"
    assert [item["url"] for item in body["urls"]] == ["http://nepal-bank-update.xyz"]


def test_placeholder_result_says_it_is_a_placeholder():
    body = client.post("/analyze", json={"text": "hello"}).json()
    assert any("PLACEHOLDER" in note for note in body["notes"])
    assert all(value is None for value in body["engines"].values())


def test_empty_text_is_rejected():
    assert client.post("/analyze", json={"text": ""}).status_code == 422
    assert client.post("/analyze", json={"text": "   \n "}).status_code == 422


def test_missing_text_is_rejected():
    assert client.post("/analyze", json={}).status_code == 422


def test_very_long_text_is_rejected():
    assert client.post("/analyze", json={"text": "a" * 5001}).status_code == 422


def test_home_page_loads():
    response = client.get("/")
    assert response.status_code == 200
    assert "Thagi Check" in response.text

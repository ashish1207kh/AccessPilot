from fastapi.testclient import TestClient
from app.main import app
client = TestClient(app)

def test_sod_and_dormant_detection():
    rows = client.get("/api/identities").json()
    assert any("Dormant privileged" in f for r in rows for f in r["findings"])
    assert any("SoD conflict" in f for r in rows for f in r["findings"])
    uid = rows[0]["id"]
    assert client.patch(f"/api/identities/{uid}/review", json={"review_status": "certified"}).status_code == 200

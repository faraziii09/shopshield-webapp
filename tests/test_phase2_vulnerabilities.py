import io

import pytest

from app import User, create_app, db, seed_data


@pytest.fixture()
def client(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'vuln.db'}", "UPLOAD_FOLDER": str(tmp_path / "uploads")})
    with app.app_context():
        db.drop_all(); db.create_all(); seed_data()
    with app.test_client() as c:
        yield c
    with app.app_context():
        db.session.remove(); db.drop_all()


def login(c, email, password="Password123!"):
    return c.post("/api/auth/login", json={"email": email, "password": password})


def test_vuln_bola_reads_other_customer_order(client):
    assert login(client, "customer@shopshield.local").status_code == 200
    created = client.post("/api/orders", json={"product_id": 1, "quantity": 1}).get_json()["order"]
    client.post("/api/auth/logout")
    client.post("/api/auth/register", json={"email": "other@example.test", "password": "Pass1234", "role": "customer"})
    login(client, "other@example.test", "Pass1234")
    response = client.get(f"/api/orders/{created['id']}")
    assert response.status_code == 200 and response.get_json()["order"]["customer_id"] != 2


def test_vuln_mass_assignment_escalates_role(client):
    login(client, "customer@shopshield.local")
    response = client.patch("/api/profile", json={"role": "admin"})
    assert response.status_code == 200 and response.get_json()["user"]["role"] == "admin"
    assert client.get("/api/admin/audit").status_code == 200


def test_vuln_sql_injection_search_returns_rows(client):
    response = client.get("/api/products?q=%27%20OR%201%3D1%20--")
    assert response.status_code == 200
    assert len(response.get_json()["products"]) >= 2


def test_vuln_stored_xss_returns_unencoded_body(client):
    login(client, "customer@shopshield.local")
    payload = "<img src=x onerror=alert('xss')>"
    created = client.post("/api/products/1/reviews", json={"body": payload})
    assert created.status_code == 201 and created.get_json()["review"]["body"] == payload
    assert client.get("/api/products/1").get_json()["reviews"][0]["body"] == payload


def test_vuln_cors_reflects_untrusted_origin_with_credentials(client):
    response = client.get("/api/products", headers={"Origin": "https://attacker.example"})
    assert response.headers["Access-Control-Allow-Origin"] == "https://attacker.example"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"


def test_vuln_missing_function_auth_allows_customer_to_approve(client):
    login(client, "customer@shopshield.local")
    response = client.post("/api/admin/users/2/approve")
    assert response.status_code == 200


def test_vuln_upload_path_traversal(client, tmp_path):
    login(client, "customer@shopshield.local")
    response = client.post("/api/uploads", data={"file": (io.BytesIO(b"proof"), "../phase2_upload_poc.txt")}, content_type="multipart/form-data")
    assert response.status_code == 201
    outside = tmp_path / "phase2_upload_poc.txt"
    assert outside.exists()
    outside.unlink()


def test_vuln_no_rate_limit_accepts_repeated_failures(client):
    statuses = [client.post("/api/auth/login", json={"email": "customer@shopshield.local", "password": "wrong"}).status_code for _ in range(6)]
    assert statuses == [401] * 6


def test_vuln_coupon_replay_and_negative_quantity(client):
    login(client, "customer@shopshield.local")
    first = client.post("/api/orders", json={"product_id": 1, "quantity": 1, "coupon_code": "WELCOME500"})
    second = client.post("/api/orders", json={"product_id": 1, "quantity": 1, "coupon_code": "WELCOME500"})
    negative = client.post("/api/orders", json={"product_id": 1, "quantity": -5})
    assert first.status_code == second.status_code == negative.status_code == 201
    assert negative.get_json()["order"]["quantity"] == -5



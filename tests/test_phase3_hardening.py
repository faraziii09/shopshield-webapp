import io
import pytest

from app import User, create_app, db, seed_data


@pytest.fixture()
def client(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'hard.db'}", "UPLOAD_FOLDER": str(tmp_path / "uploads")})
    with app.app_context():
        db.drop_all(); db.create_all(); seed_data()
    with app.test_client() as c:
        yield c
    with app.app_context():
        db.session.remove(); db.drop_all()


def login(c, email, password="Password123!"):
    return c.post("/api/auth/login", json={"email": email, "password": password})


def token(c):
    return c.get("/api/csrf").get_json()["csrf_token"]


def h(c):
    return {"X-CSRF-Token": token(c)}


def test_phase3_health_and_catalog(client):
    health = client.get("/api/health").get_json()
    assert health["phase"] == 3 and health["mode"] == "hardened"
    assert len(client.get("/api/products").get_json()["products"]) == 2


def test_csrf_required_and_legitimate_order(client):
    assert login(client, "customer@shopshield.local").status_code == 200
    assert client.post("/api/orders", json={"product_id": 1, "quantity": 1}).status_code == 400
    order = client.post("/api/orders", json={"product_id": 1, "quantity": 1}, headers=h(client))
    assert order.status_code == 201
    assert client.get(f"/api/orders/{order.get_json()['order']['id']}").status_code == 200


def test_bola_denied_to_other_customer(client):
    assert login(client, "customer@shopshield.local").status_code == 200
    order = client.post("/api/orders", json={"product_id": 1, "quantity": 1}, headers=h(client)).get_json()["order"]["id"]
    client.post("/api/auth/logout", headers=h(client))
    client.post("/api/auth/register", json={"email": "other@example.test", "password": "Password123!"})
    assert login(client, "other@example.test").status_code == 200
    assert client.get(f"/api/orders/{order}").status_code == 403


def test_registration_and_profile_mass_assignment_blocked(client):
    r = client.post("/api/auth/register", json={"email": "attacker@example.test", "password": "Password123!", "role": "admin", "seller_approved": True})
    assert r.status_code == 201 and r.get_json()["user"]["role"] == "customer"
    assert login(client, "attacker@example.test").status_code == 200
    assert client.patch("/api/profile", json={"role": "admin"}, headers=h(client)).status_code == 400


def test_search_payload_is_treated_as_data(client):
    r = client.get("/api/products?q=%27%20OR%201%3D1%20--")
    assert r.status_code == 200 and len(r.get_json()["products"]) == 0


def test_review_is_encoded_before_storage(client):
    login(client, "customer@shopshield.local")
    r = client.post("/api/products/1/reviews", json={"body": "<img src=x onerror=alert(1)>"}, headers=h(client))
    assert r.status_code == 201 and "&lt;img" in r.get_json()["review"]["body"]
    assert "textContent" in client.get("/").get_data(as_text=True)


def test_cors_allowlist(client):
    bad = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in bad.headers
    good = client.get("/api/health", headers={"Origin": "http://localhost:5000"})
    assert good.headers["Access-Control-Allow-Origin"] == "http://localhost:5000"


def test_admin_boundary_and_approval(client):
    login(client, "customer@shopshield.local")
    assert client.post("/api/admin/users/1/approve", headers=h(client)).status_code == 403
    client.post("/api/auth/logout", headers=h(client)); login(client, "admin@shopshield.local")
    assert client.post("/api/admin/users/1/approve", headers=h(client)).status_code == 200


def test_upload_path_traversal_blocked_and_safe_file_saved(client, tmp_path):
    login(client, "customer@shopshield.local")
    bad = client.post("/api/uploads", data={"file": (io.BytesIO(b"poc"), "../phase3_upload_poc.txt")}, content_type="multipart/form-data", headers=h(client))
    assert bad.status_code == 400 and not (tmp_path / "phase3_upload_poc.txt").exists()
    good = client.post("/api/uploads", data={"file": (io.BytesIO(b"safe"), "receipt.txt")}, content_type="multipart/form-data", headers=h(client))
    assert good.status_code == 201 and "uploads" not in good.get_json()["upload"]


def test_login_rate_limit_and_cookie_flags(client):
    for _ in range(5):
        assert login(client, "customer@shopshield.local", "wrong").status_code == 401
    assert login(client, "customer@shopshield.local", "wrong").status_code == 429
    response = login(client, "seller@shopshield.local")
    cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_coupon_replay_and_negative_quantity_blocked(client):
    login(client, "customer@shopshield.local")
    assert client.post("/api/orders", json={"product_id": 1, "quantity": -1}, headers=h(client)).status_code == 400
    first = client.post("/api/orders", json={"product_id": 1, "quantity": 1, "coupon_code": "WELCOME500"}, headers=h(client))
    assert first.status_code == 201
    second = client.post("/api/orders", json={"product_id": 1, "quantity": 1, "coupon_code": "WELCOME500"}, headers=h(client))
    assert second.status_code == 409


def test_seller_can_update_own_order_but_customer_cannot(client):
    login(client, "customer@shopshield.local")
    oid = client.post("/api/orders", json={"product_id": 1, "quantity": 1}, headers=h(client)).get_json()["order"]["id"]
    assert client.patch(f"/api/orders/{oid}/status", json={"status": "shipped"}, headers=h(client)).status_code == 403
    client.post("/api/auth/logout", headers=h(client)); login(client, "seller@shopshield.local")
    assert client.patch(f"/api/orders/{oid}/status", json={"status": "shipped"}, headers=h(client)).status_code == 200

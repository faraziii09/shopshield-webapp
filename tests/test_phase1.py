import pytest

from app import User, create_app, db, seed_data


@pytest.fixture()
def client(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
        }
    )
    with app.app_context():
        db.drop_all()
        db.create_all()
        seed_data()
    with app.test_client() as test_client:
        yield test_client
    with app.app_context():
        db.session.remove()
        db.drop_all()


def login(client, email, password="Password123!"):
    return client.post("/api/auth/login", json={"email": email, "password": password})


def test_health_and_seeded_catalog(client):
    assert client.get("/api/health").get_json()["status"] == "ok"
    products = client.get("/api/products").get_json()["products"]
    assert len(products) == 2


def test_customer_login_and_session(client):
    response = login(client, "customer@shopshield.local")
    assert response.status_code == 200
    assert response.get_json()["user"]["role"] == "customer"
    assert client.get("/api/me").get_json()["user"]["email"] == "customer@shopshield.local"


def test_role_boundary_for_product_creation(client):
    assert login(client, "customer@shopshield.local").status_code == 200
    denied = client.post("/api/products", json={"name": "Nope", "price_cents": 1, "stock": 1})
    assert denied.status_code == 403

    client.post("/api/auth/logout")
    assert login(client, "seller@shopshield.local").status_code == 200
    created = client.post(
        "/api/products",
        json={"name": "Test Product", "description": "Phase 1", "price_cents": 500, "stock": 3},
    )
    assert created.status_code == 201
    assert created.get_json()["product"]["name"] == "Test Product"


def test_customer_can_place_order_and_only_sees_own_orders(client):
    assert login(client, "customer@shopshield.local").status_code == 200
    order = client.post("/api/orders", json={"product_id": 1, "quantity": 2})
    assert order.status_code == 201
    orders = client.get("/api/orders").get_json()["orders"]
    assert len(orders) == 1
    assert orders[0]["quantity"] == 2


def test_self_registration_rejects_admin_role(client):
    response = client.post(
        "/api/auth/register",
        json={"email": "attacker@example.test", "password": "Password123!", "role": "admin"},
    )
    assert response.status_code == 400
    assert client.post("/api/auth/login", json={"email": "attacker@example.test", "password": "Password123!"}).status_code == 401


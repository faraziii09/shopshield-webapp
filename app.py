"""ShopShield Phase 1 runnable skeleton.

This branch is a deliberately small, safe baseline. Intentional vulnerabilities
are introduced only on the later `vulnerable` branch and are documented first.
"""

import os
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash


db = SQLAlchemy()


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="customer")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    products = db.relationship("Product", backref="seller", lazy=True)
    customer_orders = db.relationship(
        "Order", foreign_keys="Order.customer_id", backref="customer", lazy=True
    )
    seller_orders = db.relationship(
        "Order", foreign_keys="Order.seller_id", backref="seller_user", lazy=True
    )

    def to_dict(self):
        return {"id": self.id, "email": self.email, "role": self.role}


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    price_cents = db.Column(db.Integer, nullable=False)
    stock = db.Column(db.Integer, nullable=False, default=0)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "price_cents": self.price_cents,
            "stock": self.stock,
            "seller_id": self.seller_id,
        }


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(30), nullable=False, default="placed")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    product = db.relationship("Product")

    def to_dict(self):
        return {
            "id": self.id,
            "customer_id": self.customer_id,
            "seller_id": self.seller_id,
            "product_id": self.product_id,
            "product_name": self.product.name if self.product else None,
            "quantity": self.quantity,
            "total_cents": self.total_cents,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    action = db.Column(db.String(120), nullable=False)
    resource = db.Column(db.String(120), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


def _json_error(message, status=400):
    return jsonify({"error": message}), status


def current_user():
    user_id = session.get("user_id")
    return db.session.get(User, user_id) if user_id else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return _json_error("Authentication required", 401)
        return view(*args, **kwargs)

    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                return _json_error("Authentication required", 401)
            if user.role not in roles:
                return _json_error("Insufficient role", 403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def write_audit(action, resource=""):
    actor = current_user()
    db.session.add(AuditLog(actor_id=actor.id if actor else None, action=action, resource=resource))


def seed_data():
    """Create deterministic local users and products without duplicating rows."""
    accounts = [
        ("customer@shopshield.local", "customer"),
        ("seller@shopshield.local", "seller"),
        ("admin@shopshield.local", "admin"),
    ]
    users = {}
    for email, role in accounts:
        user = User.query.filter_by(email=email).first()
        if user is None:
            user = User(
                email=email,
                password_hash=generate_password_hash("Password123!"),
                role=role,
            )
            db.session.add(user)
            db.session.flush()
        users[role] = user

    if Product.query.count() == 0:
        db.session.add_all(
            [
                Product(
                    name="Security Notebook",
                    description="A synthetic catalog item for local testing.",
                    price_cents=1299,
                    stock=25,
                    seller_id=users["seller"].id,
                ),
                Product(
                    name="USB Security Key",
                    description="Demonstration product; no real payment is processed.",
                    price_cents=3499,
                    stock=10,
                    seller_id=users["seller"].id,
                ),
            ]
        )
    db.session.commit()
    return users


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY", "phase1-local-secret-change-me"),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///shopshield.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
    )
    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    with app.app_context():
        db.create_all()

    @app.cli.command("seed")
    def seed_command():
        seed_data()
        print("Seeded ShopShield users and products.")

    @app.cli.command("reset-db")
    def reset_db_command():
        db.drop_all()
        db.create_all()
        seed_data()
        print("Reset and seeded ShopShield database.")

    @app.get("/")
    def index():
        return render_template("index.html", user=current_user())

    @app.get("/dashboard")
    def dashboard():
        return redirect(url_for("index"))

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "shopshield", "phase": 1})

    @app.post("/api/auth/register")
    def register():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()
        password = str(data.get("password", ""))
        role = str(data.get("role", "customer")).strip().lower()
        if not email or "@" not in email or len(password) < 8:
            return _json_error("A valid email and password of at least 8 characters are required")
        if role not in {"customer", "seller"}:
            return _json_error("Self-registration supports customer or seller only")
        if User.query.filter_by(email=email).first():
            return _json_error("Email is already registered", 409)
        user = User(email=email, password_hash=generate_password_hash(password), role=role)
        db.session.add(user)
        db.session.commit()
        write_audit("register", "user")
        db.session.commit()
        return jsonify({"user": user.to_dict()}), 201

    @app.post("/api/auth/login")
    def login():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()
        password = str(data.get("password", ""))
        user = User.query.filter_by(email=email).first()
        if user is None or not check_password_hash(user.password_hash, password):
            return _json_error("Invalid email or password", 401)
        session.clear()
        session["user_id"] = user.id
        write_audit("login", "session")
        db.session.commit()
        return jsonify({"user": user.to_dict()})

    @app.post("/api/auth/logout")
    @login_required
    def logout():
        write_audit("logout", "session")
        db.session.commit()
        session.clear()
        return jsonify({"message": "Logged out"})

    @app.get("/api/me")
    @login_required
    def me():
        return jsonify({"user": current_user().to_dict()})

    @app.get("/api/products")
    def list_products():
        query = str(request.args.get("q", "")).strip()
        products = Product.query
        if query:
            products = products.filter(Product.name.ilike(f"%{query}%"))
        return jsonify({"products": [product.to_dict() for product in products.order_by(Product.id).all()]})

    @app.post("/api/products")
    @roles_required("seller", "admin")
    def create_product():
        data = request.get_json(silent=True) or {}
        name = str(data.get("name", "")).strip()
        description = str(data.get("description", "")).strip()
        try:
            price_cents = int(data.get("price_cents"))
            stock = int(data.get("stock", 0))
        except (TypeError, ValueError):
            return _json_error("price_cents and stock must be integers")
        if not name or price_cents < 0 or stock < 0:
            return _json_error("name, non-negative price, and non-negative stock are required")
        owner_id = current_user().id if current_user().role == "seller" else data.get("seller_id")
        owner = db.session.get(User, owner_id)
        if owner is None or owner.role != "seller":
            return _json_error("A valid seller_id is required", 400)
        product = Product(
            name=name,
            description=description,
            price_cents=price_cents,
            stock=stock,
            seller_id=owner.id,
        )
        db.session.add(product)
        write_audit("create_product", "product")
        db.session.commit()
        return jsonify({"product": product.to_dict()}), 201

    @app.get("/api/orders")
    @login_required
    def list_orders():
        user = current_user()
        if user.role == "customer":
            orders = Order.query.filter_by(customer_id=user.id)
        elif user.role == "seller":
            orders = Order.query.filter_by(seller_id=user.id)
        else:
            orders = Order.query
        return jsonify({"orders": [order.to_dict() for order in orders.order_by(Order.id).all()]})

    @app.post("/api/orders")
    @roles_required("customer")
    def create_order():
        data = request.get_json(silent=True) or {}
        try:
            product_id = int(data.get("product_id"))
            quantity = int(data.get("quantity", 1))
        except (TypeError, ValueError):
            return _json_error("product_id and quantity must be integers")
        if quantity < 1:
            return _json_error("quantity must be at least 1")
        product = db.session.get(Product, product_id)
        if product is None:
            return _json_error("Product not found", 404)
        if product.stock < quantity:
            return _json_error("Insufficient stock", 409)
        product.stock -= quantity
        order = Order(
            customer_id=current_user().id,
            seller_id=product.seller_id,
            product_id=product.id,
            quantity=quantity,
            total_cents=product.price_cents * quantity,
        )
        db.session.add(order)
        write_audit("create_order", "order")
        db.session.commit()
        return jsonify({"order": order.to_dict()}), 201

    @app.get("/api/admin/audit")
    @roles_required("admin")
    def audit_events():
        events = AuditLog.query.order_by(AuditLog.id.desc()).limit(100).all()
        return jsonify(
            {
                "events": [
                    {
                        "id": event.id,
                        "actor_id": event.actor_id,
                        "action": event.action,
                        "resource": event.resource,
                        "created_at": event.created_at.isoformat(),
                    }
                    for event in events
                ]
            }
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)


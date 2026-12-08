"""ShopShield Phase 3 hardened local training application.

The hardened branch preserves the Phase 2 workflows while adding explicit
authentication, authorization, input-validation, browser-security, upload,
rate-limiting, and business-logic controls. It is still intended for local
synthetic-data testing only.
"""

import html
import hmac
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import UniqueConstraint
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

db = SQLAlchemy()


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="customer")
    seller_approved = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    products = db.relationship("Product", backref="seller", lazy=True)

    def to_dict(self):
        return {"id": self.id, "email": self.email, "role": self.role, "seller_approved": self.seller_approved}


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    price_cents = db.Column(db.Integer, nullable=False)
    stock = db.Column(db.Integer, nullable=False, default=0)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    image_filename = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "price_cents": self.price_cents,
            "stock": self.stock,
            "seller_id": self.seller_id,
            "image_filename": self.image_filename,
        }


class CartItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), nullable=False)
    quantity = db.Column(db.Integer, nullable=False, default=1)
    customer = db.relationship("User")
    product = db.relationship("Product")


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    seller_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
    coupon_code = db.Column(db.String(40), nullable=True)
    status = db.Column(db.String(30), nullable=False, default="placed")
    customer = db.relationship("User", foreign_keys=[customer_id])
    seller = db.relationship("User", foreign_keys=[seller_id])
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
            "coupon_code": self.coupon_code,
            "status": self.status,
        }


class CouponRedemption(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    code = db.Column(db.String(40), nullable=False)
    redeemed_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    __table_args__ = (UniqueConstraint("customer_id", "code", name="uq_coupon_customer_code"),)


class Payment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("order.id"), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="authorized")
    card_last4 = db.Column(db.String(4), nullable=False, default="0000")


class Review(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey("product.id"), nullable=False)
    author_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    body = db.Column(db.Text, nullable=False)
    product = db.relationship("Product")
    author = db.relationship("User")

    def to_dict(self):
        return {"id": self.id, "product_id": self.product_id, "author": self.author.email if self.author else None, "body": self.body}


class Upload(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    path = db.Column(db.String(500), nullable=False)


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    action = db.Column(db.String(120), nullable=False)
    resource = db.Column(db.String(120), nullable=False, default="")
    detail = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


def current_user():
    return db.session.get(User, session.get("user_id")) if session.get("user_id") else None


def err(message, status=400):
    return jsonify({"error": message}), status


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return err("Authentication required", 401)
        return view(*args, **kwargs)

    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                return err("Authentication required", 401)
            if user.role not in roles:
                return err("Insufficient role", 403)
            if user.role == "seller" and not user.seller_approved:
                return err("Seller approval required", 403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def audit(action, resource="", detail=""):
    actor = current_user()
    db.session.add(AuditLog(actor_id=actor.id if actor else None, action=action, resource=resource, detail=detail))


def seed_data():
    accounts = [
        ("customer@shopshield.local", "customer", False),
        ("seller@shopshield.local", "seller", True),
        ("admin@shopshield.local", "admin", True),
    ]
    users = {}
    for email, role, approved in accounts:
        user = User.query.filter_by(email=email).first()
        if user is None:
            user = User(email=email, password_hash=generate_password_hash("Password123!"), role=role, seller_approved=approved)
            db.session.add(user)
            db.session.flush()
        users[role] = user
    if Product.query.count() == 0:
        db.session.add_all([
            Product(name="Security Notebook", description="A synthetic catalog item for local testing.", price_cents=1299, stock=25, seller_id=users["seller"].id),
            Product(name="USB Security Key", description="Demonstration product; no real payment is processed.", price_cents=3499, stock=10, seller_id=users["seller"].id),
        ])
    db.session.commit()
    return users


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///shopshield.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        UPLOAD_FOLDER=str(Path(app.instance_path) / "uploads"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        ALLOWED_ORIGINS={"http://127.0.0.1:5000", "http://localhost:5000"},
    )
    if test_config:
        app.config.update(test_config)
    if isinstance(app.config["ALLOWED_ORIGINS"], str):
        app.config["ALLOWED_ORIGINS"] = {origin.strip() for origin in app.config["ALLOWED_ORIGINS"].split(",") if origin.strip()}
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    db.init_app(app)
    with app.app_context():
        db.create_all()

    login_attempts = defaultdict(deque)
    login_window = 60
    login_limit = 5
    csrf_exempt = {"/api/auth/login", "/api/auth/register", "/api/health", "/api/csrf"}

    @app.before_request
    def csrf_guard():
        if request.method not in {"POST", "PUT", "PATCH", "DELETE"} or not request.path.startswith("/api/"):
            return None
        if request.path in csrf_exempt or not session.get("user_id"):
            return None
        expected = session.get("csrf_token")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            return err("CSRF token required", 400)
        return None

    @app.after_request
    def security_headers(response):
        origin = request.headers.get("Origin")
        if origin and origin in app.config["ALLOWED_ORIGINS"]:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Requested-With, X-CSRF-Token"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS"
            response.headers["Vary"] = "Origin"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    def csrf_token():
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    @app.cli.command("seed")
    def seed_command():
        seed_data()
        print("Seeded Phase 3 hardened ShopShield data.")

    @app.cli.command("reset-db")
    def reset_db_command():
        db.drop_all()
        db.create_all()
        seed_data()
        print("Reset and seeded Phase 3 database.")

    @app.get("/")
    def index():
        return render_template("index.html", user=current_user(), products=Product.query.all(), reviews=Review.query.all())

    @app.get("/dashboard")
    def dashboard():
        return redirect(url_for("index"))

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "shopshield", "phase": 3, "mode": "hardened"})

    @app.get("/api/csrf")
    @login_required
    def get_csrf():
        return jsonify({"csrf_token": csrf_token()})

    @app.post("/api/auth/register")
    def register():
        data = request.get_json(silent=True) or {}
        email, password = str(data.get("email", "")).strip().lower(), str(data.get("password", ""))
        if not email or "@" not in email or len(password) < 8:
            return err("valid email and password of at least 8 characters required")
        if User.query.filter_by(email=email).first():
            return err("Email is already registered", 409)
        user = User(email=email, password_hash=generate_password_hash(password), role="customer", seller_approved=False)
        db.session.add(user)
        audit("register", "user", "customer")
        db.session.commit()
        return jsonify({"user": user.to_dict()}), 201

    @app.post("/api/auth/login")
    def login():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()
        key = f"{request.remote_addr or 'unknown'}:{email}"
        now = time.monotonic()
        attempts = login_attempts[key]
        while attempts and now - attempts[0] > login_window:
            attempts.popleft()
        if len(attempts) >= login_limit:
            return err("Too many login attempts; retry later", 429)
        user = User.query.filter_by(email=email).first()
        if user is None or not check_password_hash(user.password_hash, str(data.get("password", ""))):
            attempts.append(now)
            return err("Invalid email or password", 401)
        login_attempts.pop(key, None)
        session.clear()
        session.permanent = True
        session["user_id"] = user.id
        csrf_token()
        audit("login", "session")
        db.session.commit()
        return jsonify({"user": user.to_dict()})

    @app.post("/api/auth/logout")
    @login_required
    def logout():
        audit("logout", "session")
        db.session.commit()
        session.clear()
        return jsonify({"message": "Logged out"})

    @app.get("/api/me")
    @login_required
    def me():
        return jsonify({"user": current_user().to_dict()})

    @app.patch("/api/profile")
    @login_required
    def profile():
        user, data = current_user(), request.get_json(silent=True) or {}
        forbidden = set(data) - {"email"}
        if forbidden:
            return err("Profile fields cannot be changed: " + ", ".join(sorted(forbidden)), 400)
        if "email" in data:
            email = str(data["email"]).strip().lower()
            if not email or "@" not in email:
                return err("valid email required")
            duplicate = User.query.filter(User.email == email, User.id != user.id).first()
            if duplicate:
                return err("Email is already registered", 409)
            user.email = email
        audit("profile_update", "user", "allowlisted fields only")
        db.session.commit()
        return jsonify({"user": user.to_dict()})

    @app.get("/api/products")
    def products():
        query = str(request.args.get("q", "")).strip()
        if query:
            escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            matches = Product.query.filter(Product.name.ilike(f"%{escaped}%", escape="\\")).order_by(Product.id).all()
            return jsonify({"products": [product.to_dict() for product in matches]})
        return jsonify({"products": [product.to_dict() for product in Product.query.order_by(Product.id).all()]})

    @app.post("/api/products")
    @roles_required("seller", "admin")
    def create_product():
        data = request.get_json(silent=True) or {}
        try:
            price_cents, stock = int(data.get("price_cents")), int(data.get("stock", 0))
        except (TypeError, ValueError):
            return err("invalid product fields")
        name, description = str(data.get("name", "")).strip(), str(data.get("description", ""))
        if not name or len(name) > 160 or price_cents < 0 or stock < 0:
            return err("invalid product fields")
        p = Product(name=name, description=description[:2000], price_cents=price_cents, stock=stock, seller_id=current_user().id)
        db.session.add(p)
        audit("create_product", "product")
        db.session.commit()
        return jsonify({"product": p.to_dict()}), 201

    @app.get("/api/products/<int:product_id>")
    def product_detail(product_id):
        product = db.session.get(Product, product_id)
        if not product:
            return err("Product not found", 404)
        return jsonify({"product": product.to_dict(), "reviews": [review.to_dict() for review in Review.query.filter_by(product_id=product.id).all()]})

    @app.post("/api/products/<int:product_id>/reviews")
    @login_required
    def add_review(product_id):
        product = db.session.get(Product, product_id)
        if not product:
            return err("Product not found", 404)
        body = str((request.get_json(silent=True) or {}).get("body", ""))[:2000]
        safe_body = html.escape(body, quote=False)
        review = Review(product_id=product.id, author_id=current_user().id, body=safe_body)
        db.session.add(review)
        audit("create_review", "review")
        db.session.commit()
        return jsonify({"review": review.to_dict()}), 201

    @app.post("/api/cart")
    @roles_required("customer")
    def add_cart():
        data = request.get_json(silent=True) or {}
        try:
            product_id, quantity = int(data.get("product_id")), int(data.get("quantity", 1))
        except (TypeError, ValueError):
            return err("invalid cart fields")
        product = db.session.get(Product, product_id)
        if not product or quantity < 1 or quantity > product.stock:
            return err("invalid product or quantity", 400)
        item = CartItem(customer_id=current_user().id, product_id=product_id, quantity=quantity)
        db.session.add(item)
        db.session.commit()
        return jsonify({"cart_item_id": item.id}), 201

    @app.get("/api/cart")
    @roles_required("customer")
    def cart():
        items = CartItem.query.filter_by(customer_id=current_user().id).all()
        return jsonify({"items": [{"id": item.id, "product": item.product.to_dict(), "quantity": item.quantity} for item in items]})

    @app.post("/api/orders")
    @roles_required("customer")
    def create_order():
        data = request.get_json(silent=True) or {}
        try:
            product_id, quantity = int(data.get("product_id")), int(data.get("quantity", 1))
        except (TypeError, ValueError):
            return err("invalid order fields")
        product = db.session.get(Product, product_id)
        if not product:
            return err("Product not found", 404)
        if quantity < 1 or quantity > product.stock:
            return err("quantity must be positive and within available stock", 400)
        coupon = str(data.get("coupon_code", "")).strip() or None
        discount = 0
        if coupon:
            if coupon != "WELCOME500":
                return err("invalid coupon", 400)
            if CouponRedemption.query.filter_by(customer_id=current_user().id, code=coupon).first():
                return err("coupon already redeemed", 409)
            discount = min(500, product.price_cents * quantity)
        product.stock -= quantity
        order = Order(customer_id=current_user().id, seller_id=product.seller_id, product_id=product.id, quantity=quantity, total_cents=(product.price_cents * quantity) - discount, coupon_code=coupon)
        db.session.add(order)
        db.session.flush()
        db.session.add(Payment(order_id=order.id, card_last4=str(data.get("card_last4", "0000"))[-4:]))
        if coupon:
            db.session.add(CouponRedemption(customer_id=current_user().id, code=coupon))
        audit("create_order", "order", str(order.id))
        db.session.commit()
        return jsonify({"order": order.to_dict()}), 201

    @app.get("/api/orders")
    @login_required
    def list_orders():
        user = current_user()
        query = Order.query if user.role == "admin" else (Order.query.filter_by(seller_id=user.id) if user.role == "seller" else Order.query.filter_by(customer_id=user.id))
        return jsonify({"orders": [order.to_dict() for order in query.order_by(Order.id).all()]})

    @app.get("/api/orders/<int:order_id>")
    @login_required
    def order_detail(order_id):
        order = db.session.get(Order, order_id)
        if not order:
            return err("Order not found", 404)
        user = current_user()
        permitted = user.role == "admin" or (user.role == "seller" and order.seller_id == user.id) or (user.role == "customer" and order.customer_id == user.id)
        if not permitted:
            return err("Not authorized to view this order", 403)
        return jsonify({"order": order.to_dict()})

    @app.patch("/api/orders/<int:order_id>/status")
    @login_required
    def order_status(order_id):
        order = db.session.get(Order, order_id)
        if not order:
            return err("Order not found", 404)
        user = current_user()
        if not (user.role == "admin" or (user.role == "seller" and order.seller_id == user.id)):
            return err("Only the owning seller or an administrator may change status", 403)
        status = str((request.get_json(silent=True) or {}).get("status", "")).strip().lower()
        if status not in {"placed", "processing", "shipped", "delivered", "cancelled"}:
            return err("invalid order status", 400)
        order.status = status
        audit("change_status", "order", str(order.id))
        db.session.commit()
        return jsonify({"order": order.to_dict()})

    @app.post("/api/admin/users/<int:user_id>/approve")
    @roles_required("admin")
    def approve_user(user_id):
        user = db.session.get(User, user_id)
        if not user:
            return err("User not found", 404)
        user.seller_approved = True
        audit("approve_user", "user", str(user.id))
        db.session.commit()
        return jsonify({"user": user.to_dict()})

    @app.get("/api/admin/audit")
    @roles_required("admin")
    def audit_events():
        events = AuditLog.query.order_by(AuditLog.id.desc()).limit(100).all()
        return jsonify({"events": [{"id": event.id, "actor_id": event.actor_id, "action": event.action, "resource": event.resource, "detail": event.detail} for event in events]})

    @app.post("/api/uploads")
    @login_required
    def upload():
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return err("file is required")
        filename = secure_filename(uploaded.filename)
        allowed_extensions = {"txt", "pdf", "png", "jpg", "jpeg"}
        if filename != uploaded.filename or not filename or "." not in filename or filename.rsplit(".", 1)[1].lower() not in allowed_extensions:
            return err("unsafe or unsupported filename", 400)
        root = Path(app.config["UPLOAD_FOLDER"]).resolve()
        target = (root / filename).resolve()
        if target.parent != root:
            return err("unsafe upload path", 400)
        uploaded.save(str(target))
        record = Upload(owner_id=current_user().id, filename=filename, path=str(target))
        db.session.add(record)
        audit("upload", "file", filename)
        db.session.commit()
        return jsonify({"upload": {"id": record.id, "filename": record.filename}}), 201

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)

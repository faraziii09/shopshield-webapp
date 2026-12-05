"""ShopShield Phase 2 deliberately vulnerable local training application.

This version is for the private, synthetic-data lab only. Every intentional
weakness is recorded in docs/Phase2_Findings_Log.md and exercised by tests.
"""
import os
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="customer")
    seller_approved = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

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
    seller = db.relationship("User", backref="products")

    def to_dict(self):
        return {"id": self.id, "name": self.name, "description": self.description, "price_cents": self.price_cents,
                "stock": self.stock, "seller_id": self.seller_id, "image_filename": self.image_filename}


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
        return {"id": self.id, "customer_id": self.customer_id, "seller_id": self.seller_id,
                "product_id": self.product_id, "product_name": self.product.name if self.product else None,
                "quantity": self.quantity, "total_cents": self.total_cents, "coupon_code": self.coupon_code,
                "status": self.status}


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
            return view(*args, **kwargs)
        return wrapped
    return decorator


def audit(action, resource="", detail=""):
    actor = current_user()
    db.session.add(AuditLog(actor_id=actor.id if actor else None, action=action, resource=resource, detail=detail))


def seed_data():
    accounts = [("customer@shopshield.local", "customer", False), ("seller@shopshield.local", "seller", True),
                ("admin@shopshield.local", "admin", True)]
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
    app.config.from_mapping(SECRET_KEY=os.getenv("SECRET_KEY", "phase2-vulnerable-local-secret"),
                            SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///shopshield.db"),
                            SQLALCHEMY_TRACK_MODIFICATIONS=False,
                            UPLOAD_FOLDER=str(Path(app.instance_path) / "uploads"))
    if test_config:
        app.config.update(test_config)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    db.init_app(app)
    with app.app_context():
        db.create_all()

    @app.after_request
    def insecure_cors(response):
        # VULN-07: wildcard CORS with credentials enabled.
        response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "*")
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Requested-With"
        return response

    @app.cli.command("seed")
    def seed_command():
        seed_data(); print("Seeded Phase 2 vulnerable ShopShield data.")

    @app.cli.command("reset-db")
    def reset_db_command():
        db.drop_all(); db.create_all(); seed_data(); print("Reset and seeded Phase 2 database.")

    @app.get("/")
    def index():
        return render_template("index.html", user=current_user(), products=Product.query.all(), reviews=Review.query.all())

    @app.get("/dashboard")
    def dashboard():
        return redirect(url_for("index"))

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "shopshield", "phase": 2, "mode": "vulnerable-lab"})

    @app.post("/api/auth/register")
    def register():
        data = request.get_json(silent=True) or {}
        email, password = str(data.get("email", "")).strip().lower(), str(data.get("password", ""))
        role = str(data.get("role", "customer")).strip().lower()
        # VULN-03: mass assignment lets a caller select a privileged role.
        if not email or "@" not in email or len(password) < 4: return err("valid email and password required")
        if User.query.filter_by(email=email).first(): return err("Email is already registered", 409)
        user = User(email=email, password_hash=generate_password_hash(password), role=role, seller_approved=True)
        db.session.add(user); audit("register", "user", role); db.session.commit()
        return jsonify({"user": user.to_dict()}), 201

    @app.post("/api/auth/login")
    def login():
        data = request.get_json(silent=True) or {}
        user = User.query.filter_by(email=str(data.get("email", "")).strip().lower()).first()
        # VULN-01/VULN-09: weak predictable local secret/session settings and no rate limit/lockout.
        if user is None or not check_password_hash(user.password_hash, str(data.get("password", ""))): return err("Invalid email or password", 401)
        session["user_id"] = user.id; audit("login", "session"); db.session.commit(); return jsonify({"user": user.to_dict()})

    @app.post("/api/auth/logout")
    @login_required
    def logout():
        audit("logout", "session"); db.session.commit(); session.clear(); return jsonify({"message": "Logged out"})

    @app.get("/api/me")
    @login_required
    def me(): return jsonify({"user": current_user().to_dict()})

    @app.patch("/api/profile")
    @login_required
    def profile():
        # VULN-03: all JSON keys are copied to the model, including role and seller_approved.
        user, data = current_user(), request.get_json(silent=True) or {}
        for key, value in data.items():
            if hasattr(user, key) and key not in {"id", "password_hash"}: setattr(user, key, value)
        audit("profile_update", "user", str(data)); db.session.commit(); return jsonify({"user": user.to_dict()})

    @app.get("/api/products")
    def products():
        query = str(request.args.get("q", "")).strip()
        if query:
            # VULN-04: raw SQL interpolation in catalog search.
            rows = db.session.execute(text(f"SELECT id,name,description,price_cents,stock,seller_id,image_filename FROM product WHERE name LIKE '%{query}%'"))
            return jsonify({"products": [dict(row._mapping) for row in rows]})
        return jsonify({"products": [p.to_dict() for p in Product.query.order_by(Product.id).all()]})

    @app.post("/api/products")
    @roles_required("seller", "admin")
    def create_product():
        data = request.get_json(silent=True) or {}
        try:
            p = Product(name=str(data.get("name", "")).strip(), description=str(data.get("description", "")), price_cents=int(data.get("price_cents")), stock=int(data.get("stock", 0)), seller_id=int(data.get("seller_id") or current_user().id))
        except (TypeError, ValueError): return err("invalid product fields")
        db.session.add(p); audit("create_product", "product"); db.session.commit(); return jsonify({"product": p.to_dict()}), 201

    @app.get("/api/products/<int:product_id>")
    def product_detail(product_id):
        p = db.session.get(Product, product_id)
        if not p: return err("Product not found", 404)
        return jsonify({"product": p.to_dict(), "reviews": [r.to_dict() for r in Review.query.filter_by(product_id=p.id).all()]})

    @app.post("/api/products/<int:product_id>/reviews")
    @login_required
    def add_review(product_id):
        p = db.session.get(Product, product_id)
        if not p: return err("Product not found", 404)
        body = str((request.get_json(silent=True) or {}).get("body", ""))
        # VULN-05: stored XSS; raw body is rendered via innerHTML in the demo page.
        review = Review(product_id=p.id, author_id=current_user().id, body=body)
        db.session.add(review); audit("create_review", "review"); db.session.commit(); return jsonify({"review": review.to_dict()}), 201

    @app.post("/api/cart")
    @roles_required("customer")
    def add_cart():
        data = request.get_json(silent=True) or {}
        item = CartItem(customer_id=current_user().id, product_id=int(data.get("product_id")), quantity=int(data.get("quantity", 1)))
        db.session.add(item); db.session.commit(); return jsonify({"cart_item_id": item.id}), 201

    @app.get("/api/cart")
    @roles_required("customer")
    def cart():
        items = CartItem.query.filter_by(customer_id=current_user().id).all()
        return jsonify({"items": [{"id": i.id, "product": i.product.to_dict(), "quantity": i.quantity} for i in items]})

    @app.post("/api/orders")
    @roles_required("customer")
    def create_order():
        data = request.get_json(silent=True) or {}
        product = db.session.get(Product, int(data.get("product_id")))
        if not product: return err("Product not found", 404)
        quantity, coupon = int(data.get("quantity", 1)), data.get("coupon_code")
        # VULN-10: negative quantities and coupon replay are not rejected.
        if product.stock < quantity: return err("Insufficient stock", 409)
        discount = 500 if coupon == "WELCOME500" else 0; product.stock -= quantity
        order = Order(customer_id=current_user().id, seller_id=product.seller_id, product_id=product.id, quantity=quantity, total_cents=(product.price_cents * quantity) - discount, coupon_code=coupon)
        db.session.add(order); db.session.flush(); db.session.add(Payment(order_id=order.id, card_last4=str(data.get("card_last4", "0000"))[-4:])); audit("create_order", "order", str(order.id)); db.session.commit(); return jsonify({"order": order.to_dict()}), 201

    @app.get("/api/orders")
    @login_required
    def list_orders():
        u = current_user(); q = Order.query if u.role == "admin" else (Order.query.filter_by(seller_id=u.id) if u.role == "seller" else Order.query.filter_by(customer_id=u.id))
        return jsonify({"orders": [o.to_dict() for o in q.order_by(Order.id).all()]})

    @app.get("/api/orders/<int:order_id>")
    @login_required
    def order_detail(order_id):
        # VULN-02: no ownership check; any authenticated role can read any order by ID.
        order = db.session.get(Order, order_id); return jsonify({"order": order.to_dict() if order else None}), (200 if order else 404)

    @app.patch("/api/orders/<int:order_id>/status")
    @login_required
    def order_status(order_id):
        order = db.session.get(Order, order_id)
        if not order: return err("Order not found", 404)
        # VULN-06: CSRF-prone state change; no CSRF token or same-origin check.
        order.status = str((request.get_json(silent=True) or {}).get("status", order.status)); audit("change_status", "order", str(order.id)); db.session.commit(); return jsonify({"order": order.to_dict()})

    @app.post("/api/admin/users/<int:user_id>/approve")
    @login_required
    def approve_user(user_id):
        # VULN-08: missing function-level authorization; any logged-in user can approve a seller.
        user = db.session.get(User, user_id)
        if not user: return err("User not found", 404)
        user.seller_approved = True; audit("approve_user", "user", str(user.id)); db.session.commit(); return jsonify({"user": user.to_dict()})

    @app.get("/api/admin/audit")
    @roles_required("admin")
    def audit_events():
        events = AuditLog.query.order_by(AuditLog.id.desc()).limit(100).all()
        return jsonify({"events": [{"id": e.id, "actor_id": e.actor_id, "action": e.action, "resource": e.resource, "detail": e.detail} for e in events]})

    @app.post("/api/uploads")
    @login_required
    def upload():
        # VULN-08: path traversal, no type/size/extension allowlist, and no isolation.
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename: return err("file is required")
        filename, path = uploaded.filename, os.path.join(app.config["UPLOAD_FOLDER"], uploaded.filename)
        os.makedirs(os.path.dirname(path), exist_ok=True); uploaded.save(path)
        record = Upload(owner_id=current_user().id, filename=filename, path=path); db.session.add(record); audit("upload", "file", filename); db.session.commit(); return jsonify({"upload": {"id": record.id, "filename": filename, "path": path}}), 201

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)


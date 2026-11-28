# Phase 1 - Attack Surface and Threat Model

**Project:** ShopShield - Multi-Role E-Commerce Security Platform  
**Course:** CY-351 Web Application Security  
**Team:** Ahmad Faraz (231341, lead), Abdullah Tarar (231335), and Husnain Khan (231319)  
**Implementation snapshot:** Phase 1 vulnerable-skeleton baseline

## 1. Actual runnable implementation

The Phase 1 skeleton is a Flask application in `app.py`. It uses Flask-SQLAlchemy and can run with SQLite for a quick local demonstration or PostgreSQL through `DATABASE_URL` and Docker Compose. The database is created automatically when the app starts. `flask seed` creates repeatable synthetic accounts and catalog records.

### Seed accounts

All seed accounts use the password `Password123!` and contain synthetic data only.

| Account | Role | Purpose |
| --- | --- | --- |
| `customer@shopshield.local` | Customer | Browse products, place orders, view own orders. |
| `seller@shopshield.local` | Seller | Create products, manage seller-owned catalog, view seller orders. |
| `admin@shopshield.local` | Administrator | Reserved administrative role; view audit events. |

## 2. Entry points and API surface

| Entry point | Method | Authentication | High-value action |
| --- | --- | --- | --- |
| `/` | GET | None | Browser skeleton and client-side API demonstration. |
| `/api/health` | GET | None | Service availability check. |
| `/api/auth/register` | POST | None | Creates customer or seller accounts. |
| `/api/auth/login` | POST | None | Starts a server-side session. |
| `/api/auth/logout` | POST | Authenticated | Terminates the current session. |
| `/api/me` | GET | Authenticated | Returns the current principal. |
| `/api/products` | GET | None | Catalog listing and search. |
| `/api/products` | POST | Seller/Administrator | Creates a product listing. |
| `/api/orders` | GET | Authenticated | Role-filtered order history. |
| `/api/orders` | POST | Customer | Decrements stock and creates an order. |
| `/api/admin/audit` | GET | Administrator | Reads recent audit events. |

## 3. Roles and authorization rules implemented

- **Customer:** may read the catalog, place orders, and read orders whose `customer_id` equals the session principal.
- **Seller:** may create products owned by the seller and read orders whose `seller_id` equals the session principal.
- **Administrator:** may create products for a valid seller and read the audit endpoint.
- The registration endpoint deliberately does not permit self-registration as administrator.
- Passwords are stored as Werkzeug password hashes; plaintext passwords are never stored.
- All protected API endpoints use the session principal and return `401` or `403` when appropriate.

## 4. Data stores and high-value objects

| Store/table | Sensitive or high-value data | Owner/control |
| --- | --- | --- |
| `user` | Email, password hash, role | Authentication and authorization layer. |
| `product` | Price, stock, seller ownership | Seller catalog and order integrity. |
| `order` | Customer, seller, quantity, total, status | Customer purchase and fulfilment workflow. |
| `audit_log` | Actor, action, resource, timestamp | Administrator monitoring and evidence. |
| Session cookie | Authenticated user identifier | Browser-to-application trust boundary. |

## 5. Trust boundaries and data flows

1. An unauthenticated browser sends JSON or form requests to Flask routes.
2. The authentication route verifies a password hash and creates a signed session cookie.
3. Protected routes resolve the session principal and apply role and ownership checks.
4. SQLAlchemy sends parameterized ORM operations to SQLite or PostgreSQL.
5. Catalog and order responses return JSON to the browser; audit events record security-relevant actions.

The main trust boundaries are the browser/API boundary, the session-cookie boundary, the role/ownership authorization boundary, and the application/database boundary.

## 6. Threat model (actual Phase 1 state)

| Threat / planned category | Asset at risk | Phase 1 control or observation | Later vulnerable/hardened work |
| --- | --- | --- | --- |
| Authentication/session weakness (API2) | Accounts and sessions | Password hashes, session clear on login, authenticated decorators. | Demonstrate a controlled weak-session variant, then add secure cookie configuration, expiry, and rotation. |
| BOLA / object authorization (API1) | Orders and seller data | Customer and seller queries are filtered by principal ownership. | Test identifier tampering on `order_id` and prove the hardened ownership query blocks it. |
| Broken function-level authorization (API5) | Product and audit functions | `roles_required` protects seller/admin/customer functions. | Exercise role boundary and add negative regression tests for every privileged route. |
| Injection | Database records | ORM filters and typed inputs are used in the baseline. | Add a documented local injection variant only on `vulnerable`; retain parameterized queries on `hardened`. |
| Stored XSS | Product and review content | Phase 1 has no review or rich HTML feature yet. | Add review content in the vulnerable branch, then encode output and add CSP in hardened. |
| CSRF | State-changing browser requests | JSON API skeleton is present; CSRF tokens are a Phase 2 control. | Add browser state changes and demonstrate token enforcement. |
| CORS misconfiguration | Authenticated API responses | No cross-origin policy is enabled in this skeleton. | Add explicit origin allowlist to hardened and test hostile origins. |
| Mass assignment / exposure (API3) | Protected role, price, ownership fields | Registration restricts roles; product owner is server-selected for sellers. | Add field allowlists and response schemas to the hardened branch. |
| Rate limiting (API4) | Login, registration, order workflows | No rate limiter is installed in Phase 1. | Add limits and evidence for repeated requests. |
| Unsafe upload | Product media and documents | Upload module is not yet enabled. | Implement a controlled upload surface and validate type, size, storage, and ownership. |
| Business-logic bypass (API6) | Stock and order state | Stock is checked and decremented during order creation. | Add coupons and fulfilment transitions, then test replay and out-of-sequence changes. |

## 7. Phase 1 test evidence

The automated suite in `tests/test_phase1.py` verifies:

1. Health endpoint and deterministic seed catalog.
2. Customer login and session resolution.
3. Customer denied access to seller product creation (`403`).
4. Seller product creation (`201`).
5. Customer order creation and role-filtered order history.
6. Rejection of self-registration as administrator.

These tests establish the actual implementation baseline before intentional attack variants are introduced.

## 8. Runbook

### Local SQLite demonstration

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:FLASK_APP = "app.py"
flask reset-db
flask run --debug
```

Open `http://127.0.0.1:5000`.

### Tests

```powershell
pytest -q
```

### PostgreSQL demonstration

```powershell
docker compose up --build
```

The application is then available at `http://127.0.0.1:5000`.


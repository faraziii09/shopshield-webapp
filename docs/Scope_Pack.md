# ShopShield Scope Pack

## Project and team

**Course:** CY-351 Web Application Security  
**Semester:** Fall 2026  
**Project:** ShopShield - Multi-Role E-Commerce Security Platform  
**Lead:** Ahmad Faraz - 231341  
**Member:** Abdullah Tarar - 231335  
**Member:** Husnain Khan - 231319  

## Domain and complexity justification

ShopShield is a multi-vendor e-commerce platform where customers browse products, sellers manage listings, and administrators approve sellers, moderate content, and manage disputes. The platform includes user-generated content, uploaded product media, sensitive orders, simulated payments, role-dependent workflows, and an authenticated API.

The domain is complex because several requirements compete: the application must be convenient for customers, flexible for sellers, strict enough for payment and order integrity, responsive under load, and auditable for administrators. A change in authentication or object authorization can affect carts, orders, uploads, and administrative workflows. The project therefore exercises CP1, CP2, CP3, CP5, CP6, and CP7.

## Users and roles

1. **Customer** - browse products, maintain a cart, place orders, upload delivery documents where needed, review purchases, and view only their own orders.
2. **Seller** - create and manage listings, upload product images, manage stock, view seller-owned orders, and process fulfilment steps.
3. **Administrator** - approve sellers, moderate products and reviews, manage disputes, view audit events, and access administrative reports.

## Functional modules

- Authentication and account lifecycle.
- Role-based authorization and profile management.
- Product catalog, categories, stock, search, and reviews.
- Seller onboarding and product approval.
- Cart, checkout, simulated payment, order, refund, and fulfilment workflow.
- Product-image and document upload with metadata.
- Customer, seller, and administrator dashboards.
- REST API consumed by the web frontend.
- Audit and activity logging.

## High-level architecture

The browser frontend communicates with Flask routes and an authenticated REST API. The application layer contains authentication, authorization, catalog, cart/order, payment simulation, upload, administration, and audit services. PostgreSQL stores users, roles, products, stock, carts, orders, payments, uploads, reviews, and audit events. Uploaded files are stored in a controlled local volume during development, with metadata and ownership recorded in PostgreSQL.

### Planned API surface

- `/api/auth` - registration, login, logout, and token/session lifecycle.
- `/api/products` - catalog, search, seller listings, reviews, and stock.
- `/api/cart` - cart items and quantity changes.
- `/api/orders` - checkout, order history, order detail, refund, and fulfilment state.
- `/api/payments` - simulated payment authorization and settlement.
- `/api/uploads` - product images and permitted documents.
- `/api/admin` - seller approval, moderation, disputes, and reports.
- `/api/audit` - role-limited activity history.

## Technology stack and rationale

| Technology | Reason |
| --- | --- |
| Python Flask | Small, understandable web framework suitable for a two-person security project. |
| Flask-SQLAlchemy | Consistent database access while allowing explicit secure-query demonstrations. |
| PostgreSQL | Real relational database suitable for users, orders, payments, inventory, and audit history. |
| Jinja, Bootstrap, JavaScript | A simple frontend that demonstrates browser security controls without hiding behavior behind a large framework. |
| Docker Compose | Reproducible local application and database setup. |
| Pytest | Repeatable regression tests for vulnerable and hardened behavior. |
| Burp Suite Community and OWASP ZAP | Authorized local interception and validation of API and browser behavior. |

## Planned intentional vulnerabilities

The vulnerable branch will contain at least eight working, documented issues. Every finding will have a code location, reproduction steps, evidence, impact, and design rationale. The same test will be repeated against the hardened branch.

| Planned issue | Category | Intended demonstration |
| --- | --- | --- |
| Weak password and token handling | Authentication/session management; API2 | Credential and token weakness in a local synthetic account. |
| Order ID ownership failure | BOLA / API1 | Customer reads another customer's order by changing an identifier. |
| Seller/admin function exposure | Broken function-level authorization / API5 | Lower-privilege user invokes an administrative API action. |
| SQL injection in catalog search or order lookup | Injection | Crafted input changes a database query. |
| Stored XSS in product reviews | XSS | Review content executes when rendered to another role. |
| Missing CSRF protection on a state-changing browser action | CSRF | Cross-site request changes a profile, cart, or order state. |
| Overly permissive CORS | CORS misconfiguration | Untrusted origin reads an authenticated API response in the vulnerable version. |
| Mass assignment and excessive data exposure | API3 | Client-supplied fields alter protected properties or reveal unnecessary fields. |
| Unrestricted sensitive requests | API4 / rate limiting | Repeated login, coupon, or order requests bypass controls. |
| Unsafe file upload | File-upload risk | Disallowed file type, path, or metadata reaches storage or rendering. |
| Coupon or order-state business-logic bypass | API6 / business logic | A customer reuses a coupon or changes a state out of sequence. |
| Chained attack | Combined categories | A multi-step path connects two or more weaknesses to reach a privileged result. |

## Hardened-version controls

The hardened branch will apply password hashing, secure session or JWT validation, parameterized queries, object- and function-level authorization, output encoding, CSRF tokens, a strict CORS policy, upload allowlists, server-side ownership and price checks, rate limits, security headers, generic errors, audit logging, and tests that prove each demonstrated attack fails.

## Repository and evidence plan

The repository will remain private. The team will use progressive commits and keep `vulnerable` and `hardened` as distinct branches or tags. Evidence will include request/response captures, test output, screenshots where useful, the relevant code location, impact, remediation, and residual risk. No third-party production system will be tested.

## Originality and ethics declaration

We, Ahmad Faraz (231341), Abdullah Tarar (231335), and Husnain Khan (231319), declare that ShopShield is an original educational project designed for CY-351. We will use synthetic data and test only systems we own or are explicitly authorized to test. We will not deploy the vulnerable version publicly or target third-party production systems. Any AI assistance used for drafting or coding will be disclosed and reviewed by the team. We accept responsibility for understanding, testing, and defending the submitted work.

## Phase 0 deliverables

- This Scope Pack PDF.
- Private repository link.
- Initial README and repository structure.
- Vulnerable/hardened branch strategy.

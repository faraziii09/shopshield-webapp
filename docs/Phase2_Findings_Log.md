# Security Assessment Findings - ShopShield Vulnerable Build

**Project:** ShopShield multi-role e-commerce platform  
**Team:** Ahmad Faraz (231341, lead), Abdullah Tarar (231335), Husnain Khan (231319)  
**Repository:** https://github.com/faraziii09/shopshield-webapp  
**Assessment scope:** Controlled local environment using synthetic data and authorized testing only  
**Status:** Vulnerable implementation with reproducible proof-of-concept tests

## How to reproduce

```powershell
pip install -r requirements.txt
$env:FLASK_APP = "app.py"
flask reset-db
flask run --debug
pytest -q
```

The seeded accounts use `Password123!`. The runnable app exposes the web UI at `http://127.0.0.1:5000`.

## Structured findings

| ID | Category | Location | Reproduction / PoC | Evidence and impact | Design rationale |
| --- | --- | --- | --- | --- | --- |
| VULN-01 | Weak session/authentication | `create_app()` secret/session configuration and `/api/auth/login` | Log in, inspect the predictable local configuration, and reuse the Flask session in the local lab. | Session identifies the user without expiry/rotation controls; account takeover risk if the secret is reused. Test: `test_vuln_mass_assignment_escalates_role`. | The vulnerable branch intentionally keeps simple session handling so the hardened branch can demonstrate secure cookie flags, rotation, expiry, and a deployment secret. |
| VULN-02 | BOLA / API1 | `GET /api/orders/<order_id>` | Customer A creates an order; log in as Customer B; request Customer A's order ID. | HTTP 200 returns another customer's order, including seller, quantity, total, and status. Test: `test_vuln_bola_reads_other_customer_order`. | The route demonstrates the common mistake of checking authentication without checking object ownership. |
| VULN-03 | Mass assignment / API3 | `POST /api/auth/register`, `PATCH /api/profile` | Register with `role=admin` or patch the current profile with `{"role":"admin"}`. | HTTP 201/200 returns an administrator role; the caller can then read `/api/admin/audit`. Test: `test_vuln_mass_assignment_escalates_role`. | The vulnerable version accepts client-controlled fields to make the privilege boundary visible. |
| VULN-04 | SQL injection | `GET /api/products?q=...` | Send `q=' OR 1=1 --` to the catalog search. | HTTP 200 returns the seeded rows despite the search predicate. Test: `test_vuln_sql_injection_search_returns_rows`. | Raw SQL interpolation makes the input-to-query data flow observable for a local demonstration. |
| VULN-05 | Stored XSS | `POST /api/products/<id>/reviews` and `templates/index.html` | Log in, submit `<img src=x onerror=alert('xss')>` as a review, then load product reviews. | The raw payload is persisted and inserted through `innerHTML`; a browser executes the payload. Test: `test_vuln_stored_xss_returns_unencoded_body`. | The vulnerable template intentionally makes the storage-to-rendering path easy to observe. |
| VULN-06 | CSRF | `PATCH /api/orders/<id>/status` | With a victim session, send a cross-site state-changing request without a CSRF token. | The order status changes with only the ambient session cookie. The endpoint has no CSRF token or same-origin validation. | JSON/browser state changes are intentionally left without a CSRF control for the later hardened comparison. |
| VULN-07 | CORS misconfiguration | `insecure_cors()` after-request hook | Request any API route with `Origin: https://attacker.example`. | The response reflects the untrusted origin and enables credentials. Test: `test_vuln_cors_reflects_untrusted_origin_with_credentials`. | The hook provides a clear API-specific proof of an origin policy failure. |
| VULN-08 | Broken function authorization / upload traversal | `POST /api/admin/users/<id>/approve`, `POST /api/uploads` | A customer calls the admin approval route; a logged-in user uploads `../phase2_upload_poc.txt`. | Customer receives HTTP 200 from an admin action. Upload writes outside the upload directory. Tests: `test_vuln_missing_function_auth_allows_customer_to_approve`, `test_vuln_upload_path_traversal`. | Two high-value functions intentionally omit role checks and filename normalization so privilege and filesystem boundaries can be demonstrated safely. |
| VULN-09 | Missing rate limiting / API4 | `POST /api/auth/login` | Send six bad-password requests in a loop. | All six requests are processed and return 401; there is no throttling, lockout, or retry delay. Test: `test_vuln_no_rate_limit_accepts_repeated_failures`. | Repeated requests are kept deterministic for an automated PoC. |
| VULN-10 | Business-logic bypass / API6 | `POST /api/orders` | Reuse `WELCOME500` on multiple orders and submit `quantity=-5`. | Coupon is accepted repeatedly; a negative quantity creates an order and increases stock instead of rejecting the request. Test: `test_vuln_coupon_replay_and_negative_quantity`. | Missing invariants make order integrity failures visible before the hardened validation is added. |

## Chained exploit: privilege escalation to admin evidence

1. Authenticate as `customer@shopshield.local`.
2. Send `PATCH /api/profile` with `{"role":"admin"}` (VULN-03).
3. Use the resulting session to call `GET /api/admin/audit`.
4. Use the same elevated session to call `POST /api/admin/users/2/approve` (VULN-08).

This chain combines mass assignment with missing function-level authorization. The first issue changes the principal's role; the second permits an administrative operation without independently enforcing the role boundary. The automated test confirms the first escalation and admin-audit access, while the function-authorization test confirms the second path independently.

## API coverage matrix

| Required API area | Implemented endpoints | Findings exercised |
| --- | --- | --- |
| Authentication/session | `/api/auth/register`, `/api/auth/login`, `/api/auth/logout`, `/api/me` | VULN-01, VULN-03, VULN-09 |
| Catalog/search | `/api/products`, `/api/products/<id>` | VULN-04, VULN-05 |
| Cart/orders | `/api/cart`, `/api/orders`, `/api/orders/<id>`, `/api/orders/<id>/status` | VULN-02, VULN-06, VULN-10 |
| Payments | `Payment` record created during order placement | Synthetic only; no real payment processor. |
| Fulfilment | Order `status` state-change endpoint | VULN-06 |
| Uploads | `/api/uploads` | VULN-08 |
| Administration/audit | `/api/admin/audit`, `/api/admin/users/<id>/approve` | VULN-03, VULN-08 |

## Evidence record

The PoC evidence is reproducible from `tests/test_phase2_vulnerabilities.py`. Expected result: all Phase 1 regression tests plus the nine Phase 2 vulnerability tests pass on the vulnerable branch. HTTP statuses and response bodies are asserted in code so screenshots are not the only proof.

## Safety boundary

Run only on `127.0.0.1` or a private Docker network. Use synthetic accounts and files. Do not expose this vulnerable branch to the public internet or use the PoCs against systems without written authorization.


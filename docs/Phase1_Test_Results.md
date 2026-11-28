# Phase 1 Test Results

**Date:** 2026-11-28  
**Project:** ShopShield  
**Branch baseline:** `main`, `vulnerable`, and `hardened`

## Automated tests

Command:

```powershell
python -m pytest -q
```

Result: **5 passed**.

The tests cover the health endpoint, deterministic seed catalog, customer login/session resolution, customer denial of seller-only product creation, seller product creation, customer order creation, role-filtered order history, and rejection of administrator self-registration.

## Live endpoint checks

The Flask development server was started on `http://127.0.0.1:5055` after running `flask reset-db`.

| Check | Observed result |
| --- | --- |
| `GET /api/health` | HTTP 200; `status=ok`, `phase=1`. |
| `GET /api/products` | HTTP 200; two synthetic seeded products returned. |
| Customer `POST /api/auth/login` | HTTP 200; role returned as `customer`. |
| Customer `GET /api/me` | HTTP 200; session principal returned. |
| Customer `POST /api/products` | HTTP 403; seller-only function denied. |

## Static and configuration checks

- `python -m compileall -q app.py tests templates`: passed.
- `docker compose config --quiet`: passed.
- No production data or third-party systems were used.


# Phase 3 Test Results

**Project:** ShopShield Web Application Security Lab  
**Branch:** `hardened`  
**Date:** 8 December 2026  
**Team:** Ahmad Faraz (231341), Abdullah Tarar (231335), Husnain Khan (231319)

## Verification commands

```text
python -m pytest -q tests/test_phase3_hardening.py
python -m compileall app.py tests
```

The twelve hardened regression tests passed in three batches (4 + 4 + 4), and Python compilation completed without errors. The suite covers the ten Phase 2 findings plus legitimate workflow and authorization checks.

| Finding | Previous attack | Hardened result | Evidence |
|---|---|---|---|
| VULN-01 | Weak session cookie and fixation | Blocked | `test_login_rate_limit_and_cookie_flags` checks HttpOnly and SameSite=Lax; login clears the session. |
| VULN-02 | Cross-account order detail (BOLA) | Blocked | `test_bola_denied_to_other_customer` returns 403; owners still receive 200. |
| VULN-03 | Role mass assignment | Blocked | `test_registration_and_profile_mass_assignment_blocked` forces customer role and rejects role changes. |
| VULN-04 | Search SQL injection | Blocked | `test_search_payload_is_treated_as_data` returns an empty, successful search rather than a database error or expanded result. |
| VULN-05 | Stored review XSS | Blocked | Review body is encoded at storage and the browser uses `textContent`/DOM nodes. |
| VULN-06 | Missing CSRF protection | Blocked | `test_csrf_required_and_legitimate_order` rejects a state-changing request without a token and accepts the same request with a token. |
| VULN-07 | Credentialed CORS reflection | Reduced | `test_cors_allowlist` rejects an untrusted origin and permits only the two local development origins. |
| VULN-08 | Missing function authorization and upload traversal | Blocked | `test_admin_boundary_and_approval` and `test_upload_path_traversal_blocked_and_safe_file_saved` enforce role and path checks. |
| VULN-09 | Unlimited credential guessing | Reduced | `test_login_rate_limit_and_cookie_flags` returns five 401 responses followed by 429. |
| VULN-10 | Coupon replay and negative quantity | Blocked | `test_coupon_replay_and_negative_quantity_blocked` rejects negative quantity and the second WELCOME500 redemption. |

## Live demonstration sequence

1. Start `flask --app app run --debug=false` and open the local UI.
2. Log in as the seeded customer and show `/api/csrf` returning a per-session token.
3. Repeat an order request without `X-CSRF-Token` to obtain 400, then repeat with the token to obtain 201.
4. Create a second customer and request the first customer's order ID; the response is 403.
5. Submit a review containing an HTML event handler; the response contains encoded text and the rendered page creates a text node.
6. Submit `../phase3_upload_poc.txt`; the response is 400 and no file is written outside the upload directory.
7. Use six invalid logins from the same client; the sixth response is 429.

All demonstrations use synthetic records and remain inside the local lab.

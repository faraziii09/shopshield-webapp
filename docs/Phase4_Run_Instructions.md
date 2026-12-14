# Phase 4 Run and Demonstration Instructions

## Environment

Use a private Windows or Linux machine with Python 3.11+ and Git. The application uses only synthetic data. Do not expose the vulnerable state to a public network.

## Install once

```powershell
python -m venv .venv
.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
```

## Demonstrate the vulnerable version

```powershell
git switch --detach phase4-vulnerable
$env:FLASK_APP = "app.py"
flask reset-db
flask run --debug
```

Open `http://127.0.0.1:5000` only on the local machine. In a second terminal, run:

```powershell
python -m pytest -q tests/test_phase2_vulnerabilities.py
```

The test names are the live evidence: BOLA, mass assignment, SQL injection, stored XSS, CORS reflection, missing function authorization, upload traversal, missing rate limiting, coupon replay, and negative quantity. Stop the server with `Ctrl+C` after the demonstration.

## Demonstrate the hardened version

```powershell
git switch --detach phase4-hardened
$env:FLASK_APP = "app.py"
flask reset-db
flask run --debug=false
```

In a second terminal, run:

```powershell
python -m pytest -q tests/test_phase3_hardening.py
python -m compileall -q app.py tests
```

The twelve tests confirm that the same attacks fail with explicit 400, 403, 409, or 429 responses, while legitimate owner, seller, administrator, catalog, review, and order workflows remain available.

## Manual comparison sequence

1. Create an order as `customer@shopshield.local` with password `Password123!`.
2. Log in as a second customer and request the first order's ID. The vulnerable state returns the order; the hardened state returns 403.
3. Submit `role=admin` in registration or profile. The vulnerable state escalates; the hardened state returns a customer account or 400.
4. Search with `' OR 1=1 --`. The vulnerable state expands results; the hardened state treats it as literal text.
5. Submit a review containing `<img src=x onerror=alert(1)>`. The vulnerable state returns markup; the hardened state encodes it and the UI uses text nodes.
6. Upload `../phase4_upload_poc.txt`. The vulnerable state writes outside the upload folder; the hardened state returns 400.
7. Send six invalid logins. The vulnerable state accepts all six attempts; the hardened state returns 429 on the sixth.

## Return to the submission branch

```powershell
git switch hardened
```

# ShopShield

## CY-351 Phase 0 Scope Pack

ShopShield is a multi-role e-commerce platform designed for security assessment. It will be implemented in two controlled states:

- `vulnerable`: an intentionally insecure version with realistic, documented flaws.
- `hardened`: the same application after mitigations are applied and verified.

### Team

- Lead: Ahmad Faraz (231341)
- Member: Abdullah Tarar (231335)
- Member: Husnain Khan (231319)

### Planned stack

- Flask and Flask-SQLAlchemy for the web application and REST API.
- PostgreSQL as the primary database.
- Server-rendered HTML, Bootstrap, and JavaScript for the frontend.
- Docker Compose for repeatable local setup.
- Pytest for regression tests; Burp Suite Community and OWASP ZAP for authorized local testing.

### Repository branches

- `main`: project documentation and approved merge history.
- `vulnerable`: intentional-flaw implementation and exploitation evidence.
- `hardened`: mitigation implementation and side-by-side verification.

The complete scope and architecture are documented in `docs/Scope_Pack.md`. The Phase 1 runnable skeleton and its actual attack surface are documented in `docs/Phase1_Attack_Surface_Threat_Model.md`.

## Phase 2 vulnerable build

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:FLASK_APP = "app.py"
flask reset-db
flask run --debug
```

Open `http://127.0.0.1:5000`. Seed accounts use the password `Password123!`. The intentionally vulnerable implementation and its proof-of-concept tests are documented in `docs/Phase2_Findings_Log.md`.

Run the full vulnerable-lab checks with `pytest -q`. For PostgreSQL, use `docker compose up --build`.

Do not deploy the vulnerable version to a public host. Use synthetic data and local testing only.


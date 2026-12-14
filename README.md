# ShopShield

## CY-351 Phase 3 hardened build

This `hardened` branch is the secured local training build for the ShopShield e-commerce project. It retains the Phase 2 API surface while enforcing session protection, CSRF checks, object-level authorization, allowlisted input handling, safe review rendering, CORS allowlisting, upload validation, login throttling, and coupon/order integrity controls. Use synthetic data and keep the vulnerable branch private and offline.

### Team

- Lead: Ahmad Faraz (231341)
- Member: Abdullah Tarar (231335)
- Member: Husnain Khan (231319)

### Run locally

```text
python -m venv .venv
.venv\\Scripts\\activate
pip install -r requirements.txt
flask --app app reset-db
flask --app app run --debug=false
```

Seeded accounts use the password `Password123!`. The account roles and attack surface are documented in `docs/Phase1_Attack_Surface_Threat_Model.md`.

### Verify the hardened controls

```text
python -m pytest -q tests/test_phase3_hardening.py
python -m compileall app.py tests
```

The regression suite exercises the previously demonstrated attacks and the legitimate workflows that must continue to work. The report and test matrix are in `docs/Phase3_Hardening_Report.md` and `docs/Phase3_Test_Results.md`.

Branches: `vulnerable` preserves the Phase 2 training baseline; `hardened` is the submission build. Do not deploy either branch to a public network.

## Phase 4 final demonstration

The assessed repository states are tagged `phase4-vulnerable` and `phase4-hardened`. Follow `docs/Phase4_Run_Instructions.md` to run the exploit suite against the vulnerable tag and then the hardened regression suite against the secured tag. The final comparison report is in `docs/Phase4_Final_Report.md`.

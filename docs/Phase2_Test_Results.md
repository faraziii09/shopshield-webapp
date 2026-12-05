# Phase 2 Test Results - Vulnerable Version

**Date:** 2026-12-05  
**Branch:** `vulnerable`  
**Scope:** local synthetic-data lab

## Command

```powershell
python -m compileall -q app.py tests templates
python -m pytest -q
```

## Result

**14 passed in 86.13s**.

The suite includes the five Phase 1 workflow checks and nine Phase 2 vulnerability PoCs:

- BOLA order disclosure
- mass-assignment role escalation
- SQL injection catalog search
- stored XSS persistence
- credentialed CORS reflection
- missing function-level authorization
- upload path traversal
- missing login rate limiting
- coupon replay and negative-quantity order manipulation

Each vulnerability test asserts HTTP responses or a concrete filesystem/database effect. The chained attack is documented in `docs/Phase2_Findings_Log.md`.

## Safety

Testing used only `127.0.0.1`, an isolated test database, synthetic accounts, and a temporary upload directory. The vulnerable version is not intended for public deployment.


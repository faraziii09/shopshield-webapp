# ShopShield Phase 4 Final Report

**Course:** CY-351 Web Application Security  
**Project:** ShopShield e-commerce platform  
**Team:** Ahmad Faraz, Lead (231341); Abdullah Tarar (231335); Husnain Khan (231319)  
**Submission date:** 14 December 2026

## 1. Final outcome

ShopShield is submitted as two reproducible repository states. The `vulnerable` branch is a controlled Phase 2 baseline containing the documented weaknesses and proof-of-concept tests. The `hardened` branch preserves the same core API and user workflows while adding the Phase 3 controls and regression tests. Both states are tagged for assessment and can be checked out independently.

The final demonstration sequence is: run the vulnerable tag, execute the vulnerable proof-of-concept suite and observe the attacks succeed; then run the hardened tag, execute the hardened regression suite and observe the same attacks return authorization, validation, encoding, CORS, CSRF, throttling, or business-logic failures.

## 2. Repository tags

| Tag | Branch/state | Purpose |
|---|---|---|
| `phase4-vulnerable` | `vulnerable` | Intentional-flaw baseline for authorized local exploitation demonstrations. |
| `phase4-hardened` | `hardened` | Final mitigation build and submission state. |

The tags are immutable references to the assessed versions. The vulnerable state must remain private and must not be deployed to a public network.

## 3. Demonstration evidence

### 3.1 Vulnerable version

The vulnerable proof-of-concept suite demonstrates successful exploitation of cross-account order access, mass assignment, SQL injection, stored XSS, credentialed CORS reflection, missing administrative authorization, upload traversal, absent login throttling, coupon replay, and negative order quantity. Run it with:

```powershell
git switch --detach phase4-vulnerable
python -m pytest -q tests/test_phase2_vulnerabilities.py
```

Expected result: all vulnerable PoCs pass because the flaw is present. The test names identify the observable impact.

### 3.2 Hardened version

Run the secured build with:

```powershell
git switch --detach phase4-hardened
python -m pytest -q tests/test_phase3_hardening.py
python -m compileall -q app.py tests
```

Expected result: 12 hardened regression tests pass. The tests show that the same attacks fail while legitimate customer, seller, administrator, order, review, and catalog workflows continue to work.

## 4. Attack comparison

| Attack | Vulnerable observation | Hardened observation | Final disposition |
|---|---|---|---|
| BOLA order detail | Other customer can read an order by ID. | Non-owner receives 403; owner receives 200. | Blocked |
| Mass assignment | Customer can set `role=admin`. | Registration forces customer; profile rejects role fields. | Blocked |
| SQL injection | Search payload expands the result set. | ORM query treats payload as data and returns no injected rows. | Blocked |
| Stored XSS | Review body is returned as executable markup. | Body is encoded and rendered with DOM text nodes. | Blocked |
| Credentialed CORS | Arbitrary Origin is reflected with credentials. | Only local allowlisted origins receive CORS headers. | Blocked |
| Missing function authorization | Customer can approve a user. | Customer receives 403; administrator succeeds. | Blocked |
| Upload traversal | `../filename` writes outside the upload directory. | Unsafe filename is rejected and no outside file is created. | Blocked |
| Unlimited login guessing | Six invalid attempts all return 401. | Sixth attempt returns 429 within the rate window. | Reduced |
| Coupon replay / negative quantity | Coupon replays and negative quantity are accepted. | Replay returns 409; negative quantity returns 400. | Blocked |

## 5. Hardening controls carried into final build

The final `hardened` state includes session rotation and cookie flags, per-session CSRF tokens, role and ownership checks, ORM parameterization, input allowlists, output encoding, CORS allowlisting, security headers, safe upload handling, login throttling, stock validation, one-time coupon redemption, and capped discounts. The implementation and rationale are detailed in `docs/Phase3_Hardening_Report.md`.

## 6. Residual risk and operating boundaries

This is a private teaching laboratory, not a production deployment. The in-memory login limiter is not shared between workers, local demonstrations do not provide TLS, the template retains inline JavaScript for simplicity, uploads are not antivirus-scanned, and payment data is synthetic. A production release would require managed secrets, HTTPS, distributed throttling, object storage, malware scanning, database migrations, monitoring, and an independent retest.

## 7. Submission contents

The repository contains the two tagged versions, source code, tests, Phase 1-3 evidence, this final report, and `docs/Phase4_Run_Instructions.md`. The accompanying submission archive contains the runnable source and report artifacts. The examiner can reproduce the comparison using only the commands in the run instructions.

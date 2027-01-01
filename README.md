# SecDesk API — FastAPI DevSecOps & AppSec Lab

[![DevSecOps Security Gate](https://github.com/rogerchahoud/fastapi-devsecops-lab/actions/workflows/devsecops.yml/badge.svg?branch=main)](https://github.com/rogerchahoud/fastapi-devsecops-lab/actions/workflows/devsecops.yml)
[![Live Security Gate Demo — PR #1](https://img.shields.io/badge/Live_Demo-PR_%231_(Blocked_by_Security_Gate)-d73a4a?logo=github)](https://github.com/rogerchahoud/fastapi-devsecops-lab/pull/1)

An original, portfolio-ready **Application Security & DevSecOps** laboratory built with **Python (FastAPI + SQLite + JWT)** demonstrating real-world vulnerability exploitation, secure remediation, and automated CI/CD **Security Gates**.

- **`main` branch (default):** hardened reference implementation — all tests and DevSecOps checks pass.
- **`vulnerable` branch:** intentionally flawed version — demonstrates exploitability via PoCs and triggers failing **Security Gates** when opened as a Pull Request against `main`.

> **Disclaimer:** Educational laboratory using synthetic data and local-only targets (`127.0.0.1`). See [SECURITY.md](SECURITY.md).

---

## Architecture & DevSecOps Pipeline

```mermaid
flowchart LR
    Dev["Pull Request (vulnerable -> main)"] --> CI["GitHub Actions DevSecOps Pipeline"]
    CI --> Q["Ruff + Mypy + Pytest (Security Suite)"]
    CI --> SAST["Semgrep (SARIF) + Bandit"]
    CI --> SEC["Gitleaks (Secret Detection)"]
    CI --> SCA["pip-audit + CycloneDX SBOM"]
    CI --> DAST["OWASP ZAP Baseline (OpenAPI)"]
    Q --> Gate["Security Gate"]
    SAST --> Gate
    SEC --> Gate
    SCA --> Gate
    DAST --> Gate
    Gate -->|"vulnerable"| Fail["FAIL: Merge Blocked"]
    Gate -->|"main"| Pass["PASS: Safe to Merge"]
```

## Covered Vulnerabilities

Full details in [docs/vulnerability-matrix.md](docs/vulnerability-matrix.md):

1. **SQL Injection (`CWE-89` / OWASP A03)** in `GET /tickets/search`
2. **IDOR / BOLA (`CWE-639` / OWASP API1)** in `GET /tickets/{ticket_id}`
3. **Broken JWT Verification — `alg: none` (`CWE-347` / OWASP API2)** in `app/auth.py`
4. **SSRF (`CWE-918` / OWASP A10)** in `POST /webhooks/preview` (plus DNS rebinding check)
5. **Hardcoded Secret & Weak Signing Key (`CWE-798`)** caught by custom `.gitleaks.toml` rule & Bandit
6. **Vulnerable Dependency (`CVE-2022-29217` — `PyJWT==2.3.0`)** caught by `pip-audit` + CycloneDX SBOM
7. **Missing HTTP Security Headers (`CWE-693`)** caught by OWASP ZAP Baseline & middleware tests

---

## Quick Start (Local)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

### Run tests & local security scanners

```bash
pytest -v
ruff check .
mypy app
bandit -r app -ll
pip-audit -r requirements.txt
pip-audit -r requirements.txt --format cyclonedx-json --output sbom-cyclonedx.json
```

### Run the API & PoC verifier

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
# In a second terminal:
python pocs/exploit_demo.py
```

- On `main`: exits **`0`** (`SECURE / BLOCKED` for all 4 attack vectors).
- On `vulnerable`: exits **`1`** (`VULNERABLE / EXPLOITED` for all 4 attack vectors).

---

## Demo PR Workflow (`vulnerable` → `main`)

1. Push both `main` and `vulnerable` branches to GitHub.
2. Open a Pull Request from `vulnerable` into `main` (do **not** merge).
3. Inspect the GitHub Actions Security Gate results:
   - `pytest` security tests **fail** on SQLi, IDOR, JWT forgery, and SSRF.
   - **Semgrep** uploads findings as SARIF to the repository **Security** tab and fails the gate.
   - **Bandit** catches SQLi / hardcoded secrets.
   - **Gitleaks** flags the synthetic `secdesk_live_*` key.
   - **pip-audit** flags `PyJWT==2.3.0` (`CVE-2022-29217`) and uploads the CycloneDX SBOM artifact.
   - **OWASP ZAP** runs against the live local OpenAPI endpoint and publishes HTML/Markdown report artifacts.
4. Compare with `main` (all checks green).

---

## Synthetic Demo Accounts

| Username | Role | Default local passphrase | Env override |
| :--- | :--- | :--- | :--- |
| `alice` | `user` | `alice-lab-demo-2027!` | `SECDESK_DEMO_ALICE` |
| `bob` | `user` | `bob-lab-demo-2027!` | `SECDESK_DEMO_BOB` |
| `admin` | `admin` | `admin-lab-demo-2027!` | `SECDESK_DEMO_ADMIN` |

---

## Related Portfolio Repository

- **[`appsec-labs`](https://github.com/rogerchahoud/appsec-labs)** — Authorized Web AppSec & Offensive Security lab reports (PortSwigger Web Security Academy) written in consulting format with CWE, OWASP, CVSS v3.1, evidence, impact, and secure code remediation.

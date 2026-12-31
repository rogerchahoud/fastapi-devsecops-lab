# Security Policy & Ethical Scope

**SecDesk API (`fastapi-devsecops-lab`)** is an intentionally dual-state **educational and portfolio laboratory** demonstrating common OWASP API/Web vulnerabilities alongside their hardened implementations and automated DevSecOps Security Gates.

## Scope & Rules

- **Authorized targets only:** run the PoC scripts and DAST scans strictly against your own local instance (`http://127.0.0.1:8000`) or an isolated CI runner.
- **Synthetic data only:** all users, tickets, tokens, and API key patterns in the `vulnerable` branch are fake and generated purely for educational/demonstration purposes.
- **Branch separation:**
  - `main`: hardened implementation (default branch) — expected to pass all tests and DevSecOps gates.
  - `vulnerable`: intentionally flawed branch — opened as a Pull Request to demonstrate failing Security Gates (SAST, Secrets Detection, SCA, DAST, and security unit tests).

## Reporting

If you discover an unintended flaw on the hardened `main` branch, please open a GitHub Issue or contact the repository owner via GitHub (`@rogerchahoud`).

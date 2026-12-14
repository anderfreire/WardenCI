<div align="right">
  <strong>English</strong> · <a href="README.es.md">Español</a>
</div>

<div align="center">
  <img src="docs/assets/logo.svg" alt="WardenCI" width="96" height="96" />
  <h1>WardenCI</h1>
  <p>
    <strong>DevSecOps Security Gate for CI/CD pipelines combining SCA (OSV.dev), DLP/LOPDP checks, and AST-based SAST.</strong><br />
    Built on the Python 3.12 standard library with automated Markdown, JSON, and SARIF 2.1.0 reporting.
  </p>
  <p>
    <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" />
    <img alt="SARIF 2.1.0" src="https://img.shields.io/badge/SARIF-2.1.0-0EA5E9?style=flat-square" />
    <img alt="Compliance" src="https://img.shields.io/badge/Compliance-OWASP%20%7C%20ISO%2027001%20%7C%20NIST%20%7C%20LOPDP-10B981?style=flat-square" />
    <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-0F172A?style=flat-square" />
  </p>
  <p>
    <a href="#technical-overview">Overview</a> •
    <a href="#architecture">Architecture</a> •
    <a href="#engineering-decisions">Engineering Decisions</a> •
    <a href="#security-privacy--compliance-mapping">Security & Mapping</a> •
    <a href="#local-development--testing">Testing</a> •
    <a href="#license">License</a>
  </p>
</div>

---

## Technical Overview

**WardenCI** enforces automated security and data-privacy controls in CI/CD before vulnerable code, insecure configurations, or regulated personal data reach protected branches:

1. **CI/CD & Local Trigger:** Runs on Pull Requests / Merge Requests (GitHub Actions, GitLab CI) or pre-commit via a Bash hook (`.githooks/pre-commit`).
2. **Three-Layer Inspection:** Evaluates pinned dependencies (`requirements.txt`, `package.json`) against **OSV.dev**, scans source and config files for PII/secrets, and runs **AST-based SAST** on Python alongside `Dockerfile` checks.
3. **Compliance Traceability:** Maps every finding to **OWASP Top 10 / API Top 10**, **ISO/IEC 27001:2022**, **NIST CSF 2.0**, and **LOPDP (Ecuador)**.
4. **Deterministic Gate Verdict:** Generates `report.md`, `report.json`, and `report.sarif`; exits with code `1` if any finding meets or exceeds `fail_on` in `wardenci.yml`, or `0` otherwise.

---

## Architecture

The core engine (`wardenci.py`) uses a zero-runtime-dependency modular design separating policy loading (`wardenci.yml`), relative-path file traversal, independent scanners (`scan_sca`, `scan_dlp`, `scan_sast`, `scan_docker`), and report serializers.

```text
.
├── wardenci.py                   # Core engine (CLI, AST SAST, DLP, OSV.dev SCA, reporters)
├── wardenci.yml                  # Declarative policy (fail_on threshold, modules, excludes)
├── Dockerfile                    # python:3.12-slim image running as non-root user
├── .github/workflows/wardenci.yml# GitHub Actions workflow + artifact & SARIF upload
├── .gitlab-ci.yml                # GitLab CI security stage job
├── .githooks/pre-commit          # Bash pre-commit hook scanning staged files offline
├── examples/                     # Controlled vulnerable target (synthetic ID, CVEs, SAST)
├── tests/test_wardenci.py        # Unit and integration test suite (unittest)
└── docs/assets/logo.svg          # Vector project emblem
```

```mermaid
flowchart LR
    A["git push / PR"] --> B["CI/CD (GitHub / GitLab)"]
    B --> C["wardenci.py + wardenci.yml"]
    C --> D["SCA: OSV.dev Batch API"]
    C --> E["DLP: Modulo-10 ID + Secrets"]
    C --> F["AST SAST + Docker Checks"]
    D --> G["Compliance Mapping + Masking"]
    E --> G
    F --> G
    G --> H["report.md / report.json / report.sarif"]
    H --> I{"Severity >= fail_on?"}
    I -- "Yes" --> J["exit code 1 (Block PR)"]
    I -- "No" --> K["exit code 0 (Pass)"]
```

---

## Engineering Decisions

* **AST-based Python SAST (`ast.walk()`) over regex:** Python rules (`eval`/`exec`, `subprocess(..., shell=True)`, `verify=False`, `DEBUG = True`, `0.0.0.0`, f-string/concatenated SQL) inspect the Abstract Syntax Tree rather than raw lines, eliminating false positives in comments and rule metadata strings.
* **Algorithmic Ecuadorian ID validation (Modulo 10):** `is_valid_ec_cedula()` enforces exact 10-digit boundaries, valid province codes (`01`–`24` or `30`), third digit `< 6`, and the official `(2, 1, 2, 1, 2, 1, 2, 1, 2)` check-digit formula to avoid false positives on random 10-digit numbers.
* **Pre-persistence evidence masking:** `mask_value()` redacts sensitive tokens and PII (`1710****65`, `ghp_****cd`) before constructing a `Finding`, preventing secondary leaks in CI logs or generated reports.
* **Batched OSV.dev queries with `--offline` fallback:** `scan_sca()` batches all parsed dependencies into a single `POST /v1/querybatch` request and fetches details for up to 15 unique advisories, degrading gracefully on network errors or `--offline` execution.
* **Stdlib YAML subset fallback:** `load_config()` uses `PyYAML` when available and falls back to a built-in stdlib parser so the gate runs without `pip install` in minimal containers or local hooks.

---

## Security, Privacy & Compliance Mapping

| Rule | Category | Base Severity | Mapped Frameworks |
| :--- | :--- | :--- | :--- |
| `DLP-EC-001` | DLP / LOPDP | `HIGH` | OWASP `A01:2021` / `API3:2023` · ISO `A.8.12`, `A.5.34` · NIST `PR.DS-01` · LOPDP Art. 10, 37 |
| `DLP-PII-002` | DLP / LOPDP | `MEDIUM` | OWASP `A01:2021` · ISO `A.8.12`, `A.5.34` · NIST `PR.DS-01` · LOPDP Art. 10 |
| `DLP-SEC-003` | Secrets | `CRITICAL` / `HIGH` | OWASP `A02:2021` / `API2:2023` · ISO `A.8.24`, `A.8.12` · NIST `PR.AA-01` · LOPDP Art. 37 |
| `SCA-OSV-001` | Dependencies | `HIGH` (via CVSS/OSV) | OWASP `A06:2021` · ISO `A.8.8` · NIST `ID.RA-01` · LOPDP Art. 37 |
| `SAST-001`..`005` | Python AST | `HIGH` / `MEDIUM` | OWASP `A02`/`A03`/`A05:2021` · ISO `A.8.28`, `A.8.24`, `A.8.9` · NIST `DE.CM-09`, `PR.DS-02` |
| `DOCKER-001`..`002` | Containers | `MEDIUM` / `LOW` | OWASP `A05`/`A06:2021` · ISO `A.8.9`, `A.8.8` · NIST `PR.AA-05`, `ID.RA-01` |

### Known Limitations

* **`requirements.txt` version resolution:** Only exact `==` pinned versions are queried against OSV.dev; open version ranges (`>=`, `~=`) are skipped.
* **SAST scope:** AST inspection is intraprocedural (per-file) and does not perform cross-module taint analysis.
* **Local ID validation:** Covers 10-digit Ecuadorian national IDs (cédulas); 13-digit RUC numbers are not validated.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| Engine & CLI | Python 3.12 (stdlib: `ast`, `re`, `json`, `urllib`, `argparse`, `dataclasses`) |
| Vulnerability Feed | OSV.dev REST API (`querybatch` & `vulns`) |
| CI/CD & Automation | GitHub Actions, GitLab CI, Bash (`pre-commit` hook) |
| Container | Docker (`python:3.12-slim`, non-root `wardenci` user) |
| Output Formats | Markdown, JSON, SARIF v2.1.0 |

---

## Local Development & Testing

```bash
# 1. Run unit and integration tests
python3 -m unittest discover -s tests -v

# 2. Verify gate failure against the controlled vulnerable target (exits with 1)
python3 wardenci.py --target examples --config wardenci.yml --out-dir /tmp/wardenci-e2e

# 3. Run clean scan on the repository root (exits with 0)
python3 wardenci.py --target . --config wardenci.yml --out-dir /tmp/wardenci-clean

# 4. Enable local pre-commit hook
git config core.hooksPath .githooks
```

Container usage:

```bash
docker build -t wardenci:1.0 .
docker run --rm -v "$(pwd):/workspace" wardenci:1.0 --target /workspace --config /app/wardenci.yml
```

---

## License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for details.

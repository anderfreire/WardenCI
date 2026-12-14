#!/usr/bin/env python3
"""WardenCI: CI/CD Security Gate, SCA (OSV.dev), DLP/LOPDP & Mini-SAST scanner."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
TEXT_EXTS = {".py", ".js", ".ts", ".json", ".yml", ".yaml", ".env", ".txt", ".md", ".cfg", ".ini", ".sql"}

RULE_META: dict[str, dict[str, str]] = {
    "DLP-EC-001": {
        "title": "Ecuadorian National ID (Cédula) Exposed",
        "severity": "HIGH",
        "category": "DLP/LOPDP",
        "remediation": "Remove PII from source code; use synthetic test fixtures or Vault/KMS.",
        "owasp": "A01:2021 / API3:2023",
        "iso27001": "A.8.12 / A.5.34",
        "nist_csf": "PR.DS-01",
        "lopdp": "Art. 10 & Art. 37 (Confidencialidad y Seguridad)",
    },
    "DLP-PII-002": {
        "title": "Email Address (PII) Exposed in Code",
        "severity": "MEDIUM",
        "category": "DLP/LOPDP",
        "remediation": "Replace real email addresses with RFC 2606 placeholders (example.com).",
        "owasp": "A01:2021",
        "iso27001": "A.8.12 / A.5.34",
        "nist_csf": "PR.DS-01",
        "lopdp": "Art. 10 (Protección de Datos Personales)",
    },
    "DLP-SEC-003": {
        "title": "Hardcoded Secret, Token, or Private Key",
        "severity": "CRITICAL",
        "category": "DLP/LOPDP",
        "remediation": "Revoke exposed credential immediately and inject via CI/CD secrets or env vars.",
        "owasp": "A02:2021 / API2:2023",
        "iso27001": "A.8.24 / A.8.12",
        "nist_csf": "PR.AA-01",
        "lopdp": "Art. 37 (Medidas Técnicas de Seguridad)",
    },
    "SCA-OSV-001": {
        "title": "Vulnerable Third-Party Dependency (CVE/GHSA)",
        "severity": "HIGH",
        "category": "SCA",
        "remediation": "Upgrade the affected package to a patched version.",
        "owasp": "A06:2021",
        "iso27001": "A.8.8",
        "nist_csf": "ID.RA-01",
        "lopdp": "Art. 37 (Gestión de Vulnerabilidades)",
    },
    "SAST-001": {
        "title": "Dangerous Dynamic Code Execution (eval/exec)",
        "severity": "HIGH",
        "category": "SAST",
        "remediation": "Avoid eval()/exec(); use ast.literal_eval() or explicit dispatch maps.",
        "owasp": "A03:2021",
        "iso27001": "A.8.28",
        "nist_csf": "DE.CM-09",
        "lopdp": "Art. 37 (Codificación Segura)",
    },
    "SAST-002": {
        "title": "Command Injection Risk (subprocess shell=True)",
        "severity": "HIGH",
        "category": "SAST",
        "remediation": "Pass argument list to subprocess.run(..., shell=False).",
        "owasp": "A03:2021",
        "iso27001": "A.8.28",
        "nist_csf": "DE.CM-09",
        "lopdp": "Art. 37 (Codificación Segura)",
    },
    "SAST-003": {
        "title": "TLS Certificate Verification Disabled (verify=False)",
        "severity": "HIGH",
        "category": "SAST",
        "remediation": "Enable TLS verification (verify=True) and configure trusted CA bundle.",
        "owasp": "A02:2021 / API8:2023",
        "iso27001": "A.8.24",
        "nist_csf": "PR.DS-02",
        "lopdp": "Art. 37 (Seguridad en Tránsito)",
    },
    "SAST-004": {
        "title": "Potential SQL Injection via String Interpolation",
        "severity": "HIGH",
        "category": "SAST",
        "remediation": "Use parameterized queries / ORM bindings instead of f-strings or concatenation.",
        "owasp": "A03:2021 / API8:2023",
        "iso27001": "A.8.28",
        "nist_csf": "DE.CM-09",
        "lopdp": "Art. 37 (Prevención de Acceso No Autorizado)",
    },
    "SAST-005": {
        "title": "Insecure Debug or Wildcard Bind Configuration",
        "severity": "MEDIUM",
        "category": "SAST",
        "remediation": "Disable DEBUG in production and bind to specific interfaces behind a proxy.",
        "owasp": "A05:2021 / API8:2023",
        "iso27001": "A.8.9",
        "nist_csf": "PR.IP-01",
        "lopdp": "Art. 37 (Configuración Segura)",
    },
    "DOCKER-001": {
        "title": "Container Runs as Root User",
        "severity": "MEDIUM",
        "category": "DOCKER",
        "remediation": "Add a dedicated non-root USER instruction in the Dockerfile.",
        "owasp": "A05:2021",
        "iso27001": "A.8.9",
        "nist_csf": "PR.AA-05",
        "lopdp": "Art. 37 (Principio de Mínimo Privilegio)",
    },
    "DOCKER-002": {
        "title": "Unpinned Container Base Image (:latest)",
        "severity": "LOW",
        "category": "DOCKER",
        "remediation": "Pin base image to an immutable version tag or SHA256 digest.",
        "owasp": "A06:2021",
        "iso27001": "A.8.8",
        "nist_csf": "ID.RA-01",
        "lopdp": "Art. 37 (Control de Cambios)",
    },
}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    file: str
    line: int
    evidence: str
    remediation: str
    owasp: str
    iso27001: str
    nist_csf: str
    lopdp: str


def make_finding(rule_id: str, file: str, line: int, evidence: str, **overrides: Any) -> Finding:
    meta = {**RULE_META[rule_id], **overrides}
    return Finding(rule_id=rule_id, file=file, line=line, evidence=evidence, **meta)


def mask_value(value: str) -> str:
    clean = value.strip()
    if len(clean) <= 6:
        return "***"
    return f"{clean[:4]}****{clean[-2:]}"


def is_valid_ec_cedula(digits: str) -> bool:
    """Validate an Ecuadorian 10-digit cédula using province, 3rd digit, and Modulo 10."""
    if not re.fullmatch(r"\d{10}", digits):
        return False
    province = int(digits[:2])
    if not (1 <= province <= 24 or province == 30):
        return False
    if int(digits[2]) >= 6:
        return False
    coeffs = (2, 1, 2, 1, 2, 1, 2, 1, 2)
    total = 0
    for idx, coeff in enumerate(coeffs):
        prod = int(digits[idx]) * coeff
        total += prod - 9 if prod >= 10 else prod
    verifier = (10 - (total % 10)) % 10
    return verifier == int(digits[9])


def load_config(config_path: Path | None) -> dict[str, Any]:
    default: dict[str, Any] = {
        "fail_on": "HIGH",
        "exclude": [".git", ".github", "venv", ".venv", "node_modules", "__pycache__", "tests"],
        "modules": {"sca": True, "dlp": True, "sast": True, "docker": True},
        "outputs": ["report.md", "report.json", "report.sarif"],
    }
    if not config_path or not config_path.exists():
        return default
    raw = config_path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore
        parsed = yaml.safe_load(raw) or {}
        return {**default, **parsed}
    except ImportError:
        pass

    # Lightweight stdlib YAML subset parser (scalars, booleans, flat lists, 1-level dicts)
    cfg: dict[str, Any] = {**default, "modules": dict(default["modules"])}
    section: str | None = None
    for line in raw.splitlines():
        stripped = line.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip())
        text = stripped.strip()
        if indent == 0 and ":" in text:
            key, val = [p.strip() for p in text.split(":", 1)]
            if not val:
                section = key
                if key == "exclude" or key == "outputs":
                    cfg[key] = []
            else:
                section = None
                cfg[key] = val.strip("'\"")
        elif indent > 0 and section in ("exclude", "outputs") and text.startswith("- "):
            cfg[section].append(text[2:].strip().strip("'\""))
        elif indent > 0 and section == "modules" and ":" in text:
            k, v = [p.strip() for p in text.split(":", 1)]
            cfg["modules"][k] = v.lower() == "true"
    return cfg


def iter_target_files(target: Path, excludes: list[str]) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    exclude_set = set(excludes)
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(target).parts
        if any(part in exclude_set for part in rel_parts):
            continue
        if path.name.startswith("report."):
            continue
        files.append(path)
    return files


def scan_dlp(file_path: Path, rel: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    secret_patterns = [
        (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "CRITICAL"),
        (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "CRITICAL"),
        (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "CRITICAL"),
        (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "HIGH"),
        (re.compile(r"(?i)\b(?:password|passwd|api_key|secret_key|auth_token)\s*[:=]\s*['\"][^'\"]{6,}['\"]"), "HIGH"),
    ]
    cedula_re = re.compile(r"(?<!\d)\d{10}(?!\d)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    for idx, line in enumerate(lines, start=1):
        for match in cedula_re.finditer(line):
            if is_valid_ec_cedula(match.group(0)):
                findings.append(make_finding("DLP-EC-001", rel, idx, mask_value(match.group(0))))
        for match in email_re.finditer(line):
            email = match.group(0)
            if not email.endswith(("@example.com", "@example.org")):
                findings.append(make_finding("DLP-PII-002", rel, idx, mask_value(email)))
        for pat, sev in secret_patterns:
            match = pat.search(line)
            if match:
                findings.append(make_finding("DLP-SEC-003", rel, idx, mask_value(match.group(0)), severity=sev))
                break
    return findings


def _is_sql_text(text: str) -> bool:
    return bool(re.search(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b", text, re.IGNORECASE))


def scan_sast(file_path: Path, rel: str, lines: list[str]) -> list[Finding]:
    if file_path.suffix != ".py":
        return []
    source = "\n".join(lines)
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    def add(rule_id: str, node: ast.AST) -> None:
        lineno = getattr(node, "lineno", 1)
        if (rule_id, lineno) in seen:
            return
        seen.add((rule_id, lineno))
        snippet = lines[lineno - 1].strip()[:80] if 0 < lineno <= len(lines) else rule_id
        findings.append(make_finding(rule_id, rel, lineno, snippet))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                add("SAST-001", node)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "subprocess":
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            add("SAST-002", node)
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    add("SAST-003", node)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "DEBUG":
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        add("SAST-005", node)
        elif isinstance(node, ast.Constant) and node.value == "0.0.0.0":
            add("SAST-005", node)
        elif isinstance(node, ast.JoinedStr):
            parts = [v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
            if _is_sql_text("".join(parts)):
                add("SAST-004", node)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) and _is_sql_text(node.left.value):
                add("SAST-004", node)

    return findings


def scan_docker(file_path: Path, rel: str, lines: list[str]) -> list[Finding]:
    if file_path.name != "Dockerfile" and file_path.suffix != ".dockerfile":
        return []
    findings: list[Finding] = []
    has_non_root_user = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^FROM\s+\S+:latest\b", stripped, re.IGNORECASE):
            findings.append(make_finding("DOCKER-002", rel, idx, stripped))
        if re.match(r"^USER\s+root\b", stripped, re.IGNORECASE):
            findings.append(make_finding("DOCKER-001", rel, idx, stripped))
        elif re.match(r"^USER\s+\S+", stripped, re.IGNORECASE):
            has_non_root_user = True
    if not has_non_root_user and not any(f.rule_id == "DOCKER-001" for f in findings):
        findings.append(make_finding("DOCKER-001", rel, 1, "Missing non-root USER instruction"))
    return findings


def parse_dependencies(files: list[Path], root: Path) -> list[tuple[str, str, str, str, int]]:
    deps: list[tuple[str, str, str, str, int]] = []
    for path in files:
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        if path.name == "requirements.txt":
            for idx, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                clean = line.split("#", 1)[0].strip()
                match = re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)", clean)
                if match:
                    deps.append(("PyPI", match.group(1), match.group(2), rel, idx))
        elif path.name == "package.json":
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            for section in ("dependencies", "devDependencies"):
                for pkg, ver in (data.get(section) or {}).items():
                    clean_ver = str(ver).lstrip("^~>=< ")
                    if re.match(r"^\d+\.\d+", clean_ver):
                        deps.append(("npm", pkg, clean_ver, rel, 1))
    return deps


def _osv_post(url: str, payload: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "WardenCI/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _osv_get_vuln(vuln_id: str) -> dict[str, Any]:
    req = urllib.request.Request(
        f"https://api.osv.dev/v1/vulns/{vuln_id}",
        headers={"User-Agent": "WardenCI/1.0"},
    )
    with urllib.request.urlopen(req, timeout=6) as resp:
        return json.loads(resp.read().decode("utf-8"))


def map_cvss_severity(vuln_data: dict[str, Any]) -> str:
    db_sev = (vuln_data.get("database_specific") or {}).get("severity", "").upper()
    if db_sev in SEVERITY_RANK:
        return db_sev
    for sev in vuln_data.get("severity", []):
        score_str = str(sev.get("score", ""))
        if score_str.startswith("CVSS:"):
            return "HIGH"
    return "HIGH"


def scan_sca(files: list[Path], root: Path, offline: bool = False) -> list[Finding]:
    deps = parse_dependencies(files, root)
    if not deps or offline:
        return []
    queries = [{"package": {"ecosystem": eco, "name": pkg}, "version": ver} for eco, pkg, ver, _, _ in deps]
    try:
        batch_resp = _osv_post("https://api.osv.dev/v1/querybatch", {"queries": queries})
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"[WardenCI] Warning: OSV.dev query failed ({exc}); skipping SCA.", file=sys.stderr)
        return []

    findings: list[Finding] = []
    vuln_cache: dict[str, dict[str, Any]] = {}
    for dep, res in zip(deps, batch_resp.get("results", [])):
        eco, pkg, ver, rel, line = dep
        vulns = res.get("vulns") or []
        if not vulns:
            continue
        top_id = vulns[0]["id"]
        if top_id not in vuln_cache and len(vuln_cache) < 15:
            try:
                vuln_cache[top_id] = _osv_get_vuln(top_id)
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
                vuln_cache[top_id] = {}
        details = vuln_cache.get(top_id, {})
        severity = map_cvss_severity(details) if details else "HIGH"
        cve_aliases = [a for a in details.get("aliases", []) if a.startswith("CVE-")]
        display_id = cve_aliases[0] if cve_aliases else top_id
        findings.append(
            make_finding(
                "SCA-OSV-001",
                rel,
                line,
                f"{pkg}=={ver} ({eco}) -> {display_id} (+{max(0, len(vulns) - 1)} more)",
                severity=severity,
            )
        )
    return findings


def run_scan(target: Path, config: dict[str, Any], offline: bool = False) -> list[Finding]:
    files = iter_target_files(target, config.get("exclude", []))
    modules = config.get("modules", {})
    findings: list[Finding] = []

    if modules.get("sca", True):
        findings.extend(scan_sca(files, target, offline=offline))

    for file_path in files:
        if file_path.suffix not in TEXT_EXTS and file_path.name != "Dockerfile":
            continue
        rel = str(file_path.relative_to(target)) if target.is_dir() else file_path.name
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        if modules.get("dlp", True):
            findings.extend(scan_dlp(file_path, rel, lines))
        if modules.get("sast", True):
            findings.extend(scan_sast(file_path, rel, lines))
        if modules.get("docker", True):
            findings.extend(scan_docker(file_path, rel, lines))

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file, f.line))
    return findings


def evaluate_gate(findings: list[Finding], fail_on: str) -> bool:
    threshold = SEVERITY_RANK.get(fail_on.upper(), 3)
    return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)


def write_reports(findings: list[Finding], fail_on: str, out_dir: Path, outputs: list[str]) -> bool:
    failed = evaluate_gate(findings, fail_on)
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in SEVERITY_RANK}
    lopdp_hits = sum(1 for f in findings if f.category == "DLP/LOPDP")
    status = "FAIL" if failed else "PASS"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if "report.md" in outputs:
        md_lines = [
            "# WardenCI Security & Compliance Report",
            "",
            f"- **Gate Status:** `{status}` (Threshold: `{fail_on}`)",
            f"- **Generated:** {timestamp}",
            f"- **Total Findings:** {len(findings)} "
            f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})",
            f"- **LOPDP / PII Exposure:** {lopdp_hits} finding(s)",
            "",
            "## Findings & Compliance Mapping",
            "",
            "| Severity | Rule | Location | Evidence (Masked) | OWASP | ISO 27001 | NIST CSF 2.0 | LOPDP |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for f in findings:
            md_lines.append(
                f"| **{f.severity}** | `{f.rule_id}` | `{f.file}:{f.line}` | `{f.evidence}` | "
                f"{f.owasp} | {f.iso27001} | {f.nist_csf} | {f.lopdp} |"
            )
        if not findings:
            md_lines.append("| INFO | - | - | No security or compliance issues detected | - | - | - | - |")
        (out_dir / "report.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    if "report.json" in outputs:
        payload = {
            "status": status,
            "fail_on": fail_on,
            "generated_at": timestamp,
            "summary": {"total": len(findings), "counts": counts, "lopdp_findings": lopdp_hits},
            "findings": [asdict(f) for f in findings],
        }
        (out_dir / "report.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if "report.sarif" in outputs:
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "WardenCI",
                            "version": "1.0.0",
                            "rules": [
                                {"id": rid, "shortDescription": {"text": meta["title"]}}
                                for rid, meta in RULE_META.items()
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": f.rule_id,
                            "level": SARIF_LEVEL.get(f.severity, "warning"),
                            "message": {"text": f"{f.title}. Remediation: {f.remediation}"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": f.file},
                                        "region": {"startLine": f.line},
                                    }
                                }
                            ],
                        }
                        for f in findings
                    ],
                }
            ],
        }
        (out_dir / "report.sarif").write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    return failed


def main() -> int:
    parser = argparse.ArgumentParser(description="WardenCI CI/CD Security & LOPDP Compliance Gate")
    parser.add_argument("--target", default=".", help="Directory or file to scan")
    parser.add_argument("--config", default="wardenci.yml", help="Path to wardenci.yml policy")
    parser.add_argument("--out-dir", default=".", help="Directory to write report artifacts")
    parser.add_argument("--offline", action="store_true", help="Skip remote OSV.dev queries")
    args = parser.parse_args()

    target = Path(args.target).resolve()
    config = load_config(Path(args.config) if args.config else None)
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    findings = run_scan(target, config, offline=args.offline)
    failed = write_reports(findings, config["fail_on"], out_dir, config.get("outputs", []))
    status = "FAIL" if failed else "PASS"
    print(f"[WardenCI] Status: {status} | Findings: {len(findings)} | Fail-On: {config['fail_on']}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

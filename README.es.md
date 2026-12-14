<div align="right">
  <a href="README.md">English</a> · <strong>Español</strong>
</div>

<div align="center">
  <img src="docs/assets/logo.svg" alt="WardenCI" width="96" height="96" />
  <h1>WardenCI</h1>
  <p>
    <strong>Security Gate DevSecOps para pipelines CI/CD con auditoría SCA (OSV.dev), DLP/LOPDP y análisis estático AST.</strong><br />
    Construido íntegramente sobre la biblioteca estándar de Python 3.12 con exportación a Markdown, JSON y SARIF 2.1.0.
  </p>
  <p>
    <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" />
    <img alt="SARIF 2.1.0" src="https://img.shields.io/badge/SARIF-2.1.0-0EA5E9?style=flat-square" />
    <img alt="Compliance" src="https://img.shields.io/badge/Compliance-OWASP%20%7C%20ISO%2027001%20%7C%20NIST%20%7C%20LOPDP-10B981?style=flat-square" />
    <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-0F172A?style=flat-square" />
  </p>
  <p>
    <a href="#visión-técnica">Visión Técnica</a> •
    <a href="#arquitectura">Arquitectura</a> •
    <a href="#decisiones-de-ingeniería">Decisiones de Ingeniería</a> •
    <a href="#seguridad-privacidad-y-mapeo">Seguridad y Mapeo</a> •
    <a href="#desarrollo-local-y-pruebas">Pruebas</a> •
    <a href="#licencia">Licencia</a>
  </p>
</div>

---

## Visión Técnica

**WardenCI** actúa como compuerta automatizada (*Security Gate*) en integración continua para impedir que vulnerabilidades conocidas, malas prácticas OWASP o datos personales regulados lleguen a ramas principales:

1. **Disparador en CI/CD o local:** Se ejecuta en Pull Requests / Merge Requests (GitHub Actions, GitLab CI) o antes del commit mediante hook en Bash (`.githooks/pre-commit`).
2. **Inspección en tres capas:** Evalúa dependencias declaradas (`requirements.txt`, `package.json`) contra **OSV.dev**, busca PII/secretos en código y archivos de configuración, y analiza código Python con **AST** junto a reglas sobre `Dockerfile`.
3. **Normalización y trazabilidad normativa:** Cada hallazgo recibe severidad, remediación concreta y mapeo a **OWASP Top 10 / API Top 10**, **ISO/IEC 27001:2022**, **NIST CSF 2.0** y **LOPDP (Ecuador)**.
4. **Veredicto determinista:** Genera `report.md`, `report.json` y `report.sarif`; retorna `exit code 1` si algún hallazgo iguala o supera `fail_on` en `wardenci.yml`, o `exit code 0` en caso contrario.

---

## Arquitectura

El núcleo (`wardenci.py`) sigue una arquitectura modular de cero dependencias obligatorias en tiempo de ejecución, separando la carga de política (`wardenci.yml`), el recorrido de archivos con exclusiones relativas, los escáneres independientes (`scan_sca`, `scan_dlp`, `scan_sast`, `scan_docker`) y los formateadores de salida.

```text
.
├── wardenci.py                   # Motor principal (CLI, AST SAST, DLP, SCA OSV.dev, reportes)
├── wardenci.yml                  # Política declarativa (fail_on, módulos activos, exclusiones)
├── Dockerfile                    # Imagen python:3.12-slim ejecutando con usuario no-root
├── .github/workflows/wardenci.yml# Pipeline GitHub Actions + subida de artefactos y SARIF
├── .gitlab-ci.yml                # Job equivalente para GitLab CI
├── .githooks/pre-commit          # Hook Bash para validación local sobre archivos en staging
├── examples/                     # Blanco vulnerable controlado (cédula sintética, CVEs, SAST)
├── tests/test_wardenci.py        # Suite unitaria y de integración (unittest)
└── docs/assets/logo.svg          # Isotipo vectorial del proyecto
```

```mermaid
flowchart LR
    A["git push / PR"] --> B["CI/CD (GitHub / GitLab)"]
    B --> C["wardenci.py + wardenci.yml"]
    C --> D["SCA: OSV.dev Batch API"]
    C --> E["DLP: Módulo 10 EC + Secretos"]
    C --> F["AST SAST + Docker Checks"]
    D --> G["Mapeo Normativo + Enmascaramiento"]
    E --> G
    F --> G
    G --> H["report.md / report.json / report.sarif"]
    H --> I{"Severidad >= fail_on?"}
    I -- "Sí" --> J["exit code 1 (Bloquea PR)"]
    I -- "No" --> K["exit code 0 (Aprueba)"]
```

---

## Decisiones de Ingeniería

* **SAST basado en `ast.walk()` en lugar de expresiones regulares:** Las reglas sobre código Python (`eval`/`exec`, `subprocess(..., shell=True)`, `verify=False`, `DEBUG = True`, `0.0.0.0`, SQL por `JoinedStr` o concatenación) inspeccionan el árbol sintáctico abstracto. Esto elimina falsos positivos en comentarios y cadenas de documentación (por ejemplo, cuando el escáner se analiza a sí mismo).
* **Validación algorítmica de cédula ecuatoriana (Módulo 10):** `is_valid_ec_cedula()` verifica longitud exacta de 10 dígitos sin dígitos adyacentes, código de provincia (`01`–`24` o `30`), tercer dígito `< 6` y dígito verificador con coeficientes `(2, 1, 2, 1, 2, 1, 2, 1, 2)`. Reduce falsos positivos frente a identificadores numéricos aleatorios.
* **Enmascaramiento previo a la persistencia:** `mask_value()` trunca el valor central (`1710****65`, `ghp_****cd`) antes de construir el `Finding`, evitando que los reportes o logs de CI reproduzcan el dato sensible.
* **Consultas en lote a OSV.dev con modo `--offline`:** `scan_sca()` agrupa todas las dependencias en una única petición `POST /v1/querybatch` y consulta detalles de hasta 15 vulnerabilidades únicas, degradando con advertencia en `stderr` si falla la red o si se ejecuta `--offline`.
* **Parser YAML integrado sin dependencias:** `load_config()` intenta usar `PyYAML` si está instalado y recurre a un parser propio en stdlib para mantener ejecución inmediata en contenedores mínimos o hooks locales.

---

## Seguridad, Privacidad y Mapeo

| Regla | Categoría | Severidad Base | Estándares Mapeados |
| :--- | :--- | :--- | :--- |
| `DLP-EC-001` | DLP / LOPDP | `HIGH` | OWASP `A01:2021` / `API3:2023` · ISO `A.8.12`, `A.5.34` · NIST `PR.DS-01` · LOPDP Art. 10, 37 |
| `DLP-PII-002` | DLP / LOPDP | `MEDIUM` | OWASP `A01:2021` · ISO `A.8.12`, `A.5.34` · NIST `PR.DS-01` · LOPDP Art. 10 |
| `DLP-SEC-003` | Secretos | `CRITICAL` / `HIGH` | OWASP `A02:2021` / `API2:2023` · ISO `A.8.24`, `A.8.12` · NIST `PR.AA-01` · LOPDP Art. 37 |
| `SCA-OSV-001` | Dependencias | `HIGH` (vía CVSS/OSV) | OWASP `A06:2021` · ISO `A.8.8` · NIST `ID.RA-01` · LOPDP Art. 37 |
| `SAST-001`..`005` | AST Python | `HIGH` / `MEDIUM` | OWASP `A02`/`A03`/`A05:2021` · ISO `A.8.28`, `A.8.24`, `A.8.9` · NIST `DE.CM-09`, `PR.DS-02` |
| `DOCKER-001`..`002` | Contenedores | `MEDIUM` / `LOW` | OWASP `A05`/`A06:2021` · ISO `A.8.9`, `A.8.8` · NIST `PR.AA-05`, `ID.RA-01` |

### Limitaciones Conocidas

* **Resolución de versiones en `requirements.txt`:** El parser actual evalúa dependencias fijadas con `==`; rangos abiertos (`>=`, `~=`) no se consultan contra OSV.dev.
* **Alcance del SAST:** El análisis AST opera archivo por archivo (intraprocedural) y no realiza *taint analysis* entre módulos.
* **Validación de identidad local:** Cubre cédulas ecuatorianas de persona natural (10 dígitos); no incluye RUC (13 dígitos).

---

## Stack Tecnológico

| Capa | Tecnología |
| :--- | :--- |
| Motor y CLI | Python 3.12 (stdlib: `ast`, `re`, `json`, `urllib`, `argparse`, `dataclasses`) |
| Base de Vulnerabilidades | OSV.dev REST API (`querybatch` y `vulns`) |
| CI/CD y Automatización | GitHub Actions, GitLab CI, Bash (`pre-commit` hook) |
| Contenedor | Docker (`python:3.12-slim`, usuario no-root `wardenci`) |
| Formatos de Salida | Markdown, JSON, SARIF v2.1.0 |

---

## Desarrollo Local y Pruebas

```bash
# 1. Ejecutar suite de pruebas unitarias
python3 -m unittest discover -s tests -v

# 2. Probar bloqueo del gate sobre el blanco vulnerable controlado (retorna exit code 1)
python3 wardenci.py --target examples --config wardenci.yml --out-dir /tmp/wardenci-e2e

# 3. Ejecutar escaneo limpio sobre la raíz del proyecto (retorna exit code 0)
python3 wardenci.py --target . --config wardenci.yml --out-dir /tmp/wardenci-clean

# 4. Activar el hook pre-commit localmente
git config core.hooksPath .githooks
```

Ejecución en contenedor:

```bash
docker build -t wardenci:1.0 .
docker run --rm -v "$(pwd):/workspace" wardenci:1.0 --target /workspace --config /app/wardenci.yml
```

---

## Licencia

Distribuido bajo la **Licencia MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.

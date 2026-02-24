# Cryptographic Misuse Detector — CMPE209 Project 6

A static analysis tool that detects cryptographic implementation errors in source code using two parallel approaches:
1. **LLM-based analysis** via Google Gemini 2.0 Flash
2. **Rule-based analysis** via Semgrep with custom YAML rules

Results are compared with precision/recall/F1 metrics. Findings are categorized by severity and mapped to OWASP/CWE standards.

---

## Vulnerability Coverage

| ID | Type | CWE | OWASP | Severity |
|----|------|-----|-------|----------|
| 1 | `hardcoded_key` | CWE-321 | A02:2021 | CRITICAL |
| 2 | `weak_algorithm` | CWE-327 | A02:2021 | HIGH |
| 3 | `ecb_mode` | CWE-327 | A02:2021 | HIGH |
| 4 | `iv_reuse` | CWE-329 | A02:2021 | HIGH |
| 5 | `insecure_random` | CWE-338 | A02:2021 | MEDIUM |
| 6 | `insufficient_key_length` | CWE-326 | A02:2021 | MEDIUM |

---

## Prerequisites

- Python 3.9+
- Semgrep (optional, auto-detected)
- Google Gemini API key (free tier at [aistudio.google.com](https://aistudio.google.com))

---

## Installation

```bash
# Clone / download the repository
git clone <repo-url>
cd /cryptographic-misuse-detector

# Install Python dependencies
pip install -r requirements.txt

# Configure API key
cp .env.example .env
# Edit .env and paste your Google Gemini API key
```

---

## Usage

```bash
# Run both scanners on all samples (default)
python -m scanner.main --target ./samples --mode both

# LLM only on a single file
python -m scanner.main --target samples/python/vulnerable.py --mode llm

# Semgrep only, Python files
python -m scanner.main --target ./samples --mode semgrep --lang python

# Save JSON report
python -m scanner.main --target ./samples --mode both --output report.json

# JSON console output
python -m scanner.main --target ./samples --mode semgrep --format json
```

### CLI Options

| Flag | Values | Default | Description |
|------|--------|---------|-------------|
| `--target` | path | `./samples` | File or directory to scan |
| `--mode` | `llm`, `semgrep`, `both` | `both` | Which scanner(s) to use |
| `--output` | filename | — | Write JSON report to file |
| `--format` | `table`, `json` | `table` | Console output format |
| `--lang` | `python`, `java`, `go`, `all` | `all` | Language filter |

---

## Sample Output

```
╭─────────────────────────────────────────────────────────────╮
│           Cryptographic Misuse Findings                     │
├────────┬──────────────────────┬──────┬──────────────┬───────┤
│ Tool   │ File                 │ Line │ Vuln Type    │ Sev   │
├────────┼──────────────────────┼──────┼──────────────┼───────┤
│ SEMGREP│ python/vulnerable.py │   10 │ hardcoded_key│ CRIT  │
│ LLM    │ python/vulnerable.py │   14 │ weak_algorithm│ HIGH  │
╰────────┴──────────────────────┴──────┴──────────────┴───────╯
```

---

## Architecture

```
CLI (main.py)
    │
    ├── LLMScanner (llm_scanner.py)       → Gemini API
    │       reads file chunks (150 lines)
    │       returns structured JSON findings
    │
    ├── SemgrepScanner (semgrep_scanner.py) → custom YAML rules
    │       runs subprocess, parses JSON output
    │
    ├── Comparator (comparator.py)
    │       normalizes both result sets
    │       computes precision / recall / F1
    │       uses ground_truth.json as oracle
    │
    └── Reporter (reporter.py)
            rich console tables (findings, metrics, summary)
            JSON export
```

---

## Report Interpretation

**Precision** = fraction of reported findings that are real vulnerabilities (low FP rate).

**Recall** = fraction of real vulnerabilities that were reported (low FN rate).

**F1** = harmonic mean of precision and recall — overall quality score.

**Agreement** = number of vulnerabilities found by *both* tools, indicating high confidence.

Expected results on the sample files:
- Semgrep: high precision (~1.0), recall ~0.7–0.85 (rule coverage varies per language)
- LLM: slightly lower precision (~0.8–0.9), recall ~0.85–0.95 (broader semantic understanding)
- Both tools should find 0 false positives on the `secure.*` files for Semgrep (LLM may produce 1–2 FPs as a known characteristic)

---

## Running Tests

```bash
pytest tests/ -v
```

Tests cover:
- Semgrep detects all 6 vuln types in `vulnerable.py`
- Semgrep produces 0 findings on `secure.py`
- LLM response JSON parsing
- Comparator precision/recall/F1 calculations
- Reporter JSON export

---

## Project Structure

```
CMPE209/
├── .env                          # GOOGLE_API_KEY (git-ignored)
├── .env.example                  # template for teammates
├── .gitignore
├── README.md
├── requirements.txt
├── scanner/
│   ├── __init__.py
│   ├── main.py                   # argparse CLI entry point
│   ├── llm_scanner.py            # Gemini API analysis
│   ├── semgrep_scanner.py        # Semgrep invocation + parse
│   ├── comparator.py             # precision/recall analysis
│   └── reporter.py               # rich tables + JSON export
├── rules/
│   └── semgrep/
│       ├── python_crypto.yaml    # Python Semgrep rules
│       ├── java_crypto.yaml      # Java Semgrep rules
│       └── go_crypto.yaml        # Go Semgrep rules
├── samples/
│   ├── ground_truth.json         # expected findings per file
│   ├── python/
│   │   ├── vulnerable.py
│   │   └── secure.py
│   ├── java/
│   │   ├── Vulnerable.java
│   │   └── Secure.java
│   └── go/
│       ├── vulnerable.go
│       └── secure.go
└── tests/
    └── test_scanner.py
```

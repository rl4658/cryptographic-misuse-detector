"""
Semgrep-based cryptographic misuse scanner.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List

from scanner.llm_scanner import Finding


def _find_semgrep() -> str:
    """Return the semgrep executable path, searching PATH and common Python Scripts dirs."""
    # Check PATH first
    found = shutil.which("semgrep")
    if found:
        return found
    # Fall back: look in the Scripts dir of the running Python
    scripts_dir = Path(sys.executable).parent
    for candidate in [
        scripts_dir / "semgrep.exe",
        scripts_dir / "semgrep",
        scripts_dir / "Scripts" / "semgrep.exe",
        scripts_dir / "Scripts" / "semgrep",
    ]:
        if candidate.exists():
            return str(candidate)
    # Also try sibling Scripts/ (pythoncore layout: bin/ and Scripts/ are siblings)
    sibling_scripts = scripts_dir.parent / "Scripts"
    for candidate in [sibling_scripts / "semgrep.exe", sibling_scripts / "semgrep"]:
        if candidate.exists():
            return str(candidate)
    return "semgrep"  # last resort: let subprocess raise FileNotFoundError

RULES_DIR = Path(__file__).parent.parent / "rules" / "semgrep"

# Map Semgrep severity strings → canonical severity
SEVERITY_MAP = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}

# Map rule IDs → vuln_type (fallback if metadata missing)
RULE_TYPE_MAP = {
    "hardcoded": "hardcoded_key",
    "credential": "hardcoded_key",
    "weak-hash": "weak_algorithm",
    "md5": "weak_algorithm",
    "sha1": "weak_algorithm",
    "sha-1": "weak_algorithm",
    "ecb": "ecb_mode",
    "static-iv": "iv_reuse",
    "insecure-random": "insecure_random",
    "math-random": "insecure_random",
    "new-random": "insecure_random",
    "rand-intn": "insecure_random",
    "insufficient-key": "insufficient_key_length",
    "short-key": "insufficient_key_length",
    "des": "insufficient_key_length",
}


SEMGREP_EXE = _find_semgrep()


def _is_semgrep_available() -> bool:
    try:
        result = subprocess.run(
            [SEMGREP_EXE, "--version"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _infer_vuln_type(rule_id: str, metadata: dict) -> str:
    """Infer vuln_type from metadata or rule ID keywords."""
    if "vuln_type" in metadata:
        return metadata["vuln_type"]
    rule_lower = rule_id.lower()
    for keyword, vtype in RULE_TYPE_MAP.items():
        if keyword in rule_lower:
            return vtype
    return "unknown"


def _normalize_severity(semgrep_sev: str, rule_id: str) -> str:
    """Convert Semgrep severity to canonical severity, adjusting for hardcoded keys."""
    sev = SEVERITY_MAP.get(semgrep_sev.upper(), "MEDIUM")
    # Hardcoded keys are CRITICAL per our taxonomy
    if "hardcoded" in rule_id.lower() and sev == "HIGH":
        sev = "CRITICAL"
    if "hardcoded" in rule_id.lower() and sev in ("MEDIUM", "LOW"):
        sev = "CRITICAL"
    return sev


def scan_path(target_path: str | Path, lang_filter: str = "all") -> List[Finding]:
    """
    Run Semgrep against target_path using custom rules.

    Returns a list of Finding objects.
    Returns [] with a warning if Semgrep is not installed.
    """
    if not _is_semgrep_available():
        print(
            "[Semgrep] semgrep is not installed or not on PATH.\n"
            "          Install with: pip install semgrep\n"
            "          Skipping rule-based scan."
        )
        return []

    target = Path(target_path)
    if not target.exists():
        print(f"[Semgrep] Target path does not exist: {target}")
        return []

    cmd = [
        SEMGREP_EXE,
        "--config", str(RULES_DIR),
        "--json",
        "--quiet",
        str(target),
    ]

    # Language filter: limit to relevant extensions
    if lang_filter != "all":
        ext_map = {"python": "py", "java": "java", "go": "go"}
        if lang_filter in ext_map:
            cmd.extend(["--include", f"*.{ext_map[lang_filter]}"])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        print("[Semgrep] Scan timed out after 120s.")
        return []
    except Exception as e:
        print(f"[Semgrep] Unexpected error: {e}")
        return []

    if result.returncode not in (0, 1):
        print(f"[Semgrep] Non-zero exit code {result.returncode}. stderr:\n{result.stderr[:500]}")

    stdout = result.stdout or ""
    if not stdout.strip():
        print("[Semgrep] No output received.")
        return []

    try:
        output = json.loads(stdout)
    except json.JSONDecodeError:
        print(f"[Semgrep] Failed to parse JSON output:\n{stdout[:300]}")
        return []

    findings: List[Finding] = []
    for match in output.get("results", []):
        rule_id = match.get("check_id", "")
        extra = match.get("extra", {})
        metadata = extra.get("metadata", {})
        message = extra.get("message", "")
        semgrep_sev = extra.get("severity", "WARNING")

        path_str = match.get("path", "")
        start_line = match.get("start", {}).get("line", 0)
        snippet = extra.get("lines", "").strip()
        # Semgrep 1.x requires login to expose snippets; read the line ourselves
        if snippet in ("requires login", "") and path_str and start_line > 0:
            try:
                with open(path_str, encoding="utf-8", errors="replace") as _fh:
                    _lines = _fh.readlines()
                if start_line <= len(_lines):
                    snippet = _lines[start_line - 1].rstrip()
            except Exception:
                pass

        vuln_type = _infer_vuln_type(rule_id, metadata)
        severity = _normalize_severity(semgrep_sev, rule_id)
        cwe_id = metadata.get("cwe", "CWE-000")
        owasp = metadata.get("owasp", "A02:2021")

        findings.append(
            Finding(
                tool="semgrep",
                file=path_str,
                line=start_line,
                vuln_type=vuln_type,
                severity=severity,
                cwe_id=cwe_id,
                owasp=owasp,
                description=message,
                remediation="",
                confidence="high",
                vulnerable_code=snippet,
            )
        )

    return findings

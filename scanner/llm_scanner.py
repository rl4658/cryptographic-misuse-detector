"""
LLM-based cryptographic misuse scanner using Google Gemini (google-genai SDK).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List

from dotenv import load_dotenv
from scanner.local_llm import get_local_scanner

load_dotenv(Path(__file__).parent.parent / ".env")

CHUNK_SIZE = 150  # lines per API call

LANGUAGE_EXTENSIONS = {
    ".py": "Python",
    ".java": "Java",
    ".go": "Go",
}

SYSTEM_PROMPT = """You are a cryptographic security specialist performing static analysis.
Analyze the provided source code for cryptographic misuse vulnerabilities.
Return ONLY valid JSON — no markdown fences, no prose, no explanation outside the JSON."""

USER_PROMPT_TEMPLATE = """Analyze the following {language} code for cryptographic misuse vulnerabilities.

Return ONLY valid JSON matching this exact schema:
{{
  "vulnerabilities": [
    {{
      "type": "hardcoded_key|weak_algorithm|ecb_mode|iv_reuse|insecure_random|insufficient_key_length",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "line_number": <int>,
      "vulnerable_code": "<1-line snippet>",
      "cwe_id": "CWE-XXX",
      "owasp_category": "A02:2021",
      "description": "<what is wrong>",
      "remediation": "<how to fix>",
      "confidence": "high|medium|low"
    }}
  ],
  "summary": {{
    "total_vulnerabilities": <int>,
    "critical_count": <int>,
    "analysis_status": "success|partial|failed"
  }}
}}

CODE (lines {start_line}-{end_line}):
```{language_lower}
{code}
```"""


@dataclass
class Finding:
    tool: str
    file: str
    line: int
    vuln_type: str
    severity: str
    cwe_id: str
    owasp: str
    description: str
    remediation: str
    confidence: str
    vulnerable_code: str = ""


def _detect_language(path: Path) -> str:
    return LANGUAGE_EXTENSIONS.get(path.suffix.lower(), "unknown")


def _strip_markdown_fences(text: str) -> str:
    """Remove ```json ... ``` wrappers if the model adds them."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _parse_response(raw: str) -> dict:
    cleaned = _strip_markdown_fences(raw)
    return json.loads(cleaned)


def _build_prompt(language: str, code: str, start_line: int, end_line: int) -> str:
    return USER_PROMPT_TEMPLATE.format(
        language=language,
        language_lower=language.lower(),
        code=code,
        start_line=start_line,
        end_line=end_line,
    )


def scan_file(file_path: str | Path) -> List[Finding]:
    """
    Scan a single source file using Gemini (via google-genai SDK).

    Returns a list of Finding objects (may be empty).
    Prints a warning and returns [] if the API key is missing or an error occurs.
    """
    # Check API key first
    api_key = os.environ.get("GOOGLE_API_KEY")
    force_local = os.environ.get("FORCE_LOCAL_LLM", "false").lower() == "true"

    if not api_key or force_local:
        if force_local:
            print("[LLM] FORCE_LOCAL_LLM is set — using local DeepSeek-Coder.")
        else:
            print("[LLM] GOOGLE_API_KEY not set — attempting local fallback.")
        return _scan_file_local(file_path)

    try:
        from google import genai
        from google.genai import types
    except ImportError as e:
        print(f"[LLM] google-genai not installed ({e}). Attempting local fallback.")
        return _scan_file_local(file_path)

    client = genai.Client(api_key=api_key)

    path = Path(file_path)
    language = _detect_language(path)
    if language == "unknown":
        print(f"[LLM] Unsupported language for {path.name} — skipping.")
        return []

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: List[Finding] = []

    # Process file in chunks to stay within token limits
    for chunk_start in range(0, len(lines), CHUNK_SIZE):
        chunk_lines = lines[chunk_start: chunk_start + CHUNK_SIZE]
        code_chunk = "\n".join(chunk_lines)
        start_line = chunk_start + 1
        end_line = chunk_start + len(chunk_lines)

        full_prompt = SYSTEM_PROMPT + "\n\n" + _build_prompt(language, code_chunk, start_line, end_line)

        raw = ""
        try:
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=full_prompt,
                config=types.GenerateContentConfig(
                    temperature=0,
                    response_mime_type="application/json",
                ),
            )
            raw = response.text
            data = _parse_response(raw)
        except json.JSONDecodeError:
            # Retry once without JSON mime type constraint
            try:
                response = client.models.generate_content(
                    model="gemini-2.5-flash",
                    contents=full_prompt,
                    config=types.GenerateContentConfig(temperature=0),
                )
                raw = response.text
                data = _parse_response(raw)
            except (json.JSONDecodeError, Exception) as e:
                print(f"[LLM] Failed to parse response for {path.name} chunk {start_line}-{end_line}: {e}")
                continue
        except Exception as e:
            print(f"[LLM] Gemini API error for {path.name}: {e}")
            print("[LLM] Attempting mid-scan fallback to local model...")
            # If Gemini fails mid-file, we fallback to local for the whole file 
            # to ensure consistency, but we could also just do the remaining chunks.
            # For simplicity, we'll return the local results for this file.
            return _scan_file_local(file_path)

        for vuln in data.get("vulnerabilities", []):
            raw_line = vuln.get("line_number", 0)
            # Adjust if model returned chunk-relative line number
            if isinstance(raw_line, int) and raw_line <= len(chunk_lines):
                absolute_line = chunk_start + raw_line
            else:
                absolute_line = raw_line

            findings.append(
                Finding(
                    tool="llm",
                    file=str(path),
                    line=absolute_line,
                    vuln_type=vuln.get("type", "unknown"),
                    severity=vuln.get("severity", "MEDIUM"),
                    cwe_id=vuln.get("cwe_id", "CWE-000"),
                    owasp=vuln.get("owasp_category", "A02:2021"),
                    description=vuln.get("description", ""),
                    remediation=vuln.get("remediation", ""),
                    confidence=vuln.get("confidence", "medium"),
                    vulnerable_code=vuln.get("vulnerable_code", ""),
                )
            )

    return findings


def _scan_file_local(file_path: str | Path) -> List[Finding]:
    """Fallback scanning using a local LLM."""
    scanner = get_local_scanner()
    if not scanner:
        return []

    path = Path(file_path)
    language = _detect_language(path)
    if language == "unknown":
        return []

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: List[Finding] = []

    for chunk_start in range(0, len(lines), CHUNK_SIZE):
        chunk_lines = lines[chunk_start: chunk_start + CHUNK_SIZE]
        code_chunk = "\n".join(chunk_lines)
        chunk_start_line = chunk_start + 1

        try:
            data = scanner.scan(language, code_chunk)
        except Exception as e:
            print(f"[Local LLM] Error scanning {path.name}: {e}")
            continue

        for vuln in data.get("vulnerabilities", []):
            raw_line = vuln.get("line_number", 0)
            absolute_line = chunk_start + raw_line if isinstance(raw_line, int) and raw_line <= len(chunk_lines) else raw_line

            findings.append(
                Finding(
                    tool="local-llm",
                    file=str(path),
                    line=absolute_line,
                    vuln_type=vuln.get("type", "unknown"),
                    severity=vuln.get("severity", "MEDIUM"),
                    cwe_id=vuln.get("cwe_id", "CWE-000"),
                    owasp=vuln.get("owasp_category", "A02:2021"),
                    description=vuln.get("description", ""),
                    remediation=vuln.get("remediation", ""),
                    confidence=vuln.get("confidence", "medium"),
                    vulnerable_code=vuln.get("vulnerable_code", ""),
                )
            )

    return findings


def scan_directory(dir_path: str | Path, lang_filter: str = "all") -> List[Finding]:
    """Recursively scan all supported files in a directory."""
    dir_path = Path(dir_path)
    findings: List[Finding] = []

    extensions = list(LANGUAGE_EXTENSIONS.keys())
    if lang_filter != "all":
        ext_map = {"python": ".py", "java": ".java", "go": ".go"}
        extensions = [ext_map[lang_filter]] if lang_filter in ext_map else extensions

    for ext in extensions:
        for fp in dir_path.rglob(f"*{ext}"):
            print(f"[LLM] Scanning {fp} ...")
            findings.extend(scan_file(fp))

    return findings

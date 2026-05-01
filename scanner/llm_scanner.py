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

# Patterns that identify test/spec files — should never be scanned for real vulns
_TEST_FILE_PATTERNS = re.compile(
    r"(?i)"
    r"(?:^|[\\/])"   # start of path component
    r"(?:"
    r"test_[^/\\]+"          # test_foo.py  (pytest convention)
    r"|[^/\\]+_test\."       # foo_test.go
    r"|[^/\\]+Test\w*\."     # FooTest.java, SSRFTest1.java, FooTest2.kt
    r"|[^/\\]+Spec\w*\."     # FooSpec.java, FooSpec2.java
    r"|[^/\\]+Tests?\w*\."   # FooTests.java, FooTests2.java
    r")"
)


def _is_test_file(path: Path) -> bool:
    """Return True if *path* looks like a test/spec file that should be skipped."""
    return bool(_TEST_FILE_PATTERNS.search(str(path)))

SYSTEM_PROMPT = """You are a cryptographic security specialist performing static analysis.
Analyze the provided source code for CRYPTOGRAPHIC MISUSE ONLY.
Return ONLY valid JSON — no markdown fences, no prose, no explanation outside the JSON.

DO NOT flag any of the following as vulnerabilities:
- Java/Spring annotations and their parameters: @SpringBootApplication, @PropertySource,
  @Component, @Configuration, @Value, @Autowired, @WebGoatUser, @WithMockUser, etc.
- Package names, class names, or classpath strings (e.g. "org.owasp.webgoat", "classpath:foo.properties")
- File paths, resource paths, or URL strings that are not cryptographic keys
- Bean names, scan base packages, or Spring component scan values
- Any string that is clearly a Java identifier, package, module path, or config key name
- Test utility annotations or anything that is clearly test scaffolding
- Log messages, SQL queries, HTML templates, or localization strings

ONLY flag code that directly involves:
- A cryptographic key, secret, password, or token ASSIGNED TO A VARIABLE with a literal value
- A call to a hash/cipher API using a weak algorithm (MD5, SHA-1, DES, RC4, ECB mode)
- A static IV or nonce reused across encryptions
- Math.random() or equivalent used as a cryptographic source of entropy
- A symmetric key shorter than 128 bits"""

USER_PROMPT_TEMPLATE = """Analyze the following {language} code for cryptographic misuse vulnerabilities.

IMPORTANT — do NOT report the following:
- Java annotations (lines starting with @) or their string parameters
- Package names, classpath strings, resource file paths (e.g. "classpath:app.properties")
- Spring/Jakarta/JUnit annotation values: scanBasePackages, value, basePackages, etc.
- Strings that are clearly URLs, email addresses, or SQL queries
- Any code inside or annotated with @Test, @ParameterizedTest, @BeforeEach, @WithMockUser

Return ONLY valid JSON matching this exact schema:
{{
  "vulnerabilities": [
    {{
      "type": "hardcoded_key|hardcoded_credential|weak_algorithm|ecb_mode|iv_reuse|insecure_random|insufficient_key_length",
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


# ---------------------------------------------------------------------------
# Post-LLM false-positive filter
# ---------------------------------------------------------------------------

# Patterns that strongly indicate a line is NOT a crypto finding
_FP_CODE_RE = re.compile(
    r"""(?xi)
    ^\s*@                               # Java annotation line
    | classpath:\s*                      # Spring classpath reference
    | ^\s*(?:package|import)\s+         # Java package/import declaration
    | org\.(?:owasp|springframework|junit|mockito|hibernate)  # well-known package strings
    | \.(?:properties|xml|yml|yaml|json|html|css|js)\"       # config file reference
    | (?:scanBasePackages|basePackages|componentScan)         # Spring meta-attributes
    | \b(?:log|logger|LOGGER|print)\.(?:debug|info|warn|error|trace|log)\s*\(  # logging
    | \bprint\s*\(                      # print statements
    | \.attribute\s*\(                  # generic attribute setters
    | \{\}                              # logback/slf4j placeholders
    | %s|%d|%n|%f                       # printf-style placeholders
    | \bdatetime\b|\bfromisoformat\b    # datetime operations
    | \bstrftime\b|\bstrptime\b         # date formatting
    | (?:^|\s)(?:SELECT|INSERT|UPDATE|DELETE|AND|OR|WHERE|FROM|BETWEEN)\b # SQL fragments
    | \breplace\s*\(\s*['\"][^'\"]+['\"]\s*,\s*['\"][^'\"]+['\"]\s*\) # string replacements
    | ^\s*query\s*(?:\+?=)              # query building
    | ^\s*data\s*=\s*[\[\{]             # data structure init
    | ^\s*return\b                      # return statements
    | \*\*.*\*\*|__.*__                 # markdown formatting
    | \bos\.getenv\b|\benviron\.get\b   # remediation code (getting secrets)
    """,
    re.IGNORECASE,
)

# If the LLM description mentions these phrases it is almost certainly a false positive
_FP_DESC_RE = re.compile(
    r"(?i)used\s+(?:to\s+)?(?:provide|mock|simulate|configure|identify|define)"
    r"|for\s+(?:testing|test|mock|configuration|configuration purposes)"
    r"|annotation\s+(?:is|used|provides)"
    r"|(?:package|namespace|module)\s+name"
    r"|logging\s+statement"
    r"|placeholder"
)


def _is_fp(vuln: dict, code_lines: list[str]) -> bool:
    """
    Return True if this LLM finding is an obvious false positive that should
    be suppressed before it reaches the UI.
    """
    vtype        = vuln.get("type", "")
    code_snippet = vuln.get("vulnerable_code", "")
    description  = vuln.get("description", "")
    line_no      = vuln.get("line_number", 0)

    # 0. Reject findings with no line number (Line 0) — usually model noise/summaries
    if line_no == 0:
        return True

    # 1. REMEDIATION OVERRIDE: Always suppress os.getenv as it is a fix, not a vuln
    if re.search(r'\bos\.getenv\b|\benviron\.get\b', code_snippet):
        return True

    # 2. FORCE POSITIVE OVERRIDE: If it contains high-risk keywords, don't use general FP filters
    is_high_risk = re.search(r'(?i)credential|secret|api_key|private_key|token', code_snippet)
    
    if not is_high_risk:
        if _FP_CODE_RE.search(code_snippet):
            return True

        if line_no and 1 <= line_no <= len(code_lines):
            src_line = code_lines[line_no - 1]
            if _FP_CODE_RE.search(src_line):
                return True

        # Description-based rejection
        if _FP_DESC_RE.search(description):
            return True

    # 3. Verification for Hardcoded Secrets
    if vtype in ("hardcoded_key", "hardcoded_credential"):
        # Must look like a variable assignment: var_name = "value" or field: "value"
        # Handles os.environ["KEY"], dict["key"], or simple variables.
        assign_match = re.search(r'^\s*([\w.\[\]\"\' ]+)\s*(\+?=|\:)\s*', code_snippet)
        if not assign_match:
            return True
        
        var_name = assign_match.group(1).lower()
        # Blacklist common variable names that are almost never crypto keys
        if var_name in ("query", "sql", "data", "result", "msg", "message", "text", "body", "path", "url", "category", "label", "name", "allow_origins", "origins", "cors", "headers", "content_type"):
            return True

        # Must have a string literal on the same line
        str_match = re.search(r'([\'"])(.*?)\1', code_snippet)
        if not str_match:
            return True
            
        literal = str_match.group(2)
        # Reject very short strings or obviously non-secret literals
        if len(literal) < 4:
            return True
        if literal.lower() in ("true", "false", "null", "none", "{}", "z", "utf-8", "application/json", "success", "error"):
            return True
            
        # Generalized placeholder check: Secrets don't have interpolation placeholders
        if re.search(r'\{[^{}]*\}|\%[sdxfn]|\$\{[^}]+\}', literal):
            return True

        # Generalized URL check: Secrets are not URLs
        if literal.lower().startswith(("http://", "https://", "ws://", "wss://")):
            return True

        # Generalized "Common Language" check: 
        # Secrets are almost never multi-word phrases with spaces
        if " " in literal and len(literal.split()) > 2:
            return True

        # Reject date/time/timezone components
        if re.search(r'^[+-]\d{2}(?::\d{2})?$|^\d{4}-\d{2}-\d{2}$', literal):
            return True

    return False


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

            if _is_fp(vuln, lines):
                print(f"[LLM] Suppressed FP at {path.name}:{absolute_line}: {vuln.get('vulnerable_code', '')[:60]}")
                continue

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
            data = scanner.scan(language, code_chunk, chunk_start=chunk_start)
        except Exception as e:
            print(f"[Local LLM] Error scanning {path.name}: {e}")
            continue

        for vuln in data.get("vulnerabilities", []):
            raw_line = vuln.get("line_number", 0)
            # scanner.scan (local) returns absolute line numbers already
            absolute_line = raw_line

            if _is_fp(vuln, lines):
                print(f"[Local LLM] Suppressed FP at {path.name}:{absolute_line}: {vuln.get('vulnerable_code', '')[:60]}")
                continue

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
            if _is_test_file(fp):
                print(f"[LLM] Skipping test file: {fp}")
                continue
            print(f"[LLM] Scanning {fp} ...")
            findings.extend(scan_file(fp))

    return findings


def list_scannable_files(dir_path: str | Path, lang_filter: str = "all") -> List[Path]:
    """Return all files that scan_directory would process, without scanning them."""
    dir_path = Path(dir_path)
    extensions = list(LANGUAGE_EXTENSIONS.keys())
    if lang_filter != "all":
        ext_map = {"python": ".py", "java": ".java", "go": ".go"}
        extensions = [ext_map[lang_filter]] if lang_filter in ext_map else extensions
    files: List[Path] = []
    for ext in extensions:
        files.extend(fp for fp in dir_path.rglob(f"*{ext}") if not _is_test_file(fp))
    return files


def preload_local_model() -> bool:
    """
    Eagerly load the local fallback model so the first scan_file call
    doesn't stall unexpectedly.  Returns True if the model is ready.
    """
    api_key = os.environ.get("GOOGLE_API_KEY")
    force_local = os.environ.get("FORCE_LOCAL_LLM", "false").lower() == "true"
    if api_key and not force_local:
        return False  # Gemini will be used; no preload needed
    from scanner.local_llm import get_local_scanner
    scanner = get_local_scanner()
    return scanner._load() if scanner else False

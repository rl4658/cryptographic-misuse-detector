import os
import re
import json
from pathlib import Path
from typing import Optional, List, Tuple

# ---------------------------------------------------------------------------
# Global model instance (avoid reloading on every call)
# ---------------------------------------------------------------------------
_LOCAL_MODEL_INSTANCE = None


# ---------------------------------------------------------------------------
# Deterministic regex patterns applied directly to source code lines.
# Each entry: (compiled_pattern, vuln_type, cwe_id, severity, remediation)
# ---------------------------------------------------------------------------
_CODE_PATTERNS: List[Tuple] = [
    # Hardcoded cryptographic key assignments
    (
        re.compile(
            r"""(?xi)
            (?:SECRET_KEY|API_KEY|PRIVATE_KEY|AES_KEY|ENCRYPTION_KEY)
            \s*=\s*
            (?:b?[\"\']{1,3}).{4,}[\"\']{1,3}
            |
            (?:b?[\"\']).{8,}[\"\']\s*#.*(?:key|secret|hardcoded)
            """,
            re.IGNORECASE,
        ),
        "hardcoded_key", "CWE-321", "HIGH",
        "Store cryptographic keys in a secrets manager or environment variable, never in source code.",
    ),
    # Hardcoded credential / password / token assignments
    (
        re.compile(
            r"""(?xi)
            (?:PASSWORD|PASSWD|PASSPHRASE|TOKEN|SECRET|CREDENTIAL|AUTH_TOKEN|ACCESS_TOKEN)
            \s*(?:=|\(\)|\s+default)\s*
            (?:b?[\"\']{1,3}).{1,}[\"\']{1,3}
            """,
            re.IGNORECASE,
        ),
        "hardcoded_credential", "CWE-798", "HIGH",
        "Store credentials in environment variables or a secrets manager, never in source code.",
    ),
    # Weak hash algorithms
    (
        re.compile(
            r"""(?xi)
            hashlib\.(md5|sha1|sha224)\s*\(
            | new\s*\(\s*['\"](?:md5|sha1|sha224)['\"]
            | MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]
            | crypto\.createHash\s*\(\s*['\"](?:md5|sha1)['\"]
            """,
            re.IGNORECASE,
        ),
        "weak_algorithm", "CWE-327", "HIGH",
        "Replace MD5/SHA-1 with SHA-256 or SHA-3 for hashing; use bcrypt/argon2 for passwords.",
    ),
    # ECB mode
    (
        re.compile(
            r"""(?xi)
            AES\.MODE_ECB
            | Cipher\.getInstance\s*\(\s*['\"]AES/ECB
            | createCipheriv\s*\(\s*['\"]aes[^'\"]*ecb
            | ECB\b
            """,
            re.IGNORECASE,
        ),
        "ecb_mode", "CWE-327", "HIGH",
        "Use AES-GCM or AES-CBC with a random IV instead of ECB mode.",
    ),
    # Static / hardcoded IV or nonce
    (
        re.compile(
            r"""(?xi)
            (?:STATIC_IV|FIXED_IV|IV|NONCE)\s*=\s*b?(?:\"|\')[\x00-\xff\\x]*(?:\"|\')
            | b[\"\'\\]x00[\"\'\\]x00   # all-zero IV literal
            | iv\s*=\s*b?[\"\']\x00+[\"\']
            | \.new\s*\([^)]+,\s*[A-Z_]+\s*,\s*(?:STATIC_IV|FIXED_IV|\b[A-Z_]{2,}IV\b)
            | \biv\b\s*:\s*[\"\'\\]x00
            | bytearray\s*\(\s*(?:8|16)\s*\)  # all-zero bytearray IV
            """,
            re.IGNORECASE,
        ),
        "iv_reuse", "CWE-329", "HIGH",
        "Generate a fresh random IV with os.urandom(16) for each encryption operation.",
    ),
    # Insecure PRNG for crypto
    (
        re.compile(
            r"""(?xi)
            random\.randint|random\.random\(\)|random\.choice|random\.seed
            | Math\.random\(\)
            | new\s+Random\(\)
            """,
            re.IGNORECASE,
        ),
        "insecure_random", "CWE-338", "MEDIUM",
        "Use os.urandom() or secrets module for cryptographic randomness.",
    ),
    # Short / weak key literals (8 bytes = 64 bits)
    (
        re.compile(
            r"""(?xi)
            b[\"\']\w{1,8}[\"\']           # byte-string of ≤8 chars used as a key
            (?=.*(?:key|cipher|aes|des))   # only if near a crypto keyword on same line
            | WEAK_KEY\s*=
            """,
            re.IGNORECASE,
        ),
        "insufficient_key_length", "CWE-326", "MEDIUM",
        "Use a key of at least 128 bits (16 bytes) for symmetric ciphers; 256 bits preferred.",
    ),
]

# ---------------------------------------------------------------------------
# Prose-to-finding patterns (Fuzzy tags + Keyword fallback)
# ---------------------------------------------------------------------------
_PROSE_PATTERNS: List[Tuple[str, str, str, str, str]] = [
    (r"\[HARDCODED_KEY\]|hardcoded\s+key", "hardcoded_key", "CWE-321", "HIGH",
     "Store cryptographic keys in a secrets manager or environment variable."),
    (r"\[HARDCODED_CREDENTIAL\]|hardcoded\s+(?:password|credential|token)", "hardcoded_credential", "CWE-798", "HIGH",
     "Store credentials in environment variables or a secrets manager."),
    (r"\[WEAK_ALGORITHM\]|weak\s+(?:hash|algorithm|cipher)|md5|sha[\\s\\-]?1|des\b", "weak_algorithm", "CWE-327", "HIGH",
     "Replace MD5/SHA-1/DES with SHA-256 or higher."),
    (r"\[ECB_MODE\]|ecb\s+mode", "ecb_mode", "CWE-327", "HIGH",
     "Use AES-GCM or AES-CBC with a random IV instead of ECB."),
    (r"\[IV_REUSE\]|static\s+iv|reused?\s+iv|fixed\s+iv|nonce\s+reuse", "iv_reuse", "CWE-329", "HIGH",
     "Generate a fresh random IV for each encryption operation."),
    (r"\[INSECURE_RANDOM\]|insecure\s+random|weak\s+prng", "insecure_random", "CWE-338", "MEDIUM",
     "Use secrets or os.urandom() for crypto randomness."),
    (r"\[INSUFFICIENT_KEY_LENGTH\]|key\s+length|key\s+size|short\s+key", "insufficient_key_length", "CWE-326", "MEDIUM",
     "Use a key of at least 128 bits for AES."),
]

# Compiled versions for speed
_PROSE_COMPILED = [
    (re.compile(pat, re.IGNORECASE), vtype, cwe, sev, rem)
    for pat, vtype, cwe, sev, rem in _PROSE_PATTERNS
]


# ---------------------------------------------------------------------------
# Human-readable descriptions per vuln type
# ---------------------------------------------------------------------------

_VULN_DISPLAY: dict = {
    "hardcoded_key":        "Hardcoded Cryptographic Key",
    "hardcoded_credential": "Hardcoded Credential (password/token)",
    "weak_algorithm":       "Weak Hash / Cipher Algorithm",
    "ecb_mode":             "Insecure ECB Cipher Mode",
    "iv_reuse":             "Static / Reused IV or Nonce",
    "insecure_random":      "Insecure Random Number Generator",
    "insufficient_key_length": "Insufficient Key Length",
}


def _vuln_description(vuln_type: str, line_no: int) -> str:
    label = _VULN_DISPLAY.get(vuln_type, vuln_type.replace("_", " ").title())
    return f"{label} detected at line {line_no}."


# ---------------------------------------------------------------------------
# Layer 1: Deterministic regex scan
# ---------------------------------------------------------------------------

# Lines matching these patterns are skipped in the regex scan (test/mock/metadata/annotations)
_SKIP_CONTEXT_RE = re.compile(
    r"""(?xi)
    \b(?:assertThat|assertEquals|assertTrue|assertFalse|assertNotNull|assertNull
         |assertThrows|assertDoesNotThrow|assertArrayEquals|assertIterableEquals
         |expect|verify|given|when|stub|mock|spy|doReturn|thenReturn
         |Mockito\.when|Mockito\.verify|BDDMockito
         |@Test|@ParameterizedTest|@WithMockUser
    )\b
    | ^\s*@                              # Any Java annotation
    | classpath:\s*                      # Spring classpath reference
    | ^\s*(?:package|import)\s+         # Java package/import declaration
    | (?:scanBasePackages|basePackages|componentScan)  # Spring meta-attributes
    """
)


def _scan_code_regex(code: str, chunk_start: int = 0) -> List[dict]:
    """
    Scan raw source code with deterministic regex patterns.
    Returns a list of vuln dicts with accurate line numbers and snippets.
    """
    lines = code.splitlines()
    findings: List[dict] = []
    seen: set = set()  # (vuln_type, line_number) dedup

    for rel_idx, line in enumerate(lines):
        if _SKIP_CONTEXT_RE.search(line):
            continue
        abs_line = chunk_start + rel_idx + 1
        for pattern, vuln_type, cwe, severity, remediation in _CODE_PATTERNS:
            if pattern.search(line):
                key = (vuln_type, abs_line)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "type": vuln_type,
                    "severity": severity,
                    "line_number": abs_line,
                    "vulnerable_code": line.strip()[:120],
                    "cwe_id": cwe,
                    "owasp_category": "A02:2021",
                    "description": _vuln_description(vuln_type, abs_line),
                    "remediation": remediation,
                    "confidence": "high",
                    "source": "regex",
                })
    return findings


# ---------------------------------------------------------------------------
# Layer 2 + 3: LLM prose generation + parsing
# ---------------------------------------------------------------------------

def _build_numbered_code(code: str, chunk_start: int = 0) -> str:
    """Prefix each line with its absolute 1-based line number."""
    lines = code.splitlines()
    return "\n".join(
        f"{chunk_start + i + 1:4d} | {line}"
        for i, line in enumerate(lines)
    )


def _build_prompt(language: str, numbered_code: str) -> str:
    return (
        f"You are a cryptographic security expert. "
        f"Examine the following {language} code for cryptographic misuse vulnerabilities ONLY.\n"
        f"Line numbers are shown on the left.\n\n"
        f"IMPORTANT EXCLUSIONS — do NOT report the following:\n"
        f"- Logging statements (log.debug, logger.info, etc.) and their format strings\n"
        f"- Datetime operations (fromisoformat, strftime, replace('Z', ...))\n"
        f"- SQL query fragments (AND timestamp BETWEEN, SELECT ..., etc.)\n"
        f"- Generic configuration attributes or setters (e.g., .attribute(\"foo\", \"bar\"))\n"
        f"- String literals that are log messages, display labels, or UI text\n"
        f"- Template placeholders like '{{}}', '%s', or '%d'\n"
        f"- Any string inside a test assertion (assertThat, expect, verify, etc.)\n"
        f"- Java annotations (@SpringBootApplication, @PropertySource, etc.) and their parameters\n"
        f"- Map.of() / Map.entry() literals used only as inputs or expected values\n\n"
        f"Look specifically for:\n"
        f"- Hardcoded cryptographic keys, secrets, passwords, or tokens assigned to production variables\n"
        f"- Weak hash algorithms (MD5, SHA-1) in production code\n"
        f"- ECB cipher mode usage\n"
        f"- Static or reused IVs / nonces\n"
        f"- Insecure random number generators used for crypto\n"
        f"- Keys shorter than 128 bits\n\n"
        f"For each vulnerability found, respond with a numbered list item in this exact format:\n"
        f"N. [TAG] Line <number>: <one sentence description>. Vulnerable code: `<actual snippet>`\n\n"
        f"Use ONLY these tags:\n"
        f"- [HARDCODED_KEY]\n"
        f"- [HARDCODED_CREDENTIAL]\n"
        f"- [WEAK_ALGORITHM]\n"
        f"- [ECB_MODE]\n"
        f"- [IV_REUSE]\n"
        f"- [INSECURE_RANDOM]\n"
        f"- [INSUFFICIENT_KEY_LENGTH]\n\n"
        f"If there are no vulnerabilities, respond with: No vulnerabilities found.\n\n"
        f"CODE:\n{numbered_code}"
    )


def _extract_vulnerable_code_from_source(snippet_hint: str, code_lines: List[str], line_no: int) -> str:
    if line_no and 1 <= line_no <= len(code_lines):
        return code_lines[line_no - 1].strip()[:120]
    return snippet_hint[:120] if snippet_hint else ""


def _parse_prose_to_vulns(prose: str, code_lines: List[str], chunk_start: int = 0) -> List[dict]:
    vulns: List[dict] = []
    seen: set = set()

    items = re.split(r'\n\s*\d+\.\s+|\n\s*[-*•]\s+', prose)
    for item in items:
        raw_item = item.strip()
        if not raw_item or len(raw_item) < 10:
            continue

        line_match = re.search(r'\bline\s+(\d+)', raw_item, re.IGNORECASE)
        line_num = int(line_match.group(1)) if line_match else 0
        if line_num == 0:
            continue
            
        snippet_match = re.search(r'`([^`]+)`', raw_item)
        snippet = snippet_match.group(1) if snippet_match else ""

        for compiled_pat, vuln_type, cwe, severity, remediation in _PROSE_COMPILED:
            if compiled_pat.search(raw_item):
                # Local verification logic
                if vuln_type in ("hardcoded_key", "hardcoded_credential"):
                    if not re.search(r'[:=]|default', snippet): continue
                    if re.search(r'\{[^{}]*\}|\%[sdxfn]|\$\{[^}]+\}', snippet): continue
                    str_match = re.search(r'([\'"])(.*?)\1', snippet)
                    if str_match and len(str_match.group(2)) < 4: continue
                
                key = (vuln_type, line_num)
                if key in seen: continue
                seen.add(key)
                vulns.append({
                    "type": vuln_type,
                    "severity": severity,
                    "line_number": line_num,
                    "vulnerable_code": _extract_vulnerable_code_from_source(snippet, code_lines, line_num),
                    "cwe_id": cwe,
                    "owasp_category": "A02:2021",
                    "description": _vuln_description(vuln_type, line_num),
                    "remediation": remediation,
                    "confidence": "medium",
                    "source": "llm",
                })
    return vulns


# ---------------------------------------------------------------------------
# High-level Scanner Class
# ---------------------------------------------------------------------------

class LocalScanner:
    def __init__(self, model_name: str = "deepseek-ai/deepseek-coder-1.3b-instruct"):
        self.model_name = model_name
        self.device = "cuda" if os.environ.get("USE_CUDA", "true").lower() == "true" else "cpu"

    def _ensure_model(self):
        global _LOCAL_MODEL_INSTANCE
        if _LOCAL_MODEL_INSTANCE is None:
            print(f"[Local LLM] Initializing {self.model_name}...")
            try:
                import torch
                from transformers import AutoTokenizer, AutoModelForCausalLM
                tokenizer = AutoTokenizer.from_pretrained(self.model_name, trust_remote_code=True)
                model = AutoModelForCausalLM.from_pretrained(
                    self.model_name, trust_remote_code=True,
                    torch_dtype=torch.bfloat16 if self.device == "cuda" else torch.float32,
                    device_map="auto" if self.device == "cuda" else None
                )
                if self.device == "cpu": model = model.to("cpu")
                _LOCAL_MODEL_INSTANCE = (tokenizer, model)
            except Exception as e:
                print(f"[Local LLM] Failed to load: {e}")
                raise e

    def scan(self, language: str, code: str, chunk_start: int = 0) -> dict:
        regex_findings = _scan_code_regex(code, chunk_start)
        numbered_code = _build_numbered_code(code, chunk_start)
        prompt = _build_prompt(language, numbered_code)
        
        try:
            self._ensure_model()
            tokenizer, model = _LOCAL_MODEL_INSTANCE
            inputs = tokenizer(prompt, return_tensors="pt").to(model.device)
            outputs = model.generate(**inputs, max_new_tokens=512, temperature=0.1, do_sample=True, pad_token_id=tokenizer.eos_token_id)
            prose = tokenizer.decode(outputs[0][len(inputs["input_ids"][0]):], skip_special_tokens=True)
            llm_findings = _parse_prose_to_vulns(prose, code.splitlines(), chunk_start)
        except Exception:
            llm_findings = []

        all_findings = list(regex_findings)
        seen = set((f["type"], f["line_number"]) for f in all_findings)
        for f in llm_findings:
            if (f["type"], f["line_number"]) not in seen:
                all_findings.append(f)
                seen.add((f["type"], f["line_number"]))
        return {"vulnerabilities": all_findings}

def get_local_scanner():
    return LocalScanner()

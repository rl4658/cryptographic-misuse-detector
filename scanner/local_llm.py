"""
Local LLM fallback using DeepSeek-Coder-1.3B via Transformers.

The 1.3B model reliably identifies vulnerabilities but produces prose descriptions
rather than JSON. We parse the prose output into Finding-compatible dicts.
"""
from __future__ import annotations

import json
import re
import os
from typing import Optional, List

# Global instance to avoid reloading model on every scan_file call
_LOCAL_MODEL_INSTANCE = None

# Keyword mappings for prose-to-vuln-type conversion.
# Patterns are intentionally broad to handle varied model phrasings.
_PROSE_PATTERNS = [
    # Hardcoded key / credential
    (
        r"hardcoded|hard[\s\-]?coded|hard[\s\-]?wired|embedded\s+(?:key|secret|password|credential)"
        r"|secret.{0,30}(?:source\s*code|plain\s*text)"
        r"|(?:key|password|secret|credential|token).{0,30}hardcoded",
        "hardcoded_key", "CWE-321", "HIGH",
    ),
    # Weak algorithm
    (
        r"(?:md5|sha[\-\s]?1|sha[\-\s]?128|des|3des|triple\s*des|rc4|rc2)\b"
        r"|weak\s+(?:hash|cipher|algorithm|digest|encryption)"
        r"|deprecated\s+(?:hash|algorithm|cipher)"
        r"|collision.{0,30}(?:attack|resistant|vulnerable)",
        "weak_algorithm", "CWE-327", "HIGH",
    ),
    # ECB mode
    (
        r"ecb\b|electronic\s+code\s*book"
        r"|(?:block\s+cipher|cipher)\s+mode.{0,30}(?:insecure|weak|broken)",
        "ecb_mode", "CWE-327", "HIGH",
    ),
    # IV reuse / static IV
    (
        r"(?:reused?|static|fixed|same|constant|predictable|identical)\s+(?:iv|initialization\s+vector|nonce)"
        r"|iv.{0,30}(?:reused?|static|fixed|constant|predictable)"
        r"|initialization\s+vector.{0,40}(?:reused?|static|same)",
        "iv_reuse", "CWE-329", "HIGH",
    ),
    # Insecure randomness
    (
        r"insecure\s+(?:random|prng|rng|randomness|entropy)"
        r"|(?:weak|predictable|insufficient)\s+(?:random|prng|rng|entropy|randomness)"
        r"|(?:random\.randint|random\.random|math\.random).{0,50}(?:crypto|key|iv|nonce|token)"
        r"|pseudo[\-\s]?random.{0,40}(?:key|crypto|secret)"
        r"|(?:not|no|lack\s+of).{0,20}(?:secure|cryptograph|os\.urandom|secrets\s+module)",
        "insecure_random", "CWE-338", "MEDIUM",
    ),
    # Insufficient key length
    (
        r"(?:short|small|weak|insufficient|inadequate).{0,20}(?:key|keys)\b"
        r"|key.{0,30}(?:too\s+short|shorter\s+than|less\s+than|below|under).{0,20}(?:bit|byte)"
        r"|(?:\d+[\-\s]?bit|\d+[\-\s]?byte).{0,30}key.{0,30}(?:weak|insecure|short|small)"
        r"|key\s+(?:length|size).{0,30}(?:weak|short|small|insufficient)"
        r"|(?:key\s+is\s+)?(?:too\s+)?short\s+key"
        r"|(?:8|16|32|48|56|64)[\-\s]?(?:bit|byte)\s+key",
        "insufficient_key_length", "CWE-326", "MEDIUM",
    ),
]


def _parse_prose_to_vulns(prose: str) -> List[dict]:
    """Convert model's prose description into a list of vulnerability dicts."""
    vulns = []
    seen_types = set()

    # Split on numbered list items (1. 2. etc.) or bullet points
    items = re.split(r'\n\s*\d+\.\s+|\n\s*[-*]\s+', prose)

    for item in items:
        item = item.strip().lower()
        if not item:
            continue
        for pattern, vuln_type, cwe, severity in _PROSE_PATTERNS:
            if re.search(pattern, item, re.IGNORECASE) and vuln_type not in seen_types:
                seen_types.add(vuln_type)
                # Try to extract a line number if mentioned
                line_match = re.search(r'line\s+(\d+)', item, re.IGNORECASE)
                line_num = int(line_match.group(1)) if line_match else 0
                # Use first sentence as description (trim to 200 chars)
                desc = item.split('.')[0].strip().capitalize()[:200]
                vulns.append({
                    "type": vuln_type,
                    "severity": severity,
                    "line_number": line_num,
                    "vulnerable_code": "",
                    "cwe_id": cwe,
                    "owasp_category": "A02:2021",
                    "description": desc,
                    "remediation": "See security best practices for remediation.",
                    "confidence": "medium",
                })
                break  # one match per item

    return vulns


class DeepSeekScanner:
    def __init__(self, model_id: str = "deepseek-ai/deepseek-coder-1.3b-instruct"):
        self.model_id = model_id
        self._loaded = False
        self.tokenizer = None
        self.model = None

    def _load(self):
        if self._loaded:
            return True

        try:
            import torch
            from transformers import AutoTokenizer, AutoModelForCausalLM
        except ImportError:
            print("[Local LLM] Transformers/Torch not installed. Fallback unavailable.")
            return False

        try:
            print(f"[Local LLM] Initializing {self.model_id}...")
            print("[Local LLM] Note: First run will download ~2.6GB of model weights.")

            self.tokenizer = AutoTokenizer.from_pretrained(self.model_id, trust_remote_code=True)

            device = "cuda" if torch.cuda.is_available() else "cpu"
            dtype = torch.float16 if device == "cuda" else torch.float32
            print(f"[Local LLM] Loading model onto: {device.upper()}")

            self.model = AutoModelForCausalLM.from_pretrained(
                self.model_id,
                dtype=dtype,
                device_map="auto" if device == "cuda" else None,
                trust_remote_code=True
            )
            self._loaded = True
            return True
        except Exception as e:
            print(f"[Local LLM] Failed to load model: {e}")
            return False

    def _generate_prose(self, language: str, code: str) -> str:
        """Ask the model to describe vulnerabilities in plain English."""
        messages = [
            {
                "role": "user",
                "content": (
                    f"List every cryptographic security vulnerability in this {language} code. "
                    f"For each one, explain what it is and why it is dangerous.\n\n"
                    f"```{language.lower()}\n{code}\n```"
                )
            }
        ]
        try:
            full_prompt = self.tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )
        except Exception:
            full_prompt = messages[0]["content"] + "\n\n"

        try:
            import torch
            from transformers import GenerationConfig
            inputs = self.tokenizer(full_prompt, return_tensors="pt").to(self.model.device)
            with torch.no_grad():
                outputs = self.model.generate(
                    **inputs,
                    generation_config=GenerationConfig(
                        max_new_tokens=2048,
                        do_sample=False,
                        pad_token_id=self.tokenizer.eos_token_id,
                        eos_token_id=self.tokenizer.eos_token_id,
                    ),
                )
            input_length = inputs.input_ids.shape[1]
            generated = outputs[0][input_length:]
            response = self.tokenizer.decode(generated, skip_special_tokens=True)
            # Normalize BPE byte tokens that may leak on Windows
            return response.replace('Ċ', '\n').replace('Ġ', ' ')
        except Exception as e:
            print(f"[Local LLM] Generation error: {e}")
            return ""

    def scan(self, language: str, code: str) -> dict:
        """Run local model on a code chunk. Returns a parsed dict or empty result."""
        if not self._load():
            return {"vulnerabilities": [], "summary": {"total_vulnerabilities": 0, "critical_count": 0, "analysis_status": "unavailable"}}

        prose = self._generate_prose(language, code)
        if not prose:
            return {"vulnerabilities": [], "summary": {"total_vulnerabilities": 0, "critical_count": 0, "analysis_status": "no_output"}}

        vulns = _parse_prose_to_vulns(prose)
        critical = sum(1 for v in vulns if v["severity"] == "CRITICAL")
        print(f"[Local LLM] Parsed {len(vulns)} finding(s) from prose output.")
        return {
            "vulnerabilities": vulns,
            "summary": {
                "total_vulnerabilities": len(vulns),
                "critical_count": critical,
                "analysis_status": "success",
            }
        }


def get_local_scanner() -> Optional[DeepSeekScanner]:
    global _LOCAL_MODEL_INSTANCE
    if _LOCAL_MODEL_INSTANCE is None:
        _LOCAL_MODEL_INSTANCE = DeepSeekScanner()
    return _LOCAL_MODEL_INSTANCE

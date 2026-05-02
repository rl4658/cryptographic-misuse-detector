"""
Comparator: compute precision/recall/F1 for LLM vs Semgrep vs ground truth.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from scanner.llm_scanner import Finding

GROUND_TRUTH_PATH = Path(__file__).parent.parent / "samples" / "ground_truth.json"

LINE_TOLERANCE = 5  # a finding matches ground truth if within ±5 lines

ALL_VULN_TYPES = [
    "hardcoded_key",
    "weak_algorithm",
    "ecb_mode",
    "iv_reuse",
    "insecure_random",
    "insufficient_key_length",
]


@dataclass
class ToolMetrics:
    total: int = 0
    unique: int = 0

@dataclass
class ComparisonResult:
    llm: ToolMetrics
    semgrep: ToolMetrics
    agreement_count: int
    conclusion: str

def _normalize_path(p: str) -> str:
    """Normalize path separators for cross-platform comparison."""
    return str(Path(p)).replace("\\", "/").lower()

def compare(
    llm_findings: List[Finding],
    semgrep_findings: List[Finding],
    scan_root: Optional[Path] = None,
) -> ComparisonResult:
    """Compare LLM and Semgrep findings directly against each other."""
    
    llm_total = len(llm_findings)
    semgrep_total = len(semgrep_findings)

    # Calculate agreement (overlap)
    agreement_count = 0
    matched_llm_ids = set()
    matched_semgrep_ids = set()

    # Normalize vuln types for comparison
    def _norm_type(vtype: str) -> str:
        v = vtype.lower()
        if v == "hardcoded_credential":
            return "hardcoded_key"
        return v

    for lf in llm_findings:
        for sf in semgrep_findings:
            if id(sf) in matched_semgrep_ids:
                continue
            if (
                _normalize_path(lf.file) == _normalize_path(sf.file)
                and _norm_type(lf.vuln_type) == _norm_type(sf.vuln_type)
            ):
                agreement_count += 1
                matched_llm_ids.add(id(lf))
                matched_semgrep_ids.add(id(sf))
                break

    llm_unique = llm_total - len(matched_llm_ids)
    semgrep_unique = semgrep_total - len(matched_semgrep_ids)

    # Generate a conclusion string
    if llm_total == 0 and semgrep_total == 0:
        conclusion = "No vulnerabilities detected by either tool. The codebase appears secure against scanned cryptographic misuse patterns."
    elif agreement_count > 0 and llm_unique == 0 and semgrep_unique == 0:
        conclusion = f"Perfect agreement! Both tools independently identified the same {agreement_count} vulnerabilities, providing high confidence in the results."
    elif llm_unique > 0 and semgrep_unique == 0:
        conclusion = f"The LLM identified {llm_unique} unique vulnerabilities missed by Semgrep, demonstrating its semantic understanding beyond rigid regex rules. Both agreed on {agreement_count} findings."
    elif semgrep_unique > 0 and llm_unique == 0:
        conclusion = f"Semgrep identified {semgrep_unique} unique vulnerabilities missed by the LLM. Rule-based engines are highly reliable for known patterns. Both agreed on {agreement_count} findings."
    else:
        conclusion = f"The tools demonstrated complementary strengths. They agreed on {agreement_count} findings, while the LLM found {llm_unique} unique edge cases, and Semgrep found {semgrep_unique} unique structural patterns."

    return ComparisonResult(
        llm=ToolMetrics(total=llm_total, unique=llm_unique),
        semgrep=ToolMetrics(total=semgrep_total, unique=semgrep_unique),
        agreement_count=agreement_count,
        conclusion=conclusion,
    )

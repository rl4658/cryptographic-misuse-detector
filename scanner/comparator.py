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
    tool: str
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0


@dataclass
class PerTypeMetrics:
    vuln_type: str
    llm: ToolMetrics = field(default_factory=lambda: ToolMetrics("llm"))
    semgrep: ToolMetrics = field(default_factory=lambda: ToolMetrics("semgrep"))


@dataclass
class ComparisonResult:
    llm_overall: ToolMetrics
    semgrep_overall: ToolMetrics
    per_type: List[PerTypeMetrics]
    agreement_count: int          # findings present in both tools
    total_ground_truth: int
    has_ground_truth: bool = False


def _load_ground_truth(scan_root: Optional[Path] = None) -> tuple:
    """Return (ground_truth_dict, found_bool).

    Search order:
    1. scan_root/ground_truth.json  (cloned repo root)
    2. Bundled GROUND_TRUTH_PATH    (samples/ground_truth.json)
    3. ({}, False) if neither found
    """
    if scan_root is not None:
        candidate = Path(scan_root) / "ground_truth.json"
        if candidate.exists():
            with open(candidate, encoding="utf-8") as f:
                return json.load(f), True
    if GROUND_TRUTH_PATH.exists():
        with open(GROUND_TRUTH_PATH, encoding="utf-8") as f:
            return json.load(f), True
    return {}, False


def _normalize_path(p: str) -> str:
    """Normalize path separators for cross-platform comparison."""
    return str(Path(p)).replace("\\", "/").lower()


def _paths_match(finding_path: str, gt_path: str) -> bool:
    """True if finding_path ends with gt_path (handles temp-dir prefixes)."""
    fn = _normalize_path(finding_path)
    gt = _normalize_path(gt_path)
    return fn == gt or fn.endswith("/" + gt)


def _matches(finding: Finding, gt: dict) -> bool:
    """True if a finding matches a ground-truth entry."""
    if finding.vuln_type != gt.get("vuln_type"):
        return False
    gt_line = gt.get("line", 0)
    if abs(finding.line - gt_line) > LINE_TOLERANCE:
        return False
    return True


def _compute_metrics(
    findings: List[Finding],
    ground_truth: Dict[str, List[dict]],
    tool_name: str,
) -> Tuple[ToolMetrics, Dict[str, ToolMetrics]]:
    """Return overall and per-type ToolMetrics for a given tool's findings."""
    overall = ToolMetrics(tool_name)
    per_type: Dict[str, ToolMetrics] = {vt: ToolMetrics(tool_name) for vt in ALL_VULN_TYPES}

    # Group findings by normalised file path
    findings_by_file: Dict[str, List[Finding]] = {}
    for f in findings:
        key = _normalize_path(f.file)
        findings_by_file.setdefault(key, []).append(f)

    # For each ground-truth file, check what was found / missed
    matched_finding_ids: set = set()  # id() of matched Finding objects

    for gt_file_raw, gt_list in ground_truth.items():
        # Suffix-match: find all findings whose path ends with gt_file_raw
        file_findings = []
        for fkey, flist in findings_by_file.items():
            if _paths_match(fkey, gt_file_raw):
                file_findings.extend(flist)

        for gt_entry in gt_list:
            vtype = gt_entry.get("vuln_type", "unknown")
            found = False
            for finding in file_findings:
                if _matches(finding, gt_entry):
                    found = True
                    matched_finding_ids.add(id(finding))
                    break
            if found:
                overall.tp += 1
                if vtype in per_type:
                    per_type[vtype].tp += 1
            else:
                overall.fn += 1
                if vtype in per_type:
                    per_type[vtype].fn += 1

    # Count FPs: findings not matched to any ground-truth entry
    for f in findings:
        if id(f) not in matched_finding_ids:
            overall.fp += 1
            vtype = f.vuln_type
            if vtype in per_type:
                per_type[vtype].fp += 1

    return overall, per_type


def compare(
    llm_findings: List[Finding],
    semgrep_findings: List[Finding],
    scan_root: Optional[Path] = None,
) -> ComparisonResult:
    """Compare both tools' findings against ground truth."""
    ground_truth, has_gt = _load_ground_truth(scan_root)

    total_gt = sum(len(v) for v in ground_truth.values())

    llm_overall, llm_per_type = _compute_metrics(llm_findings, ground_truth, "llm")
    semgrep_overall, semgrep_per_type = _compute_metrics(semgrep_findings, ground_truth, "semgrep")

    # Agreement: findings where both tools detected the same vuln type in the same file ±5 lines
    agreement_count = 0
    for lf in llm_findings:
        for sf in semgrep_findings:
            if (
                _normalize_path(lf.file) == _normalize_path(sf.file)
                and lf.vuln_type == sf.vuln_type
                and abs(lf.line - sf.line) <= LINE_TOLERANCE
            ):
                agreement_count += 1
                break

    per_type_results = []
    for vt in ALL_VULN_TYPES:
        pt = PerTypeMetrics(vuln_type=vt)
        pt.llm = llm_per_type[vt]
        pt.semgrep = semgrep_per_type[vt]
        per_type_results.append(pt)

    return ComparisonResult(
        llm_overall=llm_overall,
        semgrep_overall=semgrep_overall,
        per_type=per_type_results,
        agreement_count=agreement_count,
        total_ground_truth=total_gt,
        has_ground_truth=has_gt,
    )

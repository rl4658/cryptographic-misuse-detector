"""
Reporter: rich console tables and JSON export.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

from rich.console import Console
from rich.table import Table
from rich import box

from scanner.llm_scanner import Finding
from scanner.comparator import ComparisonResult

console = Console()

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
}

TOOL_COLORS = {
    "llm": "cyan",
    "semgrep": "magenta",
}


def _severity_cell(sev: str) -> str:
    color = SEVERITY_COLORS.get(sev.upper(), "white")
    return f"[{color}]{sev}[/{color}]"


def _tool_cell(tool: str) -> str:
    color = TOOL_COLORS.get(tool.lower(), "white")
    return f"[{color}]{tool.upper()}[/{color}]"


def _short_path(full_path: str) -> str:
    """Return last two path components for readability."""
    p = Path(full_path)
    parts = p.parts
    return "/".join(parts[-2:]) if len(parts) >= 2 else full_path


def print_findings_table(findings: List[Finding]) -> None:
    """Table 1: All findings."""
    table = Table(
        title="[bold]Cryptographic Misuse Findings[/bold]",
        box=box.ROUNDED,
        show_lines=True,
    )
    table.add_column("Tool", style="bold", width=8)
    table.add_column("File", width=30)
    table.add_column("Line", justify="right", width=6)
    table.add_column("Vuln Type", width=26)
    table.add_column("Severity", width=10)
    table.add_column("CWE", width=9)
    table.add_column("Description", width=48)

    for f in sorted(findings, key=lambda x: (x.severity != "CRITICAL", x.severity != "HIGH", x.file, x.line)):
        table.add_row(
            _tool_cell(f.tool),
            _short_path(f.file),
            str(f.line),
            f.vuln_type,
            _severity_cell(f.severity),
            f.cwe_id,
            f.description[:80] + ("..." if len(f.description) > 80 else ""),
        )

    console.print(table)


def print_comparison_table(result: ComparisonResult) -> None:
    """Table 2: Precision / Recall / F1 per vuln type per tool."""
    table = Table(
        title="[bold]Precision / Recall / F1 by Vulnerability Type[/bold]",
        box=box.ROUNDED,
        show_lines=True,
    )
    table.add_column("Vuln Type", width=28)
    table.add_column("LLM  P", justify="right", width=8)
    table.add_column("LLM  R", justify="right", width=8)
    table.add_column("LLM F1", justify="right", width=8)
    table.add_column("Semgrep  P", justify="right", width=10)
    table.add_column("Semgrep  R", justify="right", width=10)
    table.add_column("Semgrep F1", justify="right", width=10)

    for pt in result.per_type:
        table.add_row(
            pt.vuln_type,
            f"{pt.llm.precision:.2f}",
            f"{pt.llm.recall:.2f}",
            f"{pt.llm.f1:.2f}",
            f"{pt.semgrep.precision:.2f}",
            f"{pt.semgrep.recall:.2f}",
            f"{pt.semgrep.f1:.2f}",
        )

    console.print(table)


def print_summary_table(
    llm_findings: List[Finding],
    semgrep_findings: List[Finding],
    result: ComparisonResult,
) -> None:
    """Table 3: High-level summary."""
    table = Table(
        title="[bold]Summary[/bold]",
        box=box.ROUNDED,
    )
    table.add_column("Metric", width=30)
    table.add_column("LLM", justify="right", width=14)
    table.add_column("Semgrep", justify="right", width=14)

    table.add_row("Total findings", str(len(llm_findings)), str(len(semgrep_findings)))
    table.add_row("Ground truth entries", str(result.total_ground_truth), str(result.total_ground_truth))
    table.add_row("True positives", str(result.llm_overall.tp), str(result.semgrep_overall.tp))
    table.add_row("False positives", str(result.llm_overall.fp), str(result.semgrep_overall.fp))
    table.add_row("False negatives", str(result.llm_overall.fn), str(result.semgrep_overall.fn))
    table.add_row("Precision", f"{result.llm_overall.precision:.2%}", f"{result.semgrep_overall.precision:.2%}")
    table.add_row("Recall",    f"{result.llm_overall.recall:.2%}",    f"{result.semgrep_overall.recall:.2%}")
    table.add_row("F1 Score",  f"{result.llm_overall.f1:.2%}",        f"{result.semgrep_overall.f1:.2%}")
    table.add_row("Agreement (both tools)", str(result.agreement_count), "—")

    console.print(table)


def export_json(
    llm_findings: List[Finding],
    semgrep_findings: List[Finding],
    result: ComparisonResult,
    output_path: str,
) -> None:
    """Write full report to a JSON file."""

    def finding_to_dict(f: Finding) -> dict:
        return {
            "tool": f.tool,
            "file": f.file,
            "line": f.line,
            "vuln_type": f.vuln_type,
            "severity": f.severity,
            "cwe_id": f.cwe_id,
            "owasp": f.owasp,
            "description": f.description,
            "remediation": f.remediation,
            "confidence": f.confidence,
            "vulnerable_code": f.vulnerable_code,
        }

    report = {
        "findings": {
            "llm": [finding_to_dict(f) for f in llm_findings],
            "semgrep": [finding_to_dict(f) for f in semgrep_findings],
        },
        "metrics": {
            "llm": {
                "tp": result.llm_overall.tp,
                "fp": result.llm_overall.fp,
                "fn": result.llm_overall.fn,
                "precision": round(result.llm_overall.precision, 4),
                "recall": round(result.llm_overall.recall, 4),
                "f1": round(result.llm_overall.f1, 4),
            },
            "semgrep": {
                "tp": result.semgrep_overall.tp,
                "fp": result.semgrep_overall.fp,
                "fn": result.semgrep_overall.fn,
                "precision": round(result.semgrep_overall.precision, 4),
                "recall": round(result.semgrep_overall.recall, 4),
                "f1": round(result.semgrep_overall.f1, 4),
            },
            "per_type": [
                {
                    "vuln_type": pt.vuln_type,
                    "llm": {
                        "precision": round(pt.llm.precision, 4),
                        "recall": round(pt.llm.recall, 4),
                        "f1": round(pt.llm.f1, 4),
                    },
                    "semgrep": {
                        "precision": round(pt.semgrep.precision, 4),
                        "recall": round(pt.semgrep.recall, 4),
                        "f1": round(pt.semgrep.f1, 4),
                    },
                }
                for pt in result.per_type
            ],
            "agreement_count": result.agreement_count,
            "total_ground_truth": result.total_ground_truth,
        },
    }

    out = Path(output_path)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    console.print(f"[green]Report saved to {out}[/green]")

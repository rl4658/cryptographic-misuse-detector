"""
Cryptographic Misuse Detector — CLI entry point.

Usage:
    python -m scanner.main [options]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console

console = Console()


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m scanner.main",
        description="Detect cryptographic misuse in source code using LLM + Semgrep.",
    )
    parser.add_argument(
        "--target",
        default="./samples",
        metavar="PATH",
        help="File or directory to scan (default: ./samples)",
    )
    parser.add_argument(
        "--mode",
        choices=["llm", "semgrep", "both"],
        default="both",
        help="Analysis mode (default: both)",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Save JSON report to file (e.g. report.json)",
    )
    parser.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        dest="fmt",
        help="Console output format (default: table)",
    )
    parser.add_argument(
        "--lang",
        choices=["python", "java", "go", "all"],
        default="all",
        help="Language filter (default: all)",
    )
    return parser.parse_args(argv)


def _run_llm(target: Path, lang: str):
    from scanner import llm_scanner
    if target.is_file():
        console.print(f"[cyan][LLM] Scanning file: {target}[/cyan]")
        return llm_scanner.scan_file(target)
    else:
        console.print(f"[cyan][LLM] Scanning directory: {target}[/cyan]")
        return llm_scanner.scan_directory(target, lang_filter=lang)


def _run_semgrep(target: Path, lang: str):
    from scanner import semgrep_scanner
    console.print(f"[magenta][Semgrep] Scanning: {target}[/magenta]")
    return semgrep_scanner.scan_path(target, lang_filter=lang)


def main(argv=None):
    args = _parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        console.print(f"[red]Error: target path does not exist: {target}[/red]")
        sys.exit(1)

    llm_findings = []
    semgrep_findings = []

    if args.mode in ("llm", "both"):
        llm_findings = _run_llm(target, args.lang)
        console.print(f"[cyan]LLM found {len(llm_findings)} finding(s).[/cyan]")

    if args.mode in ("semgrep", "both"):
        semgrep_findings = _run_semgrep(target, args.lang)
        console.print(f"[magenta]Semgrep found {len(semgrep_findings)} finding(s).[/magenta]")

    all_findings = llm_findings + semgrep_findings

    # Always compute comparison (works with partial data)
    from scanner.comparator import compare
    from scanner import reporter

    result = compare(llm_findings, semgrep_findings, scan_root=target)

    if args.fmt == "table":
        if all_findings:
            reporter.print_findings_table(all_findings)
        else:
            console.print("[green]No findings detected.[/green]")

        if args.mode == "both":
            reporter.print_comparison_table(result)
            reporter.print_summary_table(llm_findings, semgrep_findings, result)
        else:
            # Single-tool summary
            from scanner.comparator import ToolMetrics
            tool_name = args.mode
            findings = llm_findings if tool_name == "llm" else semgrep_findings
            console.print(f"\n[bold]Total findings ({tool_name.upper()}): {len(findings)}[/bold]")
    elif args.fmt == "json":
        import json
        import dataclasses

        def to_dict(f):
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
            }

        print(json.dumps([to_dict(f) for f in all_findings], indent=2))

    if args.output:
        reporter.export_json(llm_findings, semgrep_findings, result, args.output)


if __name__ == "__main__":
    main()

"""FastAPI server with SSE endpoint for live cryptographic misuse scanning."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# Make scanner importable from CMPE209 root
sys.path.insert(0, str(Path(__file__).parent.parent))
os.environ.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")

from scanner import comparator, llm_scanner, semgrep_scanner
from web.github_fetcher import FetchError, cleanup, clone_repo, validate_github_url

app = FastAPI(title="CryptoScan")

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ScanRequest(BaseModel):
    github_url: str
    mode: str = "both"  # "both" | "llm" | "semgrep"


def _sse(event_type: str, data: dict) -> str:
    payload = json.dumps({"type": event_type, **data})
    return f"data: {payload}\n\n"


def _finding_to_dict(f: llm_scanner.Finding) -> dict:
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


def _metrics_to_dict(result: comparator.ComparisonResult) -> dict:
    def tool_metrics(m: comparator.ToolMetrics) -> dict:
        return {
            "tp": m.tp,
            "fp": m.fp,
            "fn": m.fn,
            "precision": round(m.precision, 3),
            "recall": round(m.recall, 3),
            "f1": round(m.f1, 3),
        }

    per_type = []
    for pt in result.per_type:
        per_type.append(
            {
                "vuln_type": pt.vuln_type,
                "llm": tool_metrics(pt.llm),
                "semgrep": tool_metrics(pt.semgrep),
            }
        )

    return {
        "llm": tool_metrics(result.llm_overall),
        "semgrep": tool_metrics(result.semgrep_overall),
        "agreement": result.agreement_count,
        "total_ground_truth": result.total_ground_truth,
        "per_type": per_type,
        "has_ground_truth": result.has_ground_truth,
    }


@app.get("/")
async def root() -> HTMLResponse:
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    return HTMLResponse(html)


@app.post("/api/scan")
async def scan(req: ScanRequest) -> StreamingResponse:
    async def event_stream() -> AsyncGenerator[str, None]:
        tmp_path = None
        try:
            yield _sse("progress", {"message": "Validating URL..."})
            try:
                url = validate_github_url(req.github_url)
            except FetchError as e:
                yield _sse("error", {"message": str(e)})
                return

            yield _sse("progress", {"message": f"Cloning {url} (shallow clone)..."})
            try:
                tmp_path = await asyncio.wait_for(
                    asyncio.to_thread(clone_repo, url),
                    timeout=120,
                )
            except asyncio.TimeoutError:
                yield _sse("error", {"message": "Clone timed out after 120s."})
                return
            except FetchError as e:
                yield _sse("error", {"message": str(e)})
                return

            semgrep_findings: list = []
            llm_findings: list = []

            # --- Semgrep scan ---
            if req.mode in ("both", "semgrep"):
                yield _sse("progress", {"message": "Running Semgrep static analysis..."})
                try:
                    semgrep_findings = await asyncio.wait_for(
                        asyncio.to_thread(semgrep_scanner.scan_path, tmp_path),
                        timeout=180,
                    )
                except asyncio.TimeoutError:
                    yield _sse("progress", {"message": "Semgrep timed out — continuing with partial results."})
                except Exception as e:
                    yield _sse("progress", {"message": f"Semgrep error: {e}"})

                for f in semgrep_findings:
                    yield _sse("finding", _finding_to_dict(f))
                yield _sse(
                    "progress",
                    {"message": f"Semgrep complete: {len(semgrep_findings)} findings."},
                )

            # --- LLM scan ---
            if req.mode in ("both", "llm"):
                yield _sse(
                    "progress",
                    {
                        "message": (
                            f"Running LLM scan (Gemini)..."
                            if req.mode == "llm"
                            else f"Running LLM scan ({len(semgrep_findings)} Semgrep findings so far)..."
                        )
                    },
                )
                try:
                    llm_findings = await asyncio.wait_for(
                        asyncio.to_thread(llm_scanner.scan_directory, tmp_path),
                        timeout=300,
                    )
                except asyncio.TimeoutError:
                    yield _sse("progress", {"message": "LLM scan timed out — continuing with partial results."})
                except Exception as e:
                    yield _sse("progress", {"message": f"LLM error: {e}"})

                for f in llm_findings:
                    yield _sse("finding", _finding_to_dict(f))
                yield _sse(
                    "progress",
                    {"message": f"LLM scan complete: {len(llm_findings)} findings."},
                )

            # --- Metrics ---
            yield _sse("progress", {"message": "Computing agreement metrics..."})
            result = comparator.compare(llm_findings, semgrep_findings, scan_root=tmp_path)
            yield _sse("metrics", _metrics_to_dict(result))

            yield _sse(
                "done",
                {
                    "total_llm": len(llm_findings),
                    "total_semgrep": len(semgrep_findings),
                    "mode": req.mode,
                },
            )

        except Exception as e:
            yield _sse("error", {"message": f"Unexpected scan error: {e}"})
        finally:
            if tmp_path:
                cleanup(tmp_path)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )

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
from scanner.llm_scanner import list_scannable_files, preload_local_model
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


def _metrics_to_dict(result: comparator.ComparisonResult, llm_findings: list) -> dict:
    def tool_metrics(m: comparator.ToolMetrics) -> dict:
        return {
            "total": m.total,
            "unique": m.unique,
        }

    # Determine if any finding was from local fallback
    engine = "GEMINI"
    if any(f.tool == "local-llm" for f in llm_findings):
        engine = "LOCAL FALLBACK"
    elif not llm_findings:
        engine = "GEMINI / LOCAL" # Unknown if 0 findings

    return {
        "llm": tool_metrics(result.llm),
        "semgrep": tool_metrics(result.semgrep),
        "agreement": result.agreement_count,
        "conclusion": result.conclusion,
        "llm_engine": engine,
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
                # Collect files first so we can show N-of-M progress
                files_to_scan = await asyncio.to_thread(list_scannable_files, tmp_path)
                total_files = len(files_to_scan)

                uses_local = not os.environ.get("GOOGLE_API_KEY") or \
                             os.environ.get("FORCE_LOCAL_LLM", "false").lower() == "true"

                if uses_local and total_files > 0:
                    yield _sse("progress", {"message": "Local LLM fallback: loading model weights (may take 1-2 min on first run)..."})
                    try:
                        await asyncio.wait_for(
                            asyncio.to_thread(preload_local_model),
                            timeout=300,
                        )
                        yield _sse("progress", {"message": "Local model ready."})
                    except asyncio.TimeoutError:
                        yield _sse("progress", {"message": "Model load timed out — regex-only fallback active."})
                    except Exception as e:
                        yield _sse("progress", {"message": f"Model load warning: {e}"})
                else:
                    yield _sse("progress", {"message": f"Running LLM scan on {total_files} file(s)..."})

                for idx, fp in enumerate(files_to_scan, start=1):
                    rel = fp.relative_to(tmp_path) if fp.is_absolute() else fp
                    yield _sse("progress", {"message": f"[{idx}/{total_files}] Scanning {rel}..."})
                    try:
                        file_findings = await asyncio.wait_for(
                            asyncio.to_thread(llm_scanner.scan_file, fp),
                            timeout=180,
                        )
                    except asyncio.TimeoutError:
                        yield _sse("progress", {"message": f"  ⚠ Timed out scanning {rel} — skipping."})
                        continue
                    except Exception as e:
                        yield _sse("progress", {"message": f"  ⚠ Error scanning {rel}: {e}"})
                        continue

                    llm_findings.extend(file_findings)
                    for f in file_findings:
                        yield _sse("finding", _finding_to_dict(f))

                yield _sse(
                    "progress",
                    {"message": f"LLM scan complete: {len(llm_findings)} findings across {total_files} file(s)."},
                )

            # --- Metrics ---
            yield _sse("progress", {"message": "Computing agreement metrics..."})
            result = comparator.compare(llm_findings, semgrep_findings, scan_root=tmp_path)
            yield _sse("metrics", _metrics_to_dict(result, llm_findings))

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

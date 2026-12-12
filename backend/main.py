"""CryptoPulse CBOM API."""

from __future__ import annotations

import asyncio
import logging
import os
import time

from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

load_dotenv()
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
log = logging.getLogger("cbom")

from cbom_builder import build_report  # noqa: E402
from fetcher import FetchError, Source, fetch_repo, read_zip  # noqa: E402
from libraries import detect_libraries  # noqa: E402
from llm_enricher import MODELS, ai_enabled, ai_plan  # noqa: E402
from scanner import language_stats, scan_files  # noqa: E402

app = FastAPI(title="CryptoPulse CBOM API", version="2.0.0")
_origins = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_methods=["GET", "POST"], allow_headers=["*"])
app.add_middleware(GZipMiddleware, minimum_size=2048)

MAX_UPLOAD = 300 * 1024 * 1024


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal error while scanning. Please try again."})


class RepoScanRequest(BaseModel):
    github_url: str = Field(..., max_length=500, description="Repository URL, e.g. https://github.com/owner/repo")


class PlanRequest(BaseModel):
    report: dict


def _analyse(src: Source, fetch_ms: int) -> dict:
    t = time.perf_counter()
    findings = scan_files(src.files)
    libraries = detect_libraries(src.files)
    scan_ms = int((time.perf_counter() - t) * 1000)
    meta = dict(
        target=src.target, source=src.kind, ref=src.ref,
        files_scanned=len(src.files), bytes_scanned=src.bytes_read,
        skipped_large_files=src.skipped_large, truncated=src.truncated,
        languages=language_stats(src.files),
        timing_ms=dict(fetch=fetch_ms, analysis=scan_ms, total=fetch_ms + scan_ms),
    )
    report = build_report(findings, libraries, meta)
    log.info("Scanned %s: %d files, %d findings, fetch %dms, analysis %dms",
             src.target, len(src.files), len(findings), fetch_ms, scan_ms)
    return report


async def _run(fetch_fn, *args) -> dict:
    t = time.perf_counter()
    try:
        src = await asyncio.wait_for(asyncio.to_thread(fetch_fn, *args), timeout=180)
    except FetchError as e:
        raise HTTPException(status_code=e.status, detail=e.message)
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Fetching the repository took too long.")
    fetch_ms = int((time.perf_counter() - t) * 1000)
    if not src.files:
        raise HTTPException(status_code=422, detail="No scannable source files were found.")
    return await asyncio.to_thread(_analyse, src, fetch_ms)


@app.get("/health")
async def health():
    return {"status": "ok", "version": app.version, "ai_enabled": ai_enabled(), "models": MODELS}


@app.post("/scan/repo")
async def scan_repo(body: RepoScanRequest):
    return await _run(fetch_repo, body.github_url)


@app.post("/scan/upload")
async def scan_upload(file: UploadFile = File(...)):
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Please upload a .zip archive.")
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="Upload exceeds the 300 MB limit.")
    return await _run(read_zip, data, file.filename)


@app.post("/ai/plan")
async def plan(body: PlanRequest):
    report = body.report
    if not isinstance(report.get("components"), list) or "summary" not in report:
        raise HTTPException(status_code=400, detail="Invalid report payload.")
    return await asyncio.to_thread(ai_plan, report)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))

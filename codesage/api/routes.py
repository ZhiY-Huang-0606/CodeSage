"""FastAPI server — RESTful API for CodeSage."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, UploadFile, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from codesage.agents.workflow import CodeAuditWorkflow, AuditStatus, AuditResult
from codesage.code_parser import get_parser, detect_language
from codesage.config import settings
from codesage.knowledge import build_knowledge_base, get_retriever

logger = logging.getLogger(__name__)

app = FastAPI(
    title="CodeSage API",
    description="LLM-Powered Intelligent Code Security Audit & Repair Agent",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins.split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory job store (replace with DB for production)
_jobs: dict[str, dict] = {}

# Initialize on startup
_built_kb = False


@app.on_event("startup")
async def startup():
    global _built_kb
    if not _built_kb:
        logger.info("Initializing knowledge base...")
        build_knowledge_base()
        _built_kb = True


# ── Request/Response Models ──

class AuditRequest(BaseModel):
    source_code: str = Field(..., description="Source code to audit")
    language: str = Field(..., description="Programming language")
    filepath: str = Field(default="<inline>", description="File path for reference")
    llm_backend: Optional[str] = None
    model_name: Optional[str] = None


class AuditFileRequest(BaseModel):
    filepath: str = Field(..., description="Path to file on server")
    llm_backend: Optional[str] = None
    model_name: Optional[str] = None


class ProjectAuditRequest(BaseModel):
    project_dir: str = Field(..., description="Path to project directory")
    glob_pattern: str = Field(default="**/*.py", description="Glob pattern for files")
    llm_backend: Optional[str] = None
    model_name: Optional[str] = None


class VulnerabilityItem(BaseModel):
    cwe_id: str
    cwe_name: str
    severity: str
    line_number: int
    function_name: str
    description: str
    root_cause: str
    impact: str
    cvss_score: float
    cvss_vector: str = ""
    code_snippet: str


class FixItem(BaseModel):
    cwe_id: str
    function_name: str
    original_code: str
    fixed_code: str
    diff: str
    explanation: str
    verification_passed: bool


class AuditResponse(BaseModel):
    job_id: str
    filepath: str
    language: str
    status: str
    total_lines: int
    vulnerabilities: list[VulnerabilityItem]
    fixes: list[FixItem]
    execution_time_seconds: float
    summary: str


class JobStatus(BaseModel):
    job_id: str
    status: str
    progress: str
    message: str


class JobSubmitted(BaseModel):
    job_id: str
    status: str


# ── Helpers ──

def _build_audit_response(job_id: str, result: AuditResult) -> dict:
    """Convert AuditResult to a JSON-serializable dict for _jobs storage."""
    task = result.tasks[0] if result.tasks else None
    if not task:
        return {"job_id": job_id, "status": "failed", "error": "No results produced"}

    return {
        "job_id": job_id,
        "status": "completed",
        "progress": 1.0,
        "filepath": task.filepath,
        "language": task.language,
        "total_lines": task.analysis.total_lines if task.analysis else 0,
        "vulnerabilities": [
            {
                "cwe_id": v.cwe_id, "cwe_name": v.cwe_name, "severity": v.severity,
                "line_number": v.line_number, "function_name": v.function_name,
                "description": v.description, "root_cause": v.root_cause,
                "impact": v.impact, "cvss_score": v.cvss_score,
                "cvss_vector": v.cvss_vector, "code_snippet": v.code_snippet,
            }
            for v in task.vulnerabilities
        ],
        "fixes": [
            {
                "cwe_id": f.vuln_cwe_id, "function_name": f.function_name,
                "original_code": f.original_code, "fixed_code": f.fixed_code,
                "diff": f.diff, "explanation": f.explanation,
                "verification_passed": f.verification_passed,
            }
            for f in task.fixes
        ],
        "execution_time_seconds": result.execution_time_seconds,
        "summary": result.summary,
    }


async def _run_audit_background(job_id: str, workflow: CodeAuditWorkflow,
                                 filepath: str, source_code: str, language: str):
    """Run audit in a thread and store progress + result in _jobs."""
    try:
        _jobs[job_id] = {"status": "analyzing", "progress": 0.05}
        result = await asyncio.to_thread(
            workflow.run, filepath, source_code, language, job_id
        )
        _jobs[job_id] = _build_audit_response(job_id, result)
    except Exception as e:
        logger.exception("Background audit failed for job %s", job_id)
        _jobs[job_id] = {"job_id": job_id, "status": "failed", "progress": 0.0,
                         "error": str(e)}


# ── API Routes ──

@app.get("/")
async def root():
    return {"name": "CodeSage API", "version": "1.0.0", "status": "running"}


@app.get("/api/health")
async def health():
    retriever = get_retriever()
    return {
        "status": "healthy",
        "knowledge_base_docs": retriever.count(),
        "default_backend": settings.default_llm_backend,
        "default_model": settings.default_llm_model,
    }


@app.post("/api/audit", response_model=JobSubmitted)
async def audit_code(req: AuditRequest):
    """Submit source code for security audit. Returns job_id for WebSocket tracking."""
    if not req.source_code.strip():
        raise HTTPException(400, "Source code is empty")

    job_id = str(uuid.uuid4())
    _jobs[job_id] = {"status": "pending", "progress": 0.0}

    workflow = CodeAuditWorkflow(
        llm_backend=req.llm_backend,
        model_name=req.model_name,
        jobs_dict=_jobs,
    )

    asyncio.create_task(_run_audit_background(
        job_id, workflow, req.filepath, req.source_code,
        req.language or "unknown",
    ))

    return JobSubmitted(job_id=job_id, status="pending")


@app.post("/api/audit/file", response_model=JobSubmitted)
async def audit_file(req: AuditFileRequest):
    """Submit a server-side file for audit. Returns job_id for WebSocket tracking."""
    path = Path(req.filepath)
    if not path.exists():
        raise HTTPException(404, f"File not found: {req.filepath}")

    lang = detect_language(req.filepath)
    if not lang:
        raise HTTPException(400, f"Unsupported language for: {req.filepath}")

    job_id = str(uuid.uuid4())
    _jobs[job_id] = {"status": "pending", "progress": 0.0}

    workflow = CodeAuditWorkflow(
        llm_backend=req.llm_backend,
        model_name=req.model_name,
        jobs_dict=_jobs,
    )

    asyncio.create_task(_run_audit_background(
        job_id, workflow, str(path), None, lang,
    ))

    return JobSubmitted(job_id=job_id, status="pending")


@app.post("/api/audit/project")
async def audit_project(req: ProjectAuditRequest):
    """Audit an entire project directory."""
    path = Path(req.project_dir)
    if not path.exists() or not path.is_dir():
        raise HTTPException(404, f"Project directory not found: {req.project_dir}")

    workflow = CodeAuditWorkflow(
        llm_backend=req.llm_backend,
        model_name=req.model_name,
    )

    result = workflow.run_project(str(path), req.glob_pattern)

    return {
        "total_files": result.total_files,
        "total_vulnerabilities": result.total_vulnerabilities,
        "total_fixes": result.total_fixes,
        "fixes_accepted": result.fixes_accepted,
        "execution_time_seconds": result.execution_time_seconds,
        "summary": result.summary,
    }


@app.post("/api/upload", response_model=JobSubmitted)
async def upload_and_audit(file: UploadFile = File(...),
                           llm_backend: str = None,
                           model_name: str = None):
    """Upload a file and submit for audit. Returns job_id for WebSocket tracking."""
    content = await file.read()
    source_code = content.decode("utf-8", errors="replace")
    lang = detect_language(file.filename) or "plaintext"

    job_id = str(uuid.uuid4())
    _jobs[job_id] = {"status": "pending", "progress": 0.0}

    workflow = CodeAuditWorkflow(
        llm_backend=llm_backend, model_name=model_name, jobs_dict=_jobs,
    )

    asyncio.create_task(_run_audit_background(
        job_id, workflow, file.filename, source_code, lang,
    ))

    return JobSubmitted(job_id=job_id, status="pending")


@app.get("/api/knowledge/stats")
async def knowledge_stats():
    """Get knowledge base statistics."""
    retriever = get_retriever()
    return {
        "total_documents": retriever.count(),
        "collection_name": retriever.collection_name,
    }


@app.get("/api/knowledge/cwes")
async def list_cwes():
    """Return the full CWE knowledge list."""
    from codesage.knowledge import CWE_KNOWLEDGE
    return {
        "cwes": CWE_KNOWLEDGE,
        "total": len(CWE_KNOWLEDGE),
    }


@app.get("/api/knowledge/owasp")
async def list_owasp():
    """Return the OWASP Top 10 list."""
    from codesage.knowledge import OWASP_TOP10
    return {
        "owasp_top10": OWASP_TOP10,
        "total": len(OWASP_TOP10),
    }


@app.get("/api/cwe/{cwe_id}")
async def query_cwe(cwe_id: str):
    """Query knowledge base for a CWE ID."""
    retriever = get_retriever()
    results = retriever.query_by_cwe(cwe_id, top_k=5)
    return {
        "cwe_id": cwe_id,
        "results": [
            {"id": r["id"], "metadata": r["metadata"], "score": r["score"]}
            for r in results
        ],
    }


@app.websocket("/ws/audit/{job_id}")
async def websocket_audit(websocket: WebSocket, job_id: str):
    """WebSocket endpoint for real-time audit progress."""
    await websocket.accept()
    try:
        while True:
            if job_id in _jobs:
                job = _jobs[job_id]
                await websocket.send_json({
                    "job_id": job_id,
                    "status": job.get("status", "unknown"),
                    "progress": job.get("progress", ""),
                    "message": job.get("message", ""),
                })
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        pass


@app.get("/api/jobs/{job_id}")
async def get_job(job_id: str):
    """Get job status and result by ID (REST fallback for WebSocket)."""
    job = _jobs.get(job_id)
    if not job:
        raise HTTPException(404, f"Job not found: {job_id}")
    return job

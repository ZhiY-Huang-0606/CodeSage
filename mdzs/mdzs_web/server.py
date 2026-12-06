"""Serve the existing visual theme using the final audit core, without Codesage."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import threading
import time
from typing import Literal
import uuid

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict


def core_modules(project):
    tool = Path(project).resolve() / "mdzs_final200"
    if not tool.is_dir():
        raise ValueError("最终审计目录不存在")
    sys.path.insert(0, str(tool))
    import api_core
    from api_client import DeepSeekJSONClient
    from context_store import ContextProvider, read_index
    from public_results import public_decision
    from runtime_config import load_settings
    if Path(api_core.__file__).resolve().parent != tool:
        raise ValueError("最终审计模块来自其他项目，请重新启动进程")
    return api_core, DeepSeekJSONClient, ContextProvider, read_index, public_decision, load_settings


class AuditInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_code: str
    language: Literal["python", "c", "cpp", "java", "javascript", "typescript"]


class JobStore:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
            # Never silently repeat a paid request after the service restarts.
            for job_id, body in db.execute("SELECT id,body FROM jobs").fetchall():
                record = json.loads(body)
                if record["status"] not in {"completed", "failed"}:
                    record.update(status="failed", error="服务重启中断了任务；保留已保存阶段，未自动重新调用 API。")
                    self.write(record, db)

    def connect(self):
        return sqlite3.connect(self.path, timeout=20)

    def write(self, record, db=None):
        text = json.dumps(record, ensure_ascii=False, allow_nan=False)
        if db is not None:
            db.execute("INSERT OR REPLACE INTO jobs VALUES (?,?)", (record["job_id"], text))
        else:
            with self.connect() as handle:
                handle.execute("INSERT OR REPLACE INTO jobs VALUES (?,?)", (record["job_id"], text))

    def get(self, job_id):
        with self.connect() as db:
            row = db.execute("SELECT body FROM jobs WHERE id=?", (job_id,)).fetchone()
        return json.loads(row[0]) if row else None


def create_app(project, *, settings=None, client_factory=None, database=None):
    project = Path(project).resolve()
    core, Client, Provider, read_index, decide, load_settings = core_modules(project)
    settings = settings or load_settings(project)
    model = os.environ.get("MDZS_API_MODEL", "deepseek-v4-pro")
    if model not in {"deepseek-v4-pro", "deepseek-v4-flash", "deepseek-flash"}:
        raise ValueError("MDZS_API_MODEL 不是受支持的最终模型名")
    index_path = project / "mdzs_final200/inputs/context200.json"
    index = read_index(index_path) if index_path.exists() else {"entries": {}}
    store = JobStore(database or project / "runtime/web_jobs.sqlite3")
    slots = threading.BoundedSemaphore(settings.max_active_jobs)
    stopping = threading.Event()
    pool = ThreadPoolExecutor(max_workers=settings.max_active_jobs, thread_name_prefix="mdzs-audit")
    factory = client_factory or (lambda: Client(key=settings.deepseek_api_key,
        base_url=settings.deepseek_base_url, model=model, effort="low", timeout=180, max_attempts=10))

    @asynccontextmanager
    async def lifespan(app):
        yield
        stopping.set()
        pool.shutdown(wait=True, cancel_futures=False)

    app = FastAPI(title="码盾智审", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.store = store
    auth = HTTPBearer(auto_error=False)

    def authorize(credentials: HTTPAuthorizationCredentials | None = Depends(auth)):
        if not settings.api_token:
            return
        supplied = credentials.credentials if credentials else ""
        if not secrets.compare_digest(supplied.encode("utf-8"), settings.api_token.encode("utf-8")):
            raise HTTPException(401, "网页访问令牌不正确或未填写", headers={"WWW-Authenticate": "Bearer"})

    def audit(record):
        client = None
        try:
            source, language = record["source_code"], record["language"]
            sha = hashlib.sha256(source.encode("utf-8")).hexdigest()
            entry = index["entries"].get(sha) if language in {"c", "cpp"} else None
            if entry and (entry.get("target") or {}).get("language", language) != language:
                entry = None
            provider = Provider(entry, source, max_chars=24000) if entry else None
            identity = hashlib.sha256(json.dumps(entry, sort_keys=True, ensure_ascii=False).encode()).hexdigest() if entry else "function_only"
            record.update(status="auditing", context_mode="verified_index" if entry else "function_only")
            store.write(record)

            def save(report):
                record["report"] = copy.deepcopy(report)
                record["stage"] = report["status"]
                store.write(record)

            client = factory()
            report = core.audit_source(source, language, client, max_tokens=16384,
                thinking="enabled", max_input_chars=settings.max_input_chars,
                checkpoint=save, stop=stopping.is_set, context_provider=provider,
                context_identity=identity, max_context_chars=24000, max_requests=30,
                max_output_tokens=65536, empty_retries=1, max_stage_requests=10)
            record.update(report=report, **decide(report))
            if record["status"] != "completed":
                record.update(status="failed", predicted=None,
                    error=report.get("error") or "任务已暂停；不能据此判断代码有无漏洞。")
            record["finished_at"] = time.time()
            store.write(record)
        except Exception as exc:
            # Do not publish credentials or transport response bodies.
            record.update(status="failed", predicted=None, error="审计执行失败：" + type(exc).__name__)
            store.write(record)
        finally:
            if client is not None:
                client.close()
            slots.release()

    @app.get("/api/health")
    def health():
        return {"status": "ok", "method": core.METHOD, "model": model,
            "demo_mode": False, "auth_required": bool(settings.api_token),
            "model_key_configured": bool(settings.deepseek_api_key)}

    @app.post("/api/audit", dependencies=[Depends(authorize)])
    def submit(data: AuditInput):
        if not data.source_code.strip():
            raise HTTPException(400, "请输入代码")
        if len(data.source_code) > settings.max_input_chars:
            raise HTTPException(413, "代码超过输入长度限制；未截断或调用模型")
        if client_factory is None and not settings.deepseek_api_key:
            raise HTTPException(503, "服务器未配置 DEEPSEEK_API_KEY")
        if not slots.acquire(blocking=False):
            raise HTTPException(429, "已有审计任务运行，请稍后提交")
        record = {"job_id": uuid.uuid4().hex, "status": "pending", "predicted": None,
            "model": model, "method": core.METHOD, "source_code": data.source_code,
            "language": data.language, "created_at": time.time(), "error": None}
        try:
            store.write(record)
            pool.submit(audit, record)
        except Exception:
            slots.release()
            raise
        return {"job_id": record["job_id"], "status": "pending"}

    @app.get("/api/jobs/{job_id}", dependencies=[Depends(authorize)])
    def result(job_id: str):
        record = store.get(job_id)
        if record is None:
            raise HTTPException(404, "任务不存在")
        return record

    app.mount("/static", StaticFiles(directory=project / "frontend"), name="static")

    @app.get("/")
    def homepage():
        return FileResponse(project / "frontend/index.html")

    return app


def main(argv=None):
    if sys.version_info[:2] != (3, 10):
        raise SystemExit("请使用已有 Python 3.10 环境")
    project = Path(__file__).resolve().parent.parent
    if (project / ".cleanup_in_progress").exists():
        raise SystemExit("项目正在清理，请等清理完成再启动网页")
    _, _, _, _, _, load_settings = core_modules(project)
    settings = load_settings(project)
    p = argparse.ArgumentParser(description="码盾智审最终审计网页")
    p.add_argument("--host", default=settings.host)
    p.add_argument("--port", type=int, default=settings.port)
    args = p.parse_args(argv)
    if not 1 <= args.port <= 65535:
        raise SystemExit("端口必须为 1–65535")
    if args.host not in {"127.0.0.1", "localhost", "::1"} and not settings.api_token:
        raise SystemExit("对外提供网页时，请先设置 API_TOKEN 网页访问令牌")
    import uvicorn
    print(f"码盾智审：http://{args.host}:{args.port}  模型={os.environ.get('MDZS_API_MODEL','deepseek-v4-pro')}", flush=True)
    uvicorn.run(create_app(project, settings=settings), host=args.host, port=args.port, workers=1)


if __name__ == "__main__":
    main()

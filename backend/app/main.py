"""Repo Autopsy API.

POST /api/analyze        {repo_url}  -> {job_id}   (background worker)
POST /api/analyze/demo               -> analyze Repo Autopsy itself
GET  /api/jobs/{job_id}              -> status + full report when done
GET  /api/jobs/{job_id}/impact?file= -> blast radius of changing a file
POST /api/jobs/{job_id}/ask {question} -> RAG answer with citations
"""
from __future__ import annotations

import shutil
import threading
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .analyzer import analyze, compute_impact
from .github_fetch import FetchError, fetch_repo
from .rag import VectorIndex, ask

app = FastAPI(title="Repo Autopsy", version="1.0.0")
FRONTEND = Path(__file__).resolve().parents[2] / "frontend" / "index.html"
# Local checkout: project root (has backend/). Docker image: /app only.
_PROJECT = Path(__file__).resolve().parents[2]
SELF_ROOT = _PROJECT if (_PROJECT / "backend").is_dir() \
    else Path(__file__).resolve().parents[1]

# In-memory job store. Production: Redis + Celery/RQ workers, same interface.
JOBS: dict[str, dict] = {}
LOCK = threading.Lock()


class AnalyzeRequest(BaseModel):
    repo_url: str


class AskRequest(BaseModel):
    question: str


def _run_job(job_id: str, repo_url: str | None):
    job = JOBS[job_id]
    tmp_root = None
    try:
        job["status"] = "fetching"
        if repo_url:
            root, name = fetch_repo(repo_url)
            tmp_root = root
        else:
            root, name = SELF_ROOT, "Repo Autopsy (self-analysis demo)"
        job["status"] = "analyzing"
        result = analyze(root, name)
        texts = result.pop("_texts")
        job["index"] = VectorIndex(texts)
        job["result"] = result
        job["status"] = "done"
    except FetchError as e:
        job.update(status="error", error=str(e))
    except Exception as e:  # noqa: BLE001
        job.update(status="error", error=f"Analysis failed: {e}")
    finally:
        if tmp_root is not None:
            shutil.rmtree(tmp_root.parent if tmp_root.parent.name
                          .startswith("repo-autopsy-") else tmp_root,
                          ignore_errors=True)


def _start(repo_url: str | None) -> dict:
    job_id = uuid.uuid4().hex[:12]
    with LOCK:
        JOBS[job_id] = {"status": "queued", "result": None, "error": None}
    threading.Thread(target=_run_job, args=(job_id, repo_url),
                     daemon=True).start()
    return {"job_id": job_id}


def _job(job_id: str) -> dict:
    job = JOBS.get(job_id)
    if job is None:
        raise HTTPException(404, "Unknown job")
    return job


@app.post("/api/analyze")
def analyze_repo(req: AnalyzeRequest):
    return _start(req.repo_url)


@app.post("/api/analyze/demo")
def analyze_demo():
    return _start(None)


@app.get("/api/jobs/{job_id}")
def job_status(job_id: str):
    job = _job(job_id)
    return {"status": job["status"], "error": job["error"],
            "result": job["result"]}


@app.get("/api/jobs/{job_id}/impact")
def impact(job_id: str, file: str):
    job = _job(job_id)
    if job["status"] != "done":
        raise HTTPException(409, "Analysis not finished yet")
    return compute_impact(job["result"]["dependencies"]["edges"], file)


@app.post("/api/jobs/{job_id}/ask")
def ask_codebase(job_id: str, req: AskRequest):
    job = _job(job_id)
    if job["status"] != "done":
        raise HTTPException(409, "Analysis not finished yet")
    return ask(job["index"], req.question)


@app.get("/")
def index():
    return FileResponse(FRONTEND)

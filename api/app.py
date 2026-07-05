"""
api/app.py
----------
REST API wrapping the Phase 1 analysis modules so a SOC team (not just
one CLI user) can submit emails/URLs/images/executables and see results
in a shared dashboard.

Run it:
    uvicorn api.app:app --host 0.0.0.0 --port 8000 --reload

Then open http://localhost:8000/ for the dashboard, or
http://localhost:8000/docs for interactive API docs (FastAPI gives you
this for free from the type hints below).
"""

import os
import sys
import shutil
import tempfile
import warnings
from email import message_from_string, policy

from fastapi import FastAPI, Depends, UploadFile, File, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(THIS_DIR)
sys.path.insert(0, PROJECT_ROOT)

import email_analyzer
import domain_reputation
import file_inspector
import exe_static_analysis

from api import db
from api.auth import require_api_key, _load_keys
from api.schemas import EmailAnalyzeRequest, UrlAnalyzeRequest, FindingOut, StatsOut

if not _load_keys():
    warnings.warn(
        "THREAT_INTEL_API_KEYS is not set -- the API is running with NO "
        "AUTHENTICATION. Fine for local testing, not for any shared/"
        "network-exposed deployment. Set it before exposing this beyond localhost."
    )

app = FastAPI(
    title="Threat Intel Phase 1 API",
    description="Email/URL/image/executable heuristic analysis for SOC teams",
    version="1.0.0",
)

# Permissive CORS for local dashboard use; tighten allow_origins for production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

db.init_db()

MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25MB cap so one upload can't exhaust disk/memory


def _save_upload_to_temp(upload: UploadFile) -> str:
    suffix = os.path.splitext(upload.filename or "")[1]
    fd, tmp_path = tempfile.mkstemp(suffix=suffix)
    size = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = upload.file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "File exceeds 25MB upload limit")
                out.write(chunk)
        return tmp_path
    except Exception:
        os.unlink(tmp_path)
        raise


# --- Email -------------------------------------------------------------

@app.post("/api/v1/email", response_model=FindingOut, tags=["analyze"])
def analyze_email(req: EmailAnalyzeRequest, analyst: str = Depends(require_api_key)):
    raw = f"From: {req.from_header}\n"
    if req.reply_to_header:
        raw += f"Reply-To: {req.reply_to_header}\n"
    raw += f"Subject: {req.subject}\n\n{req.body}"
    msg = message_from_string(raw, policy=policy.default)

    hres = email_analyzer.analyze_headers(msg, trusted_domains=req.trusted_domains)
    bres = email_analyzer.analyze_body(req.body)
    merged = email_analyzer.merge_results(hres, bres)
    classification = email_analyzer.classify(merged.risk_score)

    detail = {
        "findings": [{"category": f.category, "detail": f.detail, "weight": f.weight} for f in merged.findings],
    }
    finding_id = db.insert_finding("email", req.subject or "(no subject)", analyst,
                                    merged.risk_score, classification, detail)
    return FindingOut(id=finding_id, kind="email", target=req.subject or "(no subject)",
                       submitted_by=analyst, risk_score=merged.risk_score,
                       classification=classification, detail=detail,
                       created_at=db.get_finding(finding_id)["created_at"])


# --- URL -----------------------------------------------------------------

@app.post("/api/v1/url", response_model=FindingOut, tags=["analyze"])
def analyze_url(req: UrlAnalyzeRequest, analyst: str = Depends(require_api_key)):
    verdict = domain_reputation.aggregate_verdict(req.url)
    risk_score = 80.0 if verdict.get("is_malicious") else 5.0
    classification = email_analyzer.classify(risk_score)

    detail = {"reputation": verdict}
    if req.sandbox:
        try:
            import dom_sandbox
            report = dom_sandbox.inspect_url_sync(req.url)
            detail["sandbox"] = {
                "final_url": report.final_url,
                "title": report.title,
                "has_password_field": report.has_password_field,
                "has_credential_keywords": report.has_credential_keywords,
                "suspicious_form_targets": report.suspicious_form_targets,
            }
            if report.has_password_field or report.suspicious_form_targets:
                risk_score = max(risk_score, 70.0)
                classification = email_analyzer.classify(risk_score)
        except Exception as e:
            detail["sandbox_error"] = str(e)

    finding_id = db.insert_finding("url", req.url, analyst, risk_score, classification, detail)
    return FindingOut(id=finding_id, kind="url", target=req.url, submitted_by=analyst,
                       risk_score=risk_score, classification=classification, detail=detail,
                       created_at=db.get_finding(finding_id)["created_at"])


# --- Image ---------------------------------------------------------------

@app.post("/api/v1/image", response_model=FindingOut, tags=["analyze"])
def analyze_image(file: UploadFile = File(...), analyst: str = Depends(require_api_key)):
    tmp_path = _save_upload_to_temp(file)
    try:
        result = file_inspector.inspect_image(tmp_path)
    finally:
        os.unlink(tmp_path)

    risk_score = result.stego_suspicion_score * 100
    classification = email_analyzer.classify(risk_score)
    detail = {
        "sha256": result.sha256,
        "exif_findings": result.exif_findings,
        "stego_suspicion_score": result.stego_suspicion_score,
        "stego_note": result.stego_note,
        "error": result.error,
    }
    finding_id = db.insert_finding("image", file.filename, analyst, risk_score, classification, detail)
    return FindingOut(id=finding_id, kind="image", target=file.filename, submitted_by=analyst,
                       risk_score=risk_score, classification=classification, detail=detail,
                       created_at=db.get_finding(finding_id)["created_at"])


# --- Executable ------------------------------------------------------------

@app.post("/api/v1/exe", response_model=FindingOut, tags=["analyze"])
def analyze_exe(file: UploadFile = File(...), analyst: str = Depends(require_api_key)):
    tmp_path = _save_upload_to_temp(file)
    try:
        result = exe_static_analysis.analyze_pe(tmp_path)
    finally:
        os.unlink(tmp_path)

    classification = email_analyzer.classify(result.risk_score)
    detail = {
        "sha256": result.sha256,
        "md5": result.md5,
        "is_valid_pe": result.is_valid_pe,
        "findings": result.findings,
        "error": result.error,
    }
    finding_id = db.insert_finding("exe", file.filename, analyst, result.risk_score, classification, detail)
    return FindingOut(id=finding_id, kind="exe", target=file.filename, submitted_by=analyst,
                       risk_score=result.risk_score, classification=classification, detail=detail,
                       created_at=db.get_finding(finding_id)["created_at"])


# --- Findings / dashboard data ---------------------------------------------

@app.get("/api/v1/findings", response_model=list[FindingOut], tags=["findings"])
def list_findings(
    limit: int = Query(50, le=200),
    offset: int = 0,
    kind: str = None,
    classification: str = None,
    analyst: str = Depends(require_api_key),
):
    rows = db.list_findings(limit=limit, offset=offset, kind=kind, classification=classification)
    out = []
    for r in rows:
        import json
        out.append(FindingOut(
            id=r["id"], kind=r["kind"], target=r["target"], submitted_by=r["submitted_by"],
            risk_score=r["risk_score"], classification=r["classification"],
            detail=json.loads(r["detail_json"]), created_at=r["created_at"],
        ))
    return out


@app.get("/api/v1/findings/{finding_id}", response_model=FindingOut, tags=["findings"])
def get_finding(finding_id: int, analyst: str = Depends(require_api_key)):
    r = db.get_finding(finding_id)
    if not r:
        raise HTTPException(404, "Finding not found")
    import json
    return FindingOut(id=r["id"], kind=r["kind"], target=r["target"], submitted_by=r["submitted_by"],
                       risk_score=r["risk_score"], classification=r["classification"],
                       detail=json.loads(r["detail_json"]), created_at=r["created_at"])


@app.get("/api/v1/stats", response_model=StatsOut, tags=["findings"])
def stats(analyst: str = Depends(require_api_key)):
    return StatsOut(**db.get_stats())


@app.get("/api/v1/health", tags=["meta"])
def health():
    return {"status": "ok"}


# --- Dashboard (static frontend) -------------------------------------------

STATIC_DIR = os.path.join(PROJECT_ROOT, "static")


@app.get("/")
def dashboard():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

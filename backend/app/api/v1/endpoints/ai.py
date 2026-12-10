from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import Response

from app.schemas.ai import (
    AIInvestigateRequest,
    AIInvestigateResponse,
    BatchTriageRequest,
    BatchTriageResponse,
    CopilotRequest,
    CopilotResponse,
    ReportExportRequest,
)
from app.services.ai_agent import investigate_threat
from app.services.ai_provider import get_ai_status
from app.services.batch_service import parse_csv_to_batch_items, run_batch_triage
from app.services.copilot_service import run_copilot_chat
from app.services.history_service import record_scan
from app.services.report_service import generate_incident_report

router = APIRouter()


@router.get("/status", summary="AI Automation Engine Status")
def ai_status():
    """Returns active Hybrid AI mode and supported providers without exposing secrets."""
    return get_ai_status()


@router.post("/investigate", response_model=AIInvestigateResponse, summary="Autonomous AI Threat Investigation")
def ai_investigate(payload: AIInvestigateRequest) -> AIInvestigateResponse:
    """
    Autonomous multi-step AI threat investigation:
    1. Extracts URLs, emails, domains, handles, CINs, and payment indicators.
    2. Plans and chains relevant scanners (URL, Email, News, Internship/MCA).
    3. Cross-correlates multi-vector threat signals and tactics.
    4. Synthesizes an executive AI verdict and actionable remediation playbook.
    """
    result = investigate_threat(payload)
    record_scan(f"ai:{result.primary_vector}", result.model_dump(), preview=payload.raw_input[:110])
    return result


@router.post("/batch", response_model=BatchTriageResponse, summary="Batch AI Threat Triage")
def ai_batch_triage(payload: BatchTriageRequest) -> BatchTriageResponse:
    """Scans up to 50 URLs or messages in one automated pipeline and sorts by severity."""
    if not payload.items and not (payload.bulk_text and payload.bulk_text.strip()):
        raise HTTPException(status_code=400, detail="Provide either 'items' or non-empty 'bulk_text'.")
    return run_batch_triage(payload)


@router.post("/batch/csv", response_model=BatchTriageResponse, summary="Batch AI Triage from Uploaded CSV/TXT")
async def ai_batch_csv(file: UploadFile = File(...)) -> BatchTriageResponse:
    """Parses an uploaded CSV or newline-delimited text file and runs Batch AI Triage."""
    raw_bytes = await file.read()
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1", errors="ignore")

    items = parse_csv_to_batch_items(text)
    if not items:
        raise HTTPException(status_code=400, detail="Uploaded file contained no scannable rows.")
    return run_batch_triage(BatchTriageRequest(items=items))


@router.post("/copilot", response_model=CopilotResponse, summary="Interactive AI Security Copilot")
def ai_copilot(payload: CopilotRequest) -> CopilotResponse:
    """
    Interactive Security Copilot that answers threat questions, drafts safe replies,
    explains scan results, and automatically runs investigations when artifacts are pasted.
    """
    res = run_copilot_chat(payload)
    if res.auto_investigation:
        record_scan(
            f"copilot:{res.auto_investigation.primary_vector}",
            res.auto_investigation.model_dump(),
            preview=payload.message[:110],
        )
    return res


@router.post("/report", summary="Export Structured Threat Intelligence Report")
def export_report(payload: ReportExportRequest) -> Response:
    """Generates a downloadable Markdown or JSON incident intelligence report."""
    if not payload.investigation and not payload.batch:
        raise HTTPException(status_code=400, detail="Provide 'investigation' or 'batch' payload to export.")
    report = generate_incident_report(payload)
    return Response(
        content=report["content"],
        media_type=report["media_type"],
        headers={"Content-Disposition": f'attachment; filename="{report["filename"]}"'},
    )

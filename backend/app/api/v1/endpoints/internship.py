from fastapi import APIRouter
from app.schemas.common import InternshipScanRequest, AnalysisResponse
from app.services.internship_analyzer import analyze_internship_details
from app.services.history_service import record_scan

router = APIRouter()

@router.post("/internship", response_model=AnalysisResponse, summary="Verify Internship / Job Posting for Advance-Fee Scams")
def scan_internship(payload: InternshipScanRequest) -> AnalysisResponse:
    """
    Evaluates an internship or job posting across comprehensive trust indicators:
    - Ministry of Corporate Affairs (MCA) active registration verification
    - Recruiter email domain consistency against company website
    - Advance-fee / security deposit fraud detection
    - Unrealistic salary guarantees with no interview process
    - Off-platform recruitment redirection (Telegram / WhatsApp)
    """
    result = analyze_internship_details(payload)
    response = AnalysisResponse(**result)
    record_scan("internship", response.model_dump(), preview=f"{payload.company_name} - {payload.title}"[:110])
    return response

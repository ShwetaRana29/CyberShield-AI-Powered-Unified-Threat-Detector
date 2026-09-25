from fastapi import APIRouter
from app.schemas.common import EmailScanRequest, AnalysisResponse
from app.services.email_analyzer import analyze_email_details

router = APIRouter(tags=["Email"])

@router.post("/email", response_model=AnalysisResponse)
@router.post("/scan/email", response_model=AnalysisResponse)
def scan_email(payload: EmailScanRequest) -> AnalysisResponse:
    result = analyze_email_details(
        text=payload.email_text,
        sender=payload.sender,
        subject=payload.subject
    )
    return AnalysisResponse(**result)
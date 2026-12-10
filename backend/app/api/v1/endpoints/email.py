from fastapi import APIRouter
from app.schemas.common import EmailScanRequest, AnalysisResponse
from app.services.email_analyzer import analyze_email_details
from app.services.history_service import record_scan

router = APIRouter()

@router.post("/email", response_model=AnalysisResponse, summary="Analyze Email for Phishing and Social Engineering")
def scan_email(payload: EmailScanRequest) -> AnalysisResponse:
    """
    Evaluates an email message body and sender address for:
    - Sender domain legitimacy and free-mail impersonation
    - Psychological coercion and urgency cues
    - Credential harvesting calls to action
    - Financial fraud / wire transfer demands
    - Dangerous file attachment extensions
    - Insecure / disguised links
    """
    result = analyze_email_details(
        text=payload.email_text,
        sender=payload.sender,
        subject=payload.subject
    )
    response = AnalysisResponse(**result)
    record_scan("email", response.model_dump(), preview=(payload.subject or payload.email_text)[:110])
    return response

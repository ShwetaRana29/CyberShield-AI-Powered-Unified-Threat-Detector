from fastapi import APIRouter
from app.schemas.common import URLScanRequest, AnalysisResponse
from app.services.url_analyzer import analyze_url_details

router = APIRouter()

@router.post("/url", response_model=AnalysisResponse, summary="Analyze URL for Phishing and Malware Threats")
def scan_url(payload: URLScanRequest) -> AnalysisResponse:
    """
    Evaluates a URL against multiple threat vectors including:
    - Protocol security (HTTPS vs insecure HTTP)
    - IP address obfuscation
    - Punycode / IDN homograph impersonation
    - URL shorteners hiding destinations
    - High-risk top level domains (TLDs)
    - Targeted brand impersonation
    - Domain entropy (DGA detection)
    """
    result = analyze_url_details(payload.url)
    return AnalysisResponse(**result)

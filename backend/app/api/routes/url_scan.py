from fastapi import APIRouter
from app.schemas.common import URLScanRequest, AnalysisResponse
from app.services.url_analyzer import analyze_url_details

router = APIRouter(tags=["URL"])

@router.post("/url", response_model=AnalysisResponse)
@router.post("/scan/url", response_model=AnalysisResponse)
def scan_url(payload: URLScanRequest) -> AnalysisResponse:
    result = analyze_url_details(payload.url)
    return AnalysisResponse(**result)
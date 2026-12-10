from fastapi import APIRouter
from app.schemas.common import NewsScanRequest, AnalysisResponse
from app.services.news_analyzer import analyze_news_details
from app.services.history_service import record_scan

router = APIRouter()

@router.post("/news", response_model=AnalysisResponse, summary="Analyze News for Disinformation and Clickbait")
def scan_news(payload: NewsScanRequest) -> AnalysisResponse:
    """
    Evaluates news headlines or article text for:
    - Clickbait headline tropes and emotional hooks
    - Viral sharing manipulation ('share before deleted')
    - Sensationalist capitalization and punctuation bursts
    - Known suspicious or hyper-partisan publication domains
    - Scientific / institutional verification dampening
    """
    result = analyze_news_details(
        text=payload.text,
        source_url=payload.source_url
    )
    response = AnalysisResponse(**result)
    record_scan("news", response.model_dump(), preview=payload.text[:110])
    return response

from fastapi import APIRouter
from app.schemas.common import NewsScanRequest, AnalysisResponse
from app.services.news_analyzer import analyze_news_details

router = APIRouter(tags=["News"])

@router.post("/news", response_model=AnalysisResponse)
@router.post("/scan/news", response_model=AnalysisResponse)
def scan_news(payload: NewsScanRequest) -> AnalysisResponse:
    result = analyze_news_details(
        text=payload.text,
        source_url=payload.source_url
    )
    return AnalysisResponse(**result)
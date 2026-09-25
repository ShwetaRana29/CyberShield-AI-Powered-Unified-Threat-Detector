from fastapi import APIRouter
from app.schemas.common import InternshipScanRequest, AnalysisResponse
from app.services.internship_analyzer import analyze_internship_details

router = APIRouter(tags=["Internship"])

@router.post("/internship", response_model=AnalysisResponse)
@router.post("/scan/internship", response_model=AnalysisResponse)
def scan_internship(payload: InternshipScanRequest) -> AnalysisResponse:
    result = analyze_internship_details(payload)
    return AnalysisResponse(**result)
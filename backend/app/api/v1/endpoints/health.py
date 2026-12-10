from datetime import datetime, timezone
from fastapi import APIRouter
from app.core.config import settings
from app.schemas.common import HealthResponse

router = APIRouter()

@router.get("/health", response_model=HealthResponse, summary="API Health Check")
def health_check() -> HealthResponse:
    """Returns the operational status and active threat detection modules."""
    return HealthResponse(
        status="healthy",
        version=settings.PROJECT_VERSION,
        active_scanners=["url", "email", "news", "internship", "ai_investigator", "batch_triage", "copilot"],
        timestamp=datetime.now(timezone.utc).isoformat()
    )

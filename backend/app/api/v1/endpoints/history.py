from fastapi import APIRouter, Query
from app.services.history_service import clear_history, get_analytics, get_history

router = APIRouter()


@router.get("/history", summary="Retrieve Recent Threat Scans & Investigations")
def list_history(limit: int = Query(default=30, ge=1, le=100)):
    return {"items": get_history(limit=limit)}


@router.delete("/history", summary="Clear Stored Scan History")
def purge_history():
    clear_history()
    return {"status": "cleared"}


@router.get("/analytics", summary="Threat Telemetry & Vector Breakdown")
def analytics_summary():
    return get_analytics()

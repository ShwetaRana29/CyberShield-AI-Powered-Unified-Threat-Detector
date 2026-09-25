"""
Internship schema module.
Re-exports canonical schemas from common.py for backwards compatibility.
"""
from app.schemas.common import InternshipScanRequest, AnalysisResponse

__all__ = ["InternshipScanRequest", "AnalysisResponse"]
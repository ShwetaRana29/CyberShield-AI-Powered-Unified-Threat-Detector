"""
Scoring and analysis orchestration module.
Provides backwards-compatible helper signatures while delegating to specialized engines.
"""
from typing import Tuple, List, Dict, Any, Optional

from app.services.url_analyzer import analyze_url_details
from app.services.email_analyzer import analyze_email_details
from app.services.news_analyzer import analyze_news_details
from app.services.internship_analyzer import analyze_internship_details

def label_for_score(score: int) -> str:
    if score >= 65:
        return "DANGEROUS"
    if score >= 30:
        return "SUSPICIOUS"
    return "SAFE"

def analyze_url(url: str) -> Tuple[int, List[str], Dict[str, Any]]:
    result = analyze_url_details(url)
    return result["score"], result["reasons"], result["evidence"]

def analyze_email(text: str, sender: Optional[str] = None) -> Tuple[int, List[str], Dict[str, Any]]:
    result = analyze_email_details(text, sender)
    return result["score"], result["reasons"], result["evidence"]

def analyze_news(text: str, source_url: Optional[str] = None) -> Tuple[int, List[str], Dict[str, Any]]:
    result = analyze_news_details(text, source_url)
    return result["score"], result["reasons"], result["evidence"]

def analyze_internship(payload: Any) -> Tuple[int, List[str], Dict[str, Any]]:
    result = analyze_internship_details(payload)
    return result["score"], result["reasons"], result["evidence"]
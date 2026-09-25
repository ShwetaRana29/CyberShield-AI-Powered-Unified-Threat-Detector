from __future__ import annotations

import re
from typing import Dict, List, Optional, Any
from urllib.parse import urlparse

CLICKBAIT_PHRASES = [
    "you won't believe", "shocking truth", "secret cure", "what happens next", 
    "doctors hate this", "exposed", "miracle cure", "hidden truth", "bombshell", 
    "they don't want you to know", "blow your mind", "unbelievable secret", 
    "100% guaranteed", "instant cure", "scientists stunned"
]

CONSPIRACY_VIRAL_TRIGGERS = [
    "share before deleted", "media won't show this", "forward to everyone", 
    "wake up people", "government is hiding", "deep state", "banned from tv", 
    "forward to all your groups", "viral alert", "pass this on"
]

SUSPICIOUS_NEWS_DOMAINS = [
    "blogspot.com", "wordpress.com", "buzzfeed-news.xyz", "real-truth-news.top",
    "freedom-updates.icu", "breaking911.club"
]

CREDIBLE_INDICATORS = [
    "reuters", "associated press", "bbc", "bloomberg", "nature.com", 
    "peer-reviewed", "official spokesperson", "ministry of health", 
    "court filing", "press release"
]

def analyze_news_details(
    text: str, 
    source_url: Optional[str] = None
) -> Dict[str, Any]:
    raw = (text or "").strip()
    low = raw.lower()

    if not raw:
        return {
            "score": 0,
            "label": "LIKELY-CREDIBLE",
            "risk_level": "Low",
            "confidence": 0.5,
            "reasons": ["No news text provided."],
            "evidence": {},
            "recommendations": ["Submit a headline or article body to evaluate credibility."]
        }

    score = 0
    reasons: List[str] = []
    recommendations: List[str] = []
    evidence: Dict[str, Any] = {}

    # 1. Clickbait phrase detection
    clickbait_hits = [w for w in CLICKBAIT_PHRASES if w in low]
    if clickbait_hits:
        score += min(len(clickbait_hits) * 15, 45)
        reasons.append(f"Sensationalist clickbait phrases found: {', '.join(clickbait_hits[:3])}.")
        evidence["clickbait_phrases"] = clickbait_hits
        recommendations.append("Sensationalist headlines typically distort facts to generate advertising impressions.")

    # 2. Viral emotional & conspiracy triggers
    viral_hits = [w for w in CONSPIRACY_VIRAL_TRIGGERS if w in low]
    if viral_hits:
        score += min(len(viral_hits) * 18, 40)
        reasons.append(f"Emotional coercion / mass-sharing pressure detected: {', '.join(viral_hits[:3])}.")
        evidence["viral_triggers"] = viral_hits
        recommendations.append("Disinformation campaigns rely on phrases like 'share before deleted' to bypass fact checks.")

    # 3. Capitalization & Typography analysis
    words = raw.split()
    caps_words = [w for w in words if len(w) > 2 and w.isupper()]
    caps_ratio = len(caps_words) / max(len(words), 1)
    evidence["all_caps_word_ratio"] = round(caps_ratio, 3)

    if caps_ratio > 0.25:
        score += 20
        reasons.append("Excessive uppercase lettering indicates emotional agitation rather than objective journalism.")

    exclamation_count = raw.count("!")
    question_burst = raw.count("???") or raw.count("!?!")
    evidence["exclamation_count"] = exclamation_count

    if exclamation_count >= 3 or question_burst:
        score += 15
        reasons.append("Uncharacteristic punctuation (multiple exclamation marks) signals tabloid-style hyperbole.")

    # 4. Source URL analysis if provided
    if source_url:
        parsed_source = urlparse(source_url if "://" in source_url else f"https://{source_url}")
        netloc = parsed_source.netloc.lower()
        evidence["source_domain"] = netloc

        if any(susp in netloc for susp in SUSPICIOUS_NEWS_DOMAINS) or any(netloc.endswith(tld) for tld in [".xyz", ".top", ".club", ".icu"]):
            score += 25
            reasons.append(f"Source hosted on an unverified or high-risk domain ({netloc}).")
            recommendations.append("Verify whether the news is reported by established wire services or national press.")

    # 5. Check for credible citations (dampener)
    credible_hits = [c for c in CREDIBLE_INDICATORS if c in low]
    if credible_hits and score < 50:
        score = max(0, score - 15)
        evidence["credible_citations"] = credible_hits

    score = min(max(score, 0), 100)

    if score >= 60:
        label = "FAKE-RISK"
        risk_level = "High" if score < 80 else "Critical"
    elif score >= 30:
        label = "SUSPICIOUS"
        risk_level = "Moderate"
    else:
        label = "LIKELY-CREDIBLE"
        risk_level = "Low"

    if not reasons:
        reasons.append("No obvious sensationalism, clickbait, or viral propaganda triggers identified.")
        recommendations.append("Cross-check with verified journalistic sources to confirm full context.")

    confidence = round(0.68 + min(0.25, len(reasons) * 0.05), 2)

    return {
        "score": score,
        "label": label,
        "risk_level": risk_level,
        "confidence": confidence,
        "reasons": reasons,
        "evidence": evidence,
        "recommendations": recommendations,
        "scanner": "news"
    }

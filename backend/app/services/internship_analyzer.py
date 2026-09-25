from __future__ import annotations

import re
from typing import Dict, List, Any
from urllib.parse import urlparse

from app.schemas.common import InternshipScanRequest
from app.services.mca_service import lookup_company_in_mca

FREE_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", 
    "proton.me", "protonmail.com", "icloud.com", "rediffmail.com"
}

ADVANCE_FEE_PHRASES = [
    "registration fee", "security deposit", "training fee", "laptop fee", 
    "processing fee", "document verification fee", "gate pass fee", 
    "refundable deposit", "pay to apply", "pay for offer letter", 
    "id card fee", "onboarding fee", "material cost"
]

UNREALISTIC_TERMS = [
    "no interview", "guaranteed job", "instant offer", "direct selection", 
    "earn 50000", "daily payment", "copy paste job", "form filling", 
    "part time 1 hour", "unlimited earnings", "no qualification required"
]

OFF_PLATFORM_COMMUNICATIONS = [
    "telegram", "whatsapp", "t.me/", "wa.me/", "message on whatsapp", 
    "contact on telegram", "text the recruiter on"
]

def analyze_internship_details(payload: InternshipScanRequest) -> Dict[str, Any]:
    score = 0
    reasons: List[str] = []
    recommendations: List[str] = []
    evidence: Dict[str, Any] = {}

    company_name = (payload.company_name or "").strip()
    website = (payload.website or "").strip()
    recruiter_email = (payload.recruiter_email or "").strip().lower()
    full_text = f"{payload.title} {payload.description} {payload.stipend or ''} {payload.location or ''}".lower()

    # 1. MCA Verification
    mca_result = lookup_company_in_mca(company_name)
    evidence["mca_record"] = {
        "verified": mca_result.found,
        "company_name": mca_result.company_name or company_name,
        "cin": mca_result.cin,
        "status": mca_result.status,
        "incorporation_date": mca_result.incorporation_date,
        "registered_office": mca_result.registered_office,
        "confidence": mca_result.confidence,
        "source": mca_result.source,
        "notes": mca_result.notes,
    }

    if mca_result.found:
        score = max(0, score - 15)
        evidence["mca_status"] = "VERIFIED_ACTIVE"
    else:
        score += 25
        evidence["mca_status"] = "UNVERIFIED_OR_NOT_FOUND"
        reasons.append(f"Company '{company_name}' could not be matched against verified MCA registration records.")
        recommendations.append("Check the Ministry of Corporate Affairs (mca.gov.in) to verify legal company status.")

    # 2. Advance Fee & Upfront Payment Signals (The #1 Job Scam Pattern)
    fee_hits = [f for f in ADVANCE_FEE_PHRASES if f in full_text]
    if payload.asks_for_payment or fee_hits:
        score += 45
        phrase_list = fee_hits if fee_hits else ["Upfront payment / deposit required"]
        reasons.append(f"CRITICAL RED FLAG: Demands payment ({', '.join(phrase_list)}). Legitimate employers NEVER charge applicants.")
        evidence["demands_payment"] = True
        evidence["fee_keywords"] = fee_hits
        recommendations.append("NEVER pay money for job applications, laptops, uniform, or training. It is 100% a scam.")

    # 3. Recruiter Domain vs Company Website Verification
    website_domain = None
    if website:
        parsed_web = urlparse(website if "://" in website else f"https://{website}")
        website_domain = (parsed_web.netloc or "").lower().split(":")[0].replace("www.", "")
        evidence["website_domain"] = website_domain

        if any(short in website_domain for short in ["bit.ly", "tinyurl", "t.co"]):
            score += 20
            reasons.append("Company website points to an obfuscated URL shortener.")
    else:
        score += 15
        reasons.append("No official company website provided for verification.")
        recommendations.append("Search independently for the organization's official career portal.")

    if recruiter_email:
        evidence["recruiter_email"] = recruiter_email
        if "@" in recruiter_email:
            recruiter_domain = recruiter_email.split("@")[-1].strip()
            evidence["recruiter_domain"] = recruiter_domain

            if recruiter_domain in FREE_DOMAINS:
                score += 25
                reasons.append(f"Recruiter uses free personal email ({recruiter_domain}) rather than an official corporate domain.")
                recommendations.append("Corporate HR and recruiters almost exclusively use official organizational domains.")
            elif website_domain and recruiter_domain != website_domain and not recruiter_domain.endswith(f".{website_domain}"):
                score += 25
                reasons.append(f"Domain mismatch: Recruiter email domain (@{recruiter_domain}) does not match company site ({website_domain}).")
                evidence["domain_mismatch"] = True
                recommendations.append("Verify if the sender actually works at the company via LinkedIn or phone.")
        else:
            score += 15
            reasons.append("Recruiter email format is invalid.")
    else:
        score += 10
        reasons.append("No official recruiter email contact provided.")

    # 4. Off-Platform / Shady Communication Channels (Telegram / WhatsApp)
    comm_hits = [c for c in OFF_PLATFORM_COMMUNICATIONS if c in full_text]
    if comm_hits:
        score += 25
        reasons.append(f"Redirects applicants to unmonitored messaging apps ({', '.join(comm_hits[:2])}).")
        evidence["off_platform_channels"] = comm_hits
        recommendations.append("Legitimate corporate hiring is conducted via professional email or official ATS platforms, not Telegram.")

    # 5. Unrealistic Guarantees & Terms
    unreal_hits = [u for u in UNREALISTIC_TERMS if u in full_text]
    if unreal_hits:
        score += 20
        reasons.append(f"Unrealistic employment promises detected ({', '.join(unreal_hits[:2])}).")
        evidence["unrealistic_terms"] = unreal_hits

    # Clamp score
    score = min(max(score, 0), 100)

    if score >= 65:
        label = "DANGEROUS"
        risk_level = "Critical" if score >= 85 else "High"
    elif score >= 30:
        label = "SUSPICIOUS"
        risk_level = "Moderate"
    else:
        label = "SAFE"
        risk_level = "Low"

    if not reasons:
        reasons.append("Company is legally verified on MCA registry and job posting shows no common advance-fee scam signals.")
        recommendations.append("Confirm interview logistics directly through the company's verified careers portal.")

    confidence = round(0.75 + min(0.20, len(reasons) * 0.04), 2)

    return {
        "score": score,
        "label": label,
        "risk_level": risk_level,
        "confidence": confidence,
        "reasons": reasons,
        "evidence": evidence,
        "recommendations": recommendations,
        "scanner": "internship"
    }

from __future__ import annotations

import re
from typing import Dict, List, Optional, Any

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", 
    "proton.me", "protonmail.com", "icloud.com", "mail.com", 
    "zoho.com", "yandex.com", "gmx.com"
}

URGENCY_KEYWORDS = [
    "urgent", "immediately", "immediate action", "within 24 hours", 
    "account suspended", "suspended", "unauthorized access", 
    "security alert", "final notice", "deadline", "legal action", 
    "lawsuit", "compromised", "terminate your account"
]

CREDENTIAL_HARVESTING = [
    "verify your password", "verify password", "reset password", "confirm your account", 
    "confirm account", "update your billing", "verify credentials", "login immediately", 
    "click the link below", "click below", "click here", "security verification", "validate account"
]

FINANCIAL_SCAM_TRIGGERS = [
    "wire transfer", "gift card", "crypto", "bitcoin", "tax refund", 
    "inheritance", "lottery prize", "unclaimed funds", "overdue invoice", 
    "direct deposit", "bank guarantee", "processing fee"
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear client", "dear sir/madam", 
    "dear member", "valued customer", "dear account holder", "attention beneficiary"
]

SUSPICIOUS_EXTENSIONS = [
    r"\.exe\b", r"\.scr\b", r"\.bat\b", r"\.vbs\b", r"\.iso\b", 
    r"\.hta\b", r"\.pif\b", r"\.cmd\b", r"\.ps1\b", r"\.xlsm\b"
]

LOOKALIKE_BRANDS = [
    (r"paypa[l1i]", "PayPal"),
    (r"micros[o0]ft", "Microsoft"),
    (r"app[l1]e", "Apple"),
    (r"amaz[o0]n", "Amazon"),
    (r"g[o0]{2}g[l1]e", "Google"),
    (r"netf[l1]ix", "Netflix"),
]

def analyze_email_details(
    text: str, 
    sender: Optional[str] = None, 
    subject: Optional[str] = None
) -> Dict[str, Any]:
    full_content = f"{subject or ''} {text or ''}".strip()
    low = full_content.lower()

    if not full_content and not sender:
        return {
            "score": 0,
            "label": "SAFE",
            "risk_level": "Low",
            "confidence": 0.5,
            "reasons": ["No email content or sender provided."],
            "evidence": {},
            "recommendations": ["Paste an email body or provide a sender address to evaluate."]
        }

    score = 0
    reasons: List[str] = []
    recommendations: List[str] = []
    evidence: Dict[str, Any] = {}

    # 1. Sender Domain Evaluation
    sender_domain = None
    if sender and "@" in sender:
        sender_domain = sender.split("@")[-1].lower().strip()
        evidence["sender_domain"] = sender_domain

        # Check if claiming to be an authority/corporate institution from a free mail
        if sender_domain in FREE_EMAIL_PROVIDERS:
            sender_user = sender.split("@")[0].lower() if "@" in sender else ""
            is_corporate_claim = any(
                corp in low or corp in sender_user
                for corp in [
                    "bank", "paypal", "support", "security", 
                    "human resources", "hr", "microsoft", "google", 
                    "internal revenue", "tax department", "billing",
                    "admin", "helpdesk", "account"
                ]
            )
            if is_corporate_claim:
                score += 35
                reasons.append(
                    f"Impersonation hazard: Sender claims to be an official institution/department ({sender_user}) but sends from a free webmail service ({sender_domain})."
                )
                recommendations.append("Official companies never contact users about sensitive security matters via free webmail.")
            else:
                score += 15
                reasons.append(f"Sender uses free consumer email provider ({sender_domain}).")

        # Check lookalike domain typo-squatting
        for pattern, brand in LOOKALIKE_BRANDS:
            if re.search(pattern, sender_domain) and brand.lower() not in sender_domain:
                score += 40
                reasons.append(f"Lookalike typo-squatting domain detected mimicking {brand}.")
                evidence["lookalike_impersonation"] = brand

    # 2. Urgency and Coercion triggers
    urgency_hits = [w for w in URGENCY_KEYWORDS if w in low]
    if urgency_hits:
        increment = min(len(urgency_hits) * 12, 35)
        score += increment
        reasons.append(f"High-pressure psychological triggers detected: {', '.join(urgency_hits[:3])}.")
        evidence["urgency_triggers"] = urgency_hits
        recommendations.append("Scammers rely on urgency to prevent you from calmly evaluating requests.")

    # 3. Credential Harvesting Signals
    cred_hits = [w for w in CREDENTIAL_HARVESTING if w in low]
    if cred_hits:
        score += min(len(cred_hits) * 15, 35)
        reasons.append(f"Credential harvesting language found: {', '.join(cred_hits[:3])}.")
        evidence["credential_harvesting"] = cred_hits
        recommendations.append("Never enter credentials via links delivered through unsolicited messages.")

    # 4. Financial Scam Triggers
    fin_hits = [w for w in FINANCIAL_SCAM_TRIGGERS if w in low]
    if fin_hits:
        score += min(len(fin_hits) * 12, 30)
        reasons.append(f"Financial transaction or advance-fee signals detected: {', '.join(fin_hits[:3])}.")
        evidence["financial_triggers"] = fin_hits

    # 5. Generic Salutations
    greeting_hits = [g for g in GENERIC_GREETINGS if g in low]
    if greeting_hits:
        score += 10
        reasons.append(f"Impersonal greeting used ('{greeting_hits[0]}') instead of your verified legal name.")
        evidence["generic_greeting"] = greeting_hits[0]

    # 6. Malicious Attachment Patterns
    for ext_pattern in SUSPICIOUS_EXTENSIONS:
        if re.search(ext_pattern, low):
            score += 30
            reasons.append("Email references executable or dangerous script attachments (.exe, .iso, .vbs, .bat, etc.).")
            evidence["dangerous_attachment_syntax"] = True
            recommendations.append("Do NOT download or extract attachments from unverified senders.")
            break

    # 7. Unencrypted / Shortened links inside body
    if "http://" in low:
        score += 15
        reasons.append("Email contains insecure HTTP links.")
    if "bit.ly" in low or "tinyurl.com" in low or "t.co" in low:
        score += 20
        reasons.append("Email hides link destinations behind URL shorteners.")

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
        reasons.append("No obvious phishing, spoofing, or fraudulent patterns detected in this email.")
        recommendations.append("Continue to verify sender addresses for sensitive communications.")

    confidence = round(0.70 + min(0.25, len(reasons) * 0.05), 2)

    return {
        "score": score,
        "label": label,
        "risk_level": risk_level,
        "confidence": confidence,
        "reasons": reasons,
        "evidence": evidence,
        "recommendations": recommendations,
        "scanner": "email"
    }

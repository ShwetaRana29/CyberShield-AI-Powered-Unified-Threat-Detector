from __future__ import annotations

import math
import re
from urllib.parse import urlparse
from typing import Dict, List, Tuple, Any

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", 
    "buff.ly", "cutt.ly", "shorturl.at", "rb.gy", "rebrand.ly"
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz", 
    ".club", ".work", ".icu", ".loan", ".vip", ".fit", ".rest", 
    ".support", ".click", ".link"
}

POPULAR_BRANDS = [
    "paypal", "apple", "google", "microsoft", "netflix", "amazon", 
    "chase", "wellsfargo", "bankofamerica", "facebook", "instagram", 
    "whatsapp", "binance", "metamask", "coinbase", "sbi", "hdfc", "icici"
]

PHISHING_KEYWORDS = [
    "login", "signin", "verify", "update", "account", "security", 
    "wallet", "authenticate", "banking", "secure", "confirm", "claim", 
    "recovery", "re-activate", "suspended"
]

IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

def calculate_entropy(text: str) -> float:
    """Calculates Shannon entropy to detect algorithmic/randomized domains."""
    if not text:
        return 0.0
    entropy = 0.0
    length = len(text)
    for count in [text.count(c) for c in set(text)]:
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 2)

def analyze_url_details(raw_url: str) -> Dict[str, Any]:
    url = raw_url.strip()
    if not url:
        return {
            "score": 0,
            "label": "SAFE",
            "risk_level": "Low",
            "confidence": 0.5,
            "reasons": ["No URL provided."],
            "evidence": {},
            "recommendations": ["Enter a valid URL to analyze."]
        }

    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = (parsed.netloc or "").lower().split(":")[0]
    path = parsed.path or ""
    query = parsed.query or ""
    scheme = parsed.scheme.lower()

    score = 0
    reasons: List[str] = []
    recommendations: List[str] = []
    evidence: Dict[str, Any] = {
        "host": host,
        "scheme": scheme,
        "path_length": len(path),
        "total_length": len(url),
    }

    # 1. Protocol check
    if scheme != "https":
        score += 20
        reasons.append("Unencrypted connection: URL does not use HTTPS.")
        recommendations.append("Never enter passwords or sensitive personal info on non-HTTPS sites.")
    else:
        evidence["https_enabled"] = True

    # 2. IP address host detection
    if IP_PATTERN.match(host):
        score += 35
        reasons.append(f"Direct IP host ({host}): Legit services rarely use raw IPs for public websites.")
        evidence["is_ip_address"] = True
        recommendations.append("Avoid browsing directly to IP addresses; legitimate businesses use verified domains.")

    # 3. Punycode / IDN homograph attack
    if "xn--" in host:
        score += 30
        reasons.append("Punycode / Homograph attack detected (domain uses disguised internationalized characters).")
        evidence["punycode_detected"] = True
        recommendations.append("Beware of domain spoofing: look carefully at the characters in the address bar.")

    # 4. URL Shortener detection
    if any(short in host for short in KNOWN_SHORTENERS):
        score += 25
        reasons.append("URL shortener used: Obscures the real destination server.")
        evidence["is_shortener"] = True
        recommendations.append("Expand shortened links with a link checker before clicking.")

    # 5. Suspicious TLD check
    matched_tlds = [tld for tld in SUSPICIOUS_TLDS if host.endswith(tld)]
    if matched_tlds:
        score += 15
        reasons.append(f"High-risk Top-Level Domain detected ({', '.join(matched_tlds)}).")
        evidence["suspicious_tld"] = matched_tlds[0]

    # 6. Basic Auth / Redirection spoofing (@ in URL)
    if "@" in url or "%40" in url:
        score += 25
        reasons.append("Credential or redirection trick: URL contains '@' character used to mislead browsers.")
        evidence["at_symbol_present"] = True

    # 7. Brand Impersonation heuristics
    brand_hits = [b for b in POPULAR_BRANDS if b in host or b in path]
    phish_hits = [k for k in PHISHING_KEYWORDS if k in host or k in path]
    if brand_hits and phish_hits:
        # Check if the brand is actually the real domain owner
        is_official = any(host == f"{b}.com" or host.endswith(f".{b}.com") for b in brand_hits)
        if not is_official:
            score += 35
            reasons.append(f"Targeted brand spoofing: References brand '{brand_hits[0]}' alongside security keyword '{phish_hits[0]}'.")
            evidence["brand_spoofing_target"] = brand_hits[0]
            recommendations.append(f"Do not log in. Visit the official {brand_hits[0].capitalize()} website directly.")

    # 8. Excessive hyphenation or subdomains
    if host.count("-") >= 2:
        score += 15
        reasons.append("Excessive hyphens in hostname, typical of deceptive phishing domains.")
        evidence["hyphen_count"] = host.count("-")

    subdomain_parts = host.split(".")
    if len(subdomain_parts) > 3 and not host.endswith(".co.in") and not host.endswith(".co.uk"):
        score += 15
        reasons.append("Unusually deep subdomain hierarchy used to imitate legitimate infrastructure.")
        evidence["subdomain_depth"] = len(subdomain_parts)

    # 9. Shannon entropy
    entropy = calculate_entropy(host)
    evidence["domain_entropy"] = entropy
    if entropy > 4.2 and len(host) > 15:
        score += 15
        reasons.append("High domain randomness / entropy, suggesting dynamically generated domains (DGA).")

    # 10. URL length
    if len(url) > 100:
        score += 10
        reasons.append("Excessive URL length used to push fraudulent domain parts off-screen on mobile devices.")

    # Clamp score
    score = min(max(score, 0), 100)

    # Classifications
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
        reasons.append("No immediate threat indicators identified in this URL.")
        recommendations.append("Continue practicing standard caution when entering sensitive data.")

    confidence = round(0.75 + min(0.20, len(reasons) * 0.05), 2)

    return {
        "score": score,
        "label": label,
        "risk_level": risk_level,
        "confidence": confidence,
        "reasons": reasons,
        "evidence": evidence,
        "recommendations": recommendations,
        "scanner": "url"
    }

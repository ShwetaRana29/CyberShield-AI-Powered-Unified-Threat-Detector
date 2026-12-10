from __future__ import annotations

import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.schemas.ai import (
    AIConfigOverride,
    AgentStep,
    AIInvestigateRequest,
    AIInvestigateResponse,
    ExtractedIOCs,
)
from app.schemas.common import InternshipScanRequest
from app.services.ai_provider import generate_structured_insight
from app.services.email_analyzer import analyze_email_details
from app.services.internship_analyzer import (
    ADVANCE_FEE_PHRASES,
    OFF_PLATFORM_COMMUNICATIONS,
    UNREALISTIC_TERMS,
    analyze_internship_details,
)
from app.services.mca_service import CIN_REGEX, KNOWN_COMPANIES
from app.services.news_analyzer import (
    CLICKBAIT_PHRASES,
    CONSPIRACY_VIRAL_TRIGGERS,
    analyze_news_details,
)
from app.services.url_analyzer import POPULAR_BRANDS, analyze_url_details

URL_REGEX = re.compile(
    r"(?:https?://[^\s<>'\"\)\]]+|(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|t\.me|wa\.me)/[^\s<>'\"\)\]]+)",
    re.IGNORECASE,
)
EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
PAYMENT_REGEX = re.compile(
    r"(?:(?:₹|rs\.?|inr|\$|usd|eur)\s?\d[\d,]*(?:\.\d{1,2})?|\b(?:registration fee|security deposit|training fee|processing fee|laptop fee|bitcoin|usdt|crypto|wire transfer|gift card)\b)",
    re.IGNORECASE,
)
HANDLE_REGEX = re.compile(r"(?:t\.me/|wa\.me/|telegram[:\s]+@?|whatsapp[:\s]+)([a-zA-Z0-9_+\-]{3,40})", re.IGNORECASE)
COMPANY_HINT_REGEX = re.compile(
    r"\b(?:at|from|with|by)\s+([A-Z][A-Za-z0-9&.\-]*(?:\s+[A-Z][A-Za-z0-9&.\-]*){0,4}\s+(?:Limited|Ltd\.?|Private Limited|Pvt\.?\s*Ltd\.?|Technologies|Solutions|Services|Corp\.?|Inc\.?|LLP))",
)


def extract_iocs(raw_input: str, metadata: Optional[Dict[str, Any]] = None) -> ExtractedIOCs:
    """Autonomously extracts URLs, emails, domains, handles, CINs, brands, and payment cues."""
    meta_parts = []
    if metadata:
        for k in ("website", "source_url", "recruiter_email", "sender", "company_name"):
            if metadata.get(k):
                meta_parts.append(str(metadata[k]))
    combined = f"{raw_input}\n" + "\n".join(meta_parts)

    raw_urls = URL_REGEX.findall(combined)
    urls: List[str] = []
    for u in raw_urls:
        cleaned = u.rstrip(".,;:!?)\"'")
        if cleaned and cleaned not in urls:
            urls.append(cleaned)

    # Bare single-line URL check if no scheme was provided
    stripped = raw_input.strip()
    if not urls and " " not in stripped and "." in stripped and "@" not in stripped and len(stripped) <= 2048:
        urls.append(stripped if "://" in stripped else f"https://{stripped}")

    emails: List[str] = []
    for em in EMAIL_REGEX.findall(combined):
        em_low = em.lower()
        if em_low not in emails:
            emails.append(em_low)

    domains: List[str] = []
    for u in urls:
        parsed = urlparse(u if "://" in u else f"http://{u}")
        host = (parsed.netloc or "").lower().split(":")[0].lstrip("www.")
        if host and host not in domains:
            domains.append(host)
    for em in emails:
        dom = em.split("@")[-1].lower()
        if dom and dom not in domains:
            domains.append(dom)

    handles: List[str] = []
    for h in HANDLE_REGEX.findall(combined):
        clean_h = h.strip().lstrip("@")
        if clean_h and clean_h not in handles:
            handles.append(f"@{clean_h}")
    # Also catch explicit @handle after Telegram/WhatsApp context
    if any(k in combined.lower() for k in ("telegram", "whatsapp", "t.me", "wa.me")):
        for at_match in re.findall(r"(?<![A-Za-z0-9._%+\-])@([A-Za-z0-9_]{4,32})", combined):
            tag = f"@{at_match}"
            if tag not in handles:
                handles.append(tag)

    payments: List[str] = []
    for p in PAYMENT_REGEX.findall(combined):
        p_clean = p.strip()
        if p_clean and p_clean.lower() not in [x.lower() for x in payments]:
            payments.append(p_clean)

    cins: List[str] = []
    for token in re.findall(r"\b[UL][0-9]{5}[A-Z]{2}[0-9]{4}[A-Z]{3}[0-9]{6}\b", combined, re.IGNORECASE):
        up = token.upper()
        if CIN_REGEX.match(up) and up not in cins:
            cins.append(up)

    low = combined.lower()
    brands: List[str] = []
    for brand in POPULAR_BRANDS:
        if brand in low and brand not in brands:
            brands.append(brand)
    for key, rec in KNOWN_COMPANIES.items():
        if key in low or (rec.company_name and rec.company_name.lower() in low):
            label = rec.company_name or key
            if label not in brands:
                brands.append(label)

    return ExtractedIOCs(
        urls=urls[:10],
        emails=emails[:10],
        domains=domains[:12],
        messaging_handles=handles[:8],
        payment_mentions=payments[:8],
        cin_numbers=cins[:5],
        detected_brands=brands[:8],
    )


def classify_vectors(
    raw_input: str,
    iocs: ExtractedIOCs,
    hint: str = "auto",
    metadata: Optional[Dict[str, Any]] = None,
) -> Tuple[List[str], str]:
    """Determines which specialized CyberShield scanners should run and what the primary vector is."""
    stripped = raw_input.strip()
    low = stripped.lower()
    meta = metadata or {}

    is_pure_url = (
        " " not in stripped
        and "\n" not in stripped
        and "@" not in stripped
        and ("." in stripped or "://" in stripped)
    )

    if hint and hint != "auto":
        vectors = [hint]
        if hint != "url" and iocs.urls:
            vectors.append("url")
        return vectors, hint

    if is_pure_url:
        return ["url"], "url"

    scores = {"url": 0, "email": 0, "internship": 0, "news": 0}

    if iocs.urls:
        scores["url"] += 2 + len(iocs.urls)

    # Internship / job scam signals
    internship_terms = [
        "intern", "internship", "stipend", "hiring", "job", "recruiter", "offer letter",
        "salary", "apply now", "work from home", "wfh", "part time", "onboarding",
        "selected for", "graduate trainee", "hr ",
    ] + ADVANCE_FEE_PHRASES + UNREALISTIC_TERMS + OFF_PLATFORM_COMMUNICATIONS
    scores["internship"] += sum(2 for t in internship_terms if t in low)
    if meta.get("company_name") or meta.get("recruiter_email") or meta.get("stipend"):
        scores["internship"] += 5

    # Email / phishing signals
    email_terms = [
        "subject:", "from:", "dear customer", "dear user", "dear member",
        "account suspended", "verify your password", "reset password", "billing",
        "unauthorized access", "click here", "click below", "wire transfer", "invoice",
        "attachment", ".exe", ".iso", ".vbs", "security alert",
    ]
    scores["email"] += sum(2 for t in email_terms if t in low)
    if iocs.emails or meta.get("sender") or meta.get("subject"):
        scores["email"] += 3

    # News / disinformation signals
    news_terms = CLICKBAIT_PHRASES + CONSPIRACY_VIRAL_TRIGGERS + [
        "breaking", "reported by", "journalist", "headline", "article",
        "according to", "reuters", "associated press", "press release", "scientists",
    ]
    scores["news"] += sum(2 for t in news_terms if t in low)
    if stripped.count("!") >= 3 or (len(stripped.split()) > 4 and sum(1 for w in stripped.split() if len(w) > 2 and w.isupper()) / max(len(stripped.split()), 1) > 0.25):
        scores["news"] += 3

    # Decide which scanners to chain
    active_vectors: List[str] = []
    if iocs.urls:
        active_vectors.append("url")
    if scores["internship"] >= 3:
        active_vectors.append("internship")
    if scores["email"] >= 3:
        active_vectors.append("email")
    if scores["news"] >= 3:
        active_vectors.append("news")

    # Fallback if text had few explicit cues
    if not active_vectors:
        if iocs.emails:
            active_vectors = ["email"]
        else:
            active_vectors = ["email", "news"]

    # Choose primary vector (non-URL content vector preferred if prose has clear signals)
    content_candidates = [(v, scores[v]) for v in ("internship", "email", "news") if v in active_vectors]
    if content_candidates:
        primary = max(content_candidates, key=lambda x: x[1])[0]
    else:
        primary = active_vectors[0]

    return active_vectors, primary


def _infer_internship_payload(
    raw_input: str,
    iocs: ExtractedIOCs,
    metadata: Optional[Dict[str, Any]] = None,
) -> InternshipScanRequest:
    meta = metadata or {}
    company_name = str(meta.get("company_name") or "").strip()

    if not company_name:
        # Check known MCA companies in raw input
        low = raw_input.lower()
        for key, rec in KNOWN_COMPANIES.items():
            if key in low or (rec.company_name and rec.company_name.lower() in low):
                company_name = rec.company_name or key.title()
                break

    if not company_name:
        m = COMPANY_HINT_REGEX.search(raw_input)
        if m:
            company_name = m.group(1).strip()

    if not company_name:
        company_name = "Unspecified Organization"

    recruiter_email = meta.get("recruiter_email") or meta.get("sender") or (iocs.emails[0] if iocs.emails else None)
    website = meta.get("website") or (iocs.urls[0] if iocs.urls else None)
    asks_payment = bool(meta.get("asks_for_payment")) or any(
        phrase in raw_input.lower() for phrase in ADVANCE_FEE_PHRASES
    ) or bool(iocs.payment_mentions and any(w in raw_input.lower() for w in ("pay", "fee", "deposit", "charge")))

    return InternshipScanRequest(
        company_name=company_name,
        website=website,
        recruiter_email=recruiter_email,
        title=str(meta.get("title") or "Internship / Job Offer"),
        description=raw_input,
        stipend=meta.get("stipend"),
        location=meta.get("location"),
        source_url=meta.get("source_url") or (iocs.urls[0] if iocs.urls else None),
        asks_for_payment=asks_payment,
    )


def _derive_tactics(scanner_results: Dict[str, Any], iocs: ExtractedIOCs, raw_input: str) -> List[str]:
    tactics: List[str] = []
    low = raw_input.lower()

    url_res = scanner_results.get("url") or {}
    email_res = scanner_results.get("email") or {}
    intern_res = scanner_results.get("internship") or {}
    news_res = scanner_results.get("news") or {}

    url_ev = url_res.get("evidence") or {}
    email_ev = email_res.get("evidence") or {}
    intern_ev = intern_res.get("evidence") or {}
    news_ev = news_res.get("evidence") or {}

    if url_ev.get("brand_spoofing_target") or email_ev.get("lookalike_impersonation") or intern_ev.get("domain_mismatch"):
        tactics.append("Brand & Corporate Impersonation")
    if intern_ev.get("demands_payment") or email_ev.get("financial_triggers"):
        tactics.append("Advance-Fee / Financial Fraud")
    if email_ev.get("credential_harvesting"):
        tactics.append("Credential Harvesting")
    if email_ev.get("urgency_triggers"):
        tactics.append("Urgency & Psychological Coercion")
    if url_ev.get("is_shortener") or url_ev.get("punycode_detected") or url_ev.get("is_ip_address"):
        tactics.append("Obfuscated Routing / Link Masking")
    if intern_ev.get("off_platform_channels") or iocs.messaging_handles:
        tactics.append("Off-Platform Recruitment Trap")
    if email_ev.get("dangerous_attachment_syntax"):
        tactics.append("Malicious Payload / Attachment Risk")
    if news_ev.get("clickbait_phrases") or news_ev.get("viral_triggers"):
        tactics.append("Disinformation & Viral Manipulation")
    if not tactics and any(w in low for w in ("urgent", "verify", "click", "fee")):
        tactics.append("Social Engineering Signals")

    return tactics


def _build_local_summary_and_playbook(
    score: int,
    label: str,
    primary_vector: str,
    tactics: List[str],
    iocs: ExtractedIOCs,
    reasons: List[str],
    scanner_results: Dict[str, Any],
) -> Tuple[str, List[str]]:
    vector_name = {
        "url": "malicious URL",
        "email": "phishing / social engineering email",
        "internship": "internship or job scam",
        "news": "misinformation / clickbait content",
    }.get(primary_vector, "suspicious threat payload")

    if score >= 65:
        tactic_str = ", ".join(tactics[:3]) if tactics else "high-risk threat indicators"
        summary = (
            f"CRITICAL/HIGH THREAT ({score}/100 • {label}): Autonomous analysis of this {vector_name} "
            f"detected {tactic_str}. {reasons[0] if reasons else ''} Treat as malicious and do not interact."
        ).strip()
    elif score >= 30:
        summary = (
            f"MODERATE RISK ({score}/100 • {label}): This {vector_name} exhibits suspicious anomalies "
            f"({', '.join(tactics[:2]) if tactics else 'unverified metadata'}). Independent verification is advised before trusting."
        )
    else:
        summary = (
            f"LOW RISK ({score}/100 • {label}): Automated multi-vector inspection of this {vector_name} "
            f"found no major phishing, advance-fee, or spoofing artifacts."
        )

    playbook: List[str] = []
    if score >= 65:
        playbook.append("Do NOT click embedded links, scan QR codes, or download attachments.")
        if "Advance-Fee / Financial Fraud" in tactics:
            playbook.append("Never pay registration, laptop, ID card, or security deposits for any job/internship.")
        if "Credential Harvesting" in tactics or "Brand & Corporate Impersonation" in tactics:
            playbook.append("If you already entered credentials, immediately reset your password and enable MFA/2FA.")
        if iocs.domains:
            playbook.append(f"Block and report suspicious domain(s): {', '.join(iocs.domains[:3])}.")
        playbook.append("Report fraud attempts to cybercrime.gov.in (India), CERT-In, or your local cybercrime portal.")
    elif score >= 30:
        playbook.append("Verify the sender or recruiter independently via the organization's official website or LinkedIn.")
        if iocs.urls:
            playbook.append("Inspect expanded destination URLs before logging in or submitting personal data.")
        if primary_vector == "internship":
            playbook.append("Cross-check company CIN and active status on mca.gov.in before sharing documents.")
        playbook.append("Keep communication on official corporate email domains rather than Telegram/WhatsApp.")
    else:
        playbook.append("Standard hygiene: confirm HTTPS lock icon and official domain spelling before entering sensitive details.")
        if "internship" in scanner_results and scanner_results["internship"].get("evidence", {}).get("mca_status") == "VERIFIED_ACTIVE":
            playbook.append("Company matches verified MCA active records; confirm offer letter via official careers portal.")

    return summary, playbook


def investigate_threat(request: AIInvestigateRequest) -> AIInvestigateResponse:
    """
    Runs the Autonomous CyberShield AI Investigation Pipeline:
    1. Extract IOCs
    2. Classify threat vectors & plan scanner chain
    3. Execute multi-vector scanners
    4. Cross-correlate risk & threat tactics
    5. Synthesize Hybrid AI brief & remediation playbook
    """
    steps: List[AgentStep] = []
    raw = request.raw_input.strip()
    metadata = request.metadata or {}

    # Step 1: IOC Extraction
    t0 = time.perf_counter()
    iocs = extract_iocs(raw, metadata)
    steps.append(AgentStep(
        step=1,
        name="IOC Extraction",
        status="completed",
        detail=(
            f"Extracted {len(iocs.urls)} URL(s), {len(iocs.emails)} email(s), "
            f"{len(iocs.messaging_handles)} handle(s), {len(iocs.payment_mentions)} payment cue(s)."
        ),
        duration_ms=round((time.perf_counter() - t0) * 1000, 2),
    ))

    # Step 2: Autonomous Vector Classification
    t1 = time.perf_counter()
    vectors, primary_vector = classify_vectors(raw, iocs, request.hint or "auto", metadata)
    steps.append(AgentStep(
        step=2,
        name="Vector Planning",
        status="completed",
        detail=f"Primary vector: {primary_vector.upper()} | Chained scanners: {', '.join(v.upper() for v in vectors)}",
        duration_ms=round((time.perf_counter() - t1) * 1000, 2),
    ))

    # Step 3: Execute Chained Scanners
    scanner_results: Dict[str, Any] = {}
    step_idx = 3

    if "url" in vectors and iocs.urls:
        tu = time.perf_counter()
        url_runs = [analyze_url_details(u) for u in iocs.urls[:5]]
        worst_url = max(url_runs, key=lambda r: r["score"])
        worst_url = dict(worst_url)
        worst_url["scanned_urls_count"] = len(url_runs)
        scanner_results["url"] = worst_url
        steps.append(AgentStep(
            step=step_idx,
            name="URL Threat Scanner",
            status="completed",
            detail=f"Scanned {len(url_runs)} URL(s); peak risk {worst_url['score']}/100 ({worst_url['label']}).",
            duration_ms=round((time.perf_counter() - tu) * 1000, 2),
        ))
        step_idx += 1

    if "email" in vectors:
        te = time.perf_counter()
        sender = metadata.get("sender") or (iocs.emails[0] if iocs.emails else None)
        subject = metadata.get("subject")
        email_res = analyze_email_details(text=raw, sender=sender, subject=subject)
        scanner_results["email"] = email_res
        steps.append(AgentStep(
            step=step_idx,
            name="Email Phishing Scanner",
            status="completed",
            detail=f"Email risk {email_res['score']}/100 ({email_res['label']}).",
            duration_ms=round((time.perf_counter() - te) * 1000, 2),
        ))
        step_idx += 1

    if "internship" in vectors:
        ti = time.perf_counter()
        intern_payload = _infer_internship_payload(raw, iocs, metadata)
        intern_res = analyze_internship_details(intern_payload)
        scanner_results["internship"] = intern_res
        mca_status = intern_res.get("evidence", {}).get("mca_status", "UNKNOWN")
        steps.append(AgentStep(
            step=step_idx,
            name="Internship & MCA Verifier",
            status="completed",
            detail=f"Job risk {intern_res['score']}/100 ({intern_res['label']}) | MCA: {mca_status}.",
            duration_ms=round((time.perf_counter() - ti) * 1000, 2),
        ))
        step_idx += 1

    if "news" in vectors:
        tn = time.perf_counter()
        source_url = metadata.get("source_url") or (iocs.urls[0] if iocs.urls else None)
        news_res = analyze_news_details(text=raw, source_url=source_url)
        scanner_results["news"] = news_res
        steps.append(AgentStep(
            step=step_idx,
            name="Disinformation Scanner",
            status="completed",
            detail=f"News credibility risk {news_res['score']}/100 ({news_res['label']}).",
            duration_ms=round((time.perf_counter() - tn) * 1000, 2),
        ))
        step_idx += 1

    # Step 4: Cross-Vector Correlation
    tc = time.perf_counter()
    individual_scores = [res["score"] for res in scanner_results.values()]
    peak_score = max(individual_scores) if individual_scores else 0
    elevated_vectors = sum(1 for s in individual_scores if s >= 30)
    correlation_bonus = min(15, max(0, elevated_vectors - 1) * 8)
    correlated_score = min(100, peak_score + correlation_bonus)

    all_reasons: List[str] = []
    for vec_name, res in scanner_results.items():
        for reason in res.get("reasons", []):
            # Skip generic "no indicators" messages if other vectors found real threats
            if peak_score >= 30 and reason.startswith("No "):
                continue
            if reason not in all_reasons:
                all_reasons.append(reason)

    if not all_reasons:
        all_reasons.append("No high-risk phishing, spoofing, or advance-fee threat indicators detected.")

    tactics = _derive_tactics(scanner_results, iocs, raw)

    steps.append(AgentStep(
        step=step_idx,
        name="Cross-Vector Correlation",
        status="completed",
        detail=(
            f"Peak score {peak_score} + multi-vector bonus +{correlation_bonus} = {correlated_score}/100; "
            f"identified {len(tactics)} threat tactic(s)."
        ),
        duration_ms=round((time.perf_counter() - tc) * 1000, 2),
    ))
    step_idx += 1

    # Step 5: Hybrid AI Reasoning & Playbook Synthesis
    ts = time.perf_counter()
    system_prompt = (
        "You are CyberShield AI, an autonomous cybersecurity threat triage analyst. "
        "Given deterministic scanner telemetry and raw input, respond strictly in JSON with keys: "
        '"executive_summary" (string, max 2 sentences), '
        '"additional_risk_signals" (array of up to 3 concise strings), '
        '"tailored_playbook" (array of 4 actionable defense steps), '
        '"score_adjustment" (integer between -10 and 15).'
    )
    user_prompt = (
        f"Primary Vector: {primary_vector}\n"
        f"Correlated Score: {correlated_score}/100\n"
        f"Tactics: {tactics}\n"
        f"IOCs: {iocs.model_dump()}\n"
        f"Scanner Reasons: {all_reasons[:8]}\n"
        f"Input Snippet: {raw[:2000]}"
    )

    llm_data, ai_mode, llm_used = generate_structured_insight(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        ai_config=request.ai_config,
    )

    final_score = correlated_score
    if llm_used and llm_data:
        adj = llm_data.get("score_adjustment", 0)
        if isinstance(adj, (int, float)):
            adj_clamped = max(-10, min(15, int(adj)))
            final_score = min(100, max(0, correlated_score + adj_clamped))

    if final_score >= 65:
        label = "FAKE-RISK" if primary_vector == "news" and "url" not in scanner_results and "internship" not in scanner_results else "DANGEROUS"
        risk_level = "Critical" if final_score >= 85 else "High"
        triage_priority = "P1-CRITICAL" if final_score >= 85 else "P2-HIGH"
    elif final_score >= 30:
        label = "SUSPICIOUS"
        risk_level = "Moderate"
        triage_priority = "P3-MEDIUM"
    else:
        label = "LIKELY-CREDIBLE" if primary_vector == "news" else "SAFE"
        risk_level = "Low"
        triage_priority = "P4-LOW"

    local_summary, local_playbook = _build_local_summary_and_playbook(
        score=final_score,
        label=label,
        primary_vector=primary_vector,
        tactics=tactics,
        iocs=iocs,
        reasons=all_reasons,
        scanner_results=scanner_results,
    )

    executive_summary = local_summary
    playbook = local_playbook

    if llm_used and llm_data:
        if isinstance(llm_data.get("executive_summary"), str) and llm_data["executive_summary"].strip():
            executive_summary = llm_data["executive_summary"].strip()
        extra_signals = llm_data.get("additional_risk_signals")
        if isinstance(extra_signals, list):
            for sig in extra_signals[:3]:
                if isinstance(sig, str) and sig.strip() and sig.strip() not in all_reasons:
                    all_reasons.append(f"[AI] {sig.strip()}")
        llm_playbook = llm_data.get("tailored_playbook")
        if isinstance(llm_playbook, list) and llm_playbook:
            cleaned_pb = [str(x).strip() for x in llm_playbook if str(x).strip()]
            if cleaned_pb:
                playbook = cleaned_pb[:6]

    steps.append(AgentStep(
        step=step_idx,
        name="AI Synthesis & Playbook",
        status="completed" if llm_used else "fallback" if (request.ai_config and request.ai_config.api_key) else "completed",
        detail=f"Synthesized verdict via {ai_mode} ({triage_priority}).",
        duration_ms=round((time.perf_counter() - ts) * 1000, 2),
    ))

    confidence = round(min(0.98, 0.72 + len(scanner_results) * 0.06 + (0.06 if llm_used else 0.0)), 2)

    return AIInvestigateResponse(
        investigation_id=f"inv_{uuid.uuid4().hex[:12]}",
        detected_vectors=vectors,
        primary_vector=primary_vector,
        score=final_score,
        label=label,
        risk_level=risk_level,
        triage_priority=triage_priority,
        confidence=confidence,
        executive_summary=executive_summary,
        tactics_detected=tactics,
        reasons=all_reasons,
        iocs=iocs,
        scanner_results=scanner_results,
        playbook=playbook,
        agent_steps=steps,
        ai_mode=ai_mode,
        llm_used=llm_used,
    )

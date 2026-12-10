from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from app.schemas.ai import (
    AIInvestigateRequest,
    AIInvestigateResponse,
    CopilotRequest,
    CopilotResponse,
)
from app.services.ai_agent import URL_REGEX, extract_iocs, investigate_threat
from app.services.ai_provider import generate_chat_reply


def _looks_like_artifact_to_scan(message: str) -> bool:
    """Determines if the user pasted a URL, email, or suspicious message directly in Copilot chat."""
    low = message.lower().strip()
    if URL_REGEX.search(message):
        return True
    if "@" in message and any(w in low for w in ("urgent", "verify", "suspended", "intern", "fee", "salary", "pay", "telegram")):
        return True
    if len(message) > 90 and any(w in low for w in ("registration fee", "security deposit", "dear customer", "share before deleted", "verify password", "account suspended")):
        return True
    # Pure domain/URL check without spaces
    if " " not in message.strip() and "." in message and len(message.strip()) > 4:
        return True
    return False


def _build_local_copilot_reply(
    message: str,
    context: Optional[Dict[str, Any]],
    auto_inv: Optional[AIInvestigateResponse],
) -> tuple[str, List[str]]:
    low = message.lower()

    if auto_inv is not None:
        iocs_note = ""
        if auto_inv.iocs.urls or auto_inv.iocs.emails or auto_inv.iocs.messaging_handles:
            parts = []
            if auto_inv.iocs.urls:
                parts.append(f"URLs: {', '.join(auto_inv.iocs.urls[:3])}")
            if auto_inv.iocs.emails:
                parts.append(f"Emails: {', '.join(auto_inv.iocs.emails[:2])}")
            if auto_inv.iocs.messaging_handles:
                parts.append(f"Handles: {', '.join(auto_inv.iocs.messaging_handles[:2])}")
            iocs_note = "\n\n**Extracted IOCs:** " + " | ".join(parts)

        playbook_md = "\n".join(f"- {step}" for step in auto_inv.playbook[:4])
        reply = (
            f"I ran an autonomous **{auto_inv.primary_vector.upper()}** investigation on your input:\n\n"
            f"- **Threat Score:** {auto_inv.score}/100 (**{auto_inv.label}** • {auto_inv.triage_priority})\n"
            f"- **Summary:** {auto_inv.executive_summary}"
            f"{iocs_note}\n\n"
            f"**Recommended Defense Playbook:**\n{playbook_md}"
        )
        actions = ["Explain threat signals", "Draft safe reply", "How do I report this?"]
        return reply, actions

    if any(w in low for w in ("reply", "respond", "email template", "draft", "decline")):
        company = "the organization"
        if context and isinstance(context.get("evidence"), dict):
            mca = context["evidence"].get("mca_record") or {}
            if mca.get("company_name"):
                company = mca["company_name"]
        reply = (
            f"Here is a safe verification / decline template you can send (or simply block & ignore if the score is >= 65):\n\n"
            f"> *Subject: Verification of Recruitment / Communication*\n>\n"
            f"> Hello,\n>\n"
            f"> Thank you for reaching out. Per my security policy, I only continue official correspondence through verified corporate email domains and official careers portals for {company}, and I do not process upfront fees or off-platform onboarding.\n>\n"
            f"> Please confirm your employee ID and send future details from an official corporate address.\n\n"
            f"**Tip:** If the sender already asked for money or passwords, do not reply at all — block and report them."
        )
        return reply, ["How do I report this?", "Explain threat signals"]

    if any(w in low for w in ("report", "cybercrime", "police", "cert", "complaint", "scammed", "paid")):
        reply = (
            "**Immediate Scam Reporting & Containment Checklist:**\n"
            "1. **If you paid money or shared banking details:** Call your bank/UPI app helpline immediately to freeze the transaction and call **1930** (India Cybercrime Helpline).\n"
            "2. **File an official report:** Submit screenshots, URLs, transaction IDs, and recruiter handles at **[cybercrime.gov.in](https://cybercrime.gov.in)** (India), **CERT-In** (`incident@cert-in.org.in`), or **[reportfraud.ftc.gov](https://reportfraud.ftc.gov)** (US).\n"
            "3. **If you entered a password:** Change that password immediately on the real official site, revoke active sessions, and enable MFA/2FA.\n"
            "4. **Preserve evidence:** Export headers, URLs, and chat screenshots before blocking."
        )
        return reply, ["Draft safe reply", "Explain threat signals"]

    if context:
        score = context.get("score", 0)
        label = context.get("label", "UNKNOWN")
        reasons = context.get("reasons") or []
        playbook = context.get("playbook") or context.get("recommendations") or []
        reasons_md = "\n".join(f"- {r}" for r in reasons[:4]) if reasons else "- No major anomalies recorded."
        playbook_md = "\n".join(f"- {p}" for p in playbook[:4]) if playbook else "- Verify domain and sender independently."
        reply = (
            f"Based on your active scan (**{score}/100 • {label}**):\n\n"
            f"**Key Findings:**\n{reasons_md}\n\n"
            f"**Next Steps:**\n{playbook_md}\n\n"
            f"You can also paste any suspicious URL, email, or job offer message right here and I will investigate it automatically."
        )
        return reply, ["Draft safe reply", "How do I report this?", "Run new investigation"]

    reply = (
        "I am **CyberShield AI Security Copilot**. I can:\n"
        "- **Autonomously scan** any URL, email, news claim, or internship offer you paste here\n"
        "- **Explain** threat scores, IOCs, and MCA corporate verification results\n"
        "- **Draft safe replies** and provide **incident reporting playbooks** (1930 / cybercrime.gov.in / CERT-In)\n\n"
        "Paste a suspicious link or message, or ask a question about your latest scan!"
    )
    return reply, ["How do I report a job scam?", "Draft safe reply"]


def run_copilot_chat(request: CopilotRequest) -> CopilotResponse:
    """Handles interactive security copilot chat with autonomous scanning tool-use."""
    auto_inv: Optional[AIInvestigateResponse] = None
    if request.auto_investigate and _looks_like_artifact_to_scan(request.message):
        auto_inv = investigate_threat(
            AIInvestigateRequest(
                raw_input=request.message,
                hint="auto",
                ai_config=request.ai_config,
            )
        )

    effective_context = auto_inv.model_dump() if auto_inv else request.context
    system_prompt = (
        "You are CyberShield AI Security Copilot, an expert defensive cybersecurity analyst. "
        "Be concise, practical, and accurate. Ground every statement in the provided CyberShield scan/investigation context. "
        "Never invent IOCs or MCA records that are not in the context."
    )
    context_str = json.dumps(effective_context, default=str)[:3500] if effective_context else "None"
    user_prompt = f"Active Scan/Investigation Context:\n{context_str}\n\nUser Question: {request.message}"

    history_dicts = [{"role": m.role, "content": m.content} for m in request.history]
    llm_reply, ai_mode, llm_used = generate_chat_reply(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        history=history_dicts,
        ai_config=request.ai_config,
    )

    local_reply, suggested_actions = _build_local_copilot_reply(
        message=request.message,
        context=effective_context,
        auto_inv=auto_inv,
    )

    return CopilotResponse(
        reply=llm_reply if (llm_used and llm_reply) else local_reply,
        suggested_actions=suggested_actions,
        auto_investigation=auto_inv,
        ai_mode=ai_mode,
        llm_used=llm_used,
    )

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict

from app.schemas.ai import ReportExportRequest


def generate_incident_report(req: ReportExportRequest) -> Dict[str, Any]:
    """Generates a structured Markdown or JSON threat intelligence report."""
    generated_at = datetime.now(timezone.utc).isoformat()
    title = req.title or "CyberShield Threat Intelligence Report"

    if req.format == "json":
        payload = {
            "title": title,
            "generated_at": generated_at,
            "platform": "CyberShield AI v2.0",
            "investigation": req.investigation,
            "batch": req.batch,
        }
        return {
            "filename": f"cybershield-report-{generated_at[:10]}.json",
            "media_type": "application/json",
            "content": json.dumps(payload, indent=2, default=str),
        }

    lines = [
        f"# {title}",
        f"**Generated:** {generated_at}  ",
        "**Platform:** CyberShield Autonomous Threat Intelligence v2.0",
        "",
    ]

    if req.investigation:
        inv = req.investigation
        lines.extend([
            "## Executive Verdict",
            f"- **Investigation ID:** `{inv.get('investigation_id', 'N/A')}`",
            f"- **Primary Vector:** `{str(inv.get('primary_vector', 'unknown')).upper()}`",
            f"- **Risk Score:** **{inv.get('score', 0)}/100** ({inv.get('label', 'N/A')} • {inv.get('triage_priority', 'N/A')})",
            f"- **AI Engine:** `{inv.get('ai_mode', 'autonomous_local_ai')}`",
            "",
            f"> {inv.get('executive_summary', '')}",
            "",
        ])
        tactics = inv.get("tactics_detected") or []
        if tactics:
            lines.append("## Detected Threat Tactics")
            lines.extend([f"- {t}" for t in tactics])
            lines.append("")

        reasons = inv.get("reasons") or []
        if reasons:
            lines.append("## Threat Signals & Evidence")
            lines.extend([f"- {r}" for r in reasons])
            lines.append("")

        iocs = inv.get("iocs") or {}
        lines.append("## Extracted Indicators of Compromise (IOCs)")
        for key in ("urls", "emails", "domains", "messaging_handles", "payment_mentions", "cin_numbers", "detected_brands"):
            vals = iocs.get(key) or []
            if vals:
                lines.append(f"- **{key.replace('_', ' ').title()}:** {', '.join(f'`{v}`' for v in vals)}")
        lines.append("")

        playbook = inv.get("playbook") or inv.get("recommendations") or []
        if playbook:
            lines.append("## Remediation Playbook")
            lines.extend([f"1. {step}" for step in playbook])
            lines.append("")

    if req.batch:
        batch = req.batch
        summary = batch.get("summary") or {}
        lines.extend([
            "## Batch AI Triage Summary",
            f"- **Batch ID:** `{batch.get('batch_id', 'N/A')}`",
            f"- **Total Scanned:** {summary.get('total', 0)}",
            f"- **Critical / High:** {summary.get('critical_or_high', 0)}",
            f"- **Moderate:** {summary.get('moderate', 0)}",
            f"- **Safe:** {summary.get('safe', 0)}",
            f"- **Average Score:** {summary.get('average_score', 0)}/100",
            "",
            "| Priority | Vector | Score | Verdict | Preview |",
            "|---|---|---|---|---|",
        ])
        for item in batch.get("results") or []:
            prev = str(item.get("preview", "")).replace("|", "\\|")[:70]
            lines.append(
                f"| {item.get('triage_priority', '')} | {str(item.get('primary_vector', '')).upper()} | "
                f"{item.get('score', 0)}/100 | {item.get('label', '')} | {prev} |"
            )
        lines.append("")

    return {
        "filename": f"cybershield-report-{generated_at[:10]}.md",
        "media_type": "text/markdown",
        "content": "\n".join(lines),
    }

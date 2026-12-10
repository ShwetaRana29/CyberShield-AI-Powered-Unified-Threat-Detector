from __future__ import annotations

import csv
import io
import uuid
from collections import Counter
from typing import List

from app.schemas.ai import (
    AIConfigOverride,
    AIInvestigateRequest,
    BatchItemInput,
    BatchItemResult,
    BatchSummaryStats,
    BatchTriageRequest,
    BatchTriageResponse,
)
from app.services.ai_agent import investigate_threat

MAX_BATCH_ITEMS = 50


def parse_csv_to_batch_items(csv_content: str) -> List[BatchItemInput]:
    """Parses CSV text (or plain newline text) into BatchItemInput objects."""
    stripped = (csv_content or "").strip()
    if not stripped:
        return []

    items: List[BatchItemInput] = []
    reader = csv.reader(io.StringIO(stripped))
    rows = [row for row in reader if any(cell.strip() for cell in row)]
    if not rows:
        return []

    # Check for header row
    header_lower = [c.strip().lower() for c in rows[0]]
    start_idx = 0
    content_col = 0
    hint_col = None

    if any(h in header_lower for h in ("url", "content", "text", "message", "input", "email", "description")):
        start_idx = 1
        for idx, h in enumerate(header_lower):
            if h in ("url", "content", "text", "message", "input", "email", "description"):
                content_col = idx
            elif h in ("type", "hint", "vector"):
                hint_col = idx

    for idx, row in enumerate(rows[start_idx:], start=1):
        if len(row) <= content_col:
            continue
        content = row[content_col].strip()
        if not content:
            continue
        # If multiple columns and no explicit header, join meaningful columns
        if start_idx == 0 and len(row) > 1:
            content = " | ".join(c.strip() for c in row if c.strip())

        hint = "auto"
        if hint_col is not None and len(row) > hint_col:
            cand = row[hint_col].strip().lower()
            if cand in ("auto", "url", "email", "news", "internship"):
                hint = cand

        items.append(BatchItemInput(id=f"row_{idx}", content=content, hint=hint))
        if len(items) >= MAX_BATCH_ITEMS:
            break

    return items


def run_batch_triage(request: BatchTriageRequest) -> BatchTriageResponse:
    """Runs Autonomous AI Investigation across multiple inputs and prioritizes by risk."""
    queue: List[BatchItemInput] = []

    if request.items:
        queue.extend(request.items[:MAX_BATCH_ITEMS])

    if request.bulk_text:
        lines = [ln.strip() for ln in request.bulk_text.splitlines() if ln.strip()]
        for idx, ln in enumerate(lines, start=len(queue) + 1):
            if len(queue) >= MAX_BATCH_ITEMS:
                break
            queue.append(BatchItemInput(id=f"item_{idx}", content=ln, hint="auto"))

    results: List[BatchItemResult] = []
    tactic_counter: Counter = Counter()
    flagged_urls: List[str] = []

    for idx, item in enumerate(queue, start=1):
        inv = investigate_threat(
            AIInvestigateRequest(
                raw_input=item.content,
                hint=item.hint or "auto",
                ai_config=request.ai_config,
            )
        )
        preview = item.content.replace("\n", " ")[:95] + ("..." if len(item.content) > 95 else "")
        results.append(
            BatchItemResult(
                id=item.id or f"item_{idx}",
                preview=preview,
                primary_vector=inv.primary_vector,
                score=inv.score,
                label=inv.label,
                risk_level=inv.risk_level,
                triage_priority=inv.triage_priority,
                tactics_detected=inv.tactics_detected,
                executive_summary=inv.executive_summary,
                top_reason=inv.reasons[0] if inv.reasons else "Evaluated",
                iocs=inv.iocs,
                investigation=inv,
            )
        )
        for t in inv.tactics_detected:
            tactic_counter[t] += 1
        if inv.score >= 30:
            for u in inv.iocs.urls:
                if u not in flagged_urls:
                    flagged_urls.append(u)

    # Sort highest threat score first for SOC triage efficiency
    results.sort(key=lambda r: r.score, reverse=True)

    total = len(results)
    crit_high = sum(1 for r in results if r.score >= 65)
    moderate = sum(1 for r in results if 30 <= r.score < 65)
    safe = sum(1 for r in results if r.score < 30)
    avg_score = round(sum(r.score for r in results) / total, 1) if total else 0.0

    summary = BatchSummaryStats(
        total=total,
        critical_or_high=crit_high,
        moderate=moderate,
        safe=safe,
        average_score=avg_score,
        top_tactics=[t for t, _ in tactic_counter.most_common(5)],
        unique_flagged_urls=flagged_urls[:20],
    )

    return BatchTriageResponse(
        batch_id=f"batch_{uuid.uuid4().hex[:10]}",
        summary=summary,
        results=results,
    )

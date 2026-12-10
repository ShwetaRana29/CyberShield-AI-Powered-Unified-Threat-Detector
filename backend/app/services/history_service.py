from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from app.core.config import settings

_LOCK = threading.Lock()
_MEMORY_FALLBACK: List[Dict[str, Any]] = []
MAX_HISTORY_RECORDS = 200


def _resolve_db_path() -> Path:
    if settings.CYBERSHIELD_DB_PATH:
        return Path(settings.CYBERSHIELD_DB_PATH)
    default_dir = Path(__file__).resolve().parent.parent.parent / "data"
    try:
        default_dir.mkdir(parents=True, exist_ok=True)
        return default_dir / "cybershield.db"
    except Exception:
        return Path(tempfile.gettempdir()) / "cybershield.db"


def _get_conn() -> sqlite3.Connection:
    db_path = _resolve_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_history (
            id TEXT PRIMARY KEY,
            scanner TEXT NOT NULL,
            score INTEGER NOT NULL,
            label TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            preview TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def record_scan(scanner: str, result: Dict[str, Any], preview: str = "") -> str:
    """Persists a scan or AI investigation result into SQLite (or memory fallback)."""
    record_id = str(result.get("investigation_id") or f"scan_{uuid.uuid4().hex[:10]}")
    score = int(result.get("score", 0))
    label = str(result.get("label", "SAFE"))
    risk_level = str(result.get("risk_level", "Low"))
    created_at = str(result.get("timestamp") or datetime.now(timezone.utc).isoformat())
    clean_preview = (preview or result.get("executive_summary") or (result.get("reasons") or [""])[0])[:120]
    serialized = json.dumps(result, default=str)

    with _LOCK:
        try:
            with _get_conn() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO scan_history
                    (id, scanner, score, label, risk_level, preview, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (record_id, scanner, score, label, risk_level, clean_preview, serialized, created_at),
                )
                conn.execute(
                    """
                    DELETE FROM scan_history WHERE id NOT IN (
                        SELECT id FROM scan_history ORDER BY created_at DESC LIMIT ?
                    )
                    """,
                    (MAX_HISTORY_RECORDS,),
                )
                conn.commit()
        except Exception:
            _MEMORY_FALLBACK.insert(0, {
                "id": record_id,
                "scanner": scanner,
                "score": score,
                "label": label,
                "risk_level": risk_level,
                "preview": clean_preview,
                "payload": result,
                "created_at": created_at,
            })
            del _MEMORY_FALLBACK[MAX_HISTORY_RECORDS:]

    return record_id


def get_history(limit: int = 30) -> List[Dict[str, Any]]:
    limit = max(1, min(limit, 100))
    with _LOCK:
        try:
            with _get_conn() as conn:
                rows = conn.execute(
                    """
                    SELECT id, scanner, score, label, risk_level, preview, payload_json, created_at
                    FROM scan_history ORDER BY created_at DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                return [
                    {
                        "id": r[0],
                        "scanner": r[1],
                        "score": r[2],
                        "label": r[3],
                        "risk_level": r[4],
                        "preview": r[5],
                        "payload": json.loads(r[6]),
                        "created_at": r[7],
                    }
                    for r in rows
                ]
        except Exception:
            return list(_MEMORY_FALLBACK[:limit])


def clear_history() -> None:
    with _LOCK:
        try:
            with _get_conn() as conn:
                conn.execute("DELETE FROM scan_history")
                conn.commit()
        except Exception:
            pass
        _MEMORY_FALLBACK.clear()


def get_analytics() -> Dict[str, Any]:
    items = get_history(limit=100)
    total = len(items)
    if total == 0:
        return {
            "total_scans": 0,
            "dangerous_count": 0,
            "suspicious_count": 0,
            "safe_count": 0,
            "average_score": 0.0,
            "vector_breakdown": {},
        }
    dangerous = sum(1 for x in items if x["score"] >= 65)
    suspicious = sum(1 for x in items if 30 <= x["score"] < 65)
    safe = sum(1 for x in items if x["score"] < 30)
    vectors = Counter(x["scanner"] for x in items)
    return {
        "total_scans": total,
        "dangerous_count": dangerous,
        "suspicious_count": suspicious,
        "safe_count": safe,
        "average_score": round(sum(x["score"] for x in items) / total, 1),
        "vector_breakdown": dict(vectors),
    }

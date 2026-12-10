from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
import requests

from app.core.config import settings
from app.schemas.ai import AIConfigOverride

logger = logging.getLogger(__name__)


def resolve_provider(ai_config: Optional[AIConfigOverride] = None) -> Tuple[str, Optional[str], Optional[str]]:
    """
    Resolves which AI provider & credentials to use.
    Returns (provider_name, api_key, model_name).
    """
    requested = (ai_config.provider if ai_config and ai_config.provider else settings.AI_PROVIDER or "auto").lower()
    override_key = (ai_config.api_key or "").strip() if ai_config else ""
    override_model = (ai_config.model or "").strip() if ai_config else ""

    if requested == "local":
        return "local", None, None

    candidates = []
    if requested == "auto":
        if override_key:
            # Infer provider from key prefix if user passed a raw key in auto mode
            if override_key.startswith("AIza"):
                candidates.append(("gemini", override_key, override_model or settings.GEMINI_MODEL))
            elif override_key.startswith("gsk_"):
                candidates.append(("groq", override_key, override_model or settings.GROQ_MODEL))
            else:
                candidates.append(("openai", override_key, override_model or settings.OPENAI_MODEL))
        if settings.GEMINI_API_KEY:
            candidates.append(("gemini", settings.GEMINI_API_KEY, override_model or settings.GEMINI_MODEL))
        if settings.OPENAI_API_KEY:
            candidates.append(("openai", settings.OPENAI_API_KEY, override_model or settings.OPENAI_MODEL))
        if settings.GROQ_API_KEY:
            candidates.append(("groq", settings.GROQ_API_KEY, override_model or settings.GROQ_MODEL))
    elif requested == "gemini":
        key = override_key or settings.GEMINI_API_KEY
        if key:
            candidates.append(("gemini", key, override_model or settings.GEMINI_MODEL))
    elif requested == "openai":
        key = override_key or settings.OPENAI_API_KEY
        if key:
            candidates.append(("openai", key, override_model or settings.OPENAI_MODEL))
    elif requested == "groq":
        key = override_key or settings.GROQ_API_KEY
        if key:
            candidates.append(("groq", key, override_model or settings.GROQ_MODEL))

    if candidates:
        return candidates[0]
    return "local", None, None


def get_ai_status(ai_config: Optional[AIConfigOverride] = None) -> Dict[str, Any]:
    """Returns non-sensitive metadata about the active AI automation layer."""
    provider, key, model = resolve_provider(ai_config)
    return {
        "ai_mode": f"hybrid_llm:{provider}" if key else "autonomous_local_ai",
        "active_provider": provider,
        "model": model if key else "cybershield-heuristic-nlp-v2",
        "llm_configured": bool(key),
        "supported_providers": ["local", "gemini", "openai", "groq"],
    }


def _strip_json_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def _call_gemini(
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    expect_json: bool = False,
) -> Optional[str]:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload: Dict[str, Any] = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 900,
        },
    }
    if expect_json:
        payload["generationConfig"]["responseMimeType"] = "application/json"

    resp = requests.post(url, json=payload, timeout=settings.AI_TIMEOUT_SECONDS)
    resp.raise_for_status()
    data = resp.json()
    candidates = data.get("candidates") or []
    if not candidates:
        return None
    parts = candidates[0].get("content", {}).get("parts") or []
    return "".join(p.get("text", "") for p in parts).strip() or None


def _call_openai_compatible(
    base_url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    messages: Optional[List[Dict[str, str]]] = None,
    expect_json: bool = False,
) -> Optional[str]:
    url = f"{base_url.rstrip('/')}/chat/completions"
    chat_messages = [{"role": "system", "content": system_prompt}]
    if messages:
        chat_messages.extend(messages)
    chat_messages.append({"role": "user", "content": user_prompt})

    payload: Dict[str, Any] = {
        "model": model,
        "messages": chat_messages,
        "temperature": 0.2,
        "max_tokens": 900,
    }
    if expect_json:
        payload["response_format"] = {"type": "json_object"}

    resp = requests.post(
        url,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=settings.AI_TIMEOUT_SECONDS,
    )
    resp.raise_for_status()
    data = resp.json()
    choices = data.get("choices") or []
    if not choices:
        return None
    return (choices[0].get("message", {}).get("content") or "").strip() or None


def generate_structured_insight(
    system_prompt: str,
    user_prompt: str,
    ai_config: Optional[AIConfigOverride] = None,
) -> Tuple[Optional[Dict[str, Any]], str, bool]:
    """
    Attempts to query an external LLM for structured JSON threat insights.
    Gracefully falls back to (None, 'autonomous_local_ai', False) if unconfigured or unavailable.
    """
    provider, api_key, model = resolve_provider(ai_config)
    if provider == "local" or not api_key or not model:
        return None, "autonomous_local_ai", False

    try:
        raw_text: Optional[str] = None
        if provider == "gemini":
            raw_text = _call_gemini(api_key, model, system_prompt, user_prompt, expect_json=True)
        elif provider == "groq":
            raw_text = _call_openai_compatible(
                "https://api.groq.com/openai/v1",
                api_key,
                model,
                system_prompt,
                user_prompt,
                expect_json=True,
            )
        elif provider == "openai":
            raw_text = _call_openai_compatible(
                settings.OPENAI_BASE_URL,
                api_key,
                model,
                system_prompt,
                user_prompt,
                expect_json=True,
            )

        if not raw_text:
            return None, "autonomous_local_ai", False

        parsed = json.loads(_strip_json_fences(raw_text))
        if isinstance(parsed, dict):
            return parsed, f"hybrid_llm:{provider}", True
    except Exception as exc:
        logger.warning("LLM structured call failed (%s); falling back to local AI: %s", provider, exc)

    return None, "autonomous_local_ai", False


def generate_chat_reply(
    system_prompt: str,
    user_prompt: str,
    history: Optional[List[Dict[str, str]]] = None,
    ai_config: Optional[AIConfigOverride] = None,
) -> Tuple[Optional[str], str, bool]:
    """
    Generates a conversational security copilot reply via configured LLM.
    Returns (reply_text, ai_mode, llm_used).
    """
    provider, api_key, model = resolve_provider(ai_config)
    if provider == "local" or not api_key or not model:
        return None, "autonomous_local_ai", False

    try:
        raw_text: Optional[str] = None
        if provider == "gemini":
            # Include compact conversation history in prompt for Gemini REST simplicity
            history_block = ""
            if history:
                lines = [f"{m['role'].upper()}: {m['content']}" for m in history[-6:]]
                history_block = "Conversation history:\n" + "\n".join(lines) + "\n\n"
            raw_text = _call_gemini(
                api_key,
                model,
                system_prompt,
                f"{history_block}USER: {user_prompt}",
                expect_json=False,
            )
        elif provider == "groq":
            raw_text = _call_openai_compatible(
                "https://api.groq.com/openai/v1",
                api_key,
                model,
                system_prompt,
                user_prompt,
                messages=(history or [])[-6:],
                expect_json=False,
            )
        elif provider == "openai":
            raw_text = _call_openai_compatible(
                settings.OPENAI_BASE_URL,
                api_key,
                model,
                system_prompt,
                user_prompt,
                messages=(history or [])[-6:],
                expect_json=False,
            )

        if raw_text:
            return raw_text, f"hybrid_llm:{provider}", True
    except Exception as exc:
        logger.warning("LLM chat call failed (%s); falling back to local Copilot: %s", provider, exc)

    return None, "autonomous_local_ai", False

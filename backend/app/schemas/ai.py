from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class AIConfigOverride(BaseModel):
    """Optional per-request AI provider override (keys are never persisted)."""
    provider: Optional[Literal["auto", "gemini", "openai", "groq", "local"]] = Field(
        default=None,
        description="Preferred AI provider override for this request",
    )
    api_key: Optional[str] = Field(
        default=None,
        max_length=512,
        description="Optional ephemeral API key for Gemini, OpenAI, or Groq",
    )
    model: Optional[str] = Field(
        default=None,
        max_length=128,
        description="Optional model override",
    )


class AIInvestigateRequest(BaseModel):
    raw_input: str = Field(
        ...,
        min_length=1,
        max_length=25000,
        description="Any raw suspicious URL, email, job offer, news claim, or mixed message",
        examples=[
            "URGENT from HR @ TCS: Pay ₹1,500 deposit on http://tcs-onboarding-verify.xyz/pay or contact @hr_tcs on Telegram"
        ],
    )
    hint: Optional[Literal["auto", "url", "email", "news", "internship"]] = Field(
        default="auto",
        description="Optional hint for primary threat vector; defaults to autonomous classification",
    )
    metadata: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional structured metadata (sender, subject, company_name, website, etc.)",
    )
    ai_config: Optional[AIConfigOverride] = Field(
        default=None,
        description="Optional ephemeral LLM provider configuration",
    )


class AgentStep(BaseModel):
    step: int
    name: str
    status: Literal["completed", "skipped", "fallback"]
    detail: str
    duration_ms: float = 0.0


class ExtractedIOCs(BaseModel):
    urls: List[str] = Field(default_factory=list)
    emails: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    messaging_handles: List[str] = Field(default_factory=list)
    payment_mentions: List[str] = Field(default_factory=list)
    cin_numbers: List[str] = Field(default_factory=list)
    detected_brands: List[str] = Field(default_factory=list)


class AIInvestigateResponse(BaseModel):
    investigation_id: str
    detected_vectors: List[str]
    primary_vector: str
    score: int = Field(..., ge=0, le=100)
    label: str
    risk_level: str
    triage_priority: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    executive_summary: str
    tactics_detected: List[str] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list)
    iocs: ExtractedIOCs
    scanner_results: Dict[str, Any] = Field(default_factory=dict)
    playbook: List[str] = Field(default_factory=list)
    agent_steps: List[AgentStep] = Field(default_factory=list)
    ai_mode: str
    llm_used: bool = False
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class BatchItemInput(BaseModel):
    id: Optional[str] = None
    content: str = Field(..., min_length=1, max_length=15000)
    hint: Optional[Literal["auto", "url", "email", "news", "internship"]] = "auto"


class BatchTriageRequest(BaseModel):
    items: Optional[List[BatchItemInput]] = Field(
        default=None,
        description="Structured list of items to triage",
    )
    bulk_text: Optional[str] = Field(
        default=None,
        description="Newline-separated list of URLs or suspicious snippets",
    )
    ai_config: Optional[AIConfigOverride] = None


class BatchItemResult(BaseModel):
    id: str
    preview: str
    primary_vector: str
    score: int
    label: str
    risk_level: str
    triage_priority: str
    tactics_detected: List[str] = Field(default_factory=list)
    executive_summary: str
    top_reason: str
    iocs: ExtractedIOCs
    investigation: AIInvestigateResponse


class BatchSummaryStats(BaseModel):
    total: int
    critical_or_high: int
    moderate: int
    safe: int
    average_score: float
    top_tactics: List[str] = Field(default_factory=list)
    unique_flagged_urls: List[str] = Field(default_factory=list)


class BatchTriageResponse(BaseModel):
    batch_id: str
    summary: BatchSummaryStats
    results: List[BatchItemResult]
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CopilotMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class CopilotRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=8000)
    context: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Latest scan or investigation JSON result for context-aware advice",
    )
    history: List[CopilotMessage] = Field(default_factory=list)
    auto_investigate: bool = Field(
        default=True,
        description="If true, Copilot automatically runs the AI investigator when a URL/email/offer is pasted",
    )
    ai_config: Optional[AIConfigOverride] = None


class CopilotResponse(BaseModel):
    reply: str
    suggested_actions: List[str] = Field(default_factory=list)
    auto_investigation: Optional[AIInvestigateResponse] = None
    ai_mode: str
    llm_used: bool = False
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ReportExportRequest(BaseModel):
    format: Literal["markdown", "json"] = "markdown"
    title: Optional[str] = "CyberShield Threat Intelligence Report"
    investigation: Optional[Dict[str, Any]] = None
    batch: Optional[Dict[str, Any]] = None

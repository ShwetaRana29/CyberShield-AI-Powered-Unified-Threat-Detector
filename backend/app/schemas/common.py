from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

class AnalysisResponse(BaseModel):
    score: int = Field(..., ge=0, le=100, description="Risk score from 0 (Safe) to 100 (Critical)")
    label: str = Field(..., description="High-level classification label (e.g. SAFE, SUSPICIOUS, DANGEROUS)")
    risk_level: str = Field("Low", description="Risk category: Low, Moderate, High, Critical")
    reasons: List[str] = Field(default_factory=list, description="Human-readable breakdown of detected signals")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Confidence score from 0.0 to 1.0")
    evidence: Dict[str, Any] = Field(default_factory=dict, description="Structured technical artifacts and signals")
    recommendations: List[str] = Field(default_factory=list, description="Actionable safety guidance for users")
    scanner: str = Field(..., description="Scanner identifier: url, email, news, internship")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO 8601 evaluation timestamp"
    )

class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Target URL to inspect", examples=["https://secure-login-update-paypal.xyz/auth"])

class EmailScanRequest(BaseModel):
    email_text: str = Field(..., min_length=1, description="Body content of the email", examples=["Urgent: Your account has been suspended. Click here to verify credentials."])
    sender: Optional[str] = Field(None, max_length=320, description="Sender email address from headers", examples=["support@paypal-security-alert.tk"])
    subject: Optional[str] = Field(None, max_length=500, description="Subject line if available")

class NewsScanRequest(BaseModel):
    text: str = Field(..., min_length=1, description="Headline or body of the news article", examples=["SHOCKING: Secret cure the media won't show you! Share before deleted!!"])
    source_url: Optional[str] = Field(None, max_length=2048, description="Originating website URL")

class InternshipScanRequest(BaseModel):
    company_name: str = Field(..., min_length=1, description="Claimed employer/company name", examples=["Google India Pvt Ltd"])
    website: Optional[str] = Field(None, max_length=2048, description="Official company website URL", examples=["https://careers.google.com"])
    recruiter_email: Optional[str] = Field(None, max_length=320, description="Recruiter contact email address", examples=["google.recruiter2026@gmail.com"])
    title: str = Field(default="Intern", description="Internship or Job role title", examples=["Data Analyst Intern"])
    description: str = Field(default="", description="Offer description or recruitment message")
    stipend: Optional[str] = Field(None, description="Advertised compensation or stipend", examples=["₹50,000 / week"])
    location: Optional[str] = Field(None, description="Work location (Remote, Hybrid, Onsite)")
    source_url: Optional[str] = Field(None, description="Listing platform or application link")
    asks_for_payment: bool = Field(default=False, description="Flag if the recruiter demands a deposit, registration fee, or equipment fee")

class HealthResponse(BaseModel):
    status: str
    version: str
    active_scanners: List[str]
    timestamp: str
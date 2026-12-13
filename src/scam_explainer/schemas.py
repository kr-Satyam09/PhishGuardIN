from enum import Enum
from pydantic import BaseModel, Field


class ScamCategory(str, Enum):
    UTILITY_THREAT = "utility_threat"
    BANK_KYC = "bank_kyc"
    DIGITAL_ARREST = "digital_arrest"
    PARCEL_CUSTOMS = "parcel_customs"
    UPI_LOTTERY = "upi_lottery"
    SUBSCRIPTION_OFFER_SCAM = "subscription_offer_scam"
    LOAN_SCAM = "loan_scam"
    JOB_SCAM = "job_scam"
    JOB_TRAFFICKING_SCAM = "job_trafficking_scam"
    RELATIVE_EMERGENCY = "relative_emergency"
    GENERIC_SCAM = "generic_scam"
    PROMOTIONAL = "promotional"
    SAFE = "safe"


class RiskLevel(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RedactionResult(BaseModel):
    sanitized_text: str
    redacted_counts: dict[str, int] = Field(default_factory=dict)


class RuleCheckResult(BaseModel):
    risk_score: float = Field(ge=0.0, le=1.0)
    trust_discount: float = Field(default=0.0, ge=0.0, le=1.0)
    flags: list[str] = Field(default_factory=list)
    trust_signals: list[str] = Field(default_factory=list)
    expanded_urls: list[str] = Field(default_factory=list)
    official_domains: list[str] = Field(default_factory=list)
    suspicious_domains: list[str] = Field(default_factory=list)
    has_url: bool = False
    has_phone: bool = False
    is_promo_like: bool = False
    detected_brand: str | None = None
    suspected_category: ScamCategory | None = None


class ClassifierResult(BaseModel):
    scam_probability: float = Field(ge=0.0, le=1.0)
    predicted_category: ScamCategory
    model_name: str


class AnalysisResult(BaseModel):
    risk_level: RiskLevel
    final_score: float = Field(ge=0.0, le=1.0)
    category: ScamCategory
    language: str = "en"
    flags: list[str] = Field(default_factory=list)
    trust_signals: list[str] = Field(default_factory=list)
    redacted_text: str
    explanation_local: str
    explanation_en: str
    badge: str
    latency_ms: int
    log_id: int | None = None
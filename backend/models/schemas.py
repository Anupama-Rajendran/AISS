from pydantic import BaseModel, Field
from enum import Enum
from typing import Optional
from datetime import datetime


class InputType(str, Enum):
    URL = "url"
    EMAIL = "email"
    SMS = "sms"


class ThreatLevel(str, Enum):
    SAFE = "SAFE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# --- Request ---

class ScanRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=10000, description="URL, email body, or SMS text to analyze")
    input_type: InputType = Field(..., description="Type of content being submitted")

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "content": "http://paypa1.com/login",
                    "input_type": "url"
                }
            ]
        }
    }


# --- Agent Reasoning ---

class AgentReasoning(BaseModel):
    analyzer: str
    rag_verification: str
    explainer: str


# --- Scan Report ---

class ScanReport(BaseModel):
    scan_id: str
    threat_level: ThreatLevel
    confidence_score: int = Field(..., ge=0, le=100)
    scam_category: str
    summary: str
    red_flags: list[str]
    verified_sources: list[str]
    recommended_action: str
    plain_english: str
    agent_reasoning: AgentReasoning
    skeptic_pass_applied: bool = False
    input_type: InputType
    scan_timestamp: datetime

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "scan_id": "scan_abc123",
                    "threat_level": "HIGH",
                    "confidence_score": 91,
                    "scam_category": "Phishing / Credential Theft",
                    "summary": "This URL mimics a PayPal login page to steal user credentials.",
                    "red_flags": [
                        "Misspelled domain (paypa1.com vs paypal.com)",
                        "HTTP not HTTPS — no SSL certificate"
                    ],
                    "verified_sources": ["PhishTank entry #4821093"],
                    "recommended_action": "Do not click. Do not enter any information.",
                    "plain_english": "This is a fake PayPal website designed to steal your password.",
                    "agent_reasoning": {
                        "analyzer": "Domain lookalike detected.",
                        "rag_verification": "Matched in PhishTank.",
                        "explainer": "High confidence. Multiple sources confirm phishing."
                    },
                    "skeptic_pass_applied": False,
                    "input_type": "url",
                    "scan_timestamp": "2026-04-18T10:00:00Z"
                }
            ]
        }
    }


# --- Auth ---

class UserCreate(BaseModel):
    email: str
    password: str = Field(..., min_length=8)
    full_name: Optional[str] = None


class UserLogin(BaseModel):
    email: str
    password: str


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: int
    email: str
    full_name: Optional[str]
    is_active: bool
    scans_today: int
    plan: str

    model_config = {"from_attributes": True}


# --- Scan History ---

class ScanHistoryItem(BaseModel):
    scan_id: str
    content_preview: str
    input_type: InputType
    threat_level: ThreatLevel
    confidence_score: int
    scan_timestamp: datetime

    model_config = {"from_attributes": True}


# --- Feedback ---

class FeedbackCreate(BaseModel):
    scan_id: str
    is_correct: bool
    correct_label: Optional[ThreatLevel] = None
    comment: Optional[str] = Field(None, max_length=500)


class FeedbackOut(BaseModel):
    id: int
    scan_id: str
    is_correct: bool
    correct_label: Optional[str]
    comment: Optional[str]
    created_at: datetime

    model_config = {"from_attributes": True}


class FeedbackStats(BaseModel):
    total_feedback: int
    correct_count: int
    incorrect_count: int
    accuracy_rate: float           # % AI was right
    most_common_correction: Optional[str]  # most common correct_label override
    by_threat_level: dict          # breakdown per threat level

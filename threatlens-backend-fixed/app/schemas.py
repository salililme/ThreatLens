# backend/app/schemas.py
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    vulnerability_type: str
    severity: str
    description: str
    evidence: Optional[str] = None
    remediation: Optional[str] = None


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target: str
    status: str
    overall_score: Optional[int] = None
    scan_date: datetime
    open_ports: List[Dict[str, Any]] = []
    dns_security_records: Dict[str, str] = {}
    https_enforced: Optional[bool] = None
    vulnerabilities: List[VulnerabilityOut] = []


class ScanSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    status: str
    overall_score: Optional[int] = None
    scan_date: datetime


class ScoreTrendPointOut(BaseModel):
    scan_id: int
    scan_date: datetime
    overall_score: Optional[int] = None


class DriftFindingOut(BaseModel):
    vulnerability_type: str
    severity: str
    description: str
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    status: str  # "new" | "resolved" | "persistent"
    first_seen: Optional[datetime] = None
    days_open: Optional[int] = None
    regression: Optional[bool] = None  # only meaningful when status == "new"


class DriftOut(BaseModel):
    target: str
    has_baseline: bool
    latest_scan_id: Optional[int] = None
    previous_scan_id: Optional[int] = None
    score_delta: Optional[int] = None
    score_trend: List[ScoreTrendPointOut] = []
    new: List[DriftFindingOut] = []
    resolved: List[DriftFindingOut] = []
    persistent: List[DriftFindingOut] = []


class ExplainChatTurn(BaseModel):
    role: str  # "user" | "assistant"
    content: str


class ExplainRequest(BaseModel):
    question: Optional[str] = None  # omit for a default "explain this finding" overview
    history: List[ExplainChatTurn] = []


class ExplainResponse(BaseModel):
    vulnerability_id: int
    answer: str


class ReportAskRequest(BaseModel):
    question: Optional[str] = None  # omit for a default posture overview
    history: List[ExplainChatTurn] = []


class ReportAskResponse(BaseModel):
    target: str
    answer: str

"""
api/schemas.py
---------------
Pydantic models for request validation and response shaping. Keeping
these separate from the dataclasses in the analysis modules on purpose:
the API's public contract should be stable even if internal dataclass
fields change.
"""

from pydantic import BaseModel, Field
from typing import List, Optional


class EmailAnalyzeRequest(BaseModel):
    subject: str = ""
    body: str = ""
    from_header: str
    reply_to_header: Optional[str] = None
    trusted_domains: List[str] = Field(default_factory=list)


class UrlAnalyzeRequest(BaseModel):
    url: str
    sandbox: bool = False


class FindingOut(BaseModel):
    id: int
    kind: str
    target: str
    submitted_by: Optional[str]
    risk_score: float
    classification: str
    detail: dict
    created_at: str


class StatsOut(BaseModel):
    total: int
    by_classification: dict
    by_kind: dict

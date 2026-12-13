"""Request and response shapes for the API (see Section 4 of the project guide)."""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

Verdict = Literal["likely_scam", "suspicious", "no_red_flags"]
ScamType = Literal[
    "otp_phishing",
    "fake_job",
    "lottery",
    "parcel",
    "shopping",
    "loan_investment",
    "other",
    "none",
]

MAX_MESSAGE_CHARS = 5000


class AnalyzeRequest(BaseModel):
    text: str = Field(..., max_length=MAX_MESSAGE_CHARS)

    @field_validator("text", mode="before")
    @classmethod
    def replace_broken_characters(cls, value):
        """Half of an emoji, left by a bad copy, would otherwise crash the request."""
        if isinstance(value, str):
            return value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
        return value

    @field_validator("text")
    @classmethod
    def text_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must not be empty")
        return value


class UrlFinding(BaseModel):
    url: str
    flags: list[str] = Field(default_factory=list)


class Engines(BaseModel):
    """Score from each check, 0.0 to 1.0. None means that check has not run."""

    rules: Optional[float] = None
    url: Optional[float] = None
    llm: Optional[float] = None


class AnalyzeResponse(BaseModel):
    verdict: Verdict
    score: float = Field(..., ge=0.0, le=1.0)
    scam_type: ScamType
    reasons: list[str] = Field(default_factory=list)
    urls: list[UrlFinding] = Field(default_factory=list)
    advice: list[str] = Field(default_factory=list)
    # The same reasons and advice in Nepali, in the same order.
    reasons_ne: list[str] = Field(default_factory=list)
    advice_ne: list[str] = Field(default_factory=list)
    engines: Engines = Field(default_factory=Engines)
    language: str = "unknown"
    notes: list[str] = Field(default_factory=list)

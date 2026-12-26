from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=2, max_length=80)
    objective: str = Field(min_length=8, max_length=1200)
    scope_text: str = Field(min_length=1, max_length=8000)
    mode: Literal["live", "demo"] = "live"


class ActionProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    action: str = Field(min_length=1, max_length=64)
    target: str | None = Field(default=None, max_length=253)
    rationale: str = Field(default="", max_length=1000)


class FindingCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(min_length=3, max_length=160)
    severity: Literal["critical", "high", "medium", "low", "informational"]
    host: str = Field(min_length=1, max_length=253)
    service: str = Field(min_length=1, max_length=120)
    evidence: str = Field(min_length=10, max_length=12000)
    confidence: Literal["low", "medium", "high"]
    remediation: str = Field(min_length=10, max_length=4000)


class FindingDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    decision: Literal["validated", "rejected"]
    note: str = Field(min_length=10, max_length=2000)

from typing import Literal

from pydantic import BaseModel, Field

CIS_FRAMEWORK = "CIS AWS Foundations v5.0.0"
BEST_PRACTICE = "Best practice"


class AIFinding(BaseModel):
    control_id: str = Field(description="CIS recommendation number such as '1.4', or 'BP' for a best-practice finding")
    framework: Literal["CIS AWS Foundations v5.0.0", "Best practice"]
    title: str
    resource_id: str = Field(description="Resource the result applies to, or 'account' for account-level results")
    region: str | None = None
    status: Literal["PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"]
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
    evidence_ids: list[str] = Field(description="evidence_id values from the inventory that support this result")
    reasoning: str = Field(description="One to three sentences tying the evidence to the result")
    recommendation: str = Field(description="Concrete remediation step, or an empty string for PASS")
    confidence: Literal["high", "medium", "low"]


class AIGroupResult(BaseModel):
    findings: list[AIFinding]
    notes: str = Field(description="Coverage gaps or evidence that was missing, in one short paragraph")

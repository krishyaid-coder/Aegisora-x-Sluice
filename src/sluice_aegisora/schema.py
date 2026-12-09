"""Request and signal models shared by the gate and the evaluate client.

The evaluate request carries an action descriptor and `metadata.sluice`.
It never carries the action payload.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Sensitivity = Literal["none", "low", "medium", "high", "critical"]
IssueType = Literal["secret", "pii", "tainted_value", "prompt_injection", "tool_poisoning"]
IssueSeverity = Literal["low", "medium", "high"]
Origin = Literal["trusted_read", "untrusted_input"]
EffectName = Literal["ALLOW", "BLOCK", "ESCALATE"]

_FINGERPRINT = r"sha256:[0-9a-f]{64}"


class Provenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    origin: Origin
    source_tool: str | None = None
    first_seen_turn: int


class Issue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: IssueType
    subtype: str
    severity: IssueSeverity
    location: str
    fingerprint: str
    provenance: Provenance

    @field_validator("fingerprint")
    @classmethod
    def fingerprint_is_a_digest(cls, value: str) -> str:
        if len(value) != 7 + 64 or not value.startswith("sha256:"):
            raise ValueError("fingerprint must be sha256:<64 hex chars>")
        hex_part = value.removeprefix("sha256:")
        if any(char not in "0123456789abcdef" for char in hex_part):
            raise ValueError("fingerprint must be sha256:<64 hex chars>")
        return value


class Signal(BaseModel):
    """Redacted sluice metadata. This is the dedicated metadata object."""

    model_config = ConfigDict(extra="forbid")

    version: Literal["0.1"] = "0.1"
    sensitivity: Sensitivity
    outbound: bool
    destination_label: str
    risk: int = Field(ge=0, le=100)
    issues: list[Issue]
    summary: str


class ActionDescriptor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str
    tool: str
    method: str
    destination_label: str
    outbound: bool


class EvaluateMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sluice: Signal


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: ActionDescriptor
    metadata: EvaluateMetadata
    risk: int = Field(ge=0, le=100)
    agent: str = "sluice-gate"


class EvaluateResponse(BaseModel):
    """Decision returned by the mock or by the live evaluate endpoint.

    The live endpoint may leave policy_id empty and adds correlation fields.
    Those fields are optional so both clients share this model.
    """

    model_config = ConfigDict(extra="ignore")

    effect: EffectName
    reason: str
    policy_id: str | None = None
    decision_id: str
    approval_id: str | None = None
    execution_id: str | None = None
    trace_id: str | None = None
    evidence_hash: str | None = None
    agent_registered: bool | None = None


class OutboundAction(BaseModel):
    """What the agent asks for. The payload stays here and is not evaluated."""

    model_config = ConfigDict(extra="forbid")

    action_id: str
    tool: str
    method: str
    destination_label: str
    outbound: bool = True
    payload: dict[str, Any]
    turn: int

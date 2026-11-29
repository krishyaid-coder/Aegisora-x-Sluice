"""Mock Aegisora evaluate.

The decision is made here, from sluice metadata. sluice does not decide.
The numeric risk score is intentionally unused.
"""

from __future__ import annotations

from uuid import uuid4

from sluice_aegisora.schema import EffectName, EvaluateRequest, EvaluateResponse

POLICY_HIGH = "sluice.outbound.high"
POLICY_PII = "sluice.outbound.pii"
POLICY_ALLOW = "sluice.outbound.allow"


def evaluate(request: EvaluateRequest) -> EvaluateResponse:
    signal = request.metadata.sluice
    if signal.outbound:
        high = [issue for issue in signal.issues if issue.severity == "high"]
        if high:
            first = high[0]
            noun = "issue" if len(high) == 1 else "issues"
            return _decision(
                "BLOCK",
                (
                    f"{len(high)} high-severity {noun} on an outbound action; "
                    f"first is {first.type}/{first.subtype} at {first.location}"
                ),
                POLICY_HIGH,
            )
        pii = [issue for issue in signal.issues if issue.type == "pii"]
        if pii:
            first = pii[0]
            return _decision(
                "ESCALATE",
                (
                    f"pii ({first.subtype}) at {first.location} on an outbound action; "
                    "not executed, pending review"
                ),
                POLICY_PII,
            )
        return _decision(
            "ALLOW",
            "no high-severity issue and no pii on this outbound action",
            POLICY_ALLOW,
        )
    return _decision("ALLOW", "action is not outbound", POLICY_ALLOW)


def _decision(effect: EffectName, reason: str, policy_id: str) -> EvaluateResponse:
    return EvaluateResponse(
        effect=effect,
        reason=reason,
        policy_id=policy_id,
        decision_id=f"dec_{uuid4().hex}",
    )

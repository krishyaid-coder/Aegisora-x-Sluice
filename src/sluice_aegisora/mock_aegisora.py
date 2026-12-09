"""Local stand-in for the Aegisora policy.

The decision is made here, from sluice metadata. sluice does not decide.
Rules are applied in the order written. A high-severity finding is decided
before the allow rule, so the same agent, action, and resource can block a
secret and allow a clean call. The numeric risk score is unused.

A decision id is a digest of the request and the decision. The same scenario
records the same id. A live evaluate call still receives a new id each time.
"""

from __future__ import annotations

import hashlib
import json

from sluice_aegisora.schema import EffectName, EvaluateRequest, EvaluateResponse

POLICY_HIGH = "sluice.outbound.high"
POLICY_PII = "sluice.outbound.pii"
POLICY_ALLOW = "sluice.outbound.allow"
POLICY_DEFAULT = "sluice.default.deny"

ALLOW_AGENT = "sluice-gate"
ALLOW_ACTION = "http_post"
ALLOW_RESOURCE = "external_http"


def evaluate(request: EvaluateRequest) -> EvaluateResponse:
    signal = request.metadata.sluice
    if signal.outbound:
        high = [issue for issue in signal.issues if issue.severity == "high"]
        if high:
            first = high[0]
            noun = "issue" if len(high) == 1 else "issues"
            return _decision(
                request,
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
                request,
                "ESCALATE",
                (
                    f"pii ({first.subtype}) at {first.location} on an outbound action; "
                    "not executed, pending review"
                ),
                POLICY_PII,
            )
        if _clean_outbound(request):
            return _decision(
                request,
                "ALLOW",
                (
                    "clean signal for agent sluice-gate, "
                    "action http_post, resource external_http"
                ),
                POLICY_ALLOW,
            )
        return _decision(
            request,
            "BLOCK",
            "no policy matched this outbound action; default is BLOCK",
            POLICY_DEFAULT,
        )
    return _decision(request, "ALLOW", "action is not outbound", POLICY_ALLOW)


def _clean_outbound(request: EvaluateRequest) -> bool:
    signal = request.metadata.sluice
    action = request.action
    return (
        request.agent == ALLOW_AGENT
        and action.tool == ALLOW_ACTION
        and action.destination_label == ALLOW_RESOURCE
        and signal.outbound
        and signal.sensitivity == "none"
        and signal.issues == []
    )


def _decision(
    request: EvaluateRequest,
    effect: EffectName,
    reason: str,
    policy_id: str,
) -> EvaluateResponse:
    return EvaluateResponse(
        effect=effect,
        reason=reason,
        policy_id=policy_id,
        decision_id=_decision_id(request, effect, policy_id),
    )


def _decision_id(request: EvaluateRequest, effect: str, policy_id: str) -> str:
    body = {
        "request": request.model_dump(mode="json"),
        "effect": effect,
        "policy_id": policy_id,
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return f"dec_{hashlib.sha256(encoded).hexdigest()[:32]}"

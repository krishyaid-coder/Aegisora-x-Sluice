"""The enforcement boundary.

The agent submits an action. This gate inspects it, asks the evaluate
client for a decision, and calls the executor only when the effect is ALLOW.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from sluice_aegisora.client import EvaluationClient
from sluice_aegisora.schema import EvaluateMetadata, EvaluateRequest, EvaluateResponse, OutboundAction, Signal
from sluice_aegisora.signals import InspectionSession, action_descriptor, inspect_action

log = logging.getLogger("sluice_aegisora.gate")

Executor = Callable[[OutboundAction], str]


@dataclass(frozen=True)
class GateResult:
    signal: Signal
    request: EvaluateRequest
    decision: EvaluateResponse
    executed: bool
    execution_result: str | None = None


class Gate:
    def __init__(self, client: EvaluationClient, executor: Executor) -> None:
        self._client = client
        self._executor = executor

    def enforce(self, action: OutboundAction, session: InspectionSession) -> GateResult:
        signal = inspect_action(action, session)
        request = EvaluateRequest(
            action=action_descriptor(action, signal, session),
            metadata=EvaluateMetadata(sluice=signal),
            risk=signal.risk,
        )
        decision = self._client.evaluate(request)
        executed = False
        execution_result: str | None = None
        if decision.effect == "ALLOW":
            execution_result = self._executor(action)
            executed = True
        _log_outcome(request, decision, executed)
        return GateResult(
            signal=signal,
            request=request,
            decision=decision,
            executed=executed,
            execution_result=execution_result,
        )


def _log_outcome(request: EvaluateRequest, decision: EvaluateResponse, executed: bool) -> None:
    log.info("signals %s", request.model_dump_json())
    log.info(
        "decision effect=%s reason=%s policy_id=%s decision_id=%s executed=%s",
        decision.effect,
        decision.reason,
        decision.policy_id,
        decision.decision_id,
        "yes" if executed else "no",
    )

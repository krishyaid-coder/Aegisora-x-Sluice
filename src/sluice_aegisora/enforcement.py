"""The enforcement boundary.

The agent submits an action. This gate freezes the payload, inspects that
snapshot, asks the evaluate client for a decision, and calls the executor
only when the effect is ALLOW. Inspection errors and evaluation errors
fail closed: the executor is not called.
"""

from __future__ import annotations

import copy
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any
from uuid import uuid4

from sluice_aegisora.client import EvaluationClient
from sluice_aegisora.schema import (
    ActionDescriptor,
    EvaluateMetadata,
    EvaluateRequest,
    EvaluateResponse,
    OutboundAction,
    Signal,
)
from sluice_aegisora.signals import InspectionSession, action_descriptor, categorize_destination, inspect_action

log = logging.getLogger("sluice_aegisora.gate")

Executor = Callable[[OutboundAction], str]
FAIL_CLOSED_POLICY = "sluice.gate.fail_closed"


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
        signal: Signal | None = None
        request: EvaluateRequest | None = None
        try:
            frozen = _freeze(copy.deepcopy(action.payload))
            sealed = _canonical(frozen)
            signal = inspect_action(action, session, payload=frozen)
            if _canonical(frozen) != sealed:
                return _fail_closed(action, "payload_changed", signal=signal)
            request = EvaluateRequest(
                action=action_descriptor(action, signal, session),
                metadata=EvaluateMetadata(sluice=signal),
                risk=signal.risk,
            )
            decision = self._client.evaluate(request)
        except Exception as exc:
            code = getattr(exc, "code", None)
            error_type = code if isinstance(code, str) else type(exc).__name__
            return _fail_closed(action, error_type, signal=signal, request=request)

        if decision.effect != "ALLOW":
            _log_outcome(request, decision, executed=False)
            return GateResult(
                signal=signal,
                request=request,
                decision=decision,
                executed=False,
            )

        executed_payload = _thaw(frozen)
        if _canonical(executed_payload) != sealed:
            return _fail_closed(action, "payload_changed", signal=signal, request=request)
        sealed_action = action.model_copy(update={"payload": executed_payload})
        execution_result = self._executor(sealed_action)
        _log_outcome(request, decision, executed=True)
        return GateResult(
            signal=signal,
            request=request,
            decision=decision,
            executed=True,
            execution_result=execution_result,
        )


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze(child) for key, child in value.items()})
    if isinstance(value, list | tuple):
        return tuple(_freeze(child) for child in value)
    if value is None or isinstance(value, str | int | float | bool):
        return value
    raise TypeError("payload values must be JSON scalars")


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(child) for key, child in value.items()}
    if isinstance(value, tuple):
        return [_thaw(child) for child in value]
    return value


def _canonical(value: Any) -> str:
    return json.dumps(_thaw(value), sort_keys=True, separators=(",", ":"))


def _fail_closed(
    action: OutboundAction,
    error_type: str,
    *,
    signal: Signal | None,
    request: EvaluateRequest | None = None,
) -> GateResult:
    label = categorize_destination(action.destination_label)
    if signal is None:
        signal = Signal(
            sensitivity="critical",
            outbound=action.outbound,
            destination_label=label,
            risk=100,
            issues=[],
            summary="inspection or evaluation failed closed",
        )
    if request is None:
        request = EvaluateRequest(
            action=ActionDescriptor(
                action_id="action",
                tool="tool",
                method="CALL",
                destination_label=label,
                outbound=action.outbound,
            ),
            metadata=EvaluateMetadata(sluice=signal),
            risk=signal.risk,
        )
    decision = EvaluateResponse(
        effect="BLOCK",
        reason="inspection or evaluation failed; execution was not attempted",
        policy_id=FAIL_CLOSED_POLICY,
        decision_id=f"dec_{uuid4().hex}",
    )
    log.warning("gate_fail_closed error_type=%s", error_type)
    _log_outcome(request, decision, executed=False)
    return GateResult(signal=signal, request=request, decision=decision, executed=False)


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

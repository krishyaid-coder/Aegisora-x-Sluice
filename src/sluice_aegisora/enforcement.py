"""The enforcement boundary.

The agent submits an action. This gate freezes the payload, inspects that
snapshot, asks the evaluate client for a decision, and calls the executor
only when the effect is ALLOW. Inspection errors and evaluation errors
fail closed: the executor is not called.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Protocol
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
class ExecutionReceipt:
    """Ties one decision to the payload that was inspected and to what ran.

    The payload hash is a digest. The receipt does not carry the payload,
    the signal values, or a credential.
    """

    decision_id: str
    trace_id: str | None
    evidence_hash: str | None
    payload_sha256: str
    effect: str
    executed: bool


@dataclass(frozen=True)
class GateResult:
    signal: Signal
    request: EvaluateRequest
    decision: EvaluateResponse
    executed: bool
    receipt: ExecutionReceipt
    execution_result: str | None = None


class ActionPort(Protocol):
    """What agent code is allowed to hold. It cannot see the transport."""

    def submit(self, action: OutboundAction, session: InspectionSession) -> GateResult: ...


class HostRuntime:
    """The host owns the transport. Agent code calls submit and waits.

    This is the package boundary. It is not a network boundary. A second
    library in the same process, holding its own credential, can still open
    a connection. Production placement keeps that credential in the host
    process that constructs this runtime, and out of the agent process.
    """

    def __init__(self, client: EvaluationClient, transport: Executor) -> None:
        self._gate = Gate(client, transport)

    def submit(self, action: OutboundAction, session: InspectionSession) -> GateResult:
        return self._gate.enforce(action, session)


class Gate:
    def __init__(self, client: EvaluationClient, executor: Executor) -> None:
        self._client = client
        self._executor = executor
        self._spent_allows: set[str] = set()

    def enforce(self, action: OutboundAction, session: InspectionSession) -> GateResult:
        signal: Signal | None = None
        request: EvaluateRequest | None = None
        payload_sha256 = _payload_sha256(action.payload)
        try:
            frozen = _freeze(copy.deepcopy(action.payload))
            sealed = _canonical(frozen)
            payload_sha256 = _digest(sealed)
            signal = inspect_action(action, session, payload=frozen)
            if _canonical(frozen) != sealed:
                return _fail_closed(
                    action, "payload_changed", signal=signal, payload_sha256=payload_sha256
                )
            request = EvaluateRequest(
                action=action_descriptor(action, signal, session),
                metadata=EvaluateMetadata(sluice=signal),
                risk=signal.risk,
            )
            decision = self._client.evaluate(request)
        except Exception as exc:
            code = getattr(exc, "code", None)
            error_type = code if isinstance(code, str) else type(exc).__name__
            return _fail_closed(
                action,
                error_type,
                signal=signal,
                request=request,
                payload_sha256=payload_sha256,
            )

        if decision.effect != "ALLOW":
            return _held(request, signal, decision, payload_sha256)

        if not decision.decision_id or decision.decision_id in self._spent_allows:
            reason = "replayed_decision" if decision.decision_id else "invalid_decision"
            return _fail_closed(
                action,
                reason,
                signal=signal,
                request=request,
                payload_sha256=payload_sha256,
            )

        self._spent_allows.add(decision.decision_id)
        executed_payload = _thaw(frozen)
        if _canonical(executed_payload) != sealed:
            return _fail_closed(
                action,
                "payload_changed",
                signal=signal,
                request=request,
                payload_sha256=payload_sha256,
            )
        sealed_action = action.model_copy(update={"payload": executed_payload})
        execution_result = self._executor(sealed_action)
        receipt = _receipt(decision, payload_sha256, executed=True)
        _log_outcome(request, decision, receipt)
        return GateResult(
            signal=signal,
            request=request,
            decision=decision,
            executed=True,
            receipt=receipt,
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


def _digest(canonical: str) -> str:
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def _payload_sha256(payload: Any) -> str:
    try:
        return _digest(_canonical(_freeze(copy.deepcopy(payload))))
    except Exception:
        return _digest("unreadable")


def _receipt(decision: EvaluateResponse, payload_sha256: str, *, executed: bool) -> ExecutionReceipt:
    return ExecutionReceipt(
        decision_id=decision.decision_id,
        trace_id=decision.trace_id,
        evidence_hash=decision.evidence_hash,
        payload_sha256=payload_sha256,
        effect=decision.effect,
        executed=executed,
    )


def _held(
    request: EvaluateRequest,
    signal: Signal,
    decision: EvaluateResponse,
    payload_sha256: str,
) -> GateResult:
    receipt = _receipt(decision, payload_sha256, executed=False)
    _log_outcome(request, decision, receipt)
    return GateResult(
        signal=signal,
        request=request,
        decision=decision,
        executed=False,
        receipt=receipt,
    )


def _fail_closed(
    action: OutboundAction,
    error_type: str,
    *,
    signal: Signal | None,
    request: EvaluateRequest | None = None,
    payload_sha256: str | None = None,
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
    digest = payload_sha256 or _payload_sha256(action.payload)
    decision = EvaluateResponse(
        effect="BLOCK",
        reason="inspection or evaluation failed; execution was not attempted",
        policy_id=FAIL_CLOSED_POLICY,
        decision_id=f"dec_{uuid4().hex}",
    )
    log.warning("gate_fail_closed error_type=%s", error_type)
    receipt = _receipt(decision, digest, executed=False)
    _log_outcome(request, decision, receipt)
    return GateResult(
        signal=signal,
        request=request,
        decision=decision,
        executed=False,
        receipt=receipt,
    )


def _log_outcome(
    request: EvaluateRequest,
    decision: EvaluateResponse,
    receipt: ExecutionReceipt,
) -> None:
    log.info("signals %s", request.model_dump_json())
    log.info(
        "decision effect=%s reason=%s policy_id=%s decision_id=%s trace_id=%s evidence_hash=%s payload_sha256=%s executed=%s",
        decision.effect,
        decision.reason,
        decision.policy_id,
        decision.decision_id,
        decision.trace_id,
        decision.evidence_hash,
        receipt.payload_sha256,
        "yes" if receipt.executed else "no",
    )

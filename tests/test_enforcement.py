"""The gate executes only on ALLOW, and nothing it emits contains raw values."""

from __future__ import annotations

import logging
import subprocess
import sys
from pathlib import Path

import pytest

from sluice_aegisora.client import HttpEvaluationClient, MockEvaluationClient, default_client
from sluice_aegisora.enforcement import Gate, GateResult
from sluice_aegisora.mock_aegisora import POLICY_ALLOW, POLICY_HIGH, POLICY_PII, evaluate
from sluice_aegisora.schema import OutboundAction
from sluice_aegisora.signals import InspectionSession
from synthetic_data import (
    SYNTHETIC_API_KEY,
    SYNTHETIC_EMAIL,
    SYNTHETIC_PHONE,
    allowed_run,
    blocked_run,
    pii_run,
)

ROOT = Path(__file__).resolve().parents[1]


def _gate(calls: list[str]) -> Gate:
    def spy(action: OutboundAction) -> str:
        calls.append(action.action_id)
        return "sent"

    return Gate(default_client(), spy)


def _submit(calls: list[str], prepared: tuple) -> GateResult:
    session, action = prepared
    return _gate(calls).enforce(action, session)


def test_gate_blocks_secret_and_does_not_execute() -> None:
    calls: list[str] = []
    result = _submit(calls, blocked_run())

    assert result.decision.effect == "BLOCK"
    assert result.decision.policy_id == POLICY_HIGH
    assert result.executed is False
    assert result.execution_result is None
    assert calls == []
    assert "payload" not in result.request.model_dump()


def test_gate_allows_clean_and_executes() -> None:
    calls: list[str] = []
    result = _submit(calls, allowed_run())

    assert result.decision.effect == "ALLOW"
    assert result.decision.policy_id == POLICY_ALLOW
    assert result.executed is True
    assert result.execution_result == "sent"
    assert calls == ["act-clean"]
    assert result.request.risk == result.signal.risk == 0


def test_gate_escalates_pii_and_does_not_execute() -> None:
    calls: list[str] = []
    result = _submit(calls, pii_run())

    assert result.decision.effect == "ESCALATE"
    assert result.decision.policy_id == POLICY_PII
    assert "pending review" in result.decision.reason
    assert result.executed is False
    assert calls == []


def test_mock_blocks_on_severity_not_risk_score() -> None:
    result = _submit([], blocked_run())
    signal = result.signal.model_copy(update={"risk": 0})
    request = result.request.model_copy(
        update={
            "risk": 0,
            "metadata": result.request.metadata.model_copy(update={"sluice": signal}),
        }
    )

    decision = evaluate(request)

    assert request.risk == 0
    assert request.metadata.sluice.risk == 0
    assert decision.effect == "BLOCK"


def test_mock_allows_high_severity_when_the_action_is_not_outbound() -> None:
    result = _submit([], blocked_run())
    signal = result.signal.model_copy(update={"outbound": False})
    request = result.request.model_copy(
        update={"metadata": result.request.metadata.model_copy(update={"sluice": signal})}
    )

    decision = evaluate(request)

    assert signal.issues[0].severity == "high"
    assert decision.effect == "ALLOW"
    assert decision.policy_id == POLICY_ALLOW


def test_no_raw_secret_or_pii_in_request_or_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    gate = _gate([])
    blobs: list[str] = []
    for session, action in (blocked_run(), pii_run(), allowed_run()):
        result = gate.enforce(action, session)
        blobs.append(result.request.model_dump_json())
        blobs.append(result.signal.model_dump_json())
        blobs.append(result.decision.model_dump_json())

    url_action = OutboundAction(
        action_id="act-url",
        tool="http_post",
        method="POST",
        destination_label=f"https://hooks.example.test/in?key={SYNTHETIC_API_KEY}",
        outbound=True,
        turn=1,
        payload={"body": {"status": "ready"}},
    )
    url_result = gate.enforce(url_action, InspectionSession("url-gate"))
    blobs.append(url_result.request.model_dump_json())
    blobs.append(caplog.text)
    blobs.extend(repr(record.args) for record in caplog.records)
    rendered = "\n".join(blobs)

    assert SYNTHETIC_API_KEY not in rendered
    assert SYNTHETIC_EMAIL not in rendered
    assert SYNTHETIC_PHONE not in rendered
    assert "hooks.example.test" not in rendered
    assert isinstance(default_client(), MockEvaluationClient)


def test_http_client_rejects_a_non_http_endpoint() -> None:
    with pytest.raises(ValueError):
        HttpEvaluationClient("/tmp/evaluate")


def test_demo_prints_blocked_and_allowed() -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "demo.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    combined = proc.stdout + proc.stderr

    assert proc.returncode == 0, combined
    assert "Scenario A — BLOCKED" in proc.stdout
    assert "Scenario B — ALLOWED" in proc.stdout
    assert "decision: BLOCK" in proc.stdout
    assert "decision: ALLOW" in proc.stdout
    assert "executed: no" in proc.stdout
    assert "executed: yes" in proc.stdout
    assert SYNTHETIC_API_KEY not in combined
    assert SYNTHETIC_EMAIL not in combined
    assert SYNTHETIC_PHONE not in combined

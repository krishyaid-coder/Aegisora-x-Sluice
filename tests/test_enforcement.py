"""The gate executes only on ALLOW, and nothing it emits contains raw values."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from sluice_aegisora.client import (
    EvaluationError,
    HttpEvaluationClient,
    MockEvaluationClient,
    default_client,
    live_body,
)
from sluice_aegisora.enforcement import FAIL_CLOSED_POLICY, Gate, GateResult, HostRuntime
from sluice_aegisora.mock_aegisora import (
    POLICY_ALLOW,
    POLICY_DEFAULT,
    POLICY_HIGH,
    POLICY_PII,
    evaluate,
)
from sluice_aegisora.schema import EvaluateRequest, EvaluateResponse, OutboundAction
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


def test_http_client_rejects_an_unsafe_endpoint() -> None:
    with pytest.raises(ValueError):
        HttpEvaluationClient("http://aegisora.org/api/v1/evaluate", api_key="local-test")
    with pytest.raises(ValueError):
        HttpEvaluationClient(
            "https://user:secret@aegisora.org/api/v1/evaluate",
            api_key="local-test",
        )


def test_inspection_error_fails_closed(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    def explode(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError(SYNTHETIC_API_KEY)

    monkeypatch.setattr("sluice_aegisora.enforcement.inspect_action", explode)
    caplog.set_level(logging.INFO)
    calls: list[str] = []
    session, action = allowed_run()
    result = _gate(calls).enforce(action, session)

    assert result.decision.effect == "BLOCK"
    assert result.decision.policy_id == FAIL_CLOSED_POLICY
    assert result.executed is False
    assert calls == []
    assert SYNTHETIC_API_KEY not in caplog.text
    assert SYNTHETIC_API_KEY not in result.decision.model_dump_json()


def test_evaluate_timeout_fails_closed(caplog: pytest.LogCaptureFixture) -> None:
    class TimeoutClient:
        def evaluate(self, _request: EvaluateRequest) -> EvaluateResponse:
            raise EvaluationError("timeout")

    caplog.set_level(logging.INFO)
    calls: list[str] = []

    def spy(action: OutboundAction) -> str:
        calls.append(action.action_id)
        return "sent"

    session, action = allowed_run()
    result = Gate(TimeoutClient(), spy).enforce(action, session)

    assert result.decision.effect == "BLOCK"
    assert result.decision.policy_id == FAIL_CLOSED_POLICY
    assert result.executed is False
    assert calls == []
    assert "error_type=timeout" in caplog.text
    assert SYNTHETIC_API_KEY not in caplog.text


def test_payload_changed_during_evaluation_is_not_what_executes() -> None:
    session, action = allowed_run()
    seen: list[str] = []

    class MutatingClient:
        def evaluate(self, request: EvaluateRequest) -> EvaluateResponse:
            action.payload["body"]["status"] = SYNTHETIC_API_KEY
            return MockEvaluationClient().evaluate(request)

    def spy(executed: OutboundAction) -> str:
        seen.append(json.dumps(executed.payload))
        return "sent"

    result = Gate(MutatingClient(), spy).enforce(action, session)

    assert result.executed is True
    assert result.decision.effect == "ALLOW"
    assert seen == [json.dumps({"body": {"job_id": "job-1042", "status": "ready"}})]
    assert SYNTHETIC_API_KEY not in seen[0]


def test_live_allow_executes_and_names_the_client(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    class _Response:
        def read(self) -> bytes:
            return json.dumps(
                {
                    "decision_id": "583f1ff1-5a43-4fc8-859e-208e89d2100e",
                    "effect": "ALLOW",
                    "reason": "allowed by policy",
                    "policy_id": "policy-allow",
                    "trace_id": "trace-1",
                    "evidence_hash": "abc",
                    "agent_registered": True,
                }
            ).encode()

        def __enter__(self) -> _Response:
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

    def fake_urlopen(request: object, timeout: float, context: object) -> _Response:
        captured["headers"] = dict(request.header_items())  # type: ignore[attr-defined]
        captured["body"] = request.data.decode()  # type: ignore[attr-defined]
        return _Response()

    monkeypatch.setattr("sluice_aegisora.client.urlopen", fake_urlopen)
    client = HttpEvaluationClient("https://aegisora.org/api/v1/evaluate", api_key="local-test")
    calls: list[str] = []
    session, action = allowed_run()
    result = Gate(client, lambda executed: calls.append(executed.action_id) or "sent").enforce(action, session)

    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["User-agent"] == "sluice-aegisora/0.1"
    assert result.decision.effect == "ALLOW"
    assert result.executed is True
    assert result.decision.trace_id == "trace-1"
    assert calls == ["act-clean"]
    assert SYNTHETIC_API_KEY not in str(captured["body"])


def test_live_body_contains_the_redacted_signal_only() -> None:
    result = _submit([], blocked_run())
    body = live_body(result.request, agent="sluice-gate")
    rendered = json.dumps(body)

    assert body["agent"] == "sluice-gate"
    assert body["action"] == "http_post"
    assert body["resource"] == "external_http"
    assert body["input"]["sluice"]["issues"][0]["type"] == "secret"
    assert "payload" not in body
    assert SYNTHETIC_API_KEY not in rendered
    assert "hooks.example.test" not in rendered


def test_same_scenario_keeps_its_decision_id() -> None:
    first = _submit([], blocked_run())
    second = _submit([], blocked_run())
    clean = _submit([], allowed_run())

    assert first.decision.decision_id == second.decision.decision_id
    assert first.decision.decision_id != clean.decision.decision_id


def test_clean_allow_does_not_cover_a_secret_on_the_same_call() -> None:
    secret = _submit([], blocked_run())
    clean = _submit([], allowed_run())

    assert secret.request.agent == clean.request.agent == "sluice-gate"
    assert secret.request.action.tool == clean.request.action.tool == "http_post"
    assert (
        secret.request.action.destination_label
        == clean.request.action.destination_label
        == "external_http"
    )
    assert secret.decision.effect == "BLOCK"
    assert secret.decision.policy_id == POLICY_HIGH
    assert clean.decision.effect == "ALLOW"
    assert clean.decision.policy_id == POLICY_ALLOW

    other_agent = clean.request.model_copy(update={"agent": "other-agent"})
    denied = evaluate(other_agent)
    assert denied.effect == "BLOCK"
    assert denied.policy_id == POLICY_DEFAULT


def test_replayed_allow_does_not_send_again() -> None:
    calls: list[str] = []
    runtime = HostRuntime(default_client(), lambda action: calls.append(action.action_id) or "sent")
    session, action = allowed_run()

    first = runtime.submit(action, session)
    second = runtime.submit(action, session)

    assert first.executed is True
    assert first.receipt.executed is True
    assert first.receipt.decision_id == first.decision.decision_id
    assert second.executed is False
    assert second.decision.policy_id == FAIL_CLOSED_POLICY
    assert calls == ["act-clean"]
    assert SYNTHETIC_API_KEY not in first.receipt.payload_sha256


def test_transport_failure_consumes_the_allow() -> None:
    calls: list[int] = []

    def transport(_action: OutboundAction) -> str:
        calls.append(1)
        raise RuntimeError("downstream")

    runtime = HostRuntime(default_client(), transport)
    session, action = allowed_run()
    with pytest.raises(RuntimeError):
        runtime.submit(action, session)
    second = runtime.submit(action, session)

    assert calls == [1]
    assert second.executed is False
    assert second.decision.policy_id == FAIL_CLOSED_POLICY


def test_escalate_does_not_send_and_can_be_repeated() -> None:
    calls: list[str] = []
    runtime = HostRuntime(default_client(), lambda action: calls.append(action.action_id) or "sent")
    session, action = pii_run()

    first = runtime.submit(action, session)
    second = runtime.submit(action, session)

    assert first.decision.effect == "ESCALATE"
    assert second.decision.effect == "ESCALATE"
    assert first.executed is False
    assert second.executed is False
    assert calls == []
    assert first.receipt.payload_sha256 == second.receipt.payload_sha256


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

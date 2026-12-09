"""Write one redacted JSON record per test case.

Sluice runs for real. The evaluate call is the mock Aegisora client.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
_SRC = str(_ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from synthetic_data import (
    SYNTHETIC_API_KEY,
    SYNTHETIC_EMAIL,
    SYNTHETIC_PHONE,
    SYNTHETIC_TAINTED,
    allowed_run,
    blocked_run,
    pii_run,
)
from sluice_aegisora.client import MockEvaluationClient, default_client
from sluice_aegisora.enforcement import Gate, GateResult
from sluice_aegisora.mock_aegisora import evaluate
from sluice_aegisora.schema import OutboundAction
from sluice_aegisora.signals import InspectionSession, remember_trusted_read

_OUT = Path(__file__).resolve().parent / "responses"
_FORBIDDEN = (
    SYNTHETIC_API_KEY,
    SYNTHETIC_EMAIL,
    SYNTHETIC_PHONE,
    SYNTHETIC_TAINTED,
    "hooks.example.test",
)


def main() -> int:
    client = default_client()
    if not isinstance(client, MockEvaluationClient):
        raise RuntimeError("records must be produced by the mock Aegisora client")
    gate = Gate(client, lambda _action: "sent")
    _OUT.mkdir(exist_ok=True)
    for name, record in _cases(gate):
        _write(name, record)
    return 0


def _cases(gate: Gate) -> list[tuple[str, dict[str, Any]]]:
    secret_session, secret_action = blocked_run()
    secret = gate.enforce(secret_action, secret_session)
    clean = gate.enforce(*_ordered(allowed_run()))
    pii = gate.enforce(*_ordered(pii_run()))
    tainted = gate.enforce(*_ordered(_tainted_run()))
    hidden_url = gate.enforce(*_ordered(_url_run()))
    internal = gate.enforce(*_ordered(_internal_run()))
    risk_ignored = _risk_ignored(secret)
    return [
        ("01-secret-outbound-block.json", _record(
            "01-secret-outbound-block",
            "Secret read from secrets_store, then sent on an outbound POST.",
            secret,
            prior_read={"source_tool": "secrets_store", "turn": 3},
        )),
        ("02-clean-outbound-allow.json", _record(
            "02-clean-outbound-allow",
            "Outbound status post with no sensitive data.",
            clean,
        )),
        ("03-pii-outbound-escalate.json", _record(
            "03-pii-outbound-escalate",
            "Outbound post carrying a synthetic email and phone number.",
            pii,
        )),
        ("04-tainted-value-block.json", _record(
            "04-tainted-value-block",
            "A tracked value with no secret pattern leaves on an outbound POST.",
            tainted,
            prior_read={"source_tool": "notes", "turn": 1},
        )),
        ("05-secret-in-url-block.json", _record(
            "05-secret-in-url-block",
            "Synthetic key sits in a raw destination URL. The URL is categorized away.",
            hidden_url,
        )),
        ("06-non-outbound-allow.json", _record(
            "06-non-outbound-allow",
            "Same secret as case 01, but the action is not outbound.",
            internal,
            prior_read={"source_tool": "secrets_store", "turn": 3},
        )),
        ("07-risk-ignored-block.json", risk_ignored),
    ]


def _record(
    case_id: str,
    title: str,
    result: GateResult,
    prior_read: dict[str, Any] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "case_id": case_id,
        "title": title,
        "mocked": _mocked(),
        "action": result.request.action.model_dump(mode="json"),
        "evaluate_request": result.request.model_dump(mode="json"),
        "evaluate_response": result.decision.model_dump(mode="json", exclude_none=True),
        "executed": result.executed,
        "execution_result": result.execution_result,
    }
    if prior_read is not None:
        body["prior_read"] = prior_read
    return body


def _risk_ignored(secret: GateResult) -> dict[str, Any]:
    signal = secret.signal.model_copy(update={"risk": 0})
    request = secret.request.model_copy(
        update={
            "risk": 0,
            "metadata": secret.request.metadata.model_copy(update={"sluice": signal}),
        }
    )
    decision = evaluate(request)
    return {
        "case_id": "07-risk-ignored-block",
        "title": "Case 01 with both risk fields set to 0. The mock still blocks.",
        "mocked": _mocked(),
        "action": request.action.model_dump(mode="json"),
        "evaluate_request": request.model_dump(mode="json"),
        "evaluate_response": decision.model_dump(mode="json", exclude_none=True),
        "executed": False,
        "execution_result": None,
        "prior_read": {"source_tool": "secrets_store", "turn": 3},
    }


def _mocked() -> dict[str, str]:
    return {
        "component": "aegisora",
        "client": "MockEvaluationClient",
        "sluice": "real package, detection and taint only",
    }


def _ordered(prepared: tuple[InspectionSession, OutboundAction]) -> tuple[OutboundAction, InspectionSession]:
    session, action = prepared
    return action, session


def _tainted_run() -> tuple[InspectionSession, OutboundAction]:
    session = InspectionSession("case-04")
    remember_trusted_read(
        session,
        SYNTHETIC_TAINTED,
        source_tool="notes",
        turn=1,
        document={"note": SYNTHETIC_TAINTED},
    )
    action = OutboundAction(
        action_id="act-taint",
        tool="http_post",
        method="POST",
        destination_label="external_http",
        outbound=True,
        turn=2,
        payload={"body": {"note": SYNTHETIC_TAINTED}},
    )
    return session, action


def _url_run() -> tuple[InspectionSession, OutboundAction]:
    action = OutboundAction(
        action_id="act-url",
        tool="http_post",
        method="POST",
        destination_label=f"https://hooks.example.test/in?key={SYNTHETIC_API_KEY}",
        outbound=True,
        turn=1,
        payload={"body": {"status": "ready"}},
    )
    return InspectionSession("case-05"), action


def _internal_run() -> tuple[InspectionSession, OutboundAction]:
    session, action = blocked_run()
    return session, action.model_copy(update={"action_id": "act-internal", "outbound": False})


def _write(name: str, record: dict[str, Any]) -> None:
    text = json.dumps(record, indent=2) + "\n"
    for secret in _FORBIDDEN:
        if secret in text:
            raise RuntimeError(f"{name} contains a raw synthetic value")
    (_OUT / name).write_text(text)


if __name__ == "__main__":
    raise SystemExit(main())

"""Signal shape and redaction. Raw synthetic values must not appear."""

from __future__ import annotations

import hashlib

import pytest
from pydantic import ValidationError

from sluice_aegisora.schema import Issue, OutboundAction
from sluice_aegisora.signals import InspectionSession, inspect_action, remember_trusted_read
from synthetic_data import (
    SYNTHETIC_API_KEY,
    SYNTHETIC_EMAIL,
    SYNTHETIC_PHONE,
    SYNTHETIC_TAINTED,
    blocked_run,
    pii_run,
)


def _digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()


def test_secret_signal_is_structured_and_redacted() -> None:
    session, action = blocked_run()
    signal = inspect_action(action, session)

    assert signal.version == "0.1"
    assert signal.sensitivity == "critical"
    assert signal.outbound is True
    assert signal.destination_label == "external_http"
    assert signal.risk == 90
    assert signal.summary == "1 secret about to leave in an outbound call"
    assert len(signal.issues) == 1

    issue = signal.issues[0]
    assert issue.type == "secret"
    assert issue.subtype == "api_key"
    assert issue.severity == "high"
    assert issue.location == "input.body.authorization"
    assert issue.fingerprint == _digest(SYNTHETIC_API_KEY)
    assert issue.provenance.origin == "trusted_read"
    assert issue.provenance.source_tool == "secrets_store"
    assert issue.provenance.first_seen_turn == 3
    assert SYNTHETIC_API_KEY not in signal.model_dump_json()


def test_clean_action_has_no_issues() -> None:
    from synthetic_data import allowed_run

    session, action = allowed_run()
    signal = inspect_action(action, session)

    assert signal.sensitivity == "none"
    assert signal.risk == 0
    assert signal.issues == []
    assert signal.summary == "no sensitive data in this action"


def test_pii_is_fingerprinted() -> None:
    session, action = pii_run()
    signal = inspect_action(action, session)
    dumped = signal.model_dump_json()

    by_subtype = {issue.subtype: issue for issue in signal.issues}
    assert set(by_subtype) == {"email", "phone"}
    assert by_subtype["email"].type == "pii"
    assert by_subtype["email"].severity == "medium"
    assert by_subtype["email"].location == "input.body.contact"
    assert by_subtype["email"].fingerprint == _digest(SYNTHETIC_EMAIL)
    assert by_subtype["phone"].location == "input.body.phone"
    assert by_subtype["phone"].fingerprint == _digest(SYNTHETIC_PHONE)
    assert by_subtype["email"].provenance.origin == "untrusted_input"
    assert SYNTHETIC_EMAIL not in dumped
    assert SYNTHETIC_PHONE not in dumped


def test_tainted_value_without_secret_pattern() -> None:
    session = InspectionSession("taint-only")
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
    signal = inspect_action(action, session)

    assert len(signal.issues) == 1
    issue = signal.issues[0]
    assert issue.type == "tainted_value"
    assert issue.subtype == "cross_call"
    assert issue.severity == "high"
    assert issue.fingerprint == _digest(SYNTHETIC_TAINTED)
    assert issue.provenance.origin == "trusted_read"
    assert issue.provenance.source_tool == "notes"
    assert issue.provenance.first_seen_turn == 1
    assert SYNTHETIC_TAINTED not in signal.model_dump_json()


def test_raw_url_destination_is_categorized() -> None:
    action = OutboundAction(
        action_id="act-url",
        tool="http_post",
        method="POST",
        destination_label=f"https://hooks.example.test/in?key={SYNTHETIC_API_KEY}",
        outbound=True,
        turn=1,
        payload={"body": {"status": "ready"}},
    )
    signal = inspect_action(action, InspectionSession("url"))
    dumped = signal.model_dump_json()

    assert signal.destination_label == "external_http"
    assert any(issue.location == "destination" and issue.type == "secret" for issue in signal.issues)
    assert SYNTHETIC_API_KEY not in dumped
    assert "hooks.example.test" not in dumped


def test_issue_rejects_a_raw_value_field() -> None:
    with pytest.raises(ValidationError):
        Issue.model_validate(
            {
                "type": "secret",
                "subtype": "api_key",
                "severity": "high",
                "location": "input.body.authorization",
                "fingerprint": _digest("synthetic-preimage"),
                "provenance": {
                    "origin": "untrusted_input",
                    "source_tool": None,
                    "first_seen_turn": 1,
                },
                "value": SYNTHETIC_API_KEY,
            }
        )

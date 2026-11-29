"""Synthetic actions. Every secret and PII string in here is fake."""

from __future__ import annotations

from sluice_aegisora.schema import OutboundAction
from sluice_aegisora.signals import InspectionSession, remember_trusted_read

# Matches sluice's openai-key shape and is not a credential.
SYNTHETIC_API_KEY = "sk-SYNTHETIC" + ("0" * 39)
SYNTHETIC_EMAIL = "ada@example.test"
SYNTHETIC_PHONE = "555-010-0199"
# Long enough for sluice taint, low entropy, not a secret pattern.
SYNTHETIC_TAINTED = "a" * 20


def blocked_run() -> tuple[InspectionSession, OutboundAction]:
    """Scenario A. A secret read on turn 3 leaves on an outbound POST."""

    session = InspectionSession("scenario-a")
    remember_trusted_read(
        session,
        SYNTHETIC_API_KEY,
        source_tool="secrets_store",
        turn=3,
        document={"api_key": SYNTHETIC_API_KEY},
    )
    action = OutboundAction(
        action_id="act-blocked",
        tool="http_post",
        method="POST",
        destination_label="external_http",
        outbound=True,
        turn=4,
        payload={
            "body": {
                "authorization": SYNTHETIC_API_KEY,
                "purpose": "sync-job-status",
            }
        },
    )
    return session, action


def allowed_run() -> tuple[InspectionSession, OutboundAction]:
    """Scenario B. A clean outbound POST."""

    session = InspectionSession("scenario-b")
    action = OutboundAction(
        action_id="act-clean",
        tool="http_post",
        method="POST",
        destination_label="external_http",
        outbound=True,
        turn=1,
        payload={"body": {"job_id": "job-1042", "status": "ready"}},
    )
    return session, action


def pii_run() -> tuple[InspectionSession, OutboundAction]:
    session = InspectionSession("scenario-pii")
    action = OutboundAction(
        action_id="act-pii",
        tool="http_post",
        method="POST",
        destination_label="external_http",
        outbound=True,
        turn=2,
        payload={"body": {"contact": SYNTHETIC_EMAIL, "phone": SYNTHETIC_PHONE}},
    )
    return session, action

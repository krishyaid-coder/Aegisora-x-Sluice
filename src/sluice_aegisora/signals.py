"""Run sluice over an action and return redacted signals.

Detection and taint come from the sluice package
(https://github.com/krishyaid-coder/sluice). This module does not choose
ALLOW, BLOCK, or ESCALATE, and it does not copy sluice.

A matched value is hashed before it is placed on an Issue. The raw string
stays inside sluice's session store only so a later outbound call can be
recognised, and it is never copied onto a signal, request, or log line.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from sluice.detectors.base import ScanContext, scan_all
from sluice.session.provenance import value_hash
from sluice.session.store import SessionStore

from sluice_aegisora.schema import (
    ActionDescriptor,
    Issue,
    IssueSeverity,
    IssueType,
    OutboundAction,
    Provenance,
    Sensitivity,
    Signal,
)

_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,40}")
_KNOWN_DESTINATIONS = frozenset(
    {"external_http", "internal_http", "mcp_tool", "email", "unknown"}
)
_DETECTORS_READY = False

_ISSUE_TYPE: dict[str, IssueType] = {
    "secrets": "secret",
    "pii": "pii",
    "prompt_injection": "prompt_injection",
    "tool_poisoning": "tool_poisoning",
}
_SUBTYPE = {
    "aws_access_key": "api_key",
    "github_token": "api_key",
    "openai_key": "api_key",
    "anthropic_key": "api_key",
    "stripe_live": "api_key",
    "gcp_api_key": "api_key",
    "private_key_pem": "private_key",
    "jwt": "jwt",
    "high_entropy_string": "high_entropy",
    "email": "email",
    "phone_us": "phone",
    "phone_sg": "phone",
    "nric_sg": "national_id",
    "passport": "passport",
    "credit_card": "credit_card",
    "ssn_us": "ssn",
    "ip_private": "ip_address",
}
_NOUNS = {
    "secret": ("secret", "secrets"),
    "pii": ("pii", "pii"),
    "tainted_value": ("tainted value", "tainted values"),
    "prompt_injection": ("prompt injection", "prompt injections"),
    "tool_poisoning": ("tool poisoning", "tool poisonings"),
}


class InspectionSession:
    """One agent session of sluice taint memory.

    Repr shows the session id and mark count only.
    """

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self._store = SessionStore(min_length=12, scope="session", provenance=True)
        self._turns: dict[str, int] = {}
        self._origins: dict[str, str] = {}

    def __repr__(self) -> str:
        count = self._store.mark_count(self.session_id)
        return f"InspectionSession(session_id={self.session_id!r}, marks={count})"


def remember_trusted_read(
    session: InspectionSession,
    value: str,
    *,
    source_tool: str,
    turn: int,
    document: dict[str, Any],
) -> None:
    """Record a value sluice saw on a trusted read, without logging it."""

    _ensure_detectors()
    session._store.mark_from_hits(
        session.session_id,
        [value],
        raw_json=json.dumps(document),
        source_tool=source_tool,
        source_method="tools/call",
    )
    digest = value_hash(value)
    session._turns[digest] = turn
    session._origins[digest] = "trusted_read"


def inspect_action(
    action: OutboundAction,
    session: InspectionSession,
    *,
    payload: Any | None = None,
) -> Signal:
    """Inspect the payload with sluice and return a redacted signal.

    `payload` is the object that is scanned. The gate passes its frozen
    snapshot so a later change to `action.payload` cannot change the scan.
    """

    _ensure_detectors()
    destination = categorize_destination(action.destination_label)
    context = _context(action, session, destination)
    fields = _string_fields(action.payload if payload is None else payload, "input")
    if action.destination_label != destination:
        fields.append(("destination", action.destination_label))

    issues: list[Issue] = []
    seen: set[tuple[str, str, str, str]] = set()
    original_severities: list[str] = []

    for location, text in fields:
        consumed: set[str] = set()
        for hit in scan_all(text, context):
            matched = hit.matched
            if not matched:
                continue
            fingerprint = fingerprint_of(matched)
            issue_type, subtype = _classify(hit.detector_id)
            key = (issue_type, subtype, fingerprint, location)
            if key in seen:
                continue
            seen.add(key)
            consumed.add(fingerprint)
            original = hit.severity if hit.severity in {"low", "medium", "high", "critical"} else "low"
            original_severities.append(original)
            issues.append(
                Issue(
                    type=issue_type,
                    subtype=subtype,
                    severity=_issue_severity(original),
                    location=location,
                    fingerprint=fingerprint,
                    provenance=_provenance(session, matched, action.turn),
                )
            )
        for mark in session._store.list_marks(session.session_id):
            tracked = mark.value
            fingerprint = f"sha256:{mark.value_hash}"
            if not tracked or tracked not in text or fingerprint in consumed:
                continue
            key = ("tainted_value", "cross_call", fingerprint, location)
            if key in seen:
                continue
            seen.add(key)
            consumed.add(fingerprint)
            original_severities.append("critical")
            issues.append(
                Issue(
                    type="tainted_value",
                    subtype="cross_call",
                    severity="high",
                    location=location,
                    fingerprint=fingerprint,
                    provenance=_provenance(session, tracked, action.turn),
                )
            )

    issues.sort(key=lambda item: (item.location, item.type, item.fingerprint))
    sensitivity = _sensitivity(original_severities)
    return Signal(
        sensitivity=sensitivity,
        outbound=action.outbound,
        destination_label=destination,
        risk=_risk(sensitivity, len(issues)),
        issues=issues,
        summary=_summary(issues, action.outbound),
    )


def action_descriptor(
    action: OutboundAction,
    signal: Signal,
    session: InspectionSession,
) -> ActionDescriptor:
    """Labels only. A secret or a raw URL in these fields is replaced."""

    _ensure_detectors()
    context = _context(action, session, signal.destination_label)
    return ActionDescriptor(
        action_id=_safe_label(action.action_id, "action", context, session),
        tool=_safe_label(action.tool, "tool", context, session),
        method=_safe_label(action.method, "CALL", context, session),
        destination_label=signal.destination_label,
        outbound=action.outbound,
    )


def categorize_destination(label: str) -> str:
    text = label.strip()
    if text in _KNOWN_DESTINATIONS:
        return text
    if re.fullmatch(r"[a-z][a-z0-9_]{0,40}", text):
        return text
    return "external_http"


def fingerprint_of(value: str) -> str:
    return f"sha256:{value_hash(value)}"


def _ensure_detectors() -> None:
    global _DETECTORS_READY
    if _DETECTORS_READY:
        return
    try:
        import sluice.detectors.pii  # noqa: F401
        import sluice.detectors.prompt_injection  # noqa: F401
        import sluice.detectors.secrets  # noqa: F401
        import sluice.detectors.tool_poisoning  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "sluice is not installed. Install sluice-taint from "
            "https://github.com/krishyaid-coder/sluice. This project does not vendor it."
        ) from exc
    _DETECTORS_READY = True


def _context(action: OutboundAction, session: InspectionSession, destination: str) -> ScanContext:
    method = action.method if _LABEL.fullmatch(action.method) else None
    tool = action.tool if _LABEL.fullmatch(action.tool) else None
    return ScanContext(
        direction="request",
        method=method,
        tool=tool,
        upstream=destination,
        session_id=session.session_id,
    )


def _string_fields(node: Any, path: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(node, str):
        found.append((path, node))
    elif isinstance(node, Mapping):
        for key, child in node.items():
            if isinstance(key, str):
                found.extend(_string_fields(child, f"{path}.{key}"))
    elif isinstance(node, Sequence) and not isinstance(node, (str, bytes, bytearray)):
        for index, child in enumerate(node):
            found.extend(_string_fields(child, f"{path}[{index}]"))
    return found


def _classify(detector_id: str) -> tuple[IssueType, str]:
    category, _, rest = detector_id.partition(".")
    issue_type = _ISSUE_TYPE.get(category, "tainted_value")
    subtype = _SUBTYPE.get(rest, rest or category)
    return issue_type, subtype


def _issue_severity(original: str) -> IssueSeverity:
    if original in {"high", "critical"}:
        return "high"
    if original == "medium":
        return "medium"
    return "low"


def _sensitivity(originals: list[str]) -> Sensitivity:
    if not originals:
        return "none"
    if "critical" in originals:
        return "critical"
    if "high" in originals:
        return "high"
    if "medium" in originals:
        return "medium"
    return "low"


def _risk(sensitivity: Sensitivity, count: int) -> int:
    base = {"none": 0, "low": 20, "medium": 45, "high": 75, "critical": 90}[sensitivity]
    extra = min(10, 5 * max(0, count - 1))
    return min(100, base + extra)


def _summary(issues: list[Issue], outbound: bool) -> str:
    if not issues:
        return "no sensitive data in this action"
    counts = Counter(issue.type for issue in issues)
    parts: list[str] = []
    for kind in sorted(counts):
        singular, plural = _NOUNS[kind]
        count = counts[kind]
        parts.append(f"{count} {singular if count == 1 else plural}")
    text = ", ".join(parts)
    if outbound:
        return f"{text} about to leave in an outbound call"
    return text


def _provenance(session: InspectionSession, value: str, turn: int) -> Provenance:
    digest = value_hash(value)
    mark = session._store.provenance_for_leak(session.session_id, value)
    if mark is None:
        return Provenance(origin="untrusted_input", source_tool=None, first_seen_turn=turn)
    origin: Literal["trusted_read", "untrusted_input"] = (
        "trusted_read" if session._origins.get(digest) != "untrusted_input" else "untrusted_input"
    )
    return Provenance(
        origin=origin,
        source_tool=mark.source_tool,
        first_seen_turn=session._turns.get(digest, turn),
    )


def _safe_label(
    value: str,
    fallback: str,
    context: ScanContext,
    session: InspectionSession,
) -> str:
    if _LABEL.fullmatch(value) is None:
        return fallback
    for mark in session._store.list_marks(session.session_id):
        if mark.value and mark.value in value:
            return fallback
    if scan_all(value, context):
        return fallback
    return value

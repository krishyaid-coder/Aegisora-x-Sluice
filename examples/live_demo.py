"""Run the two milestone actions against the live Aegisora evaluate endpoint.

Set AEGISORA_API_KEY in the environment. The key is not printed and is not
written to disk. Scenario C is the local allow policy, because the live
workspace blocks when no policy matches.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_SRC = str(_ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from synthetic_data import allowed_run, blocked_run
from sluice_aegisora.client import EvaluationError, MockEvaluationClient, live_client
from sluice_aegisora.enforcement import GateResult, HostRuntime
from sluice_aegisora.schema import OutboundAction


def mock_send(action: OutboundAction) -> str:
    return "sent"


def main() -> int:
    try:
        client = live_client()
    except EvaluationError as exc:
        print(f"live evaluate is not configured: {exc.code}", file=sys.stderr)
        return 2

    gate = HostRuntime(client, mock_send)
    print(f"client: {client}", flush=True)
    print("=== Scenario A: secret on an outbound call ===", flush=True)
    session_a, action_a = blocked_run()
    _report(gate.submit(action_a, session_a))
    print("=== Scenario B: clean outbound call ===", flush=True)
    session_b, action_b = allowed_run()
    _report(gate.submit(action_b, session_b))

    print("=== Scenario C: clean call allowed by the local demo policy ===", flush=True)
    print(
        "The live workspace default is BLOCK when no policy matches, so the allow path is the local policy.",
        flush=True,
    )
    local_gate = HostRuntime(MockEvaluationClient(), mock_send)
    session_c, action_c = allowed_run()
    _report(local_gate.submit(action_c, session_c))
    return 0


def _report(result: GateResult) -> None:
    decision = result.decision
    print(json.dumps(result.signal.model_dump(mode="json"), indent=2), flush=True)
    print(f"decision: {decision.effect}", flush=True)
    print(f"reason: {decision.reason}", flush=True)
    print(f"policy_id: {decision.policy_id}", flush=True)
    print(f"decision_id: {decision.decision_id}", flush=True)
    print(f"trace_id: {decision.trace_id}", flush=True)
    print(f"evidence_hash: {decision.evidence_hash}", flush=True)
    print(f"payload_sha256: {result.receipt.payload_sha256}", flush=True)
    print(f"executed: {'yes' if result.executed else 'no'}", flush=True)
    print(flush=True)


if __name__ == "__main__":
    raise SystemExit(main())

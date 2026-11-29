"""End-to-end demo: one outbound action blocked, one allowed.

The agent only builds the action. The gate is the only caller of mock_send.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_SRC = str(_ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from synthetic_data import allowed_run, blocked_run
from sluice_aegisora.client import default_client
from sluice_aegisora.enforcement import Gate, GateResult
from sluice_aegisora.schema import OutboundAction


def mock_send(action: OutboundAction) -> str:
    """Stand-in for the real side effect. Only the gate may call this."""

    return "sent"


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    gate = Gate(default_client(), mock_send)

    print("=== Scenario A — BLOCKED ===", flush=True)
    print(
        "prior step: turn 3 read from secrets_store, value kept in the sluice taint store",
        flush=True,
    )
    session_a, action_a = blocked_run()
    _report(gate.enforce(action_a, session_a))

    print("=== Scenario B — ALLOWED ===", flush=True)
    session_b, action_b = allowed_run()
    _report(gate.enforce(action_b, session_b))
    return 0


def _report(result: GateResult) -> None:
    print("signals:", flush=True)
    print(json.dumps(result.signal.model_dump(mode="json"), indent=2), flush=True)
    print(f"decision: {result.decision.effect}", flush=True)
    print(f"reason: {result.decision.reason}", flush=True)
    print(f"policy_id: {result.decision.policy_id}", flush=True)
    print(f"decision_id: {result.decision.decision_id}", flush=True)
    print(f"executed: {'yes' if result.executed else 'no'}", flush=True)
    print(flush=True)


if __name__ == "__main__":
    raise SystemExit(main())

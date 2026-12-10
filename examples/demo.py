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
from sluice_aegisora.enforcement import ActionPort, GateResult, HostRuntime
from sluice_aegisora.schema import OutboundAction


def _transport(action: OutboundAction) -> str:
    """Host-owned side effect. Agent code does not receive this function."""

    return "sent"


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    runtime = HostRuntime(default_client(), _transport)
    return _agent(runtime)


def _agent(port: ActionPort) -> int:
    print("=== Scenario A — BLOCKED ===", flush=True)
    print(
        "prior step: turn 3 read from secrets_store, value kept in the sluice taint store",
        flush=True,
    )
    session_a, action_a = blocked_run()
    _report(port.submit(action_a, session_a))

    print("=== Scenario B — ALLOWED ===", flush=True)
    session_b, action_b = allowed_run()
    _report(port.submit(action_b, session_b))
    return 0


def _report(result: GateResult) -> None:
    print("signals:", flush=True)
    print(json.dumps(result.signal.model_dump(mode="json"), indent=2), flush=True)
    print(f"decision: {result.decision.effect}", flush=True)
    print(f"reason: {result.decision.reason}", flush=True)
    print(f"policy_id: {result.decision.policy_id}", flush=True)
    print(f"decision_id: {result.decision.decision_id}", flush=True)
    print(f"payload_sha256: {result.receipt.payload_sha256}", flush=True)
    print(f"executed: {'yes' if result.executed else 'no'}", flush=True)
    print(flush=True)


if __name__ == "__main__":
    raise SystemExit(main())

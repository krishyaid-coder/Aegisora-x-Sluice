# Architecture record

This file is the living record of the sluice x Aegisora integration. Update it at the end of every iteration: what exists, what changed, and what is still outside the production bar.

Status of this iteration: the host port, the execution receipt, and replay protection are in the package. The live Aegisora workspace is unchanged. This package is not yet a production security boundary.

## Diagram

The same flow is in [end-to-end-flow.drawio](end-to-end-flow.drawio). Open that file in draw.io or diagrams.net. It is the picture to share. The mermaid copy below stays in this record.

```mermaid
flowchart TD
  agent[Agent code]
  host[HostRuntime.submit]
  gate[Gate]
  freeze[Freeze the payload]
  sluice[Sluice scan]
  signal[Redacted signal]
  evaluate[Evaluate client]
  local[Local policy]
  live[Live evaluate endpoint]
  decision{Decision}
  transport[Host transport]
  stop[No execution]
  receipt[Execution receipt]

  agent -->|action only| host
  host --> gate
  gate --> freeze
  freeze --> sluice
  sluice --> signal
  signal --> evaluate
  evaluate --> local
  evaluate --> live
  local --> decision
  live --> decision
  decision -->|ALLOW, first use of this decision id| transport
  decision -->|BLOCK, ESCALATE, failure, or replay| stop
  transport --> receipt
  stop --> receipt
```

The agent holds `HostRuntime`. The transport function stays inside the host. Sluice reads the frozen payload and returns a signal. The signal is evidence. Aegisora, or the local policy standing in for it, makes the decision. The gate runs the transport only for a fresh `ALLOW`.

## What is implemented

- Sluice is the real `sluice-taint` package. It detects secrets, personal data, and session taint. It does not choose `ALLOW`, `BLOCK`, or `ESCALATE`.
- The signal is redacted. Issues carry a type, a field path, a `sha256` fingerprint, and provenance. Raw secrets, personal data, and raw URLs are not copied into the signal, the evaluate body, or the logs.
- The gate freezes the payload before the scan. The transport receives that same snapshot. A change to the original action after the scan does not change what runs.
- Scanner failures, evaluate timeouts, HTTP failures, and invalid effects fail closed. The transport is not called.
- `BLOCK` and `ESCALATE` do not run the action. An `ESCALATE` can be repeated. It still does not run.
- The local policy order is: high-severity outbound `BLOCK`, personal data outbound `ESCALATE`, then a narrow `ALLOW` for agent `sluice-gate`, action `http_post`, resource `external_http`, sensitivity `none`, and an empty issue list. Anything else outbound is `BLOCK`. Risk is not used to decide. A high-severity secret still blocks when risk is 0.
- Local decision ids are a digest of the request and the decision, so recording the same case again keeps the same id.
- `HostRuntime.submit` is the agent entry. The demo agent receives that port and does not receive the transport.
- Each result carries an execution receipt: decision id, trace id, evidence hash, payload sha256, effect, and whether it ran. The receipt does not contain the payload.
- An `ALLOW` decision id is spent before the transport runs. A second submit of that same allow does not send again. If the transport raises, the id stays spent, so a retry does not send a second time.

## What changed in this iteration

- Added `HostRuntime` and `ActionPort`, so agent code submits an action and the host keeps the transport.
- Added `ExecutionReceipt`, logged with the decision.
- An allow is single use inside one runtime. A transport exception consumes that allow.
- `examples/demo.py` and `examples/live_demo.py` now enter through `HostRuntime.submit`.
- This record is now the document updated after each iteration.

## What is not a production boundary yet

Another module in the same process can still open its own connection if it holds a credential. This package cannot see that call, and Aegisora cannot decide it. Production requires the outbound credential to live only in the host that constructs `HostRuntime`, with the agent process unable to send on its own. That placement has not been proven here.

The live workspace still has no matching policy, so a live clean call and a live secret call both return `BLOCK`. The narrow allow below is a proposal. It is not installed. No real agent and no real external action are connected.

Personal-data `ESCALATE` is enforced locally. It has not been run against a live approval workflow.

## Policy proposed for sandbox review

Do not install this on the current live workspace. Install it only in an isolated test environment, and leave the workspace default at `BLOCK`.

Rules, first match wins:

| Order | Match | Effect | policy_id |
| --- | --- | --- | --- |
| 1 | Outbound, and any issue severity is `high` | `BLOCK` | `sluice.outbound.high` |
| 2 | Outbound, and any issue type is `pii` | `ESCALATE` | `sluice.outbound.pii` |
| 3 | Agent `sluice-gate`, action `http_post`, resource `external_http`, `input.sluice.sensitivity` is `none`, `input.sluice.issues` is empty, `input.sluice.outbound` is true | `ALLOW` | `sluice.outbound.allow` |
| 4 | No rule matched, or the signal is missing, malformed, or untrusted | `BLOCK` | workspace default |

A general allow on agent, action, and resource alone is not part of this proposal. That match is also true for the secret call. The allow in row 3 requires a clean signal, and row 1 is ahead of it. Risk is not a condition. A high-severity secret with risk 0 stays on row 1.

Row 2 should be installed only when the test environment can hold execution until an approval is granted. Until then, personal data stays on the default `BLOCK` rather than starting an approval the environment cannot complete.

The package will not treat the sluice signal as the authority that decides. The signal is an input to the policy. The effect comes back from evaluate.

## Test matrix

Local rows were observed in this package on 10 December 2026. Live rows are the earlier workspace run, before this iteration. Sandbox rows have not been run. Synthetic data only.

| Case | Expected | Observed |
| --- | --- | --- |
| Secret on outbound `http_post` to `external_http` | `BLOCK`, not executed | Local: `BLOCK`, `sluice.outbound.high`, `dec_791b2d1e47a4a9dcdbb6b209a915705c`, executed no |
| Same call with both risk fields set to 0 | `BLOCK`, not executed | Local: `BLOCK`, `sluice.outbound.high` |
| Clean outbound call for `sluice-gate` | `ALLOW`, executed once | Local: `ALLOW`, `sluice.outbound.allow`, `dec_fc28b3d2b110932788c12c41df45f9d1`, executed yes |
| Same clean call submitted again on the same runtime | Second send does not happen | Local: second result `BLOCK`, `sluice.gate.fail_closed`, transport called once |
| Clean call for a different agent | `BLOCK` | Local: `BLOCK`, `sluice.default.deny` |
| Outbound personal data | `ESCALATE`, not executed, including a repeat | Local: `ESCALATE`, `sluice.outbound.pii`, executed no |
| Sluice raises during the scan | `BLOCK`, not executed | Local: `BLOCK`, `sluice.gate.fail_closed` |
| Evaluate times out or returns an error | `BLOCK`, not executed | Local: `BLOCK`, `sluice.gate.fail_closed` |
| Payload changes after the scan | The transport sees the scanned snapshot | Local: executor received the original body |
| Transport raises after `ALLOW` | No second send | Local: one transport call, then `BLOCK` |
| Live secret call, current workspace | `BLOCK` until the sandbox policy exists | Earlier live run: `BLOCK`, no policy matched, executed no |
| Live clean call, current workspace | `BLOCK` until the sandbox policy exists | Earlier live run: `BLOCK`, no policy matched, executed no |
| Sandbox clean call after the policy above is installed | Live `ALLOW`, executed once, receipt matches the evidence | Not run |
| Sandbox secret call after that policy is installed | Live `BLOCK`, not executed | Not run |
| Sandbox personal data with approval enabled | Live `ESCALATE`, held until approval | Not run |
| Sandbox personal data with approval unavailable | `BLOCK` or held, not executed | Not run |
| A tool path that does not call `HostRuntime` | Must be unable to send | Not proven. This package cannot see a second client that holds its own credential |

## How to update this file

At the end of an iteration, add a short subsection under a new dated heading, adjust the diagram if a box moved, and change the test matrix cell from "Not run" to the observed result. Do not mark a sandbox or bypass row as passed unless that run happened. Leave the live workspace unchanged until the policy in this file is approved for an isolated test environment.

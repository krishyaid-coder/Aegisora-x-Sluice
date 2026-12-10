# sluice x Aegisora

This repository is a standalone integration between [sluice](https://github.com/krishyaid-coder/sluice) and Aegisora. It answers one question: when an agent wants to send an outbound action, what should be allowed to run?

The agent prepares the action and stops there. It does not execute the action. A gate in this repository inspects the request with sluice, sends the resulting signal to an evaluate client, and runs the action only when that client returns `ALLOW`.

Sluice is the real package, published as `sluice-taint`. It is imported, not copied, and this repository does not modify it. Sluice detects secrets, personal data, and values it has already seen in the session. It returns a structured signal. It does not choose `ALLOW`, `BLOCK`, or `ESCALATE`.

`examples/demo.py` uses a local evaluate policy, so those cases stay reproducible. `examples/live_demo.py` posts the same redacted signal to `POST /api/v1/evaluate`. The API key is read from the environment. This repository does not store a credential and does not import Aegisora Runtime.

The living architecture record is [docs/architecture.md](docs/architecture.md). It is updated at the end of each iteration. It holds the diagram, the change log, the policy proposed for sandbox review, and the test matrix. The live workspace is unchanged.

## The flow

An agent wants to send something out. It hands the action to the gate and waits.

The gate copies the payload and freezes that copy. Sluice reads the copy, together with anything the session has already marked as sensitive. Sluice writes a signal: the kind of data, the field it sits in, and a hash of the value. The value itself is not in the signal.

The gate then asks Aegisora to evaluate that signal. The live call sends the agent name, the action, a destination category, the risk score, and the signal. The payload is not in the request.

Aegisora answers `ALLOW`, `BLOCK`, or `ESCALATE`. The gate runs the frozen copy only for `ALLOW`. `BLOCK` refuses it. `ESCALATE` holds it. If the scan or the evaluate call fails, the gate blocks and does not run the action.

On the current live workspace, no policy matches these actions, so the workspace default applies. The secret call and the clean call both come back `BLOCK`, and neither runs. The same clean call under the local demo policy comes back `ALLOW`, and the gate runs it. That is scenario C in the live demo.

## Walkthrough

The recording uses the local policy, and its decision ids are the ids in `examples/responses/`. Scenario A is the secret call, `dec_791b2d1e47a4a9dcdbb6b209a915705c`, and it is blocked. Scenario B is the clean call, `dec_fc28b3d2b110932788c12c41df45f9d1`, and it is allowed. Both use agent `sluice-gate`, action `http_post`, and resource `external_http`. The high-severity rule blocks the secret before the allow rule is considered. Recording either case again keeps the same id.

A live evaluate call still receives a new id from Aegisora on every run. On this workspace both live calls are `BLOCK` until that allow rule is installed there.

![Walkthrough of the secret block and the clean allow](docs/overview.gif)

## How a request is handled

1. The host owns the transport and gives the agent a `HostRuntime`. The agent calls `submit` and does not receive the transport.
2. The gate freezes the payload, then sluice scans that snapshot and the session taint store. The result is a redacted signal.
3. The gate builds an evaluate request from the action descriptor, `metadata.sluice`, and `risk`. The action payload is not included.
4. The evaluate client returns `effect`, `reason`, `policy_id`, and `decision_id`. The local policy is the table below. The live client posts the same redacted signal as `input.sluice`.
5. The gate calls the executor only for `ALLOW`. `BLOCK` refuses the action. `ESCALATE` holds it for review and does not run it.
6. If sluice raises, or the evaluate call times out or fails, the gate fails closed. The executor is not called.
7. The executor receives the frozen snapshot. A change to the original action after the scan does not change what runs.

```text
agent submits an action and does not run it
        |
        v
Gate.enforce                         enforcement.py
        |
        |  sluice detectors and session taint store
        v
Signal (metadata.sluice)             signals.py
        |
        v
EvaluationClient.evaluate            client.py
        |
        +-- MockEvaluationClient     mock_aegisora.py     (demo)
        +-- HttpEvaluationClient     client.py            (live endpoint)
        |
        v
ALLOW      executor runs the action
BLOCK      not executed
ESCALATE   not executed, pending review
```

## What the signal contains

The signal is the dedicated metadata object. It carries sensitivity, whether the action is outbound, a destination category, a risk score, a list of issues, and a short summary. The risk score is an additional field. The mock does not use it to decide.

Each issue carries a type, a subtype, a severity, a field path, a `sha256:` fingerprint, and provenance. The matched value is hashed before it is placed on the issue. The original secret or personal data is never stored in the signal, the evaluate request, or the gate logs.

```json
{
  "metadata": {
    "sluice": {
      "version": "0.1",
      "sensitivity": "none|low|medium|high|critical",
      "outbound": true,
      "destination_label": "external_http",
      "risk": 0,
      "issues": [
        {
          "type": "secret|pii|tainted_value|prompt_injection|tool_poisoning",
          "subtype": "api_key|email|phone|...",
          "severity": "low|medium|high",
          "location": "input.body.authorization",
          "fingerprint": "sha256:...",
          "provenance": {
            "origin": "trusted_read|untrusted_input",
            "source_tool": "secrets_store",
            "first_seen_turn": 3
          }
        }
      ],
      "summary": "1 secret about to leave in an outbound call"
    }
  }
}
```

`destination_label` is a category such as `external_http`. A raw URL is not copied into the signal. If that URL contains a secret, the secret is reported at location `destination` and the URL is omitted.

A sluice severity of `critical` is stored on the issue as `high`, and the signal sensitivity is `critical`. The fingerprint is sluice's SHA-256 of the matched string, prefixed with `sha256:`.

## Mock policy

The local policy applies these rules in order. The first match wins.

| Condition | Effect | policy_id |
| --- | --- | --- |
| Outbound, and any issue with severity `high` | `BLOCK` | `sluice.outbound.high` |
| Outbound, and any issue of type `pii` | `ESCALATE` | `sluice.outbound.pii` |
| Agent `sluice-gate`, action `http_post`, resource `external_http`, sensitivity `none`, and no issues | `ALLOW` | `sluice.outbound.allow` |
| The action is not outbound | `ALLOW` | `sluice.outbound.allow` |
| Anything else | `BLOCK` | `sluice.default.deny` |

The allow rule names the same agent, action, and resource as the secret call. The secret call still blocks, because the high-severity rule is first. It also blocks when both risk fields are set to 0. A clean call for a different agent does not match the allow rule, so the default blocks it.

## Recorded responses

Each file in `examples/responses/` is one local policy test case. It contains the redacted evaluate request, the decision, and whether the gate executed the action. The walkthrough above uses these same decision ids. Regenerate them with `python examples/record_responses.py`. The same case keeps the same `decision_id`. A live evaluate response does not.

| File | Effect | Executed |
| --- | --- | --- |
| `01-secret-outbound-block.json` | `BLOCK` | no |
| `02-clean-outbound-allow.json` | `ALLOW` | yes |
| `03-pii-outbound-escalate.json` | `ESCALATE` | no |
| `04-tainted-value-block.json` | `BLOCK` | no |
| `05-secret-in-url-block.json` | `BLOCK` | no |
| `06-non-outbound-allow.json` | `ALLOW` | yes |
| `07-risk-ignored-block.json` | `BLOCK` | no |

Case 01 is the blocked demo: a synthetic API key is read from `secrets_store` on turn 3, then placed on an outbound POST. Case 02 is the allowed demo: a status post with no sensitive data. Case 06 is the same secret as case 01 on an action that is not outbound, so the mock allows it and the gate runs it. Case 07 is case 01 with the risk score forced to 0. The mock still blocks.

## Call the live evaluate endpoint

The checked-in demo stays on the local policy. The live path is separate:

```bash
export AEGISORA_API_KEY="aeg_live_..."
export AEGISORA_EVALUATE_URL="https://aegisora.org/api/v1/evaluate"  # optional
python examples/live_demo.py
```

`live_client` reads `AEGISORA_API_KEY` and posts to `https://aegisora.org/api/v1/evaluate` unless `AEGISORA_EVALUATE_URL` is set. The body is `agent`, `action`, `resource`, `risk`, and `input.sluice`. The raw payload is not sent. Do not commit the key.

The script prints three results:

| Scenario | Who decides | What happens on this workspace |
| --- | --- | --- |
| A, secret on an outbound call | live evaluate | `BLOCK`. No policy matched. Not executed. |
| B, clean outbound call | live evaluate | `BLOCK`. Workspace default. Not executed. |
| C, the same clean call | local demo policy | `ALLOW`. The gate executes it. |

A live `ALLOW` needs that same allow rule on the workspace: agent `sluice-gate`, action `http_post`, resource `external_http`, and a clean signal. Until it is installed, scenario C is the path that runs. The live workspace has not been changed.

## Run

```bash
pip install -e ".[dev]"
python examples/demo.py
pytest
```

`python examples/demo.py` prints the blocked run and the allowed run against the mock. Each run shows the redacted signal, the decision and reason, and `executed: yes` or `executed: no`.

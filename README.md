# sluice x Aegisora

This repository is a standalone integration between [sluice](https://github.com/krishyaid-coder/sluice) and Aegisora. It answers one question: when an agent wants to send an outbound action, what should be allowed to run?

The agent prepares the action and stops there. It does not execute the action. A gate in this repository inspects the request with sluice, sends the resulting signal to an evaluate client, and runs the action only when that client returns `ALLOW`.

Sluice is the real package, published as `sluice-taint`. It is imported, not copied, and this repository does not modify it. Sluice detects secrets, personal data, and values it has already seen in the session. It returns a structured signal. It does not choose `ALLOW`, `BLOCK`, or `ESCALATE`.

Aegisora is mocked. `MockEvaluationClient` applies a small policy to the sluice metadata and returns the decision. This repository does not import or modify Aegisora Runtime. It contains no API key and it does not call a live evaluate endpoint. The files in `examples/responses/` are the mock responses for the test cases.

## Walkthrough

The recording below uses the two milestone cases. Scenario A is an outbound call that carries a synthetic secret and is blocked. Scenario B is a clean outbound call and is allowed to run.

![Walkthrough of the blocked and allowed cases](docs/overview.gif)

## How a request is handled

1. The agent submits an action to `Gate.enforce`.
2. Sluice scans the payload and the session taint store. The result is a redacted signal.
3. The gate builds an evaluate request from the action descriptor, `metadata.sluice`, and `risk`. The action payload is not included.
4. The mock evaluate client returns `effect`, `reason`, `policy_id`, and `decision_id`.
5. The gate calls the executor only for `ALLOW`. `BLOCK` refuses the action. `ESCALATE` holds it for review and does not run it.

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
        +-- MockEvaluationClient     mock_aegisora.py   (current)
        +-- HttpEvaluationClient                        (later)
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

For an outbound action, the mock applies these rules in order:

| Condition | Effect | policy_id |
| --- | --- | --- |
| Any issue with severity `high` | `BLOCK` | `sluice.outbound.high` |
| Any issue of type `pii` | `ESCALATE` | `sluice.outbound.pii` |
| Otherwise | `ALLOW` | `sluice.outbound.allow` |

An action that is not outbound is `ALLOW`. A high-severity issue still blocks when both risk fields are set to 0.

## Recorded responses

Each file in `examples/responses/` is one test case. It contains the redacted evaluate request, the mock response, and whether the gate executed the action. Regenerate them with `python examples/record_responses.py`. The `decision_id` changes on each run.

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

## Replace the mock with a real evaluate endpoint

Change the return value in `default_client` in `src/sluice_aegisora/client.py`:

```python
def default_client() -> EvaluationClient:
    return HttpEvaluationClient("https://<aegisora-host>/v1/evaluate")
```

`HttpEvaluationClient` posts the same `EvaluateRequest` and reads an `EvaluateResponse`. No other file needs to change. Pass any required headers from the caller. This repository does not store a credential.

## Run

```bash
pip install -e ".[dev]"
python examples/demo.py
pytest
```

`python examples/demo.py` prints the blocked run and the allowed run. Each run shows the redacted signal, the decision and reason, and `executed: yes` or `executed: no`.

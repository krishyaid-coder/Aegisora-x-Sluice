"""Evaluate client.

`default_client` is the swap point. The demo uses the mock. Replacing that
one return with `HttpEvaluationClient` points the same request at a real
Aegisora evaluate endpoint. This module does not read an API key.
"""

from __future__ import annotations

import json
from typing import Protocol
from urllib.request import Request, urlopen

from sluice_aegisora.mock_aegisora import evaluate as mock_evaluate
from sluice_aegisora.schema import EvaluateRequest, EvaluateResponse


class EvaluationClient(Protocol):
    def evaluate(self, request: EvaluateRequest) -> EvaluateResponse: ...


class MockEvaluationClient:
    def evaluate(self, request: EvaluateRequest) -> EvaluateResponse:
        return mock_evaluate(request)


class HttpEvaluationClient:
    """POST an EvaluateRequest and read an EvaluateResponse.

    Pass auth headers from the caller when a deployment requires them.
    Nothing in this repo supplies a credential.
    """

    def __init__(
        self,
        endpoint: str,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        if not endpoint.startswith(("https://", "http://")):
            raise ValueError("endpoint must be an http(s) URL")
        self._endpoint = endpoint
        self._headers = dict(headers or {})
        self._timeout = timeout

    def evaluate(self, request: EvaluateRequest) -> EvaluateResponse:
        payload = request.model_dump_json().encode()
        http_request = Request(
            self._endpoint,
            data=payload,
            method="POST",
            headers={
                "content-type": "application/json",
                "accept": "application/json",
                **self._headers,
            },
        )
        with urlopen(http_request, timeout=self._timeout) as response:
            body = json.loads(response.read().decode())
        return EvaluateResponse.model_validate(body)


def default_client() -> EvaluationClient:
    # return HttpEvaluationClient("https://<aegisora-host>/v1/evaluate")
    return MockEvaluationClient()

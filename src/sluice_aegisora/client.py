"""Evaluate clients.

The mock is the default, so the synthetic demo stays reproducible.
`live_client` calls the real Aegisora evaluate endpoint. The API key is read
from the environment and is never stored in this repository.
"""

from __future__ import annotations

import json
import os
import re
import ssl
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from sluice_aegisora.mock_aegisora import evaluate as mock_evaluate
from sluice_aegisora.schema import EvaluateRequest, EvaluateResponse

DEFAULT_EVALUATE_URL = "https://aegisora.org/api/v1/evaluate"
_AGENT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,64}")


class EvaluationError(Exception):
    """The live evaluate call did not return a decision.

    `code` is a fixed label. It does not include a response body or a secret.
    """

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class EvaluationClient(Protocol):
    def evaluate(self, request: EvaluateRequest) -> EvaluateResponse: ...


class MockEvaluationClient:
    def evaluate(self, request: EvaluateRequest) -> EvaluateResponse:
        return mock_evaluate(request)


class HttpEvaluationClient:
    """POST the published evaluate body and read the published decision.

    The body is agent, action, resource, risk, and input.sluice.
    The action payload is not sent.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        api_key: str,
        timeout: float = 10.0,
        agent: str = "sluice-gate",
    ) -> None:
        _require_https_endpoint(endpoint)
        if not api_key:
            raise ValueError("api key is required")
        if _AGENT_NAME.fullmatch(agent) is None:
            raise ValueError("agent name must be a short label")
        self._endpoint = endpoint
        self._api_key = api_key
        self._timeout = timeout
        self._agent = agent

    def __repr__(self) -> str:
        return f"HttpEvaluationClient(endpoint={self._endpoint!r}, agent={self._agent!r})"

    def evaluate(self, request: EvaluateRequest) -> EvaluateResponse:
        payload = json.dumps(live_body(request, agent=self._agent)).encode()
        http_request = Request(
            self._endpoint,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {self._api_key}",
                "User-Agent": "sluice-aegisora/0.1",
            },
        )
        try:
            with urlopen(http_request, timeout=self._timeout, context=_ssl_context()) as response:
                parsed = json.loads(response.read().decode())
        except TimeoutError as exc:
            raise EvaluationError("timeout") from exc
        except HTTPError as exc:
            raise EvaluationError(_http_error_code(exc)) from exc
        except URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise EvaluationError("timeout") from exc
            raise EvaluationError("unavailable") from exc
        if not isinstance(parsed, dict):
            raise EvaluationError("invalid_response")
        if "effect" not in parsed:
            code = "rejected"
            error = parsed.get("error")
            if isinstance(error, dict) and isinstance(error.get("code"), str):
                code = _safe_code(error["code"])
            raise EvaluationError(code)
        effect = str(parsed.get("effect", "")).upper()
        if effect not in {"ALLOW", "BLOCK", "ESCALATE"}:
            raise EvaluationError("invalid_effect")
        parsed = {**parsed, "effect": effect}
        return EvaluateResponse.model_validate(parsed)


def live_body(request: EvaluateRequest, *, agent: str) -> dict[str, Any]:
    """Map the internal request onto the published evaluate body.

    `input.sluice` is the redacted signal. The raw payload is not included.
    """

    return {
        "agent": agent,
        "action": request.action.tool,
        "resource": request.action.destination_label,
        "risk": request.risk,
        "input": {"sluice": request.metadata.sluice.model_dump(mode="json")},
    }


def live_client() -> HttpEvaluationClient:
    """Build the live client from the environment.

    AEGISORA_API_KEY is required. AEGISORA_EVALUATE_URL overrides the endpoint.
    AEGISORA_AGENT overrides the agent name. None of these are written to disk.
    """

    api_key = os.environ.get("AEGISORA_API_KEY", "")
    if not api_key:
        raise EvaluationError("missing_api_key")
    endpoint = os.environ.get("AEGISORA_EVALUATE_URL", DEFAULT_EVALUATE_URL)
    agent = os.environ.get("AEGISORA_AGENT", "sluice-gate")
    try:
        return HttpEvaluationClient(endpoint, api_key=api_key, agent=agent)
    except ValueError as exc:
        raise EvaluationError("invalid_client_config") from exc


def default_client() -> EvaluationClient:
    return MockEvaluationClient()


def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi
    except ImportError:
        return ssl.create_default_context()
    return ssl.create_default_context(cafile=certifi.where())


def _require_https_endpoint(endpoint: str) -> None:
    parsed = urlparse(endpoint)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("endpoint must be an https URL without credentials")


def _http_error_code(exc: HTTPError) -> str:
    try:
        raw = exc.read().decode()
    except Exception:
        return f"http_{exc.code}"
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return "cloudflare_blocked" if "browser_signature_banned" in raw else f"http_{exc.code}"
    if isinstance(parsed, dict):
        error = parsed.get("error")
        if isinstance(error, dict) and isinstance(error.get("code"), str):
            return _safe_code(error["code"])
        if parsed.get("error_name") == "browser_signature_banned":
            return "cloudflare_blocked"
    return f"http_{exc.code}"


def _safe_code(value: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value):
        return value
    return "rejected"

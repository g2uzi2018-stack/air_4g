"""Structured, AI-actionable error model shared across REST, MCP, and CLI."""

from __future__ import annotations

from enum import StrEnum
from typing import Any


class ErrorCode(StrEnum):
    UNSUPPORTED_CAPABILITY = "UNSUPPORTED_CAPABILITY"
    MODEM_DISCONNECTED = "MODEM_DISCONNECTED"
    MODEM_BUSY_OR_DESYNC = "MODEM_BUSY_OR_DESYNC"
    PORT_FORBIDDEN = "PORT_FORBIDDEN"
    INSTANCE_LOCKED = "INSTANCE_LOCKED"
    SIM_NOT_READY = "SIM_NOT_READY"
    NETWORK_NOT_REGISTERED = "NETWORK_NOT_REGISTERED"
    BEARER_NOT_ACTIVE = "BEARER_NOT_ACTIVE"
    CME_ERROR = "CME_ERROR"
    CMS_ERROR = "CMS_ERROR"
    AT_ERROR = "AT_ERROR"
    AT_TIMEOUT = "AT_TIMEOUT"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
    WAIT_TIMEOUT = "WAIT_TIMEOUT"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    SANDBOX_VIOLATION = "SANDBOX_VIOLATION"
    DAEMON_UNAVAILABLE = "DAEMON_UNAVAILABLE"


class Air4GError(Exception):
    """Structured domain exception designed for unambiguous AI agent handling."""

    def __init__(
        self,
        code: ErrorCode | str,
        message: str,
        *,
        stage: str | None = None,
        retryable: bool = False,
        modem_response: str | None = None,
        operation_id: str | None = None,
        details: dict[str, Any] | None = None,
        http_status: int = 400,
    ) -> None:
        super().__init__(message)
        self.code = ErrorCode(code) if isinstance(code, str) and code in ErrorCode.__members__ else code
        self.message = message
        self.stage = stage
        self.retryable = retryable
        self.modem_response = modem_response
        self.operation_id = operation_id
        self.details = details or {}
        self.http_status = http_status

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": str(self.code),
            "message": self.message,
            "retryable": self.retryable,
        }
        if self.stage:
            payload["stage"] = self.stage
        if self.operation_id:
            payload["operation_id"] = self.operation_id
        if self.modem_response is not None:
            payload["modem_response"] = self.modem_response
        if self.details:
            payload["details"] = self.details
        return payload

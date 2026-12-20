"""HTTP client and automatic background daemon starter shared by MCP Server and CLI."""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from .config import Settings
from .errors import Air4GError, ErrorCode


class DaemonClient:
    """Client to the single hardware-owning `air4g serve` daemon."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        base_url: str | None = None,
        auto_start: bool = True,
    ) -> None:
        self.settings = settings or Settings()
        self.base_url = (base_url or self.settings.base_url).rstrip("/")
        self.auto_start = auto_start
        self._headers: dict[str, str] = {}
        if self.settings.api_token:
            self._headers["Authorization"] = f"Bearer {self.settings.api_token}"

    @property
    def is_local_target(self) -> bool:
        host = (urlsplit(self.base_url).hostname or "").lower()
        return host in ("127.0.0.1", "localhost", "::1")

    def _client(self, timeout: float) -> httpx.Client:
        return httpx.Client(headers=self._headers, timeout=timeout, trust_env=not self.is_local_target)

    def _health(self, timeout: float) -> dict[str, Any] | None:
        try:
            with self._client(timeout) as c:
                r = c.get(f"{self.base_url}/api/health")
                payload = r.json() if r.status_code == 200 else None
                return payload if isinstance(payload, dict) and payload.get("ok") is True else None
        except Exception:
            return None

    def is_healthy(self, timeout: float = 1.2) -> bool:
        return self._health(timeout) is not None

    def ensure_running(self, startup_timeout: float = 10.0) -> dict[str, Any]:
        health = self._health(1.2)
        if health is not None:
            return health

        if not self.auto_start or not self.is_local_target:
            raise Air4GError(
                ErrorCode.DAEMON_UNAVAILABLE,
                f"air4g daemon is not reachable at {self.base_url}. Start it with `air4g serve`.",
                retryable=True,
                http_status=503,
            )

        self._spawn_detached_daemon()
        deadline = time.monotonic() + startup_timeout
        while time.monotonic() < deadline:
            time.sleep(0.25)
            health = self._health(1.0)
            if health is not None:
                return health

        raise Air4GError(
            ErrorCode.DAEMON_UNAVAILABLE,
            f"Timed out waiting for auto-started air4g daemon at {self.base_url}. "
            f"Check `{self.settings.data_dir / 'daemon.log'}` or run `air4g serve` directly.",
            retryable=True,
            http_status=503,
        )

    def _spawn_detached_daemon(self) -> None:
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        log_file = self.settings.data_dir / "daemon.log"

        env = os.environ.copy()
        src_root = str(Path(__file__).resolve().parents[1])
        existing_pp = env.get("PYTHONPATH", "")
        if src_root not in existing_pp:
            env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root

        # Propagate effective runtime settings (including CLI --token / data_dir / lock_path) to daemon!
        env["AIR4G_DATA_DIR"] = str(self.settings.data_dir)
        env["AIR4G_HARDWARE_LOCK"] = str(self.settings.lock_path)
        if self.settings.api_token:
            env["AIR4G_API_TOKEN"] = self.settings.api_token

        # 仅回环目标会自动启动。配置地址若不覆盖该目标，改为直接监听目标地址。
        parsed = urlsplit(self.base_url)
        target = parsed.hostname or self.settings.host
        host = self.settings.host.strip().strip("[]")
        wildcard = {"127.0.0.1": "0.0.0.0", "localhost": "0.0.0.0", "::1": "::"}.get(target)
        bind_host = host if host in (target, wildcard) else target
        bind_port = parsed.port or self.settings.port

        cmd = [
            sys.executable,
            "-m",
            "air4g.cli",
            "serve",
            "--host",
            bind_host,
            "--port",
            str(bind_port),
        ]
        if self.settings.serial_port:
            cmd.extend(["--serial-port", self.settings.serial_port])

        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "env": env,
            "close_fds": True,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = (
                subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS | subprocess.CREATE_NO_WINDOW
            )
        else:
            kwargs["start_new_session"] = True

        with open(log_file, "ab") as lf:
            kwargs["stdout"] = lf
            kwargs["stderr"] = lf
            subprocess.Popen(cmd, **kwargs)

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float = 35.0,
        uncertain_on_timeout: bool = False,
    ) -> dict[str, Any]:
        self.ensure_running()
        clean_params = {k: v for k, v in (params or {}).items() if v is not None}
        if uncertain_on_timeout and json_body is not None and not json_body.get("idempotency_key"):
            json_body = {**json_body, "idempotency_key": f"auto_{uuid.uuid4().hex}"}

        try:
            with self._client(timeout) as c:
                r = c.request(
                    method,
                    f"{self.base_url}{path}",
                    params=clean_params,
                    json=json_body,
                )
        except httpx.TimeoutException as exc:
            if uncertain_on_timeout:
                idem = (json_body or {}).get("idempotency_key")
                raise Air4GError(
                    ErrorCode.OUTCOME_UNKNOWN,
                    f"HTTP client timed out waiting for daemon on {path}; the daemon may still be transmitting. "
                    f"Query `list_sms` or reuse idempotency_key={idem!r} instead of blind re-send.",
                    retryable=False,
                    details={"idempotency_key": idem},
                    http_status=504,
                ) from exc
            raise Air4GError(
                ErrorCode.AT_TIMEOUT,
                f"HTTP request to daemon timed out after {timeout:.1f}s ({path}).",
                retryable=True,
                http_status=504,
            ) from exc
        except httpx.HTTPError as exc:
            raise Air4GError(
                ErrorCode.DAEMON_UNAVAILABLE,
                f"Failed communicating with air4g daemon ({path}): {exc}",
                retryable=not uncertain_on_timeout,
                http_status=503,
            ) from exc

        try:
            payload = r.json()
        except Exception as exc:
            raise Air4GError(
                ErrorCode.DAEMON_UNAVAILABLE,
                f"Non-JSON HTTP {r.status_code} response from daemon: {r.text[:200]}",
                http_status=r.status_code,
            ) from exc

        if not payload.get("ok", True) and "error" in payload:
            err = payload["error"]
            raise Air4GError(
                err.get("code", ErrorCode.AT_ERROR),
                err.get("message", "Daemon request failed"),
                stage=err.get("stage"),
                retryable=bool(err.get("retryable", False)),
                modem_response=err.get("modem_response"),
                operation_id=err.get("operation_id"),
                details=err.get("details"),
                http_status=r.status_code,
            )
        if r.status_code >= 400:
            raise Air4GError(
                ErrorCode.VALIDATION_ERROR,
                str(payload.get("detail") or payload),
                http_status=r.status_code,
            )
        return payload

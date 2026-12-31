"""Runtime configuration for Air780E AI Gateway."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

AIRM2M_VID = 0x19D1
AIRM2M_PID = 0x0001

# Interface numbers on USB\VID_19D1&PID_0001 (Air780E / EC618):
# - MI_00: USB RNDIS Ethernet adapter
# - MI_02: Primary AT command port
# - MI_04: Eigencomm Unilog/EPAT binary diagnostic port (NEVER send AT commands!)
# - MI_06: Secondary AT command port
PREFERRED_AT_INTERFACES: tuple[str, ...] = ("MI_02", "MI_06")
FORBIDDEN_INTERFACES: tuple[str, ...] = ("MI_04",)


def _default_data_dir() -> Path:
    env_dir = os.environ.get("AIR4G_DATA_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    repo_root = Path(__file__).resolve().parents[2]
    if (repo_root / "pyproject.toml").exists():
        return repo_root / "data"
    return Path.home() / ".air4g"


def _default_net_light_mode() -> str:
    raw = os.environ.get("AIR4G_NET_LIGHT", "off").strip().lower()
    if raw in ("", "0", "false", "no", "off"):
        return "off"
    if raw in ("1", "true", "yes", "on"):
        return "on"
    if raw in ("keep", "auto", "preserve"):
        return "keep"
    return "off"


def _default_hardware_lock_path() -> Path:
    env_lock = os.environ.get("AIR4G_HARDWARE_LOCK")
    if env_lock:
        return Path(env_lock).expanduser().resolve()
    # System-wide per-user temp lock decoupled from AIR4G_DATA_DIR so two daemons with
    # different data dirs can never simultaneously open MI_02 and MI_06 on the same modem.
    return Path(tempfile.gettempdir()) / "air4g-hw-19d1-0001.lock"


@dataclass(slots=True)
class Settings:
    data_dir: Path = field(default_factory=_default_data_dir)
    hardware_lock_path: Path = field(default_factory=_default_hardware_lock_path)
    serial_port: str | None = field(default_factory=lambda: os.environ.get("AIR4G_PORT") or None)
    baudrate: int = field(default_factory=lambda: int(os.environ.get("AIR4G_BAUDRATE", "115200")))
    host: str = field(default_factory=lambda: os.environ.get("AIR4G_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(os.environ.get("AIR4G_HTTP_PORT", "8780")))
    api_token: str | None = field(default_factory=lambda: os.environ.get("AIR4G_API_TOKEN") or None)
    keep_sms_on_sim: bool = field(
        default_factory=lambda: os.environ.get("AIR4G_KEEP_SMS_ON_SIM", "").lower() in ("1", "true", "yes")
    )
    net_light_mode: str = field(default_factory=_default_net_light_mode)
    harvest_interval_sec: float = field(
        default_factory=lambda: float(os.environ.get("AIR4G_HARVEST_INTERVAL", "45.0"))
    )
    multipart_timeout_sec: float = field(
        default_factory=lambda: float(os.environ.get("AIR4G_MULTIPART_TIMEOUT", "45.0"))
    )
    multipart_window_sec: float = field(
        default_factory=lambda: float(os.environ.get("AIR4G_MULTIPART_WINDOW", "600.0"))
    )
    allow_test_hosts: bool = False

    @property
    def db_path(self) -> Path:
        return self.data_dir / "air4g.db"

    @property
    def lock_path(self) -> Path:
        return self.hardware_lock_path

    @property
    def base_url(self) -> str:
        env_url = os.environ.get("AIR4G_BASE_URL")
        if env_url:
            return env_url.rstrip("/")
        raw_host = self.host.strip().strip("[]")
        connect_host = "127.0.0.1" if raw_host in ("0.0.0.0", "") else ("::1" if raw_host == "::" else raw_host)
        if ":" in connect_host:
            return f"http://[{connect_host}]:{self.port}"
        return f"http://{connect_host}:{self.port}"

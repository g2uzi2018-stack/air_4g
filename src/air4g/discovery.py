"""USB serial port and Windows RNDIS network interface discovery for Air780E."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from typing import Any

from serial.tools import list_ports

from .config import AIRM2M_PID, AIRM2M_VID, FORBIDDEN_INTERFACES, PREFERRED_AT_INTERFACES
from .errors import Air4GError, ErrorCode

_MI_RE = re.compile(r"MI_([0-9A-Fa-f]{2})", re.IGNORECASE)
_LOC_IFACE_RE = re.compile(r"LOCATION=\S+:(?:\d+|x)\.(\d+)\b", re.IGNORECASE)
_VID_PID_RE = re.compile(r"VID[_:](?:PID=)?([0-9A-Fa-f]{4})[&:_](?:PID_)?([0-9A-Fa-f]{4})", re.IGNORECASE)
_WIN_COM_ALIAS_RE = re.compile(r"^(?:\\\\\.\\|//\./)+(COM\d+)$", re.IGNORECASE)


@dataclass(slots=True)
class PortCandidate:
    device: str
    description: str
    hwid: str
    vid: int | None
    pid: int | None
    serial_number: str | None
    usb_interface: str | None
    role: str  # "at_primary" | "at_secondary" | "diag_forbidden" | "airm2m_other" | "unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_port_name(port_name: str) -> str:
    """Canonicalize Windows device path aliases like '\\\\.\\COM4' -> 'COM4'."""
    cleaned = (port_name or "").strip()
    m = _WIN_COM_ALIAS_RE.match(cleaned)
    if m:
        return m.group(1).upper()
    if re.match(r"^COM\d+$", cleaned, re.IGNORECASE):
        return cleaned.upper()
    return cleaned


def extract_usb_interface(hwid: str) -> str | None:
    m = _MI_RE.search(hwid or "")
    if m:
        return f"MI_{m.group(1).upper()}"
    # Windows pyserial ("LOCATION=1-2.1:x.4") and Linux pyserial ("LOCATION=1-2:1.2")
    m_loc = _LOC_IFACE_RE.search(hwid or "")
    if m_loc:
        return f"MI_{int(m_loc.group(1)):02X}"
    return None


def classify_port(vid: int | None, pid: int | None, hwid: str) -> tuple[str | None, str]:
    iface = extract_usb_interface(hwid)
    if vid is None or pid is None:
        m = _VID_PID_RE.search(hwid or "")
        if m:
            vid = int(m.group(1), 16)
            pid = int(m.group(2), 16)

    if vid == AIRM2M_VID and pid == AIRM2M_PID:
        if iface in FORBIDDEN_INTERFACES:
            return iface, "diag_forbidden"
        if iface == "MI_02":
            return iface, "at_primary"
        if iface == "MI_06":
            return iface, "at_secondary"
        return iface, "airm2m_other"
    return iface, "unknown"


def discover_serial_ports() -> list[PortCandidate]:
    ports: list[PortCandidate] = []
    for p in list_ports.comports():
        hwid = p.hwid or ""
        vid = p.vid
        pid = p.pid
        if vid is None or pid is None:
            m = _VID_PID_RE.search(hwid)
            if m:
                vid = int(m.group(1), 16)
                pid = int(m.group(2), 16)
        iface, role = classify_port(vid, pid, hwid)
        ports.append(
            PortCandidate(
                device=normalize_port_name(p.device),
                description=p.description or "",
                hwid=hwid,
                vid=vid,
                pid=pid,
                serial_number=p.serial_number,
                usb_interface=iface,
                role=role,
            )
        )
    ports.sort(key=lambda c: c.device)
    return ports


def select_at_port(explicit_port: str | None = None, candidates: list[PortCandidate] | None = None) -> PortCandidate:
    """Select only verified AT interfaces (MI_02 / MI_06) and block MI_04 aliases or unverified ports."""
    all_ports = candidates if candidates is not None else discover_serial_ports()
    by_dev = {normalize_port_name(c.device).upper(): c for c in all_ports}

    if explicit_port:
        norm = normalize_port_name(explicit_port)
        matched = by_dev.get(norm.upper())
        if matched is None:
            raise Air4GError(
                ErrorCode.PORT_FORBIDDEN,
                f"Explicit serial port {explicit_port!r} (normalized: {norm!r}) was not found among "
                "enumerated serial devices; refusing unverified port.",
                details={"detected_ports": [c.to_dict() for c in all_ports]},
            )
        if matched.role == "diag_forbidden":
            raise Air4GError(
                ErrorCode.PORT_FORBIDDEN,
                f"Port {explicit_port} ({matched.device}) is Air780E {matched.usb_interface} binary diagnostic "
                "Unilog port; sending AT commands to MI_04 is strictly forbidden.",
                details={"port": matched.to_dict()},
            )
        if matched.vid != AIRM2M_VID or matched.pid != AIRM2M_PID or matched.role not in ("at_primary", "at_secondary"):
            raise Air4GError(
                ErrorCode.PORT_FORBIDDEN,
                f"Port {explicit_port} (VID={matched.vid}, PID={matched.pid}, iface={matched.usb_interface}) "
                "is not a verified Air780E AT interface (VID_19D1&PID_0001 MI_02/MI_06).",
                details={"port": matched.to_dict()},
            )
        return matched

    for pref_iface in PREFERRED_AT_INTERFACES:
        for c in all_ports:
            if (
                c.vid == AIRM2M_VID
                and c.pid == AIRM2M_PID
                and c.usb_interface == pref_iface
                and c.role in ("at_primary", "at_secondary")
            ):
                return c

    raise Air4GError(
        ErrorCode.MODEM_DISCONNECTED,
        "No verified AirM2M 4G AT serial port (VID_19D1&PID_0001 MI_02/MI_06) detected on this host.",
        retryable=True,
        http_status=503,
        details={"detected_ports": [c.to_dict() for c in all_ports]},
    )


def inspect_host_rndis() -> dict[str, Any]:
    """Inspect Windows RNDIS USB network adapter (MI_00) and detect default-route hijack risk."""
    if sys.platform != "win32":
        return {"supported_on_os": False, "present": False}

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'SilentlyContinue'
$pnp = Get-CimInstance Win32_PnPEntity | Where-Object { $_.DeviceID -match 'VID_19D1&PID_0001&MI_00' } | Select-Object -First 1
$adapters = Get-NetAdapter | Where-Object { $_.InterfaceDescription -match 'Remote NDIS' -or ($pnp -and $_.InterfaceDescription -eq $pnp.Name) }
if (-not $adapters) {
    @{ present = $false } | ConvertTo-Json -Compress
    exit 0
}
$a = $adapters | Select-Object -First 1
$ipcfg = Get-NetIPConfiguration -InterfaceIndex $a.ifIndex
$metrics = Get-NetIPInterface -InterfaceIndex $a.ifIndex | Select-Object AddressFamily, InterfaceMetric, AutomaticMetric
$otherMetrics = Get-NetIPInterface | Where-Object { $_.ConnectionState -eq 'Connected' -and $_.InterfaceIndex -ne $a.ifIndex -and $_.InterfaceAlias -notmatch 'Loopback|Tailscale|vEthernet' } | Select-Object InterfaceAlias, AddressFamily, InterfaceMetric
@{
    present = $true
    alias = $a.Name
    description = $a.InterfaceDescription
    status = [string]$a.Status
    mac = $a.MacAddress
    if_index = $a.ifIndex
    ipv4 = @($ipcfg.IPv4Address | ForEach-Object { $_.IPAddress })
    ipv6 = @($ipcfg.IPv6Address | ForEach-Object { $_.IPAddress })
    ipv4_gateway = if ($ipcfg.IPv4DefaultGateway) { $ipcfg.IPv4DefaultGateway.NextHop } else { $null }
    ipv6_gateway = if ($ipcfg.IPv6DefaultGateway) { $ipcfg.IPv6DefaultGateway.NextHop } else { $null }
    dns = @($ipcfg.DNSServer | ForEach-Object { $_.ServerAddresses } | ForEach-Object { $_ })
    metrics = @($metrics | ForEach-Object { @{ family = [string]$_.AddressFamily; metric = $_.InterfaceMetric; auto = [bool]$_.AutomaticMetric } })
    other_connected_metrics = @($otherMetrics | ForEach-Object { @{ alias = $_.InterfaceAlias; family = [string]$_.AddressFamily; metric = $_.InterfaceMetric } })
} | ConvertTo-Json -Depth 5 -Compress
"""
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6.0,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return {"supported_on_os": True, "present": False}
        data = json.loads(raw)
        hijack_warning = False
        hijack_reasons: list[str] = []
        if data.get("present") and (data.get("ipv4_gateway") or data.get("ipv6_gateway")):
            rndis_by_fam = {m["family"]: m["metric"] for m in data.get("metrics", [])}
            for other in data.get("other_connected_metrics", []):
                fam = other["family"]
                if fam in rndis_by_fam and rndis_by_fam[fam] <= other["metric"]:
                    hijack_warning = True
                    hijack_reasons.append(
                        f"RNDIS ({data.get('alias')}) {fam} metric ({rndis_by_fam[fam]}) <= "
                        f"{other['alias']} metric ({other['metric']}), which may route host/WSL traffic over 4G SIM."
                    )
        data["supported_on_os"] = True
        data["route_hijack_warning"] = hijack_warning
        data["route_hijack_reasons"] = hijack_reasons
        return data
    except Exception as exc:
        return {"supported_on_os": True, "present": False, "inspect_error": str(exc)}

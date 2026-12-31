"""Model Context Protocol (MCP) JSON-RPC 2.0 Server (stdio & Streamable HTTP) for AI Agents."""

from __future__ import annotations

import asyncio
import json
import sys
import urllib.parse
import uuid
from typing import Any

import httpx

from . import __version__
from .client import DaemonClient
from .config import Settings
from .errors import Air4GError
from .modem import Air780EModem

SUPPORTED_MCP_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_capabilities",
        "description": (
            "Query Air780E 4G hardware/firmware capabilities, SIM identity, and explicit feature support "
            "(SMS PDU/UDH, OTP wait, LBS geolocation, RNDIS, 4G DNS/Ping/HTTP/MQTT, sandboxed Flash FS, "
            "and why VoLTE voice calls/USSD/phonebook are unsupported on Air780E)."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_status",
        "description": (
            "Get real-time 4G modem telemetry: SIM IMSI/ICCID/carrier, LTE registration, signal CSQ/RSRP/RSRQ, "
            "serving cell (EARFCN/PCI/CellID/TAC), chip temperature °C, VBAT voltage, PDP IPv4/IPv6, "
            "Windows RNDIS interface & route-hijack check, SIM slot usage, and SQLite SMS counts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"include_host_rndis": {"type": "boolean", "default": True}},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_sms",
        "description": (
            "List persisted inbound/outbound SMS messages from local SQLite store (including reassembled "
            "long multipart SMS and extracted OTP verification codes)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "direction": {"type": "string", "enum": ["inbound", "outbound"]},
                "peer": {"type": "string", "description": "Filter by sender/recipient phone number"},
                "unread_only": {"type": "boolean", "default": False},
                "search": {"type": "string", "description": "Full-text or OTP search substring"},
                "since_id": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 50, "minimum": 1, "maximum": 200},
                "offset": {"type": "integer", "default": 0, "minimum": 0},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_sms_conversations",
        "description": "Group SMS history by contact/number with unread counts and latest message preview.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "default": 30, "minimum": 1, "maximum": 200}},
            "additionalProperties": False,
        },
    },
    {
        "name": "get_sms",
        "description": "Fetch full details and raw segment delivery/reassembly metadata for a specific SMS ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"message_id": {"type": "integer"}},
            "required": ["message_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "wait_for_sms",
        "description": (
            "Block until a new inbound SMS matching optional sender/keyword arrives (ideal for 2FA/OTP "
            "verification codes or user SMS replies). Uses event-driven wakeup with zero polling lag."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sender": {"type": "string", "description": "Optional sender phone number or substring"},
                "keyword": {"type": "string", "description": "Optional text keyword filter"},
                "since_id": {"type": "integer", "description": "Optional message ID cursor"},
                "include_existing_unread": {
                    "type": "boolean",
                    "default": False,
                    "description": "Return an already-arrived unread matching SMS immediately if present",
                },
                "timeout_sec": {"type": "number", "default": 60.0, "minimum": 1.0, "maximum": 300.0},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "send_sms",
        "description": (
            "Send an SMS message (ASCII/GSM-7 or Chinese/Unicode UCS-2; automatically splits long messages "
            "via 3GPP UDH concatenation). Note: if an error returns code OUTCOME_UNKNOWN, inspect the message "
            "status or reuse idempotency_key before retrying to avoid duplicate SMS."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Recipient phone number (e.g. '10086' or '+8613800000000')"},
                "text": {"type": "string", "description": "Message body"},
                "idempotency_key": {"type": "string", "description": "Optional unique key to deduplicate retries"},
            },
            "required": ["to", "text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "mark_sms_read",
        "description": "Mark specific inbound SMS IDs (or all unread inbound SMS) as read.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message_ids": {"type": "array", "items": {"type": "integer"}},
                "mark_all": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_sms",
        "description": "Delete a persisted SMS record by message_id from local SQLite.",
        "inputSchema": {
            "type": "object",
            "properties": {"message_id": {"type": "integer"}},
            "required": ["message_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sync_sim_sms",
        "description": "Force an immediate SIM ('SM') and Module ('ME') SMS harvest into SQLite.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_cell_location",
        "description": "Get live base-station geolocation (latitude, longitude, timestamp) and serving cell info.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "cellular_network_diagnose",
        "description": "Run DNS lookup, ICMP Ping, or NTP sync explicitly over the 4G SIM card's cellular bearer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["dns", "ping", "ntp"]},
                "target": {"type": "string", "description": "Domain name for dns/ntp, or IP/host for ping"},
                "count": {"type": "integer", "default": 3, "minimum": 1, "maximum": 10},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cellular_http_request",
        "description": (
            "Execute an HTTP/HTTPS GET, POST, or HEAD request strictly over the 4G module's cellular IP "
            "(independent of the host PC's wired/Wi-Fi default route)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "enum": ["GET", "POST", "HEAD"], "default": "GET"},
                "content_type": {"type": "string"},
                "body": {"type": "string"},
                "max_read_bytes": {"type": "integer", "default": 32768, "minimum": 1, "maximum": 131072},
                "timeout_sec": {"type": "number", "default": 25.0},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "set_rndis",
        "description": "Enable or disable the Air780E USB RNDIS network card (AT+RNDISCALL=1/0).",
        "inputSchema": {
            "type": "object",
            "properties": {"enabled": {"type": "boolean"}},
            "required": ["enabled"],
            "additionalProperties": False,
        },
    },
    {
        "name": "set_net_light",
        "description": (
            "Enable or disable the Air780E NET_STATUS indicator LED (AT+CNETLIGHT=1/0). "
            "Optionally saves profile via AT&W. Does not affect hard-wired PWR LED."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "enabled": {"type": "boolean"},
                "save": {"type": "boolean", "default": False},
            },
            "required": ["enabled"],
            "additionalProperties": False,
        },
    },
    {
        "name": "mqtt_action",
        "description": "Control the on-module 4G MQTT client session (connect, subscribe, publish, messages, disconnect).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["connect", "subscribe", "publish", "messages", "disconnect"]},
                "host": {"type": "string"},
                "port": {"type": "integer", "default": 1883},
                "client_id": {"type": "string"},
                "username": {"type": "string", "default": ""},
                "password": {"type": "string", "default": ""},
                "topic": {"type": "string"},
                "message": {"type": "string", "description": "Required for publish. Use an empty string for an empty payload."},
                "qos": {"type": "integer", "default": 0},
                "since_id": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 50, "minimum": 1, "maximum": 200},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "flash_fs",
        "description": "Access sandboxed flat-root 'ai_*' files (<=10KB) on Air780E's internal Flash filesystem.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "read", "write", "delete"]},
                "filename": {"type": "string", "description": "Must match ^ai_[A-Za-z0-9._-]{1,28}$"},
                "content": {"type": "string", "description": "Required for write. Use an empty string to clear a file."},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_events",
        "description": "Query historical modem lifecycle, SMS, network, NITZ, or MQTT events from SQLite.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "since_id": {"type": "integer", "default": 0},
                "kind": {"type": "string"},
                "limit": {"type": "integer", "default": 100, "minimum": 1, "maximum": 500},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "diagnostic_at",
        "description": "Execute a safe read-only diagnostic AT command from the whitelist (e.g. 'AT+CSQ', 'AT+ECBCINFO').",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
            "additionalProperties": False,
        },
    },
]


class McpDispatcher:
    """Routes MCP JSON-RPC 2.0 requests to the `air4g serve` HTTP API with strict path & status checks."""

    def __init__(self, http_client: httpx.AsyncClient) -> None:
        self._http = http_client

    async def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return self._err(None, -32600, "Invalid Request")

        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params")
        if params is None:
            params = {}

        if "id" not in msg:
            return None

        if method in ("initialize", "tools/call") and not isinstance(params, dict):
            return self._err(req_id, -32602, "Expected a params object")

        if method == "initialize":
            client_ver = str(params.get("protocolVersion", ""))
            negotiated = client_ver if client_ver in SUPPORTED_MCP_VERSIONS else SUPPORTED_MCP_VERSIONS[0]
            return self._ok(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "air4g", "version": __version__},
                    "instructions": (
                        "AirM2M Air780E 4G LTE Gateway. Supports PDU/UDH SMS send/receive, OTP wait_for_sms, "
                        "cell LBS geolocation, RF telemetry, RNDIS, 4G HTTP/DNS/Ping/MQTT, and sandboxed Flash FS. "
                        "Note: Air780E hardware does not support VoLTE voice calls."
                    ),
                },
            )

        if method == "ping":
            return self._ok(req_id, {})

        if method == "tools/list":
            return self._ok(req_id, {"tools": MCP_TOOLS})

        if method == "resources/list":
            return self._ok(req_id, {"resources": []})

        if method == "prompts/list":
            return self._ok(req_id, {"prompts": []})

        if method == "tools/call":
            tool_name = params.get("name", "")
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                return self._err(req_id, -32602, "Expected an arguments object")
            return await self._call_tool(req_id, tool_name, args)

        return self._err(req_id, -32601, f"Method not found: {method}")

    async def _call_tool(self, req_id: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            res, is_err = await self._dispatch_rest(name, args)
            return self._ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    "structuredContent": res,
                    "isError": is_err,
                },
            )
        except Air4GError as err:
            err_payload = {"ok": False, "error": err.to_dict()}
            return self._ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False, indent=2)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            )
        except Exception as exc:
            err_payload = {"ok": False, "error": {"code": "MCP_PROXY_ERROR", "message": str(exc)}}
            return self._ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False, indent=2)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            )

    @staticmethod
    def _unwrap_response(r: httpx.Response) -> tuple[dict[str, Any], bool]:
        payload = r.json()
        if r.status_code >= 400:
            if "error" not in payload:
                payload = {
                    "ok": False,
                    "error": {
                        "code": "UNAUTHORIZED" if r.status_code == 401 else "VALIDATION_ERROR",
                        "message": str(payload.get("detail") or payload),
                        "http_status": r.status_code,
                    },
                }
            return payload, True
        # 蜂窝 HTTP 的目标站点可能返回错误状态，保留其状态码和正文。
        return payload, payload.get("ok") is False

    async def _dispatch_rest(self, name: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        if name == "get_capabilities":
            return self._unwrap_response(await self._http.get("/api/capabilities", timeout=10.0))
        if name == "get_status":
            return self._unwrap_response(
                await self._http.get(
                    "/api/status",
                    params={"include_host_rndis": args.get("include_host_rndis", True)},
                    timeout=20.0,
                )
            )
        if name == "list_sms":
            clean = {k: v for k, v in args.items() if v is not None}
            return self._unwrap_response(await self._http.get("/api/sms", params=clean, timeout=10.0))
        if name == "list_sms_conversations":
            return self._unwrap_response(
                await self._http.get("/api/sms/conversations", params={"limit": args.get("limit", 30)}, timeout=10.0)
            )
        if name == "get_sms":
            return self._unwrap_response(await self._http.get(f"/api/sms/{int(args['message_id'])}", timeout=10.0))
        if name == "wait_for_sms":
            tm = float(args.get("timeout_sec", 60.0))
            return self._unwrap_response(await self._http.post("/api/sms/wait", json=args, timeout=tm + 10.0))
        if name == "send_sms":
            send_args = dict(args)
            if not send_args.get("idempotency_key"):
                send_args["idempotency_key"] = f"mcp_{uuid.uuid4().hex}"
            try:
                return self._unwrap_response(await self._http.post("/api/sms/send", json=send_args, timeout=120.0))
            except httpx.TimeoutException:
                return (
                    {
                        "ok": False,
                        "error": {
                            "code": "OUTCOME_UNKNOWN",
                            "message": (
                                "Timed out waiting for daemon SMS confirmation; transmission may still complete. "
                                f"Check `list_sms` or reuse idempotency_key={send_args['idempotency_key']!r}."
                            ),
                            "retryable": False,
                            "details": {"idempotency_key": send_args["idempotency_key"]},
                        },
                    },
                    True,
                )
        if name == "mark_sms_read":
            return self._unwrap_response(await self._http.post("/api/sms/mark-read", json=args, timeout=10.0))
        if name == "delete_sms":
            return self._unwrap_response(await self._http.delete(f"/api/sms/{int(args['message_id'])}", timeout=10.0))
        if name == "sync_sim_sms":
            return self._unwrap_response(await self._http.post("/api/sms/sync", timeout=25.0))
        if name == "get_cell_location":
            return self._unwrap_response(await self._http.post("/api/location", timeout=25.0))
        if name == "cellular_network_diagnose":
            act = args.get("action")
            if act == "dns":
                r = await self._http.post("/api/net/dns", json={"domain": args.get("target", "")}, timeout=25.0)
            elif act == "ping":
                r = await self._http.post(
                    "/api/net/ping",
                    json={"target": args.get("target", ""), "count": args.get("count", 3)},
                    timeout=35.0,
                )
            elif act == "ntp":
                srv = args.get("target") or "ntp.aliyun.com"
                r = await self._http.post("/api/net/ntp", json={"server": srv}, timeout=20.0)
            else:
                return {"ok": False, "error": {"code": "VALIDATION_ERROR", "message": f"Unknown action: {act}"}}, True
            return self._unwrap_response(r)
        if name == "cellular_http_request":
            tm = float(args.get("timeout_sec", 25.0))
            return self._unwrap_response(await self._http.post("/api/net/http", json=args, timeout=tm + 15.0))
        if name == "set_rndis":
            return self._unwrap_response(
                await self._http.post("/api/net/rndis", json={"enabled": args["enabled"]}, timeout=15.0)
            )
        if name == "set_net_light":
            return self._unwrap_response(
                await self._http.post(
                    "/api/hardware/net-light",
                    json={"enabled": args["enabled"], "save": bool(args.get("save", False))},
                    timeout=15.0,
                )
            )
        if name == "mqtt_action":
            act = args.get("action")
            if act == "connect":
                body = {k: args[k] for k in ("host", "port", "client_id", "username", "password") if k in args}
                r = await self._http.post("/api/mqtt/connect", json=body, timeout=30.0)
            elif act == "subscribe":
                r = await self._http.post(
                    "/api/mqtt/subscribe",
                    json={"topic": args.get("topic", ""), "qos": args.get("qos", 0)},
                    timeout=20.0,
                )
            elif act == "publish":
                r = await self._http.post(
                    "/api/mqtt/publish",
                    json={"topic": args.get("topic", ""), "message": args.get("message"), "qos": args.get("qos", 0)},
                    timeout=25.0,
                )
            elif act == "messages":
                params = {k: args[k] for k in ("topic", "since_id", "limit") if args.get(k) is not None}
                r = await self._http.get("/api/mqtt/messages", params=params, timeout=10.0)
            elif act == "disconnect":
                r = await self._http.post("/api/mqtt/disconnect", timeout=15.0)
            else:
                return {"ok": False, "error": {"code": "VALIDATION_ERROR", "message": f"Unknown MQTT action: {act}"}}, True
            return self._unwrap_response(r)
        if name == "flash_fs":
            act = args.get("action")
            if act == "list":
                return self._unwrap_response(await self._http.get("/api/fs", timeout=15.0))
            # Validate sandbox filename BEFORE building URL so '../sms/1' can NEVER traverse HTTP routes!
            safe_name = Air780EModem.validate_sandbox_filename(str(args.get("filename", "")))
            quoted = urllib.parse.quote(safe_name, safe="")
            if act == "read":
                return self._unwrap_response(await self._http.get(f"/api/fs/{quoted}", timeout=15.0))
            if act == "write":
                return self._unwrap_response(
                    await self._http.post(
                        "/api/fs/write",
                        json={"filename": safe_name, "content": args.get("content")},
                        timeout=20.0,
                    )
                )
            if act == "delete":
                return self._unwrap_response(await self._http.delete(f"/api/fs/{quoted}", timeout=15.0))
            return {"ok": False, "error": {"code": "VALIDATION_ERROR", "message": f"Unknown FS action: {act}"}}, True
        if name == "list_events":
            clean = {k: v for k, v in args.items() if v is not None}
            return self._unwrap_response(await self._http.get("/api/events", params=clean, timeout=10.0))
        if name == "diagnostic_at":
            return self._unwrap_response(
                await self._http.post("/api/at", json={"command": args.get("command", "")}, timeout=15.0)
            )

        return {"ok": False, "error": {"code": "UNKNOWN_TOOL", "message": f"Unknown MCP tool: {name}"}}, True

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


async def run_stdio_mcp(settings: Settings | None = None, *, client: DaemonClient | None = None) -> None:
    """Run MCP server over stdin/stdout reusing configured DaemonClient (base_url, token, auto_start)."""
    cfg = settings or (client.settings if client else Settings())
    daemon = client or DaemonClient(cfg, auto_start=True)
    await asyncio.to_thread(daemon.ensure_running)

    headers = {"Authorization": f"Bearer {cfg.api_token}"} if cfg.api_token else {}
    async with httpx.AsyncClient(
        base_url=daemon.base_url,
        headers=headers,
        trust_env=not daemon.is_local_target,
    ) as ac:
        dispatcher = McpDispatcher(ac)

        def read_next_frame() -> tuple[Any, bool] | None:
            first = sys.stdin.buffer.readline()
            if not first:
                return None
            stripped = first.strip()
            if not stripped:
                return {}, False
            if stripped.lower().startswith(b"content-length:"):
                length = int(stripped.split(b":", 1)[1].strip())
                while True:
                    hdr_line = sys.stdin.buffer.readline()
                    if not hdr_line or not hdr_line.strip():
                        break
                body = sys.stdin.buffer.read(length)
                return json.loads(body.decode("utf-8")), True
            return json.loads(stripped.decode("utf-8")), False

        def write_frame(payload: Any, use_content_length: bool) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if use_content_length:
                sys.stdout.buffer.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
            else:
                sys.stdout.buffer.write(raw + b"\n")
            sys.stdout.buffer.flush()

        while True:
            try:
                frame = await asyncio.to_thread(read_next_frame)
            except ValueError as exc:
                write_frame({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}, False)
                continue
            if frame is None:
                break
            parsed, use_cl = frame
            if parsed == {}:
                continue

            if not await asyncio.to_thread(daemon.is_healthy, 0.8):
                await asyncio.to_thread(daemon.ensure_running)

            if isinstance(parsed, list):
                replies = [r for item in parsed if (r := await dispatcher.handle_message(item)) is not None]
                if replies:
                    await asyncio.to_thread(write_frame, replies, use_cl)
            else:
                reply = await dispatcher.handle_message(parsed)
                if reply is not None:
                    await asyncio.to_thread(write_frame, reply, use_cl)

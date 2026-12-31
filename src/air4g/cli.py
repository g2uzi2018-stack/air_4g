"""Command-line interface for Air780E 4G AI Gateway (`air4g`)."""

from __future__ import annotations

import asyncio
import json
import sys
import urllib.parse
from typing import Any

import click
import uvicorn

from .api import create_app
from .client import DaemonClient
from .config import Settings
from .errors import Air4GError
from .modem import Air780EModem


def _emit(data: Any) -> None:
    click.echo(json.dumps(data, ensure_ascii=False, indent=2))


def _run_client_call(as_json: bool, fn) -> None:
    try:
        _emit(fn())
    except Air4GError as err:
        payload = {"ok": False, "error": err.to_dict()}
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2), err=not as_json)
        sys.exit(1)


@click.group()
@click.option("--base-url", envvar="AIR4G_BASE_URL", default=None, help="Client URL (default http://127.0.0.1:8780)")
@click.option("--token", envvar="AIR4G_API_TOKEN", default=None, help="Optional API Bearer token")
@click.option("--no-auto-start", is_flag=True, help="Do not auto-spawn background daemon if offline")
@click.pass_context
def cli(ctx: click.Context, base_url: str | None, token: str | None, no_auto_start: bool) -> None:
    """AirM2M Air780E 4G LTE AI Gateway CLI (REST Daemon, MCP Server, SMS & Cellular Tools)."""
    cfg = Settings()
    if token:
        cfg.api_token = token
    ctx.ensure_object(dict)
    ctx.obj["settings"] = cfg
    ctx.obj["client"] = DaemonClient(cfg, base_url=base_url, auto_start=not no_auto_start)


@cli.command()
@click.option("--host", default=None, help="Bind host (AIR4G_HOST, default 0.0.0.0)")
@click.option("--port", type=int, default=None, help="Bind HTTP port (default 8780)")
@click.option("--serial-port", default=None, help="Explicit COM port (auto-detects VID_19D1&PID_0001 MI_02 by default)")
@click.pass_context
def serve(ctx: click.Context, host: str | None, port: int | None, serial_port: str | None) -> None:
    """Run the single hardware-owning HTTP + SSE + MCP daemon."""
    cfg: Settings = ctx.obj["settings"]
    if host:
        cfg.host = host
    if port:
        cfg.port = port
    if serial_port:
        cfg.serial_port = serial_port

    app = create_app(cfg)
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info")


@cli.command()
@click.pass_context
def mcp(ctx: click.Context) -> None:
    """Run the MCP JSON-RPC 2.0 server over stdio (reuses --base-url / --token / --no-auto-start)."""
    from .mcp_server import run_stdio_mcp

    cfg: Settings = ctx.obj["settings"]
    client: DaemonClient = ctx.obj["client"]
    asyncio.run(run_stdio_mcp(cfg, client=client))


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON")
@click.pass_context
def status(ctx: click.Context, as_json: bool) -> None:
    """Inspect real-time 4G modem, SIM, RF cell, sensors, RNDIS, and SMS database status."""
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("GET", "/api/status", timeout=20.0))


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON")
@click.pass_context
def capabilities(ctx: click.Context, as_json: bool) -> None:
    """List supported and unsupported hardware/firmware capabilities."""
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("GET", "/api/capabilities"))


@cli.group()
def sms() -> None:
    """Send, receive, search, and wait for SMS messages & OTP verification codes."""


@sms.command("list")
@click.option("--direction", type=click.Choice(["inbound", "outbound"]), default=None)
@click.option("--peer", default=None, help="Filter by phone number")
@click.option("--unread", is_flag=True, help="Only unread inbound messages")
@click.option("--search", default=None, help="Search substring or OTP")
@click.option("--limit", type=int, default=20)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def sms_list(
    ctx: click.Context,
    direction: str | None,
    peer: str | None,
    unread: bool,
    search: str | None,
    limit: int,
    as_json: bool,
) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(
        as_json,
        lambda: client.request(
            "GET",
            "/api/sms",
            params={"direction": direction, "peer": peer, "unread_only": unread, "search": search, "limit": limit},
        ),
    )


@sms.command("conversations")
@click.option("--limit", type=int, default=30)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def sms_conversations(ctx: click.Context, limit: int, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("GET", "/api/sms/conversations", params={"limit": limit}))


@sms.command("get")
@click.argument("message_id", type=int)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def sms_get(ctx: click.Context, message_id: int, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("GET", f"/api/sms/{message_id}"))


@sms.command("send")
@click.argument("to")
@click.argument("text")
@click.option("--idempotency-key", default=None, help="Optional deduplication key")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def sms_send(ctx: click.Context, to: str, text: str, idempotency_key: str | None, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(
        as_json,
        lambda: client.request(
            "POST",
            "/api/sms/send",
            json_body={"to": to, "text": text, "idempotency_key": idempotency_key},
            timeout=120.0,
            uncertain_on_timeout=True,
        ),
    )


@sms.command("wait")
@click.option("--sender", default=None, help="Optional sender phone filter")
@click.option("--keyword", default=None, help="Optional text keyword filter")
@click.option("--since-id", type=int, default=None)
@click.option("--include-unread", is_flag=True, help="Match existing unread SMS immediately")
@click.option("--timeout", "timeout_sec", type=float, default=60.0)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def sms_wait(
    ctx: click.Context,
    sender: str | None,
    keyword: str | None,
    since_id: int | None,
    include_unread: bool,
    timeout_sec: float,
    as_json: bool,
) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(
        as_json,
        lambda: client.request(
            "POST",
            "/api/sms/wait",
            json_body={
                "sender": sender,
                "keyword": keyword,
                "since_id": since_id,
                "include_existing_unread": include_unread,
                "timeout_sec": timeout_sec,
            },
            timeout=timeout_sec + 10.0,
        ),
    )


@sms.command("read")
@click.argument("ids", nargs=-1, type=int)
@click.option("--all", "mark_all", is_flag=True, help="Mark all unread inbound SMS as read")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def sms_read(ctx: click.Context, ids: tuple[int, ...], mark_all: bool, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(
        as_json,
        lambda: client.request("POST", "/api/sms/mark-read", json_body={"message_ids": list(ids), "mark_all": mark_all}),
    )


@sms.command("delete")
@click.argument("message_id", type=int)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def sms_delete(ctx: click.Context, message_id: int, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("DELETE", f"/api/sms/{message_id}"))


@sms.command("sync")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def sms_sync(ctx: click.Context, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("POST", "/api/sms/sync", timeout=25.0))


@cli.command()
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def locate(ctx: click.Context, as_json: bool) -> None:
    """Get live base-station LBS coordinates (latitude, longitude) and serving cell info."""
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("POST", "/api/location", timeout=25.0))


@cli.group()
def net() -> None:
    """4G cellular network tools (DNS, Ping, HTTP/HTTPS, NTP, RNDIS)."""


@net.command("dns")
@click.argument("domain")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def net_dns(ctx: click.Context, domain: str, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("POST", "/api/net/dns", json_body={"domain": domain}))


@net.command("ping")
@click.argument("target")
@click.option("--count", type=int, default=3)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def net_ping(ctx: click.Context, target: str, count: int, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(
        as_json,
        lambda: client.request("POST", "/api/net/ping", json_body={"target": target, "count": count}),
    )


@net.command("http")
@click.argument("url")
@click.option("--method", type=click.Choice(["GET", "POST", "HEAD"]), default="GET")
@click.option("--body", default=None)
@click.option("--content-type", default=None)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def net_http(
    ctx: click.Context,
    url: str,
    method: str,
    body: str | None,
    content_type: str | None,
    as_json: bool,
) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(
        as_json,
        lambda: client.request(
            "POST",
            "/api/net/http",
            json_body={"url": url, "method": method, "body": body, "content_type": content_type},
            timeout=40.0,
        ),
    )


@net.command("ntp")
@click.option("--server", default="ntp.aliyun.com")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def net_ntp(ctx: click.Context, server: str, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("POST", "/api/net/ntp", json_body={"server": server}))


@net.command("rndis")
@click.argument("state", type=click.Choice(["on", "off"]))
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def net_rndis(ctx: click.Context, state: str, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(
        as_json,
        lambda: client.request("POST", "/api/net/rndis", json_body={"enabled": state == "on"}),
    )


@cli.group()
def fs() -> None:
    """Sandboxed flat-root 'ai_*' Flash filesystem operations on Air780E."""


@fs.command("list")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def fs_list(ctx: click.Context, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("GET", "/api/fs"))


@fs.command("read")
@click.argument("filename")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def fs_read(ctx: click.Context, filename: str, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    def _do():
        safe = Air780EModem.validate_sandbox_filename(filename)
        return client.request("GET", f"/api/fs/{urllib.parse.quote(safe, safe='')}")
    _run_client_call(as_json, _do)


@fs.command("write")
@click.argument("filename")
@click.argument("content")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def fs_write(ctx: click.Context, filename: str, content: str, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    def _do():
        safe = Air780EModem.validate_sandbox_filename(filename)
        return client.request("POST", "/api/fs/write", json_body={"filename": safe, "content": content})
    _run_client_call(as_json, _do)


@fs.command("delete")
@click.argument("filename")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def fs_delete(ctx: click.Context, filename: str, as_json: bool) -> None:
    client: DaemonClient = ctx.obj["client"]
    def _do():
        safe = Air780EModem.validate_sandbox_filename(filename)
        return client.request("DELETE", f"/api/fs/{urllib.parse.quote(safe, safe='')}")
    _run_client_call(as_json, _do)


@cli.command()
@click.option("--limit", type=int, default=30)
@click.option("--kind", default=None)
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def events(ctx: click.Context, limit: int, kind: str | None, as_json: bool) -> None:
    """List persisted modem, SMS, network, and MQTT events."""
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(
        as_json,
        lambda: client.request("GET", "/api/events", params={"limit": limit, "kind": kind}),
    )


@cli.command("at")
@click.argument("command")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def safe_at(ctx: click.Context, command: str, as_json: bool) -> None:
    """Execute a safe read-only diagnostic AT command from whitelist."""
    client: DaemonClient = ctx.obj["client"]
    _run_client_call(as_json, lambda: client.request("POST", "/api/at", json_body={"command": command}))


@cli.command("net-light")
@click.argument("state", type=click.Choice(["status", "on", "off"]), default="status")
@click.option("--save", is_flag=True, help="Persist profile to modem NV via AT&W when toggling.")
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def net_light(ctx: click.Context, state: str, save: bool, as_json: bool) -> None:
    """Query or toggle the Air780E NET_STATUS LED (AT+CNETLIGHT)."""
    client: DaemonClient = ctx.obj["client"]
    if state == "status":
        _run_client_call(as_json, lambda: client.request("GET", "/api/hardware/net-light"))
    else:
        _run_client_call(
            as_json,
            lambda: client.request(
                "POST",
                "/api/hardware/net-light",
                json_body={"enabled": state == "on", "save": save},
            ),
        )


def main() -> None:
    cli()


if __name__ == "__main__":
    main()

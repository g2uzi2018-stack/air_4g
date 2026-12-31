"""FastAPI REST, OpenAPI 3.1, SSE real-time stream, and HTTP MCP endpoint for Air780E."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .config import Settings
from .errors import Air4GError, ErrorCode
from .modem import Air780EModem
from .store import StateStore

STATIC_DIR = Path(__file__).resolve().parent / "static"


class SmsSendRequest(BaseModel):
    to: str = Field(..., description="Recipient phone number (e.g. '10086' or '+8613800000000')")
    text: str = Field(..., min_length=1, description="SMS message body (ASCII/GSM-7 or Chinese/Unicode)")
    idempotency_key: str | None = Field(
        None,
        description="Optional client idempotency key to prevent duplicate sends across retries",
    )


class SmsWaitRequest(BaseModel):
    sender: str | None = Field(None, description="Optional sender phone number or substring filter")
    keyword: str | None = Field(None, description="Optional text keyword filter (e.g. '验证码' or brand name)")
    since_id: int | None = Field(None, description="Wait for message IDs strictly greater than this cursor")
    include_existing_unread: bool = Field(
        False,
        description="If true and since_id is omitted, return existing unread matching SMS immediately",
    )
    timeout_sec: float = Field(60.0, ge=0.5, le=300.0, description="Max wait duration in seconds")


class SmsMarkReadRequest(BaseModel):
    message_ids: list[int] = Field(default_factory=list)
    mark_all: bool = False


class DnsLookupRequest(BaseModel):
    domain: str


class PingRequest(BaseModel):
    target: str
    count: int = Field(3, ge=1, le=10)
    size: int = Field(32, ge=0, le=1024)
    timeout_ds: int = Field(30, ge=5, le=200)
    ttl: int = Field(64, ge=1, le=255)


class CellularHttpRequest(BaseModel):
    url: str
    method: str = "GET"
    content_type: str | None = None
    body: str | None = None
    max_read_bytes: int = Field(32768, ge=1, le=131072)
    timeout_sec: float = Field(25.0, ge=2.0, le=120.0)


class NtpSyncRequest(BaseModel):
    server: str = "ntp.aliyun.com"
    tz_quarters: int = 32


class RndisToggleRequest(BaseModel):
    enabled: bool


class NetLightToggleRequest(BaseModel):
    enabled: bool = Field(..., description="True to enable NET_STATUS LED, False to turn it off")
    save: bool = Field(False, description="Persist profile into modem NV via AT&W")


class MqttConnectRequest(BaseModel):
    host: str
    port: int = 1883
    client_id: str | None = None
    username: str = ""
    password: str = ""
    keepalive: int = 60


class MqttSubscribeRequest(BaseModel):
    topic: str
    qos: int = Field(0, ge=0, le=2)


class MqttPublishRequest(BaseModel):
    topic: str
    message: str
    qos: int = Field(0, ge=0, le=1)
    retain: int = 0


class FsWriteRequest(BaseModel):
    filename: str = Field(..., description="Flat root filename starting with 'ai_' (e.g. 'ai_note.txt')")
    content: str


class SafeAtRequest(BaseModel):
    command: str = Field(..., description="Read-only diagnostic AT command from whitelist (e.g. 'AT+CSQ')")


def _parse_host_header(host_hdr: str) -> str:
    """Safely extract hostname from IPv4, domain, or bracketed IPv6 ('[::1]:8780') Host header."""
    try:
        parsed = urlsplit(f"http://{host_hdr.strip()}")
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


def _is_loopback_host_header(host_hdr: str, cfg: Settings) -> bool:
    name = _parse_host_header(host_hdr)
    allowed = {"127.0.0.1", "localhost", "::1"}
    if cfg.allow_test_hosts:
        allowed.add("testserver")
    cfg_host = cfg.host.strip().strip("[]").lower()
    if cfg_host not in ("0.0.0.0", "::", ""):
        allowed.add(cfg_host)
    return name in allowed


def create_app(
    settings: Settings | None = None,
    *,
    modem: Air780EModem | None = None,
    store: StateStore | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    owns_resources = modem is None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if owns_resources:
            st = store or StateStore(
                cfg.db_path,
                multipart_window_sec=cfg.multipart_window_sec,
                multipart_timeout_sec=cfg.multipart_timeout_sec,
            )
            md = Air780EModem(cfg, st)
            app.state.store = st
            app.state.modem = md
            try:
                await md.start()
                yield
            finally:
                try:
                    await md.stop()
                finally:
                    st.close()
        else:
            app.state.modem = modem
            app.state.store = store or modem.store
            yield

    app = FastAPI(
        title="Air780E 4G AI Gateway",
        version="0.1.0",
        description="Full-featured SMS/PDU, Cellular Telemetry, LBS, 4G Network, MQTT, and MCP gateway for AirM2M Air780E.",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    if modem is not None:
        app.state.modem = modem
        app.state.store = store or modem.store

    @app.middleware("http")
    async def loopback_and_origin_guard(request: Request, call_next):
        cfg_host = cfg.host.strip().strip("[]").lower()
        if cfg_host in ("127.0.0.1", "localhost", "::1"):
            host_hdr = request.headers.get("host", "")
            if host_hdr and not _is_loopback_host_header(host_hdr, cfg):
                return JSONResponse(
                    status_code=403,
                    content={"ok": False, "error": {"code": "FORBIDDEN_HOST", "message": "Invalid Host header."}},
                )
            origin = request.headers.get("origin")
            if origin and request.method not in ("GET", "HEAD", "OPTIONS"):
                parsed_origin = urlsplit(origin)
                origin_host = (parsed_origin.hostname or "").lower()
                if parsed_origin.scheme not in ("http", "https") or origin_host not in ("127.0.0.1", "localhost", "::1"):
                    return JSONResponse(
                        status_code=403,
                        content={
                            "ok": False,
                            "error": {"code": "FORBIDDEN_ORIGIN", "message": "Cross-origin state mutation denied."},
                        },
                    )
        return await call_next(request)

    def verify_auth(
        authorization: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
        air4g_token: str | None = Cookie(default=None),
    ) -> None:
        if not cfg.api_token:
            return
        bearer = ""
        if authorization and authorization.lower().startswith("bearer "):
            bearer = authorization[7:].strip()
        # 控制台通过 encodeURIComponent 写入 SSE Cookie，普通请求头保持原值。
        cookie = air4g_token or ""
        provided = bearer or x_api_token or (cookie if cookie == cfg.api_token else unquote(cookie))
        if provided != cfg.api_token:
            raise HTTPException(status_code=401, detail="Invalid or missing API token.")

    @app.exception_handler(Air4GError)
    async def handle_air4g_error(_req: Request, exc: Air4GError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.http_status,
            content={"ok": False, "error": exc.to_dict()},
        )

    def get_modem(request: Request) -> Air780EModem:
        return request.app.state.modem

    def get_store(request: Request) -> StateStore:
        return request.app.state.store

    @app.get("/", include_in_schema=False)
    async def web_console() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    @app.get("/api/health")
    async def health(md: Air780EModem = Depends(get_modem), st: StateStore = Depends(get_store)) -> dict[str, Any]:
        return {
            "ok": True,
            "daemon": "air4g",
            "modem_connected": md.ready,
            "serial_port": md.channel.port_name,
            "generation": md.channel.generation,
            "sms_policy_verified": md._sms_policy_verified,
            "latest_sms_id": st.latest_sms_id(),
            "latest_event_id": st.latest_event_id(),
        }

    @app.get("/api/capabilities", dependencies=[Depends(verify_auth)])
    async def capabilities(md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        return {"ok": True, **md.get_capabilities()}

    @app.get("/api/status", dependencies=[Depends(verify_auth)])
    async def status(
        include_host_rndis: bool = Query(True),
        md: Air780EModem = Depends(get_modem),
    ) -> dict[str, Any]:
        data = await md.get_status(include_host_rndis=include_host_rndis)
        return {"ok": True, **data}

    # --- SMS Endpoints ---

    @app.get("/api/sms", dependencies=[Depends(verify_auth)])
    async def list_sms(
        direction: str | None = Query(None, description="'inbound' or 'outbound'"),
        peer: str | None = Query(None, description="Filter by phone number"),
        unread_only: bool = Query(False),
        search: str | None = Query(None),
        since_id: int = Query(0, ge=0),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        st: StateStore = Depends(get_store),
    ) -> dict[str, Any]:
        res = st.list_sms(
            direction=direction,
            peer=peer,
            unread_only=unread_only,
            search=search,
            since_id=since_id,
            limit=limit,
            offset=offset,
        )
        return {"ok": True, **res}

    @app.get("/api/sms/conversations", dependencies=[Depends(verify_auth)])
    async def list_conversations(
        limit: int = Query(50, ge=1, le=200),
        st: StateStore = Depends(get_store),
    ) -> dict[str, Any]:
        return {"ok": True, "items": st.list_conversations(limit=limit)}

    @app.get("/api/sms/{message_id}", dependencies=[Depends(verify_auth)])
    async def get_sms(message_id: int, st: StateStore = Depends(get_store)) -> dict[str, Any]:
        item = st.get_sms(message_id, include_segments=True)
        if not item:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, f"SMS #{message_id} not found.", http_status=404)
        return {"ok": True, "sms": item}

    @app.post("/api/sms/send", dependencies=[Depends(verify_auth)])
    async def send_sms(req: SmsSendRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        dto = await md.send_sms(req.to, req.text, idempotency_key=req.idempotency_key)
        return {"ok": True, "sms": dto}

    @app.post("/api/sms/wait", dependencies=[Depends(verify_auth)])
    async def wait_for_sms(req: SmsWaitRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        dto = await md.wait_for_sms(
            sender=req.sender,
            keyword=req.keyword,
            since_id=req.since_id,
            include_existing_unread=req.include_existing_unread,
            timeout_sec=req.timeout_sec,
        )
        return {"ok": True, "sms": dto}

    @app.post("/api/sms/mark-read", dependencies=[Depends(verify_auth)])
    async def mark_sms_read(req: SmsMarkReadRequest, st: StateStore = Depends(get_store)) -> dict[str, Any]:
        updated = st.mark_sms_read(req.message_ids, mark_all=req.mark_all)
        return {"ok": True, "updated_count": updated}

    @app.delete("/api/sms/{message_id}", dependencies=[Depends(verify_auth)])
    async def delete_sms(message_id: int, st: StateStore = Depends(get_store)) -> dict[str, Any]:
        deleted = st.delete_sms(message_id)
        if not deleted:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, f"SMS #{message_id} not found.", http_status=404)
        return {"ok": True, "deleted": True, "id": message_id}

    @app.post("/api/sms/sync", dependencies=[Depends(verify_auth)])
    async def sync_sim_sms(md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.sync_sim_sms()
        return {"ok": True, **res}

    # --- LBS & 4G Network Endpoints ---

    @app.post("/api/location", dependencies=[Depends(verify_auth)])
    async def get_location(md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        return await md.get_cell_location()

    @app.post("/api/net/dns", dependencies=[Depends(verify_auth)])
    async def dns_lookup(req: DnsLookupRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.cellular_dns_lookup(req.domain)
        return {"ok": True, **res}

    @app.post("/api/net/ping", dependencies=[Depends(verify_auth)])
    async def ping(req: PingRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.cellular_ping(
            req.target,
            count=req.count,
            size=req.size,
            timeout_ds=req.timeout_ds,
            ttl=req.ttl,
        )
        return {"ok": True, **res}

    @app.post("/api/net/http", dependencies=[Depends(verify_auth)])
    async def cellular_http(req: CellularHttpRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.cellular_http_request(
            req.url,
            method=req.method,
            content_type=req.content_type,
            body=req.body,
            max_read_bytes=req.max_read_bytes,
            timeout_sec=req.timeout_sec,
        )
        return {"ok": True, **res}

    @app.post("/api/net/ntp", dependencies=[Depends(verify_auth)])
    async def ntp_sync(req: NtpSyncRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.sync_ntp(req.server, req.tz_quarters)
        return {"ok": True, **res}

    @app.post("/api/net/rndis", dependencies=[Depends(verify_auth)])
    async def toggle_rndis(req: RndisToggleRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.set_rndis(req.enabled)
        return {"ok": True, **res}

    @app.get("/api/hardware/net-light", dependencies=[Depends(verify_auth)])
    async def get_net_light(md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.get_net_light()
        return {"ok": True, **res}

    @app.post("/api/hardware/net-light", dependencies=[Depends(verify_auth)])
    async def toggle_net_light(req: NetLightToggleRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.set_net_light(req.enabled, save=req.save)
        return {"ok": True, **res}

    # --- MQTT Endpoints ---

    @app.post("/api/mqtt/connect", dependencies=[Depends(verify_auth)])
    async def mqtt_connect(req: MqttConnectRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.mqtt_connect(
            req.host,
            req.port,
            client_id=req.client_id,
            username=req.username,
            password=req.password,
            keepalive=req.keepalive,
        )
        return {"ok": True, **res}

    @app.post("/api/mqtt/subscribe", dependencies=[Depends(verify_auth)])
    async def mqtt_subscribe(req: MqttSubscribeRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.mqtt_subscribe(req.topic, req.qos)
        return {"ok": True, **res}

    @app.post("/api/mqtt/publish", dependencies=[Depends(verify_auth)])
    async def mqtt_publish(req: MqttPublishRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.mqtt_publish(req.topic, req.message, qos=req.qos, retain=req.retain)
        return {"ok": True, "message": res}

    @app.get("/api/mqtt/messages", dependencies=[Depends(verify_auth)])
    async def mqtt_messages(
        topic: str | None = Query(None),
        since_id: int = Query(0, ge=0),
        limit: int = Query(50, ge=1, le=200),
        st: StateStore = Depends(get_store),
    ) -> dict[str, Any]:
        return {"ok": True, "items": st.list_mqtt_messages(topic=topic, since_id=since_id, limit=limit)}

    @app.post("/api/mqtt/disconnect", dependencies=[Depends(verify_auth)])
    async def mqtt_disconnect(md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        res = await md.mqtt_disconnect()
        return {"ok": True, **res}

    # --- Sandboxed Flash FS Endpoints ---

    @app.get("/api/fs", dependencies=[Depends(verify_auth)])
    async def fs_list(md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        return {"ok": True, **(await md.fs_list())}

    @app.get("/api/fs/{filename}", dependencies=[Depends(verify_auth)])
    async def fs_read(filename: str, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        return {"ok": True, **(await md.fs_read(filename))}

    @app.post("/api/fs/write", dependencies=[Depends(verify_auth)])
    async def fs_write(req: FsWriteRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        return {"ok": True, **(await md.fs_write(req.filename, req.content))}

    @app.delete("/api/fs/{filename}", dependencies=[Depends(verify_auth)])
    async def fs_delete(filename: str, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        return {"ok": True, **(await md.fs_delete(filename))}

    # --- Events, Safe AT & SSE Stream ---

    @app.get("/api/events", dependencies=[Depends(verify_auth)])
    async def list_events(
        since_id: int = Query(0, ge=0),
        kind: str | None = Query(None),
        limit: int = Query(100, ge=1, le=500),
        st: StateStore = Depends(get_store),
    ) -> dict[str, Any]:
        return {"ok": True, "items": st.list_events(since_id=since_id, kind=kind, limit=limit)}

    @app.get("/api/events/stream", dependencies=[Depends(verify_auth)])
    async def stream_events(
        request: Request,
        since_id: int | None = Query(None),
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        md: Air780EModem = Depends(get_modem),
        st: StateStore = Depends(get_store),
    ) -> StreamingResponse:
        replay_from: int | None = since_id
        if last_event_id and last_event_id.strip().isdecimal():
            # EventSource 重连会沿用首次请求的 URL，此时以较新的游标续传。
            replay_from = max(replay_from or 0, int(last_event_id.strip()))

        async def event_gen():
            q = md.subscribe_events()
            try:
                last_sent = st.latest_event_id() if replay_from is None else replay_from
                replay = replay_from is not None
                while not await request.is_disconnected():
                    if replay:
                        batch = st.list_events(since_id=last_sent, limit=200, ascending=True)
                        replay = len(batch) == 200
                    else:
                        try:
                            ev = await asyncio.wait_for(q.get(), timeout=15.0)
                        except asyncio.TimeoutError:
                            yield ": keepalive\n\n"
                            continue
                        if ev["id"] <= last_sent:
                            continue
                        if ev["id"] > last_sent + 1:
                            # 慢客户端的内存队列可能溢出，从持久化事件补齐缺口。
                            replay = True
                            continue
                        batch = [ev]
                    for ev in batch:
                        last_sent = int(ev["id"])
                        yield f"id: {last_sent}\nevent: {ev['kind']}\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"
            finally:
                md.unsubscribe_events(q)

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/api/at", dependencies=[Depends(verify_auth)])
    async def execute_safe_at(req: SafeAtRequest, md: Air780EModem = Depends(get_modem)) -> dict[str, Any]:
        return {"ok": True, **(await md.execute_safe_at(req.command))}

    @app.get("/api/at/audit", dependencies=[Depends(verify_auth)])
    async def get_at_audit(
        limit: int = Query(50, ge=1, le=200),
        md: Air780EModem = Depends(get_modem),
    ) -> dict[str, Any]:
        return {"ok": True, "items": md.recent_at_audit(limit=limit)}

    # --- Streamable HTTP MCP JSON-RPC Endpoint (`POST /mcp`) ---

    @app.post("/mcp", dependencies=[Depends(verify_auth)])
    async def mcp_http_endpoint(request: Request) -> JSONResponse:
        from .mcp_server import McpDispatcher

        try:
            body = await request.json()
        except ValueError:
            return JSONResponse(status_code=400, content=McpDispatcher._err(None, -32700, "Parse error"))
        transport = httpx.ASGITransport(app=app)
        headers = {"Authorization": f"Bearer {cfg.api_token}"} if cfg.api_token else {}
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1",
            headers=headers,
            trust_env=False,
        ) as ac:
            dispatcher = McpDispatcher(ac)
            if isinstance(body, list):
                replies = [r for msg in body if (r := await dispatcher.handle_message(msg)) is not None]
                return JSONResponse(content=replies)
            reply = await dispatcher.handle_message(body)
            if reply is None:
                return JSONResponse(status_code=202, content={})
            return JSONResponse(content=reply)

    return app

"""End-to-end tests for Air780EModem, FastAPI REST/SSE, sandboxes, port guardrails, and MCP dispatcher."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from air4g.api import create_app
from air4g.client import DaemonClient
from air4g.config import Settings
from air4g.discovery import PortCandidate, select_at_port
from air4g.errors import Air4GError, ErrorCode
from air4g.modem import Air780EModem
from air4g.pdu import encode_submit_pdus
from air4g.store import StateStore
from test_at_channel import ScriptedTransport
from test_pdu import _build_deliver_pdu_from_submit


class SimulatedAir780E:
    """In-memory behavioral twin of AirM2M_780E_V1183_LTE_AT."""

    def __init__(self) -> None:
        self.cpms_mem1 = "SM"
        self.sm_slots: dict[int, str] = {}
        self.me_slots: dict[int, str] = {}
        self.fs_files: dict[str, bytes] = {"cemmcomminfo.nvm": b"secret_cal", "plat_config": b"cfg"}
        self.net_light_enabled = 1
        self.nv_saved_count = 0
        self.awaiting_mode: str | None = None
        self.awaiting_fs_name: str = ""
        self.command_history: list[str] = []
        self.transport = ScriptedTransport(self._on_write)

    def preload_sms(self, storage: str, idx: int, sender: str, text: str) -> None:
        part = encode_submit_pdus("13800138000", text)[0]
        pdu = _build_deliver_pdu_from_submit(part.pdu_hex, sender=sender)
        target = self.me_slots if storage == "ME" else self.sm_slots
        target[idx] = pdu

    def push_incoming_sms_cmti(self, idx: int, sender: str, text: str) -> None:
        self.preload_sms("SM", idx, sender, text)
        self.transport.feed(f'\r\n+CMTI: "SM",{idx}\r\n'.encode())

    def _on_write(self, data: bytes, tr: ScriptedTransport) -> None:
        if self.awaiting_mode == "cmgs":
            if data.endswith(b"\x1a"):
                self.awaiting_mode = None
                tr.feed(b"\r\n+CMGS: 42\r\n\r\nOK\r\n")
            return
        if self.awaiting_mode == "fswrite":
            self.fs_files[self.awaiting_fs_name] = data
            self.awaiting_mode = None
            tr.feed(b"\r\nOK\r\n")
            return

        cmd = data.decode("utf-8", errors="replace").strip()
        self.command_history.append(cmd)
        up = cmd.upper()

        if up in ("AT", "ATE0", "AT+CMEE=1", "AT+CMGF=0", "AT+CNMI=2,1,0,0,0", "AT+HTTPINIT", "AT+HTTPTERM"):
            tr.feed(b"\r\nOK\r\n")
        elif up.startswith("AT+HTTPSSL=") or up.startswith("AT+HTTPPARA="):
            tr.feed(b"\r\nOK\r\n")
        elif up == "AT+HTTPACTION=0":
            tr.feed(b"\r\nOK\r\n\r\n+HTTPACTION: 0,200,15\r\n")
        elif up.startswith("AT+HTTPREAD="):
            tr.feed(b"\r\n+HTTPREAD: 15\r\nhello-from-4g!!\r\nOK\r\n")
        elif up == "AT+CGMI":
            tr.feed(b'\r\n+CGMI: "AirM2M"\r\n\r\nOK\r\n')
        elif up == "AT+CGMM":
            tr.feed(b'\r\n+CGMM: "Air780E"\r\n\r\nOK\r\n')
        elif up == "AT+CGMR":
            tr.feed(b'\r\n+CGMR: "AirM2M_780E_V1183_LTE_AT"\r\n\r\nOK\r\n')
        elif up == "AT+CGSN":
            tr.feed(b"\r\n860000000000001\r\n\r\nOK\r\n")
        elif up == "AT+CPIN?":
            tr.feed(b"\r\n+CPIN: READY\r\n\r\nOK\r\n")
        elif up == "AT+CIMI":
            tr.feed(b"\r\n460000000000001\r\n\r\nOK\r\n")
        elif up == "AT+ICCID":
            tr.feed(b"\r\n+ICCID: 89860000000000000001\r\n\r\nOK\r\n")
        elif up == "AT+CSCA?":
            tr.feed(b'\r\n+CSCA: "+8613800100500",145\r\n\r\nOK\r\n')
        elif up == "AT+CMGF?":
            tr.feed(b"\r\n+CMGF: 0\r\n\r\nOK\r\n")
        elif up == "AT+CNMI?":
            tr.feed(b"\r\n+CNMI: 2,1,0,0,0\r\n\r\nOK\r\n")
        elif up.startswith("AT+CPMS="):
            if '"ME"' in up.split(",")[0]:
                self.cpms_mem1 = "ME"
                tr.feed(f"\r\n+CPMS: {len(self.me_slots)},10,{len(self.me_slots)},10,{len(self.sm_slots)},60\r\nOK\r\n".encode())
            else:
                self.cpms_mem1 = "SM"
                tr.feed(f"\r\n+CPMS: {len(self.sm_slots)},60,{len(self.sm_slots)},60,{len(self.sm_slots)},60\r\nOK\r\n".encode())
        elif up == "AT+CPMS?":
            slots = self.me_slots if self.cpms_mem1 == "ME" else self.sm_slots
            tot = 10 if self.cpms_mem1 == "ME" else 60
            tr.feed(f'\r\n+CPMS: "{self.cpms_mem1}",{len(slots)},{tot},"{self.cpms_mem1}",{len(slots)},{tot},"SM",{len(self.sm_slots)},60\r\nOK\r\n'.encode())
        elif up == "AT+CMGL=4":
            slots = self.me_slots if self.cpms_mem1 == "ME" else self.sm_slots
            buf = bytearray(b"\r\n")
            for idx, pdu in sorted(slots.items()):
                tpdu_len = len(bytes.fromhex(pdu)) - 1 - bytes.fromhex(pdu)[0]
                buf.extend(f"+CMGL: {idx},0,,{tpdu_len}\r\n{pdu}\r\n".encode())
            buf.extend(b"OK\r\n")
            tr.feed(bytes(buf))
        elif up.startswith("AT+CMGD="):
            idx = int(up.split("=")[1].split(",")[0])
            slots = self.me_slots if self.cpms_mem1 == "ME" else self.sm_slots
            slots.pop(idx, None)
            tr.feed(b"\r\nOK\r\n")
        elif up.startswith("AT+CMGS="):
            self.awaiting_mode = "cmgs"
            tr.feed(b"\r\n> ")
        elif up == "AT+CSQ":
            tr.feed(b"\r\n+CSQ: 29,0\r\n\r\nOK\r\n")
        elif up == "AT+CESQ":
            tr.feed(b"\r\n+CESQ: 99,99,255,255,22,57\r\n\r\nOK\r\n")
        elif up == "AT+COPS?":
            tr.feed(b'\r\n+COPS: 0,2,"46000",7\r\n\r\nOK\r\n')
        elif up == "AT+CEREG?":
            tr.feed(b"\r\n+CEREG: 0,1\r\n\r\nOK\r\n")
        elif up == "AT+CCLK?":
            tr.feed(b'\r\n+CCLK: "26/12/19,19:45:00+32"\r\n\r\nOK\r\n')
        elif up == "AT+ECADC=ALL":
            tr.feed(b"\r\n+ECADC: TEMP, 30, VBAT, 3820\r\n\r\nOK\r\n")
        elif up == "AT+ECBCINFO":
            tr.feed(b'\r\n+ECBCINFOSC: 1301,134,-84,-11,"460","00","01020304","1001"\r\n\r\nOK\r\n')
        elif up == "AT+ECBAND?":
            tr.feed(b"\r\n+ECBAND: 1,3,5,8,34,38,39,40,41\r\n\r\nOK\r\n")
        elif up == "AT+ECFREQ?":
            tr.feed(b"\r\n+ECFREQ: 1,1301\r\n\r\nOK\r\n")
        elif up == "AT+RNDISCALL?":
            tr.feed(b"\r\n+RNDISCALL:1\r\n\r\nOK\r\n")
        elif up == "AT+CNETLIGHT?":
            tr.feed(f"\r\n+CNETLIGHT:{self.net_light_enabled}\r\n\r\nOK\r\n".encode())
        elif up in ("AT+CNETLIGHT=0", "AT+CNETLIGHT=1"):
            self.net_light_enabled = int(up.split("=")[1])
            tr.feed(b"\r\nOK\r\n")
        elif up == "AT+SLEDS?":
            tr.feed(b"\r\n+SLEDS:1,200,1800\r\n+SLEDS:2,1800,200\r\n+SLEDS:3,125,125\r\n\r\nOK\r\n")
        elif up == "AT&W":
            self.nv_saved_count += 1
            tr.feed(b"\r\nOK\r\n")
        elif up == "AT+CGCONTRDP":
            tr.feed(
                b'\r\n+CGCONTRDP: 1,5,"cmnet","100.64.10.25","100.64.10.25","112.4.1.36","112.4.12.200"\r\n'
                b'+CGCONTRDP: 1,5,"cmnet","32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1"\r\n\r\nOK\r\n'
            )
        elif up == "AT+SAPBR=2,1":
            tr.feed(b'\r\n+SAPBR: 1,1,"100.64.10.25"\r\n\r\nOK\r\n')
        elif up == "AT+CIPGSMLOC=1,1":
            tr.feed(b"\r\n+CIPGSMLOC: 0,31.2304000,121.4737000,2026/12/19,19:45:01\r\n\r\nOK\r\n")
        elif up == "AT+FSMEM":
            tr.feed(b"\r\n+FSMEM: 233472 bytes\r\n\r\nOK\r\n")
        elif up == "AT+FSLS=/":
            listing = "\r\n".join(self.fs_files.keys())
            tr.feed(f"\r\n{listing}\r\n\r\nOK\r\n".encode())
        elif up.startswith("AT+FSCREATE="):
            fname = cmd.split("=", 1)[1]
            self.fs_files.setdefault(fname, b"")
            tr.feed(b"\r\nOK\r\n")
        elif up.startswith("AT+FSWRITE="):
            fname = cmd.split("=", 1)[1].split(",")[0]
            self.awaiting_fs_name = fname
            self.awaiting_mode = "fswrite"
            tr.feed(b"\r\n>")
        elif up.startswith("AT+FSFLSIZE="):
            fname = cmd.split("=", 1)[1]
            if fname not in self.fs_files:
                tr.feed(b"\r\n+CME ERROR: 4\r\n")
            else:
                tr.feed(f"\r\n+FSFLSIZE: {len(self.fs_files[fname])}\r\n\r\nOK\r\n".encode())
        elif up.startswith("AT+FSREAD="):
            fname = cmd.split("=", 1)[1].split(",")[0]
            payload = self.fs_files[fname]
            tr.feed(b"\r\n+FSREAD: " + payload + b"\r\nOK\r\n")
        elif up.startswith("AT+FSDEL="):
            fname = cmd.split("=", 1)[1]
            if fname in self.fs_files:
                del self.fs_files[fname]
                tr.feed(b"\r\nOK\r\n")
            else:
                tr.feed(b"\r\nERROR\r\n")
        else:
            tr.feed(b"\r\nOK\r\n")


def test_mi04_diagnostic_port_strictly_forbidden() -> None:
    from air4g.discovery import classify_port

    # Verify real Windows pyserial LOCATION=1-2.1:x.4 / :x.2 / :x.6 format!
    iface4, role4 = classify_port(0x19D1, 0x0001, "USB VID:PID=19D1:0001 SER=000000000001 LOCATION=1-2.1:x.4")
    iface2, role2 = classify_port(0x19D1, 0x0001, "USB VID:PID=19D1:0001 SER=000000000001 LOCATION=1-2.1:x.2")
    iface6, role6 = classify_port(0x19D1, 0x0001, "USB VID:PID=19D1:0001 SER=000000000001 LOCATION=1-2.1:x.6")
    iface8, role8 = classify_port(0x19D1, 0x0001, "USB VID:PID=19D1:0001 SER=000000000001 LOCATION=1-2.1:x.8")
    assert (iface4, role4) == ("MI_04", "diag_forbidden")
    assert (iface2, role2) == ("MI_02", "at_primary")
    assert (iface6, role6) == ("MI_06", "at_secondary")
    assert (iface8, role8) == ("MI_08", "airm2m_other")

    ports = [
        PortCandidate("COM4", "USB Serial", "USB VID:PID=19D1:0001 SER=1 LOCATION=1-2.1:x.4", 0x19D1, 0x0001, "1", iface4, role4),
        PortCandidate("COM6", "USB Serial", "USB VID:PID=19D1:0001 SER=1 LOCATION=1-2.1:x.2", 0x19D1, 0x0001, "1", iface2, role2),
        PortCandidate("COM9", "FTDI USB", "USB VID:PID=0403:6001", 0x0403, 0x6001, "9", None, "unknown"),
    ]
    chosen = select_at_port(None, candidates=ports)
    assert chosen.device == "COM6"

    # COM4, Windows device alias \\.\COM4, unenumerated COM99, and non-AirM2M COM9 must ALL be blocked!
    for bad_port in ("COM4", r"\\.\COM4", "COM99", "COM9"):
        with pytest.raises(Air4GError) as exc_info:
            select_at_port(bad_port, candidates=ports)
        assert exc_info.value.code == ErrorCode.PORT_FORBIDDEN

    # Unverified interface MI_08 must NOT be auto-selected
    with pytest.raises(Air4GError) as exc_unv:
        select_at_port(None, candidates=[PortCandidate("COM8", "", "", 0x19D1, 0x0001, "1", iface8, role8)])
    assert exc_unv.value.code == ErrorCode.MODEM_DISCONNECTED


def test_default_lan_bind_with_local_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AIR4G_HOST", "AIR4G_HTTP_PORT", "AIR4G_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    cfg = Settings(data_dir=tmp_path)
    client = DaemonClient(cfg)
    assert cfg.host == "0.0.0.0"
    assert client.base_url == "http://127.0.0.1:8780"
    with patch("air4g.client.subprocess.Popen") as spawn:
        client._spawn_detached_daemon()
    cmd = spawn.call_args.args[0]
    assert cmd[cmd.index("--host") + 1] == "0.0.0.0"


def test_cross_datadir_hardware_lock_and_ipv6_url(tmp_path: Path) -> None:
    from air4g.modem import InstanceLock

    cfg_v6 = Settings(host="::1", port=8780)
    assert cfg_v6.base_url == "http://[::1]:8780"

    shared_lock = tmp_path / "hw.lock"
    l1 = InstanceLock(shared_lock)
    l2 = InstanceLock(shared_lock)
    l1.acquire()
    try:
        with pytest.raises(Air4GError) as exc_info:
            l2.acquire()
        assert exc_info.value.code == ErrorCode.INSTANCE_LOCKED
    finally:
        l1.release()


def test_modem_storage_and_mqtt_events_without_http(tmp_path: Path) -> None:
    async def run() -> None:
        sim = SimulatedAir780E()
        cfg = Settings(data_dir=tmp_path, hardware_lock_path=tmp_path / "hw.lock")
        store = StateStore(cfg.db_path)
        modem = Air780EModem(cfg, store, transport_factory=lambda: ("COM_SIM", sim.transport))
        try:
            await modem.start()
            q = modem.subscribe_events()
            result = await modem.mqtt_publish("topic", "hello")
            event = q.get_nowait()
            assert event == store.list_events(limit=1)[0]
            assert event["kind"] == "mqtt.outbound"
            assert event["payload"]["mqtt_message_id"] == result["id"]
            assert "_event" not in result

            sim.transport.feed(b'+MSUB: "topic",3 byte,a\x00b\r\n')
            received = await asyncio.wait_for(q.get(), timeout=1)
            persisted = store.list_events(limit=1)[0]
            assert received["kind"] == "mqtt.inbound"
            assert received["id"] == persisted["id"]
            assert received["created_at"] == persisted["created_at"]
            assert received["payload"]["payload_b64"] == "YQBi"
            modem.unsubscribe_events(q)
        finally:
            await modem.stop()
            store.close()

    asyncio.run(run())


def test_net_light_keep_mode_does_not_mutate_led(tmp_path: Path) -> None:
    async def run() -> None:
        sim = SimulatedAir780E()
        sim.net_light_enabled = 1
        cfg = Settings(
            data_dir=tmp_path / "data_keep",
            hardware_lock_path=tmp_path / "hw_keep.lock",
            net_light_mode="keep",
            allow_test_hosts=True,
        )
        store = StateStore(cfg.db_path)
        modem = Air780EModem(cfg, store, transport_factory=lambda: ("COM_TEST", sim.transport))
        try:
            await modem.start()
            assert "AT+CNETLIGHT=0" not in sim.command_history
            assert "AT+CNETLIGHT=1" not in sim.command_history
            assert modem._net_light_enabled is True
            status = await modem.get_status(include_host_rndis=False)
            assert status["net_light_enabled"] is True
            assert status["net_light_default_mode"] == "keep"
        finally:
            await modem.stop()
            store.close()

    asyncio.run(run())


def test_full_gateway_rest_mcp_harvest_wait_and_sandboxes(tmp_path: Path) -> None:
    async def run() -> None:
        sim = SimulatedAir780E()
        # Preload 1 stranded message in ME and 1 in SM before startup
        sim.preload_sms("ME", 1, "10086", "尊敬的客户，您本月流量充足。")
        sim.preload_sms("SM", 2, "+8613811112222", "【OpenAI】您的登录验证码是 918273。")

        # 本用例验证显式回环监听时的 Host 检查，默认局域网监听不触发该中间件。
        cfg = Settings(host="127.0.0.1", data_dir=tmp_path / "data", hardware_lock_path=tmp_path / "hw.lock")
        store = StateStore(cfg.db_path)
        modem = Air780EModem(cfg, store, transport_factory=lambda: ("COM_SIM", sim.transport))
        await modem.start()

        app = create_app(cfg, modem=modem, store=store)
        transport = httpx.ASGITransport(app=app)
        try:
            # Allow initial background harvest task to complete
            await asyncio.sleep(0.25)
            assert len(sim.me_slots) == 0
            assert len(sim.sm_slots) == 0

            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8780") as ac:
                # 1. DNS-rebinding Host header protection
                bad_host = await ac.get("/api/health", headers={"Host": "evil.attacker.com"})
                assert bad_host.status_code == 403

                # 2. Harvested SMS & OTP available
                sms_res = (await ac.get("/api/sms")).json()
                assert sms_res["ok"] is True
                assert sms_res["total"] == 2
                otps = [m["otp_code"] for m in sms_res["items"] if m["otp_code"]]
                assert "918273" in otps

                # 3. Event-driven wait_for_sms woken up by live +CMTI URC!
                async def delayed_incoming() -> None:
                    await asyncio.sleep(0.12)
                    sim.push_incoming_sms_cmti(7, "10690099", "【GitHub】认证码 556677，5分钟内有效。")

                pusher = asyncio.create_task(delayed_incoming())
                wait_resp = await ac.post("/api/sms/wait", json={"keyword": "GitHub", "timeout_sec": 5.0})
                await pusher
                wait_json = wait_resp.json()
                assert wait_json["ok"] is True
                assert wait_json["sms"]["otp_code"] == "556677"

                # 4. Outbound SMS with idempotency_key deduplication
                s1 = (
                    await ac.post(
                        "/api/sms/send",
                        json={"to": "10086", "text": "CXLL", "idempotency_key": "idem-1"},
                    )
                ).json()
                assert s1["ok"] is True
                assert s1["sms"]["status"] == "sent"
                s2 = (
                    await ac.post(
                        "/api/sms/send",
                        json={"to": "10086", "text": "CXLL", "idempotency_key": "idem-1"},
                    )
                ).json()
                assert s2["sms"]["id"] == s1["sms"]["id"]
                assert s2["sms"]["deduplicated"] is True

                # 5. Flash FS sandbox: block .nvm / traversal, allow flat ai_*
                for forbidden in ("cemmcomminfo.nvm", "../plat_config", "ai_hack.nvm", "sub/ai_note.txt"):
                    r_bad = await ac.post("/api/fs/write", json={"filename": forbidden, "content": "x"})
                    assert r_bad.status_code == 403
                    assert r_bad.json()["error"]["code"] == "SANDBOX_VIOLATION"

                r_ok = (await ac.post("/api/fs/write", json={"filename": "ai_state.json", "content": '{"k":1}'})).json()
                assert r_ok["ok"] is True
                r_rd = (await ac.get("/api/fs/ai_state.json")).json()
                assert r_rd["content"] == '{"k":1}'

                # 6. Read-only AT whitelist: allow AT+CSQ, AT+CNETLIGHT?, AT+SLEDS?; block mutating AT+CNMI / AT+CNETLIGHT=0
                at_ok = (await ac.post("/api/at", json={"command": "AT+CSQ"})).json()
                assert at_ok["ok"] is True
                at_nl_q = (await ac.post("/api/at", json={"command": "AT+CNETLIGHT?"})).json()
                assert at_nl_q["ok"] is True
                at_sleds = (await ac.post("/api/at", json={"command": "AT+SLEDS?"})).json()
                assert at_sleds["ok"] is True
                at_bad = await ac.post("/api/at", json={"command": "AT+CNMI=1,2,0,0,0"})
                assert at_bad.status_code == 403
                at_nl_bad = await ac.post("/api/at", json={"command": "AT+CNETLIGHT=0"})
                assert at_nl_bad.status_code == 403

                # 6b. NET_STATUS LED auto-off at startup + REST/MCP toggle & AT&W persistence
                assert "AT+CNETLIGHT=0" in sim.command_history
                assert sim.net_light_enabled == 0
                nl_status = (await ac.get("/api/hardware/net-light")).json()
                assert nl_status["ok"] is True
                assert nl_status["net_light_enabled"] is False
                assert len(nl_status["leds_timing"]) == 3
                nl_on = (await ac.post("/api/hardware/net-light", json={"enabled": True, "save": False})).json()
                assert nl_on["ok"] is True and nl_on["net_light_enabled"] is True and nl_on["saved"] is False
                assert sim.net_light_enabled == 1
                nl_off_rpc = (
                    await ac.post(
                        "/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": 90,
                            "method": "tools/call",
                            "params": {"name": "set_net_light", "arguments": {"enabled": False, "save": True}},
                        },
                    )
                ).json()
                assert nl_off_rpc["result"]["isError"] is False
                assert nl_off_rpc["result"]["structuredContent"]["net_light_enabled"] is False
                assert nl_off_rpc["result"]["structuredContent"]["saved"] is True
                assert sim.net_light_enabled == 0
                assert sim.nv_saved_count >= 1

                # 7. MCP Streamable HTTP JSON-RPC endpoint (`POST /mcp`)
                init_rpc = (
                    await ac.post(
                        "/mcp",
                        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                    )
                ).json()
                assert init_rpc["result"]["serverInfo"]["name"] == "air4g"

                tools_rpc = (await ac.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).json()
                tool_names = {t["name"] for t in tools_rpc["result"]["tools"]}
                assert {"get_capabilities", "get_status", "send_sms", "wait_for_sms", "get_cell_location", "cellular_http_request"} <= tool_names

                loc_rpc = (
                    await ac.post(
                        "/mcp",
                        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_cell_location", "arguments": {}}},
                    )
                ).json()
                assert loc_rpc["result"]["isError"] is False
                assert loc_rpc["result"]["structuredContent"]["latitude"] == pytest.approx(31.2304000)

                http_rpc = (
                    await ac.post(
                        "/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "cellular_http_request", "arguments": {"url": "http://example.com/test"}},
                        },
                    )
                ).json()
                assert http_rpc["result"]["structuredContent"]["body_text"] == "hello-from-4g!!"

                # 8. MCP route-traversal '../sms/1' on flash_fs and HTTP 422 validation error reporting!
                trav_rpc = (
                    await ac.post(
                        "/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {"name": "flash_fs", "arguments": {"action": "delete", "filename": "../sms/1"}},
                        },
                    )
                ).json()
                assert trav_rpc["result"]["isError"] is True
                assert trav_rpc["result"]["structuredContent"]["error"]["code"] == "SANDBOX_VIOLATION"
                # Ensure SMS #1 was NOT deleted!
                assert (await ac.get("/api/sms/1")).status_code == 200

                val_err_rpc = (
                    await ac.post(
                        "/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": 6,
                            "method": "tools/call",
                            "params": {"name": "send_sms", "arguments": {}},
                        },
                    )
                ).json()
                assert val_err_rpc["result"]["isError"] is True

                # 漏传 content 时不能把原文件覆盖成空文件。
                missing_content = await ac.post("/mcp", json={
                    "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                    "params": {"name": "flash_fs", "arguments": {"action": "write", "filename": "ai_state.json"}},
                })
                assert missing_content.json()["result"]["isError"] is True
                assert sim.fs_files["ai_state.json"] == b'{"k":1}'

                # 9. Bracketed IPv6 Host header [::1]:8780 accepted!
                v6_health = await ac.get("/api/health", headers={"Host": "[::1]:8780"})
                assert v6_health.status_code == 200

                # 10. Multipart SMS where part 1 arrived BEFORE wait_for_sms and part 2 completes DURING wait_for_sms!
                long_txt = "【长信认证】" + ("填充正文内容" * 13) + "动态码 314159，请查收。"
                mp_parts = encode_submit_pdus("13800138000", long_txt, udh_ref=0x99)
                assert len(mp_parts) == 2
                sim.sm_slots[11] = _build_deliver_pdu_from_submit(mp_parts[0].pdu_hex, sender="10697777")
                await ac.post("/api/sms/sync")  # Part 1 ingested as 'assembling' BEFORE wait_for_sms starts!

                async def push_part2() -> None:
                    await asyncio.sleep(0.12)
                    sim.sm_slots[12] = _build_deliver_pdu_from_submit(mp_parts[1].pdu_hex, sender="10697777")
                    sim.transport.feed(b'\r\n+CMTI: "SM",12\r\n')

                t_p2 = asyncio.create_task(push_part2())
                w_mp = (await ac.post("/api/sms/wait", json={"keyword": "长信认证", "timeout_sec": 5.0})).json()
                await t_p2
                assert w_mp["ok"] is True
                assert w_mp["sms"]["complete"] is True
                assert w_mp["sms"]["otp_code"] == "314159"
        finally:
            await modem.stop()
            store.close()

    asyncio.run(run())


def test_net_light_keep_mode_does_not_mutate_led(tmp_path: Path) -> None:
    async def run() -> None:
        sim = SimulatedAir780E()
        sim.net_light_enabled = 1
        cfg = Settings(
            data_dir=tmp_path / "data_keep",
            hardware_lock_path=tmp_path / "hw_keep.lock",
            net_light_mode="keep",
            allow_test_hosts=True,
        )
        store = StateStore(cfg.db_path)
        modem = Air780EModem(cfg, store, transport_factory=lambda: ("COM_TEST", sim.transport))
        try:
            await modem.start()
            assert "AT+CNETLIGHT=0" not in sim.command_history
            assert "AT+CNETLIGHT=1" not in sim.command_history
            assert modem._net_light_enabled is True
            status = await modem.get_status(include_host_rndis=False)
            assert status["net_light_enabled"] is True
            assert status["net_light_default_mode"] == "keep"
        finally:
            await modem.stop()
            store.close()

    asyncio.run(run())

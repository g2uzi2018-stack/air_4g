"""High-level Air780E business orchestrator, SMS harvester, 4G network tools, and sandboxes."""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import re
import sys
import time
import urllib.parse
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .at_channel import AtChannel, PySerialTransport, SerialTransport, UrcEvent, validate_no_control_chars
from .config import Settings
from .discovery import discover_serial_ports, inspect_host_rndis, select_at_port
from .errors import Air4GError, ErrorCode
from .pdu import (
    decode_pdu,
    encode_submit_pdus,
    format_pdp_ipv6,
    parse_cmgl_pdu_records,
)
from .store import StateStore

logger = logging.getLogger("air4g.modem")

_SANDBOX_FILE_RE = re.compile(r"^ai_[A-Za-z0-9._-]{1,28}$")
# EC618 AT manual §11.2 / §11.4 single-call limit for AT+FSWRITE / AT+FSREAD is 10240 bytes.
_MAX_SANDBOX_FILE_BYTES = 10240

SAFE_READONLY_AT_WHITELIST: frozenset[str] = frozenset(
    cmd.upper()
    for cmd in (
        "AT",
        "ATI",
        "AT&V",
        "AT+VER",
        "AT+CGMI",
        "AT+CGMM",
        "AT+CGMR",
        "AT+CGSN",
        "AT+CIMI",
        "AT+ICCID",
        "AT+CNUM",
        "AT+CPIN?",
        "AT+CSQ",
        "AT+CESQ",
        "AT+COPS?",
        "AT+CREG?",
        "AT+CGREG?",
        "AT+CEREG?",
        "AT+CGACT?",
        "AT+CGDCONT?",
        "AT+CGPADDR",
        "AT+CGCONTRDP",
        "AT+CCLK?",
        "AT+CTZU?",
        "AT+CBC",
        "AT+ECADC=ALL",
        "AT+ECADC=TEMP",
        "AT+ECADC=VBAT",
        "AT+ECBCINFO",
        "AT+ECBAND?",
        "AT+ECFREQ?",
        "AT+RNDISCALL?",
        "AT+ECNETCFG?",
        "AT+ECNETDEVCTL?",
        "AT+SETUSB?",
        "AT+CPMS?",
        "AT+CMGF?",
        "AT+CSCA?",
        "AT+CNMI?",
        "AT+CSMS?",
        "AT+CIPSTATUS",
        "AT+CIPMUX?",
        "AT+SAPBR=2,1",
        "AT+MQTTSTATU",
        "AT+CDNSCFG?",
        "AT+CNTP?",
        "AT+CNETLIGHT?",
        "AT+SLEDS?",
        "AT+FSMEM",
        "AT+CFUN?",
        "AT+CMEE?",
    )
)

CARRIER_MAP: dict[str, str] = {
    "46000": "China Mobile (中国移动)",
    "46002": "China Mobile (中国移动)",
    "46004": "China Mobile (中国移动)",
    "46007": "China Mobile (中国移动)",
    "46008": "China Mobile (中国移动)",
    "46001": "China Unicom (中国联通)",
    "46006": "China Unicom (中国联通)",
    "46009": "China Unicom (中国联通)",
    "46003": "China Telecom (中国电信)",
    "46005": "China Telecom (中国电信)",
    "46011": "China Telecom (中国电信)",
    "46015": "China Broadnet (中国广电)",
}


class InstanceLock:
    """System-wide OS exclusive lockfile preventing dual-process MI_02/MI_06 collisions on the host."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._fh: Any = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        fh = os.fdopen(fd, "r+b")
        try:
            fh.seek(0)
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fh.seek(0)
            fh.truncate()
            fh.write(f"{os.getpid()}\n".encode("ascii"))
            fh.flush()
            self._fh = fh
        except OSError as exc:
            fh.close()
            raise Air4GError(
                ErrorCode.INSTANCE_LOCKED,
                f"Another air4g daemon already holds hardware lock {self.path}. "
                "Connect via its HTTP/MCP client instead of starting a second hardware owner.",
                http_status=409,
            ) from exc

    def release(self) -> None:
        fh = self._fh
        self._fh = None
        if fh is None:
            return
        try:
            if sys.platform == "win32":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        finally:
            try:
                fh.close()
            except Exception:
                pass


class Air780EModem:
    """Single-owner Air780E controller serializing multi-command flows & continuous SMS harvesting."""

    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        *,
        transport_factory: Any = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self._instance_lock = InstanceLock(settings.lock_path)
        self._op_lock = asyncio.Lock()
        self._sms_cond = asyncio.Condition()

        self._loop: asyncio.AbstractEventLoop | None = None
        self._urc_queue: asyncio.Queue[UrcEvent] = asyncio.Queue()
        self._harvest_event = asyncio.Event()
        self._reconnect_event = asyncio.Event()
        self._stopping = False

        self._sse_subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._at_audit_ring: deque[dict[str, Any]] = deque(maxlen=200)

        self._initialized: bool = False
        self._identity: dict[str, Any] = {}
        self._sms_policy_verified: bool = False
        self._sms_policy_detail: str = "uninitialized"
        self._sim_storage: dict[str, int] = {"sm_used": 0, "sm_total": 60, "me_used": 0, "me_total": 10}
        self._last_harvest_at: str | None = None
        self._last_harvest_epoch: float = 0.0
        self._udh_ref_counter: int = int(time.time()) & 0xFF
        self._net_light_enabled: bool | None = None
        self._mqtt_state: dict[str, Any] = {"connected": False, "host": None, "port": None, "topics": []}

        if transport_factory is None:
            transport_factory = self._default_transport_factory

        self.channel = AtChannel(
            transport_factory,
            on_urc=self._on_urc_from_thread,
            on_audit=self._on_audit_from_thread,
            on_disconnect=self._on_disconnect_from_thread,
        )
        self._bg_tasks: list[asyncio.Task[Any]] = []

    @property
    def ready(self) -> bool:
        return self.channel.connected and self._initialized

    def _default_transport_factory(self) -> tuple[str, SerialTransport]:
        candidate = select_at_port(self.settings.serial_port)
        return candidate.device, PySerialTransport(candidate.device, self.settings.baudrate)

    async def start(self) -> None:
        self._instance_lock.acquire()
        try:
            # Run crash recovery ONLY AFTER acquiring the system-wide hardware InstanceLock!
            self.store.recover_interrupted_outbound()
        except Exception:
            self._instance_lock.release()
            raise
        self._loop = asyncio.get_running_loop()
        self._stopping = False

        try:
            await self._connect_and_initialize()
        except Exception as exc:
            logger.warning("Initial modem connect/init failed (%s); background reconnector will retry.", exc)
            self._reconnect_event.set()

        self._bg_tasks = [
            asyncio.create_task(self._urc_worker(), name="air4g-urc"),
            asyncio.create_task(self._harvest_worker(), name="air4g-harvest"),
            asyncio.create_task(self._reconnect_worker(), name="air4g-reconnect"),
        ]

    async def stop(self) -> None:
        self._stopping = True
        for t in self._bg_tasks:
            t.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._bg_tasks.clear()
        try:
            await self.channel.close()
        finally:
            self._instance_lock.release()

    def subscribe_events(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=128)
        self._sse_subscribers.add(q)
        return q

    def unsubscribe_events(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._sse_subscribers.discard(q)

    def _broadcast_event(self, ev: dict[str, Any]) -> None:
        for q in list(self._sse_subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(ev)
            except asyncio.QueueFull:
                pass

    def _emit_store_event(
        self, kind: str, summary: str, payload: dict[str, Any] | None = None, *, severity: str = "info"
    ) -> dict[str, Any]:
        ev = self.store.record_event(kind, summary, payload, severity=severity)
        self._broadcast_event(ev)
        return ev

    def _on_urc_from_thread(self, ev: UrcEvent) -> None:
        if self._loop is not None and not self._stopping:
            self._loop.call_soon_threadsafe(self._urc_queue.put_nowait, ev)

    def _on_audit_from_thread(self, rec: dict[str, Any]) -> None:
        rec["ts"] = time.time()
        self._at_audit_ring.append(rec)

    def _on_disconnect_from_thread(self, gen: int, reason: str) -> None:
        if self._loop is not None and not self._stopping:
            self._loop.call_soon_threadsafe(self._handle_disconnect_async, gen, reason)

    def _handle_disconnect_async(self, gen: int, reason: str) -> None:
        self._initialized = False
        self._sms_policy_verified = False
        self._mqtt_state = {"connected": False, "host": None, "port": None, "topics": []}
        self._emit_store_event(
            "modem.disconnected",
            f"串口连接断开 (gen={gen}): {reason}",
            {"generation": gen, "reason": reason},
            severity="warning",
        )
        self._reconnect_event.set()

    async def _connect_and_initialize(self) -> None:
        async with self._op_lock:
            self._initialized = False
            self._sms_policy_verified = False
            gen = await self.channel.open()
            try:
                await self.channel.execute("ATE0", timeout=2.0)
                await self.channel.execute("AT+CMEE=1", timeout=2.0)
                # Enable explicit +FSREAD: header line so fixed-byte file payloads never collide with URCs!
                try:
                    await self.channel.execute("AT+FSREADHEAD=1", timeout=2.0)
                except Exception:
                    pass
                await self._apply_net_light_policy_locked()

                cgmi = await self._query_single_value("AT+CGMI", "+CGMI:")
                cgmm = await self._query_single_value("AT+CGMM", "+CGMM:")
                cgmr = await self._query_single_value("AT+CGMR", "+CGMR:")
                imei_resp = await self.channel.execute("AT+CGSN", timeout=2.0)
                imei = next((ln.strip() for ln in imei_resp.lines if ln.strip().isdigit()), "")

                imsi = ""
                iccid = ""
                csca = ""
                cpin = "UNKNOWN"
                sim_ready = False
                try:
                    cpin_val = await self._query_single_value("AT+CPIN?", "+CPIN:")
                    cpin = cpin_val or "UNKNOWN"
                    sim_ready = cpin.upper() == "READY"
                    if sim_ready:
                        imsi_resp = await self.channel.execute("AT+CIMI", timeout=2.0)
                        imsi = next((ln.strip() for ln in imsi_resp.lines if ln.strip().isdigit()), "")
                        iccid = await self._query_single_value("AT+ICCID", "+ICCID:")
                        csca_raw = await self._query_single_value("AT+CSCA?", "+CSCA:")
                        csca = csca_raw.split(",")[0].strip('" ') if csca_raw else ""
                except Air4GError as exc:
                    if not sim_ready:
                        cpin = f"ERROR ({exc.message})"
                    else:
                        logger.warning("SIM identity query failed: %s", exc)

                self._identity = {
                    "manufacturer": cgmi.strip('" ') or "AirM2M",
                    "model": cgmm.strip('" ') or "Air780E",
                    "firmware": cgmr.strip('" '),
                    "imei": imei,
                    "imsi": imsi,
                    "iccid": iccid.strip('" '),
                    "smsc": csca,
                    "sim_pin_state": cpin,
                    "serial_port": self.channel.port_name,
                    "generation": gen,
                }

                if not sim_ready:
                    self._sms_policy_verified = False
                    self._sms_policy_detail = f"SIM not ready ({cpin})"
                    raise Air4GError(
                        ErrorCode.SIM_NOT_READY,
                        f"SIM card is not ready yet ({cpin}); deferring initialization for retry.",
                        retryable=True,
                        http_status=503,
                    )

                await self._configure_and_verify_sms_policy_locked()
                self._initialized = True
                self._emit_store_event(
                    "modem.connected",
                    f"已连接 {self._identity['model']} ({self.channel.port_name}, {self._identity['firmware']})",
                    {**self._identity, "sms_policy_verified": self._sms_policy_verified},
                )
                self._harvest_event.set()
            except Exception:
                self._initialized = False
                await self.channel.close()
                raise

    async def _apply_net_light_policy_locked(self) -> None:
        """Apply startup NET_STATUS LED policy (AIR4G_NET_LIGHT=off|on|keep; default off)."""
        mode = (self.settings.net_light_mode or "off").strip().lower()
        try:
            if mode in ("off", "on"):
                target = 0 if mode == "off" else 1
                await self.channel.execute(f"AT+CNETLIGHT={target}", timeout=2.0)
            raw = await self._safe_query("AT+CNETLIGHT?", "+CNETLIGHT:")
            parsed = self._parse_cnetlight(raw)
            self._net_light_enabled = parsed
        except Exception as exc:
            logger.warning("Failed to apply NET_STATUS LED policy (%s): %s", mode, exc)

    async def _configure_and_verify_sms_policy_locked(self) -> None:
        await self.channel.execute("AT+CMGF=0", timeout=2.0)
        await self.channel.execute('AT+CPMS="SM","SM","SM"', timeout=3.0)
        await self.channel.execute("AT+CNMI=2,1,0,0,0", timeout=3.0)

        cmgf_q = await self._query_single_value("AT+CMGF?", "+CMGF:")
        cpms_q = await self._query_single_value("AT+CPMS?", "+CPMS:")
        cnmi_q = await self._query_single_value("AT+CNMI?", "+CNMI:")

        self._parse_cpms_status(cpms_q)
        cmgf_ok = cmgf_q.strip() == "0"
        # Verify ALL THREE storage parameters (<mem1>,<mem2>,<mem3>) are set to "SM"
        quoted_mems = re.findall(r'"([A-Za-z]+)"', cpms_q.upper())
        cpms_ok = len(quoted_mems) >= 3 and all(m == "SM" for m in quoted_mems[:3])
        cnmi_ok = [p.strip() for p in cnmi_q.split(",")[:2]] == ["2", "1"]

        self._sms_policy_verified = bool(cmgf_ok and cpms_ok and cnmi_ok)
        self._sms_policy_detail = f"CMGF={cmgf_q}; CPMS={cpms_q}; CNMI={cnmi_q}"
        if not self._sms_policy_verified:
            logger.warning("SMS reception policy verification mismatch: %s", self._sms_policy_detail)
            raise Air4GError(
                ErrorCode.AT_ERROR,
                f"Failed to verify safe SMS reception policy on modem: {self._sms_policy_detail}",
                retryable=True,
            )

    def _parse_cpms_status(self, cpms_val: str) -> None:
        m = re.match(r'^"([A-Z]+)"\s*,\s*(\d+)\s*,\s*(\d+)', cpms_val.strip())
        if m:
            mem, used, total = m.group(1), int(m.group(2)), int(m.group(3))
            if mem == "SM":
                self._sim_storage["sm_used"] = used
                self._sim_storage["sm_total"] = total
            elif mem == "ME":
                self._sim_storage["me_used"] = used
                self._sim_storage["me_total"] = total

    async def _notify_committed_sms(self, msg: dict[str, Any]) -> None:
        ev = msg.pop("_event", None)
        if ev is not None:
            self._broadcast_event(ev)
        async with self._sms_cond:
            self._sms_cond.notify_all()

    async def _urc_worker(self) -> None:
        while not self._stopping:
            ev = await self._urc_queue.get()
            try:
                if ev.kind == "cmti":
                    self._harvest_event.set()
                elif ev.kind == "cmt" and ev.payload_text:
                    m = re.search(r",\s*(\d+)\s*$", ev.header)
                    tpdu_len = int(m.group(1)) if m else None
                    decoded = decode_pdu(ev.payload_text, expected_tpdu_len=tpdu_len)
                    msg, notify = self.store.ingest_inbound_pdu(decoded, storage="CMT", sim_index=None)
                    if notify:
                        await self._notify_committed_sms(msg)
                elif ev.kind == "msub":
                    m = re.match(r'^\+MSUB:\s*"([^"]*)"', ev.header)
                    topic = m.group(1) if m else "unknown"
                    b64 = base64.b64encode(ev.payload_bytes).decode("ascii") if ev.payload_bytes else None
                    rec = self.store.record_mqtt_message(
                        "inbound",
                        topic,
                        ev.payload_text or "",
                        payload_b64=b64,
                    )
                    # 复用本次入库的事件 ID 和时间，实时下行仍携带完整消息。
                    event = rec.pop("_event")
                    self._broadcast_event({**event, "payload": {**event["payload"], **rec}})
                else:
                    hdr = ev.header
                    if hdr in ("CLOSED", "+PDP: DEACT") or hdr.startswith("+PDP: DEACT"):
                        if self._mqtt_state.get("connected"):
                            self._mqtt_state["connected"] = False
                        self._emit_store_event("network.urc", f"连接/承载关闭: {hdr}", {"urc": hdr}, severity="warning")
                    elif hdr.startswith(("RING", "+CLIP:", "NO CARRIER")):
                        self._emit_store_event("call.urc", f"语音/呼叫 URC: {hdr}", {"urc": hdr})
                    elif hdr.startswith(("+CEREG:", "+CGREG:", "+CREG:")):
                        self._emit_store_event("network.urc", f"网络状态变化: {hdr}", {"urc": hdr})
                    elif hdr.startswith("+NITZ:"):
                        self._emit_store_event("clock.nitz", f"基站授时同步: {hdr}", {"urc": hdr})
            except Exception as exc:
                logger.exception("Error processing URC %s: %s", ev, exc)

    async def _harvest_worker(self) -> None:
        while not self._stopping:
            try:
                try:
                    await asyncio.wait_for(self._harvest_event.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    pass

                flushed = self.store.flush_expired_multipart()
                if flushed:
                    for dto in flushed:
                        await self._notify_committed_sms(dto)

                # 离线也消费本次唤醒，避免一直空转。初始化成功会重新触发扫描。
                requested = self._harvest_event.is_set()
                self._harvest_event.clear()
                if self.ready and (
                    requested or self._last_harvest_at is None
                    or time.time() - self._last_harvest_epoch >= self.settings.harvest_interval_sec
                ):
                    await self.sync_sim_sms()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Background SMS harvest cycle error: %s", exc)
                await asyncio.sleep(2.0)

    async def _reconnect_worker(self) -> None:
        backoff = 1.5
        while not self._stopping:
            await self._reconnect_event.wait()
            if self._stopping:
                return
            if self.ready:
                self._reconnect_event.clear()
                backoff = 1.5
                continue
            try:
                await asyncio.sleep(backoff)
                await self._connect_and_initialize()
                self._reconnect_event.clear()
                backoff = 1.5
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Modem reconnect attempt failed (%s); retrying...", exc)
                backoff = min(10.0, backoff * 1.6)

    async def _read_single_slot_pdu_locked(self, sim_idx: int) -> tuple[int | None, str] | None:
        """Re-read a single SIM slot via AT+CMGR=<idx> if bulk AT+CMGL encountered truncation."""
        resp = await self.channel.execute(f"AT+CMGR={sim_idx}", timeout=4.0)
        hdr_re = re.compile(r"^\+CMGR:\s*(\d+)\s*,(?:[^,]*),\s*(\d+)\s*$")
        for i, ln in enumerate(resp.lines):
            m = hdr_re.match(ln.strip())
            if m and i + 1 < len(resp.lines):
                cand_hex = resp.lines[i + 1].strip().upper()
                if cand_hex and all(c in "0123456789ABCDEF" for c in cand_hex):
                    return int(m.group(2)), cand_hex
        return None

    async def sync_sim_sms(self) -> dict[str, Any]:
        """Atomically scan ME and SM storages, persist new PDUs to SQLite, notify waiters immediately, and delete slots."""
        async with self._op_lock:
            self._ensure_ready_locked()
            harvested_count = 0
            deleted_count = 0
            delete_errors: list[str] = []
            new_messages: list[dict[str, Any]] = []

            try:
                await self.channel.execute("AT+CMGF=0", timeout=2.0)
                for storage in ("ME", "SM"):
                    cpms_resp = await self.channel.execute(f'AT+CPMS="{storage}","{storage}","SM"', timeout=3.0)
                    for ln in cpms_resp.lines:
                        if ln.startswith("+CPMS:"):
                            nums = re.findall(r"\d+", ln)
                            if len(nums) >= 2:
                                prefix = "me" if storage == "ME" else "sm"
                                self._sim_storage[f"{prefix}_used"] = int(nums[0])
                                self._sim_storage[f"{prefix}_total"] = int(nums[1])

                    cmgl_resp = await self.channel.execute("AT+CMGL=4", timeout=8.0)
                    records = parse_cmgl_pdu_records(cmgl_resp.lines)
                    for sim_idx, sim_stat, tpdu_len, pdu_hex in records:
                        decoded = decode_pdu(pdu_hex, expected_tpdu_len=tpdu_len)
                        if decoded.truncated:
                            reread = await self._read_single_slot_pdu_locked(sim_idx)
                            if reread is not None:
                                decoded = decode_pdu(reread[1], expected_tpdu_len=reread[0])
                        if decoded.truncated:
                            # Never delete a SIM slot whose serial read appears truncated!
                            logger.warning(
                                "Skipping deletion of %s slot %d due to truncated PDU (%s)",
                                storage,
                                sim_idx,
                                decoded.decode_error,
                            )
                            continue

                        msg, notify = self.store.ingest_inbound_pdu(
                            decoded, storage=storage, sim_index=sim_idx, sim_stat=sim_stat
                        )
                        harvested_count += 1
                        if notify:
                            # Notify waiters & SSE immediately upon SQLite commit, independent of subsequent CMGD!
                            await self._notify_committed_sms(msg)
                            new_messages.append(msg)

                        if not self.settings.keep_sms_on_sim:
                            try:
                                await self.channel.execute(f"AT+CMGD={sim_idx}", timeout=4.0)
                                deleted_count += 1
                                prefix = "me" if storage == "ME" else "sm"
                                self._sim_storage[f"{prefix}_used"] = max(0, self._sim_storage[f"{prefix}_used"] - 1)
                            except Air4GError as del_err:
                                logger.warning("AT+CMGD=%d on %s failed: %s", sim_idx, storage, del_err.message)
                                delete_errors.append(f"{storage}[{sim_idx}]: {del_err.message}")
            finally:
                if self.channel.connected:
                    try:
                        await self.channel.execute('AT+CPMS="SM","SM","SM"', timeout=3.0)
                    except Exception as restore_exc:
                        logger.error("Failed to restore AT+CPMS=SM,SM,SM: %s", restore_exc)
                        self._sms_policy_verified = False

            self._last_harvest_epoch = time.time()
            self._last_harvest_at = datetime.now(timezone.utc).isoformat()

        return {
            "harvested_segments": harvested_count,
            "deleted_sim_slots": deleted_count,
            "delete_errors": delete_errors,
            "new_messages": new_messages,
            "sim_storage": dict(self._sim_storage),
            "last_harvest_at": self._last_harvest_at,
        }

    async def send_sms(
        self,
        to: str,
        text: str,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Encode and send single or multipart SMS in PDU mode with crash-safe per-segment tracking."""
        validate_no_control_chars(to, "recipient")
        if idempotency_key is not None:
            validate_no_control_chars(idempotency_key, "idempotency_key")

        async with self._op_lock:
            self._udh_ref_counter = (self._udh_ref_counter + 1) & 0xFF
            parts = encode_submit_pdus(to, text, udh_ref=self._udh_ref_counter)

            # Check existing non-retryable idempotency hit even while disconnected
            msg_record, already_existed = self.store.create_outbound_sms(
                to, text, parts, idempotency_key=idempotency_key
            )
            if already_existed:
                return {**msg_record, "deduplicated": True}

            msg_id = int(msg_record["id"])
            op_id = f"sms_{msg_id}"
            sent_parts = 0
            unknown_error: Air4GError | None = None
            fail_error: Air4GError | None = None

            try:
                # Verify modem readiness BEFORE writing any PDU; if offline, record failed (safe to retry later!)
                self._ensure_ready_locked()
                await self.channel.execute("AT+CMGF=0", timeout=2.0)

                for part in parts:
                    try:
                        resp = await self.channel.execute_prompt(
                            f"AT+CMGS={part.tpdu_length}",
                            part.pdu_hex.encode("ascii"),
                            prompt=">",
                            append_ctrl_z=True,
                            on_before_payload=lambda pno=part.part_no: self.store.update_outbound_segment(
                                msg_id, pno, "submitting"
                            ),
                            prompt_timeout=5.0,
                            commit_timeout=35.0,
                        )
                        mr: int | None = None
                        for ln in resp.lines:
                            m_mr = re.search(r"\+CMGS:\s*(\d+)", ln)
                            if m_mr:
                                mr = int(m_mr.group(1))
                                break
                        if mr is None:
                            raise Air4GError(
                                ErrorCode.OUTCOME_UNKNOWN,
                                f"Modem returned OK for AT+CMGS part {part.part_no} without +CMGS:<mr> confirmation.",
                                stage="verify_cmgs_mr",
                                retryable=False,
                            )
                        self.store.update_outbound_segment(msg_id, part.part_no, "sent", mr=mr)
                        sent_parts += 1
                    except Air4GError as err:
                        if err.code == ErrorCode.OUTCOME_UNKNOWN:
                            self.store.update_outbound_segment(
                                msg_id, part.part_no, "unknown", error_detail=err.message
                            )
                            unknown_error = err
                            break
                        self.store.update_outbound_segment(
                            msg_id, part.part_no, "failed", error_detail=err.message
                        )
                        fail_error = err
                        break
            except Air4GError as pre_err:
                fail_error = pre_err
            except BaseException:
                # Cancellation or unexpected crash mid-send: settle DB state via crash recovery rules
                self.store.recover_interrupted_outbound()
                raise

            if unknown_error is not None:
                final_dto = self.store.finalize_outbound_sms(msg_id, "unknown")
                ev = final_dto.pop("_event", None)
                if ev:
                    self._broadcast_event(ev)
                unknown_error.operation_id = op_id
                unknown_error.details = {"sms": final_dto}
                raise unknown_error

            if fail_error is not None:
                status = "partial" if sent_parts > 0 else "failed"
                final_dto = self.store.finalize_outbound_sms(msg_id, status)
                ev = final_dto.pop("_event", None)
                if ev:
                    self._broadcast_event(ev)
                fail_error.operation_id = op_id
                fail_error.details = {"sms": final_dto}
                raise fail_error

            final_dto = self.store.finalize_outbound_sms(msg_id, "sent")
            ev = final_dto.pop("_event", None)
            if ev:
                self._broadcast_event(ev)
            return final_dto

    async def wait_for_sms(
        self,
        *,
        sender: str | None = None,
        keyword: str | None = None,
        since_id: int | None = None,
        include_existing_unread: bool = False,
        timeout_sec: float = 60.0,
    ) -> dict[str, Any]:
        """Race-free event-driven wait using monotonic `visible_seq` so completing multipart SMS wake immediately."""
        timeout_sec = max(0.1, min(timeout_sec, 300.0))
        deadline = time.monotonic() + timeout_sec

        explicit_since_id: int | None = since_id
        cursor_vis_seq: int | None = None
        if explicit_since_id is None:
            cursor_vis_seq = 0 if include_existing_unread else self.store.latest_visible_seq()

        unread_filter = include_existing_unread and explicit_since_id is None

        async with self._sms_cond:
            while True:
                found = self.store.find_matching_inbound_sms(
                    since_id=explicit_since_id,
                    since_visible_seq=cursor_vis_seq,
                    sender=sender,
                    keyword=keyword,
                    unread_only=unread_filter,
                )
                if found is not None:
                    return found

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Air4GError(
                        ErrorCode.WAIT_TIMEOUT,
                        f"No matching inbound SMS arrived within {timeout_sec:.1f}s.",
                        retryable=True,
                        http_status=408,
                        details={
                            "since_id": explicit_since_id,
                            "since_visible_seq": cursor_vis_seq,
                            "sender": sender,
                            "keyword": keyword,
                        },
                    )
                try:
                    await asyncio.wait_for(self._sms_cond.wait(), timeout=remaining)
                except asyncio.TimeoutError:
                    continue

    def get_capabilities(self) -> dict[str, Any]:
        online = self.ready
        sim_ready = str(self._identity.get("sim_pin_state", "")).upper() == "READY"
        imsi = str(self._identity.get("imsi", ""))
        is_telecom = imsi.startswith(("46003", "46005", "46011"))

        return {
            "device": dict(self._identity),
            "connected": online,
            "sms_policy_verified": self._sms_policy_verified,
            "capabilities": {
                "sms_send_receive": {
                    "supported": not is_telecom,
                    "available": online and sim_ready and not is_telecom,
                    "verified": self._sms_policy_verified,
                    "reason": (
                        "Air780E does not support China Telecom SMS; China Mobile/Unicom PDU SMS + UDH multipart supported."
                        if is_telecom
                        else "3GPP PDU mode (GSM-7 & UCS-2 Chinese + UDH multipart + SIM Persist-Before-Delete + OTP extractor)."
                    ),
                },
                "otp_blocking_wait": {
                    "supported": True,
                    "available": True,
                    "verified": True,
                    "reason": "Zero-polling Condition-backed wait_for_sms visible_seq cursor wakeup.",
                },
                "cellular_rndis_nic": {
                    "supported": True,
                    "available": online,
                    "verified": True,
                    "reason": "USB MI_00 RNDIS Ethernet adapter (AT+RNDISCALL) providing direct IPv4/IPv6 cellular routing.",
                },
                "net_light_control": {
                    "supported": True,
                    "available": online,
                    "verified": True,
                    "command": "AT+CNETLIGHT",
                    "default_mode": self.settings.net_light_mode,
                    "reason": (
                        "Controls software-managed NET_STATUS LED via AT+CNETLIGHT=0/1 "
                        "(optional AT&W save). Does not affect hard-wired PWR LED."
                    ),
                },
                "serving_cell_telemetry": {
                    "supported": True,
                    "available": online,
                    "verified": True,
                    "reason": "Real-time CSQ/CESQ/RSRP/RSRQ, EARFCN, PCI, CellID, TAC, LTE Bands, Chip Temp °C, VBAT mV.",
                },
                "lbs_cell_location": {
                    "supported": True,
                    "available": online and sim_ready,
                    "verified": True,
                    "reason": "AirM2M base-station geolocation (AT+CIPGSMLOC=1,1 -> latitude, longitude).",
                },
                "cellular_dns_and_ping": {
                    "supported": True,
                    "available": online and sim_ready,
                    "verified": True,
                    "reason": "4G-routed DNS resolution (AT+CDNSGIP) and ICMP Ping (AT+CIPPING) via modem IP stack.",
                },
                "cellular_http_https": {
                    "supported": True,
                    "available": online and sim_ready,
                    "verified": True,
                    "tls_verification": "modem_default_unverified",
                    "reason": "4G-routed HTTP/HTTPS client (AT+HTTPINIT/HTTPSSL/HTTPACTION/HTTPREAD) via cellular IP.",
                },
                "cellular_mqtt": {
                    "supported": True,
                    "available": online and sim_ready,
                    "verified": True,
                    "reason": "Single controlled on-module MQTT client session (AT+MCONFIG/MIPSTART/MCONNECT/MPUB/MSUB).",
                },
                "flash_fs_sandbox": {
                    "supported": True,
                    "available": online,
                    "verified": True,
                    "max_file_bytes": _MAX_SANDBOX_FILE_BYTES,
                    "reason": "On-module ~228KB flash sandboxed strictly to flat root 'ai_*' files <=10KB (protects .nvm files).",
                },
                "voice_call_volte": {
                    "supported": False,
                    "available": False,
                    "verified": True,
                    "reason": "Air780E (EC618) hardware and firmware AirM2M_780E_V1183_LTE_AT do NOT support VoLTE or CS voice calls.",
                },
                "sim_phonebook_call_log": {
                    "supported": False,
                    "available": False,
                    "verified": True,
                    "reason": "AT+CPBS/CPBR unsupported on AirM2M_780E_V1183_LTE_AT (returns ERROR); SMS & modem events are stored in local SQLite.",
                },
                "ussd": {
                    "supported": False,
                    "available": False,
                    "verified": True,
                    "reason": "AT+CUSD unsupported on AirM2M_780E_V1183_LTE_AT.",
                },
                "tts_voice_broadcast": {
                    "supported": False,
                    "available": False,
                    "verified": True,
                    "reason": "AT+CTTS unsupported on Air780E AT firmware.",
                },
                "wifi_scan": {
                    "supported": False,
                    "available": False,
                    "verified": True,
                    "reason": "AT+WIFISCAN returns +CME ERROR: 4 on AirM2M_780E_V1183_LTE_AT.",
                },
            },
        }

    async def get_status(self, *, include_host_rndis: bool = True) -> dict[str, Any]:
        """Collect comprehensive live hardware, RF, PDP, sensor, storage, and RNDIS telemetry."""
        ports = [p.to_dict() for p in discover_serial_ports()]
        rndis_host = await asyncio.to_thread(inspect_host_rndis) if include_host_rndis else None

        if not self.ready:
            return {
                "connected": False,
                "device": dict(self._identity),
                "detected_ports": ports,
                "host_rndis": rndis_host,
                "sms_storage": dict(self._sim_storage),
                "db_stats": self.store.stats(),
            }

        async with self._op_lock:
            self._ensure_ready_locked()
            csq_raw = await self._safe_query("AT+CSQ", "+CSQ:")
            cesq_raw = await self._safe_query("AT+CESQ", "+CESQ:")
            cops_raw = await self._safe_query("AT+COPS?", "+COPS:")
            cereg_raw = await self._safe_query("AT+CEREG?", "+CEREG:")
            cclk_raw = await self._safe_query("AT+CCLK?", "+CCLK:")
            adc_raw = await self._safe_query("AT+ECADC=all", "+ECADC:")
            bc_raw = await self._safe_query("AT+ECBCINFO", "+ECBCINFOSC:")
            band_raw = await self._safe_query("AT+ECBAND?", "+ECBAND:")
            freq_raw = await self._safe_query("AT+ECFREQ?", "+ECFREQ:")
            rndis_at = await self._safe_query("AT+RNDISCALL?", "+RNDISCALL:")
            net_light_raw = await self._safe_query("AT+CNETLIGHT?", "+CNETLIGHT:")
            contrdp_lines = await self._safe_lines("AT+CGCONTRDP")
        net_light_enabled = self._parse_cnetlight(net_light_raw)
        if net_light_enabled is not None:
            self._net_light_enabled = net_light_enabled

        return {
            "connected": self.ready,
            "device": dict(self._identity),
            "sensors": self._parse_ecadc(adc_raw),
            "clock": cclk_raw.strip('" '),
            "operator": self._parse_cops(cops_raw),
            "registration": self._parse_cereg(cereg_raw),
            "signal": self._parse_signal(csq_raw, cesq_raw),
            "serving_cell": self._parse_ecbcinfo(bc_raw, band_raw, freq_raw),
            "pdp_context": self._parse_cgcontrdp(contrdp_lines),
            "rndis_enabled_on_modem": rndis_at.strip() == "1" if rndis_at else None,
            "net_light_enabled": net_light_enabled,
            "net_light_default_mode": self.settings.net_light_mode,
            "host_rndis": rndis_host,
            "sms_policy": {
                "verified": self._sms_policy_verified,
                "detail": self._sms_policy_detail,
                "keep_sms_on_sim": self.settings.keep_sms_on_sim,
                "last_harvest_at": self._last_harvest_at,
            },
            "sms_storage": dict(self._sim_storage),
            "mqtt": dict(self._mqtt_state),
            "db_stats": self.store.stats(),
            "detected_ports": ports,
        }

    async def get_cell_location(self) -> dict[str, Any]:
        """Execute AirM2M base-station positioning (AT+CIPGSMLOC=1,1) over SAPBR bearer."""
        async with self._op_lock:
            self._ensure_ready_locked()
            await self._ensure_sapbr_active_locked()
            resp = await self.channel.execute("AT+CIPGSMLOC=1,1", timeout=12.0)
            bc_raw = await self._safe_query("AT+ECBCINFO", "+ECBCINFOSC:")

        loc_line = next((ln for ln in resp.lines if ln.startswith("+CIPGSMLOC:")), "")
        if not loc_line:
            raise Air4GError(
                ErrorCode.AT_ERROR,
                "Modem did not return +CIPGSMLOC response.",
                modem_response="\n".join(resp.lines),
            )
        val = loc_line.split(":", 1)[1].strip()
        parts = [p.strip() for p in val.split(",")]
        code = int(parts[0]) if parts and parts[0].lstrip("-").isdigit() else -1
        if code != 0 or len(parts) < 3:
            raise Air4GError(
                ErrorCode.BEARER_NOT_ACTIVE,
                f"Base-station geolocation failed with code {code}: {loc_line}",
                modem_response=loc_line,
                retryable=True,
            )

        try:
            c1 = float(parts[1])
            c2 = float(parts[2])
        except ValueError as exc:
            raise Air4GError(ErrorCode.AT_ERROR, "Invalid LBS coordinates.", modem_response=loc_line) from exc
        if -90.0 <= c1 <= 90.0 and -180.0 <= c2 <= 180.0 and abs(c2) > 90.0:
            lat, lon = c1, c2
        elif -90.0 <= c2 <= 90.0 and -180.0 <= c1 <= 180.0 and abs(c1) > 90.0:
            lat, lon = c2, c1
        else:
            lat, lon = c1, c2

        return {
            "ok": True,
            "source": "airm2m_cell_lbs",
            "latitude": lat,
            "longitude": lon,
            "lbs_date": parts[3] if len(parts) > 3 else None,
            "lbs_time": parts[4] if len(parts) > 4 else None,
            "serving_cell": self._parse_ecbcinfo(bc_raw, "", ""),
            "raw": loc_line,
        }

    async def cellular_dns_lookup(self, domain: str) -> dict[str, Any]:
        """Resolve DNS hostname explicitly over the 4G SIM card's cellular bearer (AT+CDNSGIP)."""
        host = validate_no_control_chars(domain.strip().strip('"'), "domain")
        if not host or '"' in host:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, f"Invalid domain name: {domain!r}")
        host_lc = host.lower()

        def _match_dns_urc(line: str) -> bool:
            # Ignore stale +CDNSGIP: 1,"other.domain",... arriving late from an earlier timed-out query
            if re.match(r"^\+CDNSGIP:\s*0\b", line):
                return True
            return f'"{host_lc}"' in line.lower()

        async with self._op_lock:
            self._ensure_ready_locked()
            pdp_ip = await self._ensure_cip_bearer_locked()
            resp = await self.channel.execute_with_async_urc(
                f'AT+CDNSGIP="{host}"',
                "+CDNSGIP:",
                urc_predicate=_match_dns_urc,
                cmd_timeout=5.0,
                urc_timeout=15.0,
            )

        urc = resp.async_urc or ""
        val = urc.split(":", 1)[1].strip() if ":" in urc else ""
        tokens = [t.strip().strip('"') for t in val.split(",")]
        if not tokens or tokens[0] != "1" or len(tokens) < 3:
            raise Air4GError(
                ErrorCode.AT_ERROR,
                f"Cellular DNS lookup failed for {host!r}: {urc}",
                modem_response=urc,
                retryable=True,
            )
        return {
            "domain": tokens[1],
            "addresses": [ip for ip in tokens[2:] if ip],
            "cellular_pdp_ip": pdp_ip,
            "elapsed_ms": round(resp.elapsed_ms, 1),
        }

    async def cellular_ping(
        self,
        target: str,
        *,
        count: int = 3,
        size: int = 32,
        timeout_ds: int = 30,
        ttl: int = 64,
    ) -> dict[str, Any]:
        """Send ICMP echo probes explicitly through the 4G module's cellular interface (AT+CIPPING)."""
        host = validate_no_control_chars(target.strip().strip('"'), "target")
        if not host or '"' in host:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, f"Invalid ping target: {target!r}")
        count = max(1, min(count, 10))
        size = max(0, min(size, 1024))
        timeout_ds = max(5, min(timeout_ds, 200))
        ttl = max(1, min(ttl, 255))

        async with self._op_lock:
            self._ensure_ready_locked()
            pdp_ip = await self._ensure_cip_bearer_locked()
            resp = await self.channel.execute(
                f'AT+CIPPING="{host}",{count},{size},{timeout_ds},{ttl}',
                timeout=max(8.0, count * (timeout_ds / 10.0 + 1.5)),
            )

        replies: list[dict[str, Any]] = []
        for ln in resp.lines:
            if ln.startswith("+CIPPING:"):
                parts = [p.strip().strip('"') for p in ln.split(":", 1)[1].split(",")]
                if len(parts) >= 4:
                    try:
                        seq, rtt, ttl_val = int(parts[0]), int(parts[2]), int(parts[3])
                    except ValueError as exc:
                        raise Air4GError(ErrorCode.AT_ERROR, "Invalid CIPPING reply.", modem_response=ln) from exc
                    replies.append(
                        {
                            "seq": seq,
                            "ip": parts[1],
                            "reachable": ttl_val < 255 and rtt < 60000,
                            "rtt_raw": rtt,
                            "ttl": ttl_val,
                        }
                    )
        received = sum(1 for r in replies if r["reachable"])
        return {
            "target": host,
            "sent": count,
            "received": received,
            "loss_percent": round((count - received) * 100.0 / count, 1),
            "cellular_pdp_ip": pdp_ip,
            "replies": replies,
        }

    async def cellular_http_request(
        self,
        url: str,
        *,
        method: str = "GET",
        content_type: str | None = None,
        body: str | None = None,
        max_read_bytes: int = 32768,
        timeout_sec: float = 25.0,
    ) -> dict[str, Any]:
        """Perform an HTTP/HTTPS request strictly over the Air780E 4G SIM card's network stack."""
        clean_url = validate_no_control_chars(url.strip(), "url")
        if '"' in clean_url:
            clean_url = clean_url.replace('"', "%22")
        try:
            parsed = urllib.parse.urlsplit(clean_url)
        except ValueError as exc:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, f"Invalid URL: {exc}") from exc
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, "URL must start with http:// or https:// and include a host.")

        method_up = method.upper().strip()
        method_map = {"GET": 0, "POST": 1, "HEAD": 2}
        if method_up not in method_map:
            raise Air4GError(
                ErrorCode.VALIDATION_ERROR,
                f"Unsupported modem HTTP method {method!r}; supported: GET, POST, HEAD.",
            )
        action_code = method_map[method_up]
        use_ssl = 1 if parsed.scheme == "https" else 0
        body_bytes = body.encode("utf-8") if body is not None else b""
        max_read_bytes = max(1, min(max_read_bytes, 131072))

        async with self._op_lock:
            self._ensure_ready_locked()
            await self._ensure_sapbr_active_locked()

            try:
                await self.channel.execute("AT+HTTPTERM", timeout=1.5)
            except Exception:
                pass

            await self.channel.execute("AT+HTTPINIT", timeout=3.0)
            try:
                await self.channel.execute(f"AT+HTTPSSL={use_ssl}", timeout=2.0)
                await self.channel.execute(f'AT+HTTPPARA="URL","{clean_url}"', timeout=3.0)
                if content_type:
                    ct = validate_no_control_chars(content_type.replace('"', "'"), "content_type")
                    await self.channel.execute(f'AT+HTTPPARA="CONTENT","{ct}"', timeout=2.0)

                if action_code == 1 and len(body_bytes) > 0:
                    await self.channel.execute_prompt(
                        f"AT+HTTPDATA={len(body_bytes)},10000",
                        body_bytes,
                        prompt="DOWNLOAD",
                        append_ctrl_z=False,
                        prompt_timeout=5.0,
                        commit_timeout=12.0,
                    )

                act_resp = await self.channel.execute_with_async_urc(
                    f"AT+HTTPACTION={action_code}",
                    "+HTTPACTION:",
                    urc_predicate=lambda ln: ln.startswith(f"+HTTPACTION: {action_code},") or ln.startswith(f"+HTTPACTION:{action_code},"),
                    cmd_timeout=5.0,
                    urc_timeout=timeout_sec,
                )
                urc = act_resp.async_urc or ""
                nums = re.findall(r"\d+", urc)
                if len(nums) < 3:
                    raise Air4GError(ErrorCode.AT_ERROR, f"Unexpected HTTPACTION result: {urc}", modem_response=urc)
                status_code = int(nums[1])
                total_len = int(nums[2])

                read_len = min(total_len, max_read_bytes)
                raw_data = bytearray()
                offset = 0
                while offset < read_len:
                    chunk_req = min(4096, read_len - offset)
                    r_resp = await self.channel.execute(f"AT+HTTPREAD={offset},{chunk_req}", timeout=10.0)
                    if not r_resp.binary_blocks:
                        break
                    chunk = r_resp.binary_blocks[0]
                    if not chunk:
                        break
                    raw_data.extend(chunk)
                    offset += len(chunk)

                return {
                    "url": clean_url,
                    "method": method_up,
                    "status_code": status_code,
                    "ok": 200 <= status_code < 400,
                    "content_length": total_len,
                    "truncated": total_len > len(raw_data),
                    "body_text": raw_data.decode("utf-8", errors="replace"),
                    "elapsed_ms": round(act_resp.elapsed_ms, 1),
                    "tls_verification": "modem_default_unverified" if use_ssl else "none",
                }
            finally:
                if self.channel.connected and not self.channel._desynced:
                    try:
                        await self.channel.execute("AT+HTTPTERM", timeout=2.5)
                    except Exception:
                        pass

    async def sync_ntp(self, server: str = "ntp.aliyun.com", tz_quarters: int = 32) -> dict[str, Any]:
        srv = validate_no_control_chars(server.strip().strip('"'), "server")
        if not srv or '"' in srv:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, f"Invalid NTP server: {server!r}")
        async with self._op_lock:
            self._ensure_ready_locked()
            await self._ensure_sapbr_active_locked()
            await self.channel.execute(f'AT+CNTP="{srv}",{int(tz_quarters)}', timeout=3.0)
            resp = await self.channel.execute_with_async_urc("AT+CNTP", "+CNTP:", cmd_timeout=3.0, urc_timeout=12.0)
            cclk = await self._safe_query("AT+CCLK?", "+CCLK:")
        return {"ntp_result": resp.async_urc, "clock": cclk.strip('" ')}

    async def set_rndis(self, enabled: bool) -> dict[str, Any]:
        val = 1 if enabled else 0
        async with self._op_lock:
            self._ensure_ready_locked()
            await self.channel.execute(f"AT+RNDISCALL={val}", timeout=5.0)
            cur = await self._safe_query("AT+RNDISCALL?", "+RNDISCALL:")
        self._emit_store_event("rndis.changed", f"RNDIS 网卡已切换为 {'开启' if enabled else '关闭'}", {"enabled": enabled})
        return {"rndis_enabled": cur.strip() == "1"}

    async def get_net_light(self) -> dict[str, Any]:
        """Read current Air780E NET_STATUS LED state (AT+CNETLIGHT?) and blink profile (AT+SLEDS?)."""
        async with self._op_lock:
            self._ensure_ready_locked()
            raw = await self._safe_query("AT+CNETLIGHT?", "+CNETLIGHT:")
            sleds_lines = await self._safe_lines("AT+SLEDS?")
        enabled = self._parse_cnetlight(raw)
        if enabled is not None:
            self._net_light_enabled = enabled
        return {
            "net_light_enabled": enabled,
            "default_mode": self.settings.net_light_mode,
            "raw": f"+CNETLIGHT:{raw}" if raw else "",
            "leds_timing": [ln for ln in sleds_lines if ln.upper().startswith("+SLEDS:")],
        }

    async def set_net_light(self, enabled: bool, *, save: bool = False) -> dict[str, Any]:
        """Toggle Air780E NET_STATUS indicator LED via AT+CNETLIGHT=0/1 and optionally persist with AT&W."""
        val = 1 if enabled else 0
        async with self._op_lock:
            self._ensure_ready_locked()
            await self.channel.execute(f"AT+CNETLIGHT={val}", timeout=3.0)
            saved = False
            if save:
                await self.channel.execute("AT&W", timeout=3.0)
                saved = True
            cur = await self._safe_query("AT+CNETLIGHT?", "+CNETLIGHT:")
        actual = self._parse_cnetlight(cur)
        if actual is None:
            raise Air4GError(
                ErrorCode.AT_ERROR,
                f"Failed to verify AT+CNETLIGHT state after setting {val}: {cur!r}",
                modem_response=cur,
            )
        self._net_light_enabled = actual
        suffix = "（已通过 AT&W 保存）" if saved else ""
        self._emit_store_event(
            "net_light.changed",
            f"网络状态指示灯已{'开启' if actual else '关闭'}{suffix}",
            {"enabled": actual, "saved": saved},
        )
        return {
            "net_light_enabled": actual,
            "saved": saved,
            "default_mode": self.settings.net_light_mode,
            "raw": f"+CNETLIGHT:{cur}",
        }

    # --- Controlled Single-Session MQTT over 4G ---

    async def mqtt_connect(
        self,
        host: str,
        port: int = 1883,
        *,
        client_id: str | None = None,
        username: str = "",
        password: str = "",
        keepalive: int = 60,
    ) -> dict[str, Any]:
        clean_host = validate_no_control_chars(host.strip().strip('"'), "host")
        cid = validate_no_control_chars(client_id or f"air4g_{uuid.uuid4().hex[:8]}", "client_id")
        user = validate_no_control_chars(username, "username")
        pwd = validate_no_control_chars(password, "password")
        if any('"' in s for s in (clean_host, cid, user, pwd)):
            raise Air4GError(ErrorCode.VALIDATION_ERROR, "MQTT parameters must not contain double quotes.")

        async with self._op_lock:
            self._ensure_ready_locked()
            await self._ensure_cip_bearer_locked()
            for c in ("AT+MDISCONNECT", "AT+MIPCLOSE"):
                try:
                    await self.channel.execute(c, timeout=2.0)
                except Exception:
                    pass

            await self.channel.execute(f'AT+MCONFIG="{cid}","{user}","{pwd}"', timeout=3.0)
            mip = await self.channel.execute_with_async_urc(
                f'AT+MIPSTART="{clean_host}",{int(port)}',
                ("CONNECT OK", "ALREADY CONNECT", "CONNECT FAIL"),
                cmd_timeout=5.0,
                urc_timeout=15.0,
            )
            if mip.async_urc == "CONNECT FAIL":
                raise Air4GError(ErrorCode.AT_ERROR, f"MQTT TCP connection failed to {clean_host}:{port}")

            mconn = await self.channel.execute_with_async_urc(
                f"AT+MCONNECT=1,{max(10, min(keepalive, 3600))}",
                ("CONNACK OK", "CONNACK ERROR"),
                cmd_timeout=5.0,
                urc_timeout=15.0,
            )
            if mconn.async_urc != "CONNACK OK":
                raise Air4GError(ErrorCode.AT_ERROR, f"MQTT broker rejected session: {mconn.async_urc}")

            self._mqtt_state = {"connected": True, "host": clean_host, "port": int(port), "client_id": cid, "topics": []}
        self._emit_store_event("mqtt.connected", f"MQTT 已连接 {clean_host}:{port}", dict(self._mqtt_state))
        return dict(self._mqtt_state)

    async def mqtt_subscribe(self, topic: str, qos: int = 0) -> dict[str, Any]:
        clean_topic = validate_no_control_chars(topic.strip(), "topic")
        if not clean_topic or '"' in clean_topic:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, f"Invalid MQTT topic: {topic!r}")
        qos = max(0, min(qos, 2))
        async with self._op_lock:
            self._ensure_ready_locked()
            resp = await self.channel.execute_with_async_urc(
                f'AT+MSUB="{clean_topic}",{qos}',
                ("SUBACK",),
                cmd_timeout=4.0,
                urc_timeout=10.0,
            )
            if clean_topic not in self._mqtt_state["topics"]:
                self._mqtt_state["topics"].append(clean_topic)
        return {"subscribed": clean_topic, "qos": qos, "ack": resp.async_urc}

    async def mqtt_publish(self, topic: str, message: str, *, qos: int = 0, retain: int = 0) -> dict[str, Any]:
        clean_topic = validate_no_control_chars(topic.strip(), "topic")
        clean_msg = validate_no_control_chars(message, "message")
        if not clean_topic or '"' in clean_topic or '"' in clean_msg:
            raise Air4GError(
                ErrorCode.VALIDATION_ERROR,
                "MQTT topic/message must not contain CR/LF or double quotes.",
            )
        qos = max(0, min(qos, 1))
        retain = 1 if retain else 0
        cmd = f'AT+MPUB="{clean_topic}",{qos},{retain},"{clean_msg}"'
        async with self._op_lock:
            self._ensure_ready_locked()
            if qos >= 1:
                await self.channel.execute_with_async_urc(
                    cmd,
                    ("PUBACK",),
                    cmd_timeout=5.0,
                    urc_timeout=15.0,
                )
            else:
                await self.channel.execute(cmd, timeout=8.0)
        rec = self.store.record_mqtt_message("outbound", clean_topic, clean_msg, qos=qos)
        self._broadcast_event(rec.pop("_event"))
        return rec

    async def mqtt_disconnect(self) -> dict[str, Any]:
        async with self._op_lock:
            self._ensure_ready_locked()
            for cmd in ("AT+MDISCONNECT", "AT+MIPCLOSE"):
                try:
                    await self.channel.execute(cmd, timeout=3.0)
                except Exception:
                    pass
            st_raw = await self._safe_query("AT+MQTTSTATU", "+MQTTSTATU")
            still_conn = st_raw.strip().lstrip(":").strip() in ("1", "2")
            if not still_conn:
                self._mqtt_state = {"connected": False, "host": None, "port": None, "topics": []}
        return {"connected": bool(self._mqtt_state["connected"])}

    # --- Sandboxed Flat-Root `ai_*` On-Module Flash Filesystem ---

    @classmethod
    def is_valid_sandbox_filename(cls, name: str) -> bool:
        clean = (name or "").strip()
        return bool(_SANDBOX_FILE_RE.match(clean) and ".." not in clean and not clean.lower().endswith(".nvm"))

    @classmethod
    def validate_sandbox_filename(cls, name: str) -> str:
        clean = (name or "").strip()
        if not cls.is_valid_sandbox_filename(clean):
            raise Air4GError(
                ErrorCode.SANDBOX_VIOLATION,
                f"Flash filename {name!r} rejected by sandbox: must match '^ai_[A-Za-z0-9._-]{{1,28}}$' "
                "(flat root file starting with 'ai_', no paths, '..', or '.nvm' suffix).",
                http_status=403,
            )
        return clean

    async def fs_list(self) -> dict[str, Any]:
        async with self._op_lock:
            self._ensure_ready_locked()
            mem_raw = await self._safe_query("AT+FSMEM", "+FSMEM:")
            fsls_resp = await self.channel.execute("AT+FSLS=/", timeout=4.0)

        m_bytes = re.search(r"(\d+)", mem_raw)
        free_bytes = int(m_bytes.group(1)) if m_bytes else 0
        ai_files: list[str] = []
        protected_count = 0
        for ln in fsls_resp.lines:
            fname = ln.strip()
            if not fname:
                continue
            if self.is_valid_sandbox_filename(fname):
                ai_files.append(fname)
            else:
                protected_count += 1
        return {
            "free_bytes": free_bytes,
            "max_file_bytes": _MAX_SANDBOX_FILE_BYTES,
            "sandbox_prefix": "ai_",
            "files": sorted(ai_files),
            "protected_system_files_hidden": protected_count,
        }

    async def fs_write(self, filename: str, content: str) -> dict[str, Any]:
        fname = self.validate_sandbox_filename(filename)
        data = content.encode("utf-8")
        # Validate EC618 10240B limit BEFORE touching existing file so oversized writes never destroy old data!
        if len(data) > _MAX_SANDBOX_FILE_BYTES:
            raise Air4GError(
                ErrorCode.VALIDATION_ERROR,
                f"File size {len(data)} exceeds Air780E single-write limit {_MAX_SANDBOX_FILE_BYTES} bytes.",
            )

        async with self._op_lock:
            self._ensure_ready_locked()
            try:
                await self.channel.execute(f"AT+FSDEL={fname}", timeout=2.0)
            except Exception:
                pass
            await self.channel.execute(f"AT+FSCREATE={fname}", timeout=3.0)
            if len(data) > 0:
                await self.channel.execute_prompt(
                    f"AT+FSWRITE={fname},0,{len(data)},5",
                    data,
                    prompt=">",
                    append_ctrl_z=False,
                    prompt_timeout=3.0,
                    commit_timeout=6.0,
                )
        return {"filename": fname, "bytes_written": len(data)}

    async def fs_read(self, filename: str) -> dict[str, Any]:
        fname = self.validate_sandbox_filename(filename)
        async with self._op_lock:
            self._ensure_ready_locked()
            sz_raw = await self._query_single_value(f"AT+FSFLSIZE={fname}", "+FSFLSIZE:")
            try:
                size = int(sz_raw.strip())
            except ValueError as exc:
                raise Air4GError(ErrorCode.AT_ERROR, "Invalid FSFLSIZE reply.", modem_response=sz_raw) from exc
            if size == 0:
                return {"filename": fname, "size": 0, "content": ""}
            if size > _MAX_SANDBOX_FILE_BYTES:
                raise Air4GError(
                    ErrorCode.VALIDATION_ERROR,
                    f"File {fname} size {size} exceeds single-read limit {_MAX_SANDBOX_FILE_BYTES} bytes.",
                )
            resp = await self.channel.execute(
                f"AT+FSREAD={fname},0,{size},0",
                timeout=6.0,
                mode="fsread",
                fsread_size=size,
            )
        if not resp.binary_blocks:
            raise Air4GError(ErrorCode.AT_ERROR, f"FSREAD returned no data for {fname} ({size} bytes expected).")
        raw = resp.binary_blocks[0]
        return {"filename": fname, "size": len(raw), "content": raw.decode("utf-8", errors="replace")}

    async def fs_delete(self, filename: str) -> dict[str, Any]:
        fname = self.validate_sandbox_filename(filename)
        async with self._op_lock:
            self._ensure_ready_locked()
            await self.channel.execute(f"AT+FSDEL={fname}", timeout=3.0)
        return {"filename": fname, "deleted": True}

    # --- Guarded Read-Only Raw AT & Audit Log ---

    async def execute_safe_at(self, command: str) -> dict[str, Any]:
        cmd = validate_no_control_chars(command.strip(), "command")
        if cmd.upper() not in SAFE_READONLY_AT_WHITELIST:
            raise Air4GError(
                ErrorCode.SANDBOX_VIOLATION,
                f"AT command {cmd!r} is outside the read-only diagnostic whitelist. "
                "Mutating AT commands must use dedicated high-level APIs to preserve gateway state.",
                http_status=403,
                details={"allowed_commands": sorted(SAFE_READONLY_AT_WHITELIST)},
            )
        async with self._op_lock:
            self._ensure_ready_locked()
            mode = "cipstatus" if cmd.upper() == "AT+CIPSTATUS" else "standard"
            resp = await self.channel.execute(cmd, timeout=5.0, mode=mode)
        return {"command": cmd, "lines": resp.lines, "elapsed_ms": round(resp.elapsed_ms, 1)}

    def recent_at_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        items = list(self._at_audit_ring)
        return items[-max(1, min(limit, 200)) :]

    # --- Internal Bearer & Parser Helpers ---

    def _ensure_ready_locked(self) -> None:
        if not self.ready:
            raise Air4GError(
                ErrorCode.MODEM_DISCONNECTED,
                "Air780E serial port is currently disconnected or initializing.",
                retryable=True,
                http_status=503,
            )

    async def _ensure_sapbr_active_locked(self) -> str:
        resp = await self.channel.execute("AT+SAPBR=2,1", timeout=3.0)
        line = next((ln for ln in resp.lines if ln.startswith("+SAPBR:")), "")
        m = re.match(r'^\+SAPBR:\s*1\s*,\s*(\d+)\s*,\s*"([^"]*)"', line)
        if m and m.group(1) == "1" and m.group(2) != "0.0.0.0":
            return m.group(2)

        await self.channel.execute('AT+SAPBR=3,1,"CONTYPE","GPRS"', timeout=2.0)
        await self.channel.execute('AT+SAPBR=3,1,"APN",""', timeout=2.0)
        await self.channel.execute("AT+SAPBR=1,1", timeout=10.0)
        resp2 = await self.channel.execute("AT+SAPBR=2,1", timeout=3.0)
        line2 = next((ln for ln in resp2.lines if ln.startswith("+SAPBR:")), "")
        m2 = re.match(r'^\+SAPBR:\s*1\s*,\s*(\d+)\s*,\s*"([^"]*)"', line2)
        if not m2 or m2.group(1) != "1":
            raise Air4GError(ErrorCode.BEARER_NOT_ACTIVE, f"Failed to activate SAPBR bearer: {line2}", retryable=True)
        return m2.group(2)

    async def _ensure_cip_bearer_locked(self) -> str:
        st_resp = await self.channel.execute("AT+CIPSTATUS", timeout=3.0, mode="cipstatus")
        state_line = next((ln for ln in st_resp.lines if ln.startswith("STATE:")), "")
        state = state_line.split(":", 1)[1].strip() if ":" in state_line else ""

        if state in ("IP STATUS", "IP PROCESSING", "CONNECT OK"):
            ip_resp = await self.channel.execute("AT+CIFSR", timeout=3.0, mode="cifsr")
            return ip_resp.lines[0] if ip_resp.lines else ""

        if state == "PDP DEACT":
            # Air780E AT+CIPSHUT terminates with "SHUT OK", not "OK"!
            await self.channel.execute("AT+CIPSHUT", timeout=5.0, mode="cipshut")
            state = "IP INITIAL"

        if state in ("IP INITIAL", ""):
            await self.channel.execute("AT+CSTT", timeout=3.0)
            state = "IP START"

        if state in ("IP START", "IP CONFIG"):
            await self.channel.execute("AT+CIICR", timeout=10.0)

        ip_resp = await self.channel.execute("AT+CIFSR", timeout=3.0, mode="cifsr")
        if not ip_resp.lines:
            raise Air4GError(ErrorCode.BEARER_NOT_ACTIVE, "Failed to obtain cellular IP via AT+CIFSR.", retryable=True)
        return ip_resp.lines[0]

    async def _query_single_value(self, cmd: str, prefix: str) -> str:
        resp = await self.channel.execute(cmd, timeout=3.0)
        for ln in resp.lines:
            if ln.upper().startswith(prefix.upper()):
                return ln.split(":", 1)[1].strip()
        return resp.lines[0].strip() if resp.lines else ""

    async def _safe_query(self, cmd: str, prefix: str) -> str:
        try:
            return await self._query_single_value(cmd, prefix)
        except Exception:
            return ""

    async def _safe_lines(self, cmd: str) -> list[str]:
        try:
            resp = await self.channel.execute(cmd, timeout=3.0)
            return resp.lines
        except Exception:
            return []

    @staticmethod
    def _parse_signal(csq: str, cesq: str) -> dict[str, Any]:
        rssi_idx = 99
        ber = 99
        if csq:
            nums = re.findall(r"\d+", csq)
            if len(nums) >= 2:
                rssi_idx, ber = int(nums[0]), int(nums[1])
        rssi_dbm = (-113 + 2 * rssi_idx) if 0 <= rssi_idx <= 31 else None
        bars = 0 if rssi_dbm is None else (4 if rssi_idx >= 20 else 3 if rssi_idx >= 15 else 2 if rssi_idx >= 10 else 1)

        rsrq_db: float | None = None
        rsrp_dbm: int | None = None
        if cesq:
            cnums = [int(n) for n in re.findall(r"\d+", cesq)]
            if len(cnums) >= 6:
                rsrq_idx, rsrp_idx = cnums[4], cnums[5]
                if 0 <= rsrq_idx <= 34:
                    rsrq_db = -19.5 + 0.5 * rsrq_idx
                if 0 <= rsrp_idx <= 97:
                    rsrp_dbm = -140 + rsrp_idx

        return {
            "csq": rssi_idx,
            "ber": ber,
            "rssi_dbm": rssi_dbm,
            "rsrp_dbm": rsrp_dbm,
            "rsrq_db": rsrq_db,
            "bars": bars,
        }

    @staticmethod
    def _parse_ecadc(adc: str) -> dict[str, Any]:
        m_t = re.search(r"TEMP\s*,\s*(-?\d+)", adc, re.IGNORECASE)
        m_v = re.search(r"VBAT\s*,\s*(\d+)", adc, re.IGNORECASE)
        temp_c = int(m_t.group(1)) if m_t else None
        vbat_mv = int(m_v.group(1)) if m_v else None
        return {
            "temperature_c": temp_c,
            "vbat_mv": vbat_mv,
            "vbat_v": round(vbat_mv / 1000.0, 3) if vbat_mv is not None else None,
        }

    @staticmethod
    def _parse_ecbcinfo(bc: str, band: str, freq: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if bc:
            parts = [p.strip().strip('"') for p in bc.split(",")]
            if len(parts) >= 8:
                out = {
                    "earfcn": int(parts[0]) if parts[0].lstrip("-").isdigit() else parts[0],
                    "pci": int(parts[1]) if parts[1].isdigit() else parts[1],
                    "rsrp_dbm": int(parts[2]) if parts[2].lstrip("-").isdigit() else None,
                    "rsrq_db": int(parts[3]) if parts[3].lstrip("-").isdigit() else None,
                    "mcc": parts[4],
                    "mnc": parts[5],
                    "cell_id_hex": parts[6],
                    "cell_id": int(parts[6], 16) if re.fullmatch(r"[0-9A-Fa-f]+", parts[6]) else None,
                    "tac_hex": parts[7],
                    "tac": int(parts[7], 16) if re.fullmatch(r"[0-9A-Fa-f]+", parts[7]) else None,
                }
        if band:
            out["enabled_bands"] = [int(b) for b in re.findall(r"\d+", band)]
        if freq:
            fnums = [int(x) for x in re.findall(r"\d+", freq)]
            if len(fnums) >= 2:
                out["active_earfcn"] = fnums[1]
        return out

    @staticmethod
    def _parse_cops(cops: str) -> dict[str, Any]:
        parts = [p.strip().strip('"') for p in cops.split(",")] if cops else []
        plmn = parts[2] if len(parts) >= 3 else ""
        act = int(parts[3]) if len(parts) >= 4 and parts[3].isdigit() else None
        return {
            "plmn": plmn,
            "name": CARRIER_MAP.get(plmn, plmn or "Unknown"),
            "rat": "LTE (E-UTRAN)" if act == 7 else (f"ACT_{act}" if act is not None else "Unknown"),
        }

    @staticmethod
    def _parse_cereg(cereg: str) -> dict[str, Any]:
        nums = [int(n) for n in re.findall(r"\d+", cereg)]
        stat = nums[1] if len(nums) >= 2 else (nums[0] if nums else -1)
        names = {
            0: "not_registered",
            1: "registered_home",
            2: "searching",
            3: "registration_denied",
            4: "unknown",
            5: "registered_roaming",
        }
        return {"code": stat, "state": names.get(stat, "unknown"), "registered": stat in (1, 5)}

    @staticmethod
    def _parse_cnetlight(raw: str) -> bool | None:
        m = re.search(r"([01])", raw.strip())
        if not m:
            return None
        return m.group(1) == "1"

    @staticmethod
    def _parse_cgcontrdp(lines: list[str]) -> dict[str, Any]:
        apn = ""
        ipv4 = None
        ipv6 = None
        dns: list[str] = []
        for ln in lines:
            if not ln.startswith("+CGCONTRDP:"):
                continue
            parts = [p.strip().strip('"') for p in ln.split(":", 1)[1].split(",")]
            if len(parts) >= 4:
                apn = apn or parts[2]
                addr = parts[3]
                if addr.count(".") == 3:
                    ipv4 = addr
                    for d in parts[5:7]:
                        if d and d not in dns:
                            dns.append(d)
                elif addr.count(".") == 15 or ":" in addr:
                    v6 = format_pdp_ipv6(addr)
                    if v6:
                        ipv6 = v6
                    for d in parts[5:7]:
                        dv6 = format_pdp_ipv6(d)
                        if dv6 and dv6 not in dns:
                            dns.append(dv6)
        return {"apn": apn, "pdp_ipv4": ipv4, "pdp_ipv6": ipv6, "dns": dns}

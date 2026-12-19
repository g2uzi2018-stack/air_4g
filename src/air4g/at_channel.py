"""Thread-bridged pyserial byte-stream state machine and AT transaction multiplexer for Air780E."""

from __future__ import annotations

import asyncio
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

import serial

from .errors import Air4GError, ErrorCode

logger = logging.getLogger("air4g.at")

_HTTPREAD_HDR_RE = re.compile(r"^\+HTTPREAD:\s*(\d+)\s*$")
_MSUB_HDR_RE = re.compile(rb'^\+MSUB:\s*"([^"]*)"\s*,\s*(\d+)\s*byte,')
_CME_RE = re.compile(r"^\+CME ERROR:\s*(.+)$")
_CMS_RE = re.compile(r"^\+CMS ERROR:\s*(.+)$")
_IP_LINE_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9A-Fa-f:]+$")

PURE_URC_PREFIXES: tuple[str, ...] = (
    "+CMTI:",
    "+NITZ:",
    "RING",
    "+CLIP:",
    "NO CARRIER",
    "+PDP: DEACT",
    "RDY",
    "UNDER-VOLTAGE",
    "OVER-VOLTAGE",
    "CLOSED",
)


class SerialTransport(Protocol):
    @property
    def is_open(self) -> bool: ...
    def read_chunk(self) -> bytes: ...
    def write_bytes(self, data: bytes) -> None: ...
    def close(self) -> None: ...


class PySerialTransport:
    def __init__(self, port: str, baudrate: int = 115200) -> None:
        self.port = port
        self.baudrate = baudrate
        self._ser = serial.Serial(
            port=port,
            baudrate=baudrate,
            bytesize=serial.EIGHTBITS,
            parity=serial.PARITY_NONE,
            stopbits=serial.STOPBITS_ONE,
            timeout=0.08,
            write_timeout=2.0,
        )
        try:
            self._ser.dtr = True
            self._ser.rts = True
        except Exception:
            self._ser.close()
            raise

    @property
    def is_open(self) -> bool:
        return bool(self._ser and self._ser.is_open)

    def read_chunk(self) -> bytes:
        waiting = self._ser.in_waiting
        return self._ser.read(waiting if waiting > 0 else 1)

    def write_bytes(self, data: bytes) -> None:
        self._ser.write(data)
        self._ser.flush()

    def close(self) -> None:
        if self._ser and self._ser.is_open:
            self._ser.close()


@dataclass(slots=True)
class UrcEvent:
    kind: str  # "cmti" | "cmt" | "msub" | "line"
    header: str
    payload_text: str | None = None
    payload_bytes: bytes | None = None
    timestamp: float = field(default_factory=time.time)


@dataclass(slots=True)
class AtResponse:
    command: str
    lines: list[str]
    binary_blocks: list[bytes] = field(default_factory=list)
    async_urc: str | None = None
    elapsed_ms: float = 0.0


@dataclass
class _ActiveTransaction:
    command: str
    generation: int
    loop: asyncio.AbstractEventLoop
    prompt_future: asyncio.Future[bool]
    done_future: asyncio.Future[None]
    mode: str = "standard"  # "standard" | "cifsr" | "cipstatus" | "cipshut" | "fsread"
    lines: list[str] = field(default_factory=list)
    binary_blocks: list[bytes] = field(default_factory=list)
    waiting_prompt: str | None = None  # ">" | "DOWNLOAD"
    fsread_size: int = 0


@dataclass
class _AsyncUrcWaiter:
    prefixes: tuple[str, ...]
    predicate: Callable[[str], bool] | None
    generation: int
    loop: asyncio.AbstractEventLoop
    future: asyncio.Future[str]


def validate_no_control_chars(value: str, field_name: str = "parameter") -> str:
    if any(ch in value for ch in ("\r", "\n", "\x00", "\x1a", "\x1b")):
        raise Air4GError(
            ErrorCode.VALIDATION_ERROR,
            f"Illegal control character in {field_name}; CR/LF/Ctrl-Z/ESC injection is forbidden.",
        )
    return value


def redact_at_command(cmd: str) -> str:
    up = cmd.upper()
    if up.startswith("AT+MCONFIG="):
        # Always redact entire MCONFIG credentials safely regardless of commas inside quoted fields
        return "AT+MCONFIG=<redacted>"
    if up.startswith('AT+HTTPPARA="URL",'):
        return 'AT+HTTPPARA="URL",<redacted>'
    return cmd


def _set_future_result(fut: asyncio.Future[Any], val: Any) -> None:
    if not fut.done():
        fut.set_result(val)


def _set_future_exc(fut: asyncio.Future[Any], exc: BaseException) -> None:
    if not fut.done():
        fut.set_exception(exc)


class AtChannel:
    """Single-owner full-duplex AT channel with byte-accurate framing & connection generations."""

    def __init__(
        self,
        transport_factory: Callable[[], tuple[str, SerialTransport]],
        *,
        on_urc: Callable[[UrcEvent], None] | None = None,
        on_audit: Callable[[dict[str, Any]], None] | None = None,
        on_disconnect: Callable[[int, str], None] | None = None,
    ) -> None:
        self._transport_factory = transport_factory
        self._on_urc = on_urc
        self._on_audit = on_audit
        self._on_disconnect = on_disconnect

        self._state_lock = threading.RLock()
        self._cmd_lock = asyncio.Lock()

        self._transport: SerialTransport | None = None
        self._port_name: str = ""
        self._generation: int = 0
        self._connected: bool = False
        self._closing: bool = False
        self._desynced: bool = False

        self._reader_thread: threading.Thread | None = None
        self._rx_buf = bytearray()
        self._fixed_payload_remaining: int = 0
        self._pending_cmt_header: str | None = None

        self._active_tx: _ActiveTransaction | None = None
        self._urc_waiter: _AsyncUrcWaiter | None = None

    @property
    def connected(self) -> bool:
        return self._connected and self._transport is not None and self._transport.is_open

    @property
    def port_name(self) -> str:
        return self._port_name

    @property
    def generation(self) -> int:
        return self._generation

    async def open(self) -> int:
        async with self._cmd_lock:
            return await asyncio.to_thread(self._open_sync)

    def _open_sync(self) -> int:
        with self._state_lock:
            self._close_transport_locked()
            port_name, transport = self._transport_factory()
            self._port_name = port_name
            self._transport = transport
            self._generation += 1
            gen = self._generation
            self._connected = True
            self._closing = False
            self._desynced = False
            self._rx_buf.clear()
            self._fixed_payload_remaining = 0
            self._pending_cmt_header = None
            self._active_tx = None
            self._urc_waiter = None

            t = threading.Thread(target=self._reader_loop, args=(gen, transport), name=f"air4g-rx-{gen}", daemon=True)
            self._reader_thread = t
            t.start()
            return gen

    async def close(self) -> None:
        with self._state_lock:
            self._closing = True
            t = self._reader_thread
            self._close_transport_locked()
        if t and t.is_alive():
            await asyncio.to_thread(t.join, 1.5)

    def _close_transport_locked(self) -> None:
        self._connected = False
        tr = self._transport
        self._transport = None
        if tr is not None:
            try:
                tr.close()
            except Exception:
                pass
        disc_err = Air4GError(
            ErrorCode.MODEM_DISCONNECTED,
            "Modem serial connection closed or disconnected.",
            retryable=True,
            http_status=503,
        )
        tx = self._active_tx
        if tx is not None:
            self._fail_tx_locked(tx, disc_err)
        if self._urc_waiter is not None:
            w = self._urc_waiter
            self._urc_waiter = None
            # 命令阶段已经失败时，调用方不会再等待异步回执。
            if tx is None:
                w.loop.call_soon_threadsafe(_set_future_exc, w.future, disc_err)

    def _reader_loop(self, gen: int, transport: SerialTransport) -> None:
        reason = "EOF"
        try:
            while True:
                with self._state_lock:
                    if self._closing or self._generation != gen or not self._connected:
                        return
                chunk = transport.read_chunk()
                if chunk:
                    with self._state_lock:
                        if self._generation != gen:
                            return
                        self._rx_buf.extend(chunk)
                        self._drain_buffer_locked()
        except Exception as exc:
            reason = str(exc)
            logger.warning("Serial reader gen=%s exited on %s: %s", gen, self._port_name, exc)
        finally:
            notify = False
            with self._state_lock:
                if self._generation == gen and not self._closing:
                    notify = True
                    self._close_transport_locked()
            if notify and self._on_disconnect:
                try:
                    self._on_disconnect(gen, reason)
                except Exception:
                    pass

    def _drain_buffer_locked(self) -> None:
        while self._rx_buf:
            # 1. Exact fixed-byte block for +HTTPREAD: <len>\r\n<bytes> and +FSREAD:\r\n<bytes> (AT+FSREADHEAD=1)
            if self._fixed_payload_remaining > 0:
                if len(self._rx_buf) < self._fixed_payload_remaining:
                    return
                block = bytes(self._rx_buf[: self._fixed_payload_remaining])
                del self._rx_buf[: self._fixed_payload_remaining]
                self._fixed_payload_remaining = 0
                if self._active_tx is not None:
                    self._active_tx.binary_blocks.append(block)
                continue

            tx = self._active_tx

            # 2. Exact Air780E AT+FSREADHEAD=1 prefix: "\r\n+FSREAD: <N raw bytes>\r\nOK\r\n" (no newline after "+FSREAD: ")
            if tx is not None and tx.mode == "fsread" and not tx.binary_blocks:
                lead = 0
                while lead < len(self._rx_buf) and self._rx_buf[lead] in (0x0D, 0x0A):
                    lead += 1
                if lead > 0 and self._rx_buf[lead:].startswith(b"+FSREAD:"):
                    del self._rx_buf[:lead]
                if self._rx_buf.startswith(b"+FSREAD: "):
                    del self._rx_buf[:9]
                    self._fixed_payload_remaining = tx.fsread_size
                    continue
                if b"+FSREAD: ".startswith(bytes(self._rx_buf)):
                    return  # Wait for complete 9-byte "+FSREAD: " prefix

            # 3. Binary-safe MQTT downlink URC: +MSUB: "<topic>",<N> byte,<N raw bytes>\r\n
            stripped_lead = 0
            while stripped_lead < len(self._rx_buf) and self._rx_buf[stripped_lead] in (0x0D, 0x0A):
                stripped_lead += 1
            if stripped_lead > 0 and self._rx_buf[stripped_lead:].startswith(b"+MSUB:"):
                del self._rx_buf[:stripped_lead]
            if self._rx_buf.startswith(b"+MSUB:"):
                m_msub = _MSUB_HDR_RE.match(bytes(self._rx_buf[:512]))
                if not m_msub:
                    if len(self._rx_buf) < 512 and b"\n" not in self._rx_buf:
                        return
                else:
                    topic = m_msub.group(1).decode("utf-8", errors="replace")
                    byte_len = int(m_msub.group(2))
                    hdr_end = m_msub.end()
                    if len(self._rx_buf) < hdr_end + byte_len:
                        return
                    payload = bytes(self._rx_buf[hdr_end : hdr_end + byte_len])
                    consume = hdr_end + byte_len
                    if len(self._rx_buf) >= consume + 2 and self._rx_buf[consume : consume + 2] == b"\r\n":
                        consume += 2
                    elif len(self._rx_buf) >= consume + 1 and self._rx_buf[consume] in (0x0D, 0x0A):
                        consume += 1
                    del self._rx_buf[:consume]
                    self._emit_urc(
                        UrcEvent(
                            kind="msub",
                            header=f'+MSUB: "{topic}",{byte_len} byte',
                            payload_text=payload.decode("utf-8", errors="replace"),
                            payload_bytes=payload,
                        )
                    )
                    continue

            # 4. Prompt detection (">" without trailing newline for CMGS/FSWRITE)
            if tx is not None and tx.waiting_prompt == ">":
                nl_idx = self._rx_buf.find(b"\n")
                gt_idx = self._rx_buf.find(b">")
                if nl_idx != -1 and (gt_idx == -1 or nl_idx < gt_idx):
                    raw_line = bytes(self._rx_buf[: nl_idx + 1])
                    del self._rx_buf[: nl_idx + 1]
                    line = raw_line.decode("latin-1", errors="replace").strip()
                    if line:
                        self._handle_line_locked(line)
                    continue
                if gt_idx != -1:
                    prefix = bytes(self._rx_buf[:gt_idx]).strip()
                    if not prefix:
                        consume = gt_idx + 1
                        if consume < len(self._rx_buf) and self._rx_buf[consume] == 0x20:
                            consume += 1
                        del self._rx_buf[:consume]
                        tx.waiting_prompt = None
                        tx.loop.call_soon_threadsafe(_set_future_result, tx.prompt_future, True)
                        continue

            # 5. Standard line extraction (\n delimited)
            nl_pos = self._rx_buf.find(b"\n")
            if nl_pos == -1:
                return
            raw_line = bytes(self._rx_buf[: nl_pos + 1])
            del self._rx_buf[: nl_pos + 1]
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            self._handle_line_locked(line)

    def _handle_line_locked(self, line: str) -> None:
        if line.startswith("+CMT:"):
            self._pending_cmt_header = line
            return

        if line.startswith("+CMTI:"):
            self._emit_urc(UrcEvent(kind="cmti", header=line))
            return

        if self._pending_cmt_header is not None:
            hdr = self._pending_cmt_header
            self._pending_cmt_header = None
            # PDU 行丢失时，后续命令的 OK / ERROR 仍应交给当前事务。
            if re.fullmatch(r"[0-9A-Fa-f]+", line):
                self._emit_urc(UrcEvent(kind="cmt", header=hdr, payload_text=line))
                return

        tx = self._active_tx

        if tx is not None and tx.waiting_prompt == "DOWNLOAD" and line == "DOWNLOAD":
            tx.waiting_prompt = None
            tx.loop.call_soon_threadsafe(_set_future_result, tx.prompt_future, True)
            return

        if tx is not None and tx.command.upper().startswith("AT+HTTPREAD"):
            m_hr = _HTTPREAD_HDR_RE.match(line)
            if m_hr:
                tx.lines.append(line)
                self._fixed_payload_remaining = int(m_hr.group(1))
                return

        # Correlated async result waiter (+HTTPACTION:, +CDNSGIP:, CONNECT OK, CONNACK OK, PUBACK)
        waiter = self._urc_waiter
        if (
            waiter is not None
            and waiter.generation == self._generation
            and any(line.startswith(p) for p in waiter.prefixes)
            and (waiter.predicate is None or waiter.predicate(line))
        ):
            self._urc_waiter = None
            waiter.loop.call_soon_threadsafe(_set_future_result, waiter.future, line)
            return

        if any(line == p or line.startswith(p) for p in PURE_URC_PREFIXES):
            self._emit_urc(UrcEvent(kind="line", header=line))
            return

        for cond_prefix, query_kw in (
            ("+CEREG:", "CEREG"),
            ("+CGREG:", "CGREG"),
            ("+CREG:", "CREG"),
            ("+CPIN:", "CPIN"),
        ):
            if line.startswith(cond_prefix):
                if tx is None or query_kw not in tx.command.upper():
                    self._emit_urc(UrcEvent(kind="line", header=line))
                    return

        if tx is None or tx.generation != self._generation:
            self._emit_urc(UrcEvent(kind="line", header=line))
            return

        if line == tx.command and not tx.lines:
            return

        m_cms = _CMS_RE.match(line)
        if m_cms:
            tx.lines.append(line)
            err = Air4GError(
                ErrorCode.CMS_ERROR,
                f"SMS/CMS error on {redact_at_command(tx.command)}: {m_cms.group(1)}",
                modem_response=line,
            )
            self._fail_tx_locked(tx, err)
            return

        m_cme = _CME_RE.match(line)
        if m_cme:
            tx.lines.append(line)
            err = Air4GError(
                ErrorCode.CME_ERROR,
                f"Modem CME error on {redact_at_command(tx.command)}: {m_cme.group(1)}",
                modem_response=line,
            )
            self._fail_tx_locked(tx, err)
            return

        if line in ("ERROR", "SEND FAIL") or line.startswith("+ADC ERROR:"):
            tx.lines.append(line)
            err = Air4GError(
                ErrorCode.AT_ERROR,
                f"AT command rejected ({redact_at_command(tx.command)}): {line}",
                modem_response=line,
            )
            self._fail_tx_locked(tx, err)
            return

        if tx.mode == "cifsr" and _IP_LINE_RE.match(line):
            tx.lines.append(line)
            self._complete_tx_locked(tx)
            return

        if tx.mode == "cipshut":
            if line in ("SHUT OK", "OK"):
                tx.lines.append(line)
                self._complete_tx_locked(tx)
                return
            tx.lines.append(line)
            return

        if tx.mode == "cipstatus":
            if line == "OK":
                return
            tx.lines.append(line)
            if line.startswith("STATE:"):
                self._complete_tx_locked(tx)
            return

        if line == "OK":
            self._complete_tx_locked(tx)
            return

        tx.lines.append(line)

    def _complete_tx_locked(self, tx: _ActiveTransaction) -> None:
        if self._active_tx is tx:
            self._active_tx = None
        if not tx.prompt_future.done():
            tx.loop.call_soon_threadsafe(_set_future_result, tx.prompt_future, False)
        tx.loop.call_soon_threadsafe(_set_future_result, tx.done_future, None)

    def _fail_tx_locked(self, tx: _ActiveTransaction, err: Air4GError) -> None:
        if self._active_tx is tx:
            self._active_tx = None
        # 提示符和最终回执分阶段等待，只向当前阶段投递一次异常。
        target = tx.prompt_future if tx.waiting_prompt is not None else tx.done_future
        tx.loop.call_soon_threadsafe(_set_future_exc, target, err)

    def _emit_urc(self, ev: UrcEvent) -> None:
        if self._on_urc is not None:
            try:
                self._on_urc(ev)
            except Exception as exc:
                logger.exception("URC handler callback error: %s", exc)

    def _record_audit(self, cmd: str, status: str, elapsed_ms: float, detail: str | None = None) -> None:
        if self._on_audit is not None:
            try:
                self._on_audit(
                    {
                        "command": redact_at_command(cmd),
                        "status": status,
                        "elapsed_ms": round(elapsed_ms, 1),
                        "detail": detail,
                        "generation": self._generation,
                    }
                )
            except Exception:
                pass

    async def execute(
        self,
        command: str,
        *,
        timeout: float = 5.0,
        mode: str = "standard",
        fsread_size: int = 0,
    ) -> AtResponse:
        cmd = validate_no_control_chars(command.strip(), "AT command")
        async with self._cmd_lock:
            if self._desynced:
                await self._resync_locked()
            return await self._run_single_locked(cmd, timeout=timeout, mode=mode, fsread_size=fsread_size)

    async def execute_with_async_urc(
        self,
        command: str,
        urc_prefixes: tuple[str, ...] | str,
        *,
        urc_predicate: Callable[[str], bool] | None = None,
        cmd_timeout: float = 5.0,
        urc_timeout: float = 25.0,
    ) -> AtResponse:
        """Execute command that replies OK first and then emits a correlated async URC line."""
        cmd = validate_no_control_chars(command.strip(), "AT command")
        prefixes = (urc_prefixes,) if isinstance(urc_prefixes, str) else tuple(urc_prefixes)
        loop = asyncio.get_running_loop()

        async with self._cmd_lock:
            if self._desynced:
                await self._resync_locked()

            t0 = time.perf_counter()
            with self._state_lock:
                self._ensure_connected_locked()
                urc_fut: asyncio.Future[str] = loop.create_future()
                waiter = _AsyncUrcWaiter(
                    prefixes=prefixes,
                    predicate=urc_predicate,
                    generation=self._generation,
                    loop=loop,
                    future=urc_fut,
                )
                self._urc_waiter = waiter

            resp = None
            try:
                resp = await self._run_single_locked(cmd, timeout=cmd_timeout)
                urc_line = await asyncio.wait_for(urc_fut, timeout=urc_timeout)
                resp.async_urc = urc_line
                resp.elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return resp
            except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
                if resp is None:
                    # 命令阶段已自行处理超时和取消，避免重复探测。
                    raise
                with self._state_lock:
                    if self._urc_waiter is waiter:
                        self._urc_waiter = None
                self._desynced = True
                await self._resync_locked()
                if isinstance(exc, asyncio.CancelledError):
                    raise
                raise Air4GError(
                    ErrorCode.AT_TIMEOUT,
                    f"Timed out waiting for async response {prefixes} after {redact_at_command(cmd)}.",
                    stage="wait_async_urc",
                    retryable=True,
                ) from exc
            finally:
                with self._state_lock:
                    if self._urc_waiter is waiter:
                        self._urc_waiter = None

    async def execute_prompt(
        self,
        command: str,
        payload: bytes,
        *,
        prompt: str = ">",
        append_ctrl_z: bool = False,
        on_before_payload: Callable[[], None] | None = None,
        prompt_timeout: float = 5.0,
        commit_timeout: float = 30.0,
    ) -> AtResponse:
        """Two-stage prompt command (AT+CMGS, AT+FSWRITE, AT+HTTPDATA)."""
        cmd = validate_no_control_chars(command.strip(), "AT command")
        loop = asyncio.get_running_loop()

        async with self._cmd_lock:
            if self._desynced:
                await self._resync_locked()

            t0 = time.perf_counter()
            with self._state_lock:
                tr = self._ensure_connected_locked()
                tx = _ActiveTransaction(
                    command=cmd,
                    generation=self._generation,
                    loop=loop,
                    prompt_future=loop.create_future(),
                    done_future=loop.create_future(),
                    waiting_prompt=prompt,
                )
                self._active_tx = tx

            payload_attempted = False
            try:
                await asyncio.to_thread(tr.write_bytes, (cmd + "\r\n").encode("ascii"))
                got_prompt = await asyncio.wait_for(tx.prompt_future, timeout=prompt_timeout)
                if not got_prompt:
                    raise Air4GError(
                        ErrorCode.AT_ERROR,
                        f"Modem terminated {redact_at_command(cmd)} without emitting prompt {prompt!r}.",
                        stage="wait_prompt",
                        modem_response="\n".join(tx.lines),
                    )

                if on_before_payload is not None:
                    try:
                        on_before_payload()
                    except BaseException:
                        with self._state_lock:
                            if self._active_tx is tx:
                                self._active_tx = None
                        self._desynced = True
                        if prompt == ">" and append_ctrl_z:
                            try:
                                await asyncio.to_thread(tr.write_bytes, b"\x1b")
                            except Exception:
                                pass
                        await self._resync_locked()
                        raise

                out_bytes = payload + (b"\x1a" if append_ctrl_z else b"")
                payload_attempted = True
                await asyncio.to_thread(tr.write_bytes, out_bytes)

                await asyncio.wait_for(tx.done_future, timeout=commit_timeout)
                elapsed = (time.perf_counter() - t0) * 1000.0
                self._record_audit(cmd, "ok", elapsed, f"payload={len(payload)}B")
                return AtResponse(
                    command=cmd,
                    lines=list(tx.lines),
                    binary_blocks=list(tx.binary_blocks),
                    elapsed_ms=elapsed,
                )
            except Air4GError as err:
                elapsed = (time.perf_counter() - t0) * 1000.0
                self._record_audit(cmd, "error", elapsed, err.message)
                if payload_attempted and err.code == ErrorCode.MODEM_DISCONNECTED and append_ctrl_z:
                    raise Air4GError(
                        ErrorCode.OUTCOME_UNKNOWN,
                        f"Modem disconnected after submitting payload for {redact_at_command(cmd)}; "
                        "delivery outcome is uncertain (do NOT blindly retry).",
                        stage="wait_commit_after_payload",
                        retryable=False,
                    ) from err
                raise
            except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
                with self._state_lock:
                    if self._active_tx is tx:
                        self._active_tx = None
                self._desynced = True
                if prompt == ">" and append_ctrl_z and not payload_attempted:
                    try:
                        await asyncio.to_thread(tr.write_bytes, b"\x1b")
                    except Exception:
                        pass
                await self._resync_locked()
                if isinstance(exc, asyncio.CancelledError):
                    raise
                if payload_attempted and append_ctrl_z:
                    raise Air4GError(
                        ErrorCode.OUTCOME_UNKNOWN,
                        f"Timed out waiting for confirmation after submitting payload for {redact_at_command(cmd)}; "
                        "outcome is UNKNOWN (do NOT auto-retry to avoid duplicate SMS).",
                        stage="wait_commit_after_payload",
                        retryable=False,
                    ) from exc
                waiting_for = "confirmation" if payload_attempted else f"prompt {prompt!r}"
                raise Air4GError(
                    ErrorCode.AT_TIMEOUT,
                    f"Timed out waiting for {waiting_for} on {redact_at_command(cmd)}.",
                    stage="wait_commit_after_payload" if payload_attempted else "wait_prompt",
                    retryable=True,
                ) from exc
            except (OSError, serial.SerialException) as exc:
                with self._state_lock:
                    if self._active_tx is tx:
                        self._active_tx = None
                    self._close_transport_locked()
                if payload_attempted and append_ctrl_z:
                    raise Air4GError(
                        ErrorCode.OUTCOME_UNKNOWN,
                        f"Serial I/O error while/after submitting payload for {redact_at_command(cmd)}: {exc}; "
                        "delivery outcome is uncertain (do NOT blindly retry).",
                        stage="write_payload",
                        retryable=False,
                    ) from exc
                raise Air4GError(
                    ErrorCode.MODEM_DISCONNECTED,
                    f"Serial write error on {redact_at_command(cmd)}: {exc}",
                    retryable=True,
                    http_status=503,
                ) from exc
            finally:
                with self._state_lock:
                    if self._active_tx is tx:
                        self._active_tx = None

    async def _run_single_locked(
        self,
        cmd: str,
        *,
        timeout: float,
        mode: str = "standard",
        fsread_size: int = 0,
        allow_resync: bool = True,
    ) -> AtResponse:
        loop = asyncio.get_running_loop()
        t0 = time.perf_counter()
        with self._state_lock:
            tr = self._ensure_connected_locked()
            tx = _ActiveTransaction(
                command=cmd,
                generation=self._generation,
                loop=loop,
                prompt_future=loop.create_future(),
                done_future=loop.create_future(),
                mode=mode,
                fsread_size=fsread_size,
            )
            self._active_tx = tx
            if mode == "fsread" and self._rx_buf:
                self._drain_buffer_locked()

        try:
            await asyncio.to_thread(tr.write_bytes, (cmd + "\r\n").encode("utf-8"))
            await asyncio.wait_for(tx.done_future, timeout=timeout)
            elapsed = (time.perf_counter() - t0) * 1000.0
            self._record_audit(cmd, "ok", elapsed)
            return AtResponse(
                command=cmd,
                lines=list(tx.lines),
                binary_blocks=list(tx.binary_blocks),
                elapsed_ms=elapsed,
            )
        except Air4GError as err:
            elapsed = (time.perf_counter() - t0) * 1000.0
            self._record_audit(cmd, "error", elapsed, err.message)
            raise
        except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
            with self._state_lock:
                if self._active_tx is tx:
                    self._active_tx = None
            if allow_resync:
                self._desynced = True
                await self._resync_locked()
            if isinstance(exc, asyncio.CancelledError):
                raise
            elapsed = (time.perf_counter() - t0) * 1000.0
            self._record_audit(cmd, "timeout", elapsed)
            raise Air4GError(
                ErrorCode.AT_TIMEOUT,
                f"AT command timed out after {timeout:.1f}s: {redact_at_command(cmd)}",
                stage="wait_response",
                retryable=True,
            ) from exc
        except (OSError, serial.SerialException) as exc:
            with self._state_lock:
                if self._active_tx is tx:
                    self._active_tx = None
                self._urc_waiter = None
                self._close_transport_locked()
            raise Air4GError(
                ErrorCode.MODEM_DISCONNECTED,
                f"Serial I/O error on {redact_at_command(cmd)}: {exc}",
                retryable=True,
                http_status=503,
            ) from exc
        finally:
            with self._state_lock:
                if self._active_tx is tx:
                    self._active_tx = None

    def _ensure_connected_locked(self) -> SerialTransport:
        if not self._connected or self._transport is None or not self._transport.is_open:
            raise Air4GError(
                ErrorCode.MODEM_DISCONNECTED,
                "Modem serial port is currently disconnected.",
                retryable=True,
                http_status=503,
            )
        return self._transport

    async def _resync_locked(self) -> None:
        """Non-recursively clear residual framing state and verify sync via distinguishable AT+CGMI probe."""
        with self._state_lock:
            if not self.connected:
                self._desynced = False
                return
            self._fixed_payload_remaining = 0
            self._pending_cmt_header = None
            self._active_tx = None
            self._urc_waiter = None
            self._rx_buf.clear()

        for _ in range(3):
            try:
                await asyncio.sleep(0.10)
                with self._state_lock:
                    self._fixed_payload_remaining = 0
                    self._pending_cmt_header = None
                    self._rx_buf.clear()
                # Use AT+CGMI so a genuine +CGMI: response is required, rejecting a stale late OK!
                resp = await self._run_single_locked("AT+CGMI", timeout=1.0, allow_resync=False)
                if any("+CGMI:" in ln.upper() or "AIRM2M" in ln.upper() for ln in resp.lines):
                    self._desynced = False
                    return
            except Exception:
                continue

        logger.error("AT channel failed resynchronization after 3 AT+CGMI probes; closing transport for reconnect.")
        with self._state_lock:
            self._close_transport_locked()
        self._desynced = False

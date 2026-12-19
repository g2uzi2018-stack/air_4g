"""Unit tests for AtChannel byte-stream framing, prompts, fixed-length payloads, URCs, and OUTCOME_UNKNOWN."""

from __future__ import annotations

import asyncio
import queue
import threading
from typing import Callable

import pytest

from air4g.at_channel import AtChannel, UrcEvent
from air4g.errors import Air4GError, ErrorCode


class ScriptedTransport:
    """Thread-safe fake serial transport supporting arbitrary chunk fragmentation and URC injection."""

    def __init__(self, on_write: Callable[[bytes, "ScriptedTransport"], None]) -> None:
        self._on_write = on_write
        self._rx_q: queue.Queue[bytes | Exception | None] = queue.Queue()
        self._open = True
        self.written: list[bytes] = []
        self._lock = threading.Lock()

    @property
    def is_open(self) -> bool:
        return self._open

    def feed(self, data: bytes) -> None:
        # Feed in tiny slices option or whole bytes
        self._rx_q.put(data)

    def feed_fragmented(self, data: bytes, step: int = 3) -> None:
        for i in range(0, len(data), step):
            self._rx_q.put(data[i : i + step])

    def fail_disconnect(self) -> None:
        self._open = False
        self._rx_q.put(OSError("USB device unplugged"))

    def read_chunk(self) -> bytes:
        if not self._open:
            raise OSError("Port closed")
        try:
            item = self._rx_q.get(timeout=0.05)
        except queue.Empty:
            return b""
        if item is None:
            return b""
        if isinstance(item, Exception):
            raise item
        return item

    def write_bytes(self, data: bytes) -> None:
        if not self._open:
            raise OSError("Port closed")
        with self._lock:
            self.written.append(data)
        self._on_write(data, self)

    def close(self) -> None:
        self._open = False
        self._rx_q.put(None)


def test_httpread_and_fsread_containing_ok_and_error_markers() -> None:
    async def run() -> None:
        # Payload literally contains \r\nOK\r\n, ERROR\r\n, and > prompt characters!
        tricky_http_body = b"line1\r\nOK\r\n> fake prompt\r\n+CMTI: \"SM\",9\r\nEND"
        tricky_fs_body = b"ERROR\r\n\r\nOK\r\nreal_end"

        def on_write(data: bytes, tr: ScriptedTransport) -> None:
            if data.startswith(b"AT+HTTPREAD="):
                frame = f"\r\n+HTTPREAD: {len(tricky_http_body)}\r\n".encode() + tricky_http_body + b"\r\nOK\r\n"
                tr.feed_fragmented(frame, step=5)
            elif data.startswith(b"AT+FSREAD="):
                frame = b"\r\n+FSREAD: " + tricky_fs_body + b"\r\nOK\r\n"
                tr.feed_fragmented(frame, step=4)

        tr = ScriptedTransport(on_write)
        urcs: list[UrcEvent] = []
        ch = AtChannel(lambda: ("COM_TEST", tr), on_urc=urcs.append)
        await ch.open()
        try:
            r_http = await ch.execute(f"AT+HTTPREAD=0,{len(tricky_http_body)}")
            assert r_http.binary_blocks == [tricky_http_body]
            assert urcs == []  # Fake +CMTI inside HTTP body must NOT trigger URC!

            r_fs = await ch.execute(
                f"AT+FSREAD=ai_tricky.txt,0,{len(tricky_fs_body)},0",
                mode="fsread",
                fsread_size=len(tricky_fs_body),
            )
            assert r_fs.binary_blocks == [tricky_fs_body]
        finally:
            await ch.close()

    asyncio.run(run())


def test_cifsr_cipstatus_and_interleaved_cmt_msub_urcs() -> None:
    async def run() -> None:
        def on_write(data: bytes, tr: ScriptedTransport) -> None:
            if data == b"AT+CIPSTATUS\r\n":
                # Interleave a 2-line +CMT PDU and binary +MSUB between OK and STATE:!
                tr.feed(b"\r\nOK\r\n")
                tr.feed(b'+CMT: "",22\r\n0891683108100005F00405810100F600002621919182902302C834\r\n')
                tr.feed(b'+MSUB: "iot/cmd",10 byte,ab\r\nOK\r\ncd\r\n')
                tr.feed(b"\r\nSTATE: IP STATUS\r\n")
            elif data == b"AT+CIFSR\r\n":
                tr.feed(b"\r\n100.64.10.25\r\n")

        tr = ScriptedTransport(on_write)
        urcs: list[UrcEvent] = []
        ch = AtChannel(lambda: ("COM_TEST", tr), on_urc=urcs.append)
        await ch.open()
        try:
            st = await ch.execute("AT+CIPSTATUS", mode="cipstatus")
            assert any("STATE: IP STATUS" in ln for ln in st.lines)

            ip = await ch.execute("AT+CIFSR", mode="cifsr")
            assert ip.lines == ["100.64.10.25"]

            assert len(urcs) == 2
            assert urcs[0].kind == "cmt"
            assert urcs[0].payload_text.startswith("0891")
            assert urcs[1].kind == "msub"
            assert urcs[1].payload_bytes == b"ab\r\nOK\r\ncd"
        finally:
            await ch.close()

    asyncio.run(run())


def test_cmgs_disconnect_after_payload_raises_outcome_unknown() -> None:
    async def run() -> None:
        stage = {"got_cmd": False}

        def on_write(data: bytes, tr: ScriptedTransport) -> None:
            if data.startswith(b"AT+CMGS="):
                stage["got_cmd"] = True
                tr.feed(b"\r\n> ")  # No trailing newline!
            elif stage["got_cmd"] and data.endswith(b"\x1a"):
                # Modem disconnects after receiving Ctrl-Z before sending +CMGS / OK
                tr.fail_disconnect()

        tr = ScriptedTransport(on_write)
        ch = AtChannel(lambda: ("COM_TEST", tr))
        await ch.open()
        try:
            with pytest.raises(Air4GError) as exc_info:
                await ch.execute_prompt("AT+CMGS=18", b"00110005810100F60000AA02C834", prompt=">", append_ctrl_z=True)
            assert exc_info.value.code == ErrorCode.OUTCOME_UNKNOWN
            assert exc_info.value.retryable is False
        finally:
            await ch.close()

    asyncio.run(run())


def test_crlf_injection_rejected() -> None:
    async def run() -> None:
        tr = ScriptedTransport(lambda _d, _t: None)
        ch = AtChannel(lambda: ("COM_TEST", tr))
        await ch.open()
        try:
            with pytest.raises(Air4GError) as exc_info:
                await ch.execute("AT+CSQ\r\nAT+CMGD=1,4")
            assert exc_info.value.code == ErrorCode.VALIDATION_ERROR
        finally:
            await ch.close()

    asyncio.run(run())


def test_interleaved_cmti_and_missing_cmt_payload_preserve_at_response() -> None:
    async def run() -> None:
        def on_write(data: bytes, tr: ScriptedTransport) -> None:
            tr.feed_fragmented(b'+CMT: "",2\r\n+CMTI: "SM",3\r\n001122\r\n+CMT: "",2\r\nOK\r\n')

        urcs: list[UrcEvent] = []
        tr = ScriptedTransport(on_write)
        ch = AtChannel(lambda: ("COM_TEST", tr), on_urc=urcs.append)
        await ch.open()
        try:
            response = await ch.execute("AT")
            assert not response.lines
            assert [ev.kind for ev in urcs] == ["cmti", "cmt"]
            assert urcs[1].payload_text == "001122"
        finally:
            await ch.close()

    asyncio.run(run())


def test_fsread_preserves_leading_crlf_and_resync_is_non_recursive() -> None:
    from air4g.at_channel import redact_at_command

    assert "secret" not in redact_at_command('AT+MCONFIG="cid,one","user,two","secret"')
    assert "example.com" not in redact_at_command('AT+HTTPPARA="URL","https://example.com/"')

    async def run() -> None:
        # 1. File content starts with \r\n AND mimics +MSUB:, with a real +CMTI arriving right before +FSREAD:!
        body_with_leading_crlf = b'\r\n+MSUB: "t",1 byte,x\r\nsecond'
        probes_sent = 0

        def on_write(data: bytes, tr: ScriptedTransport) -> None:
            nonlocal probes_sent
            if data.startswith(b"AT+FSREAD="):
                tr.feed(b'\r\n+CMTI: "SM",4\r\n+FSREAD: ')
                tr.feed(body_with_leading_crlf + b"\r\nOK\r\n")
            elif data == b"AT+SLOW\r\n":
                pass  # Intentionally time out!
            elif data == b"AT+CGMI\r\n":
                probes_sent += 1
                # No response -> all 3 probes time out; must NOT recurse into 7+ probes!

        urcs: list[UrcEvent] = []
        tr = ScriptedTransport(on_write)
        ch = AtChannel(lambda: ("COM_TEST", tr), on_urc=urcs.append)
        await ch.open()
        try:
            r_fs = await ch.execute(
                f"AT+FSREAD=ai_crlf.txt,0,{len(body_with_leading_crlf)},0",
                mode="fsread",
                fsread_size=len(body_with_leading_crlf),
            )
            assert r_fs.binary_blocks == [body_with_leading_crlf]
            assert len(urcs) == 1 and urcs[0].kind == "cmti"

            with pytest.raises(Air4GError) as exc_info:
                await ch.execute("AT+SLOW", timeout=0.15)
            assert exc_info.value.code == ErrorCode.AT_TIMEOUT
            assert probes_sent == 3
            assert not ch.connected  # Transport closed cleanly after 3 failed resync probes
        finally:
            await ch.close()

    asyncio.run(run())


def test_premature_ok_before_prompt_never_writes_payload() -> None:
    async def run() -> None:
        def on_write(data: bytes, tr: ScriptedTransport) -> None:
            if data.startswith(b"AT+CMGS="):
                tr.feed(b"\r\nOK\r\n")  # Premature OK without '>' prompt!

        tr = ScriptedTransport(on_write)
        ch = AtChannel(lambda: ("COM_TEST", tr))
        await ch.open()
        try:
            with pytest.raises(Air4GError) as exc_info:
                await ch.execute_prompt("AT+CMGS=10", b"001122", prompt=">", append_ctrl_z=True)
            assert exc_info.value.code == ErrorCode.AT_ERROR
            # Verify stage-2 payload + Ctrl-Z was NEVER written!
            assert len(tr.written) == 1
        finally:
            await ch.close()

    asyncio.run(run())


def test_pre_payload_hook_failure_aborts_prompt_with_esc() -> None:
    async def run() -> None:
        def on_write(data: bytes, tr: ScriptedTransport) -> None:
            if data.startswith(b"AT+CMGS="):
                tr.feed(b"\r\n> ")
            elif data == b"AT+CGMI\r\n":
                tr.feed(b'\r\n+CGMI: "AirM2M"\r\nOK\r\n')

        def boom() -> None:
            raise RuntimeError("SQLite disk full")

        tr = ScriptedTransport(on_write)
        ch = AtChannel(lambda: ("COM_TEST", tr))
        await ch.open()
        try:
            with pytest.raises(RuntimeError):
                await ch.execute_prompt("AT+CMGS=10", b"001122", prompt=">", append_ctrl_z=True, on_before_payload=boom)
            assert b"\x1b" in tr.written
            assert ch.connected and not ch._desynced
        finally:
            await ch.close()

    asyncio.run(run())

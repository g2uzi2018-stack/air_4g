"""Pure-Python 3GPP TS 23.040 / TS 23.038 SMS PDU codec, UDH multipart, and OTP extractor."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .errors import Air4GError, ErrorCode

# Exact 128-entry GSM 03.38 basic character table (0x00..0x7F)
GSM7_BASIC = (
    "@£$¥èéùìòÇ\nØø\rÅå"
    "Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ"
    " !\"#¤%&'()*+,-./"
    "0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNO"
    "PQRSTUVWXYZÄÖÑÜ§"
    "¿abcdefghijklmno"
    "pqrstuvwxyzäöñüà"
)
assert len(GSM7_BASIC) == 128

GSM7_EXT_DECODE: dict[int, str] = {
    0x0A: "\f",
    0x14: "^",
    0x28: "{",
    0x29: "}",
    0x2F: "\\",
    0x3C: "[",
    0x3D: "~",
    0x3E: "]",
    0x40: "|",
    0x65: "€",
}
GSM7_BASIC_ENCODE: dict[str, int] = {ch: idx for idx, ch in enumerate(GSM7_BASIC) if idx != 0x1B}
GSM7_EXT_ENCODE: dict[str, int] = {ch: code for code, ch in GSM7_EXT_DECODE.items()}


@dataclass(slots=True)
class UdhConcat:
    ref: int
    total: int
    seq: int
    bits: int  # 8 or 16


@dataclass(slots=True)
class DecodedPdu:
    raw_hex: str
    sha256: str
    smsc: str | None
    mti: int  # 0=DELIVER, 1=SUBMIT, 2=STATUS-REPORT
    sender: str
    normalized_sender: str
    ton_npi: int
    pid: int
    dcs: int
    encoding: str  # "gsm7" | "ucs2" | "8bit"
    scts_iso: str | None
    scts_utc_iso: str | None
    scts_tz_quarters: int | None
    text: str
    binary_hex: str | None
    concat: UdhConcat | None
    tpdu_length: int
    truncated: bool = False
    decode_error: str | None = None


@dataclass(slots=True)
class EncodedPduPart:
    part_no: int
    total_parts: int
    udh_ref: int | None
    encoding: str
    tpdu_length: int  # Length argument for AT+CMGS=<tpdu_length>
    pdu_hex: str      # Full hex string including leading "00" SMSC byte
    text_slice: str


def normalize_phone_number(number: str, ton_npi: int | None = None) -> str:
    """Normalize phone numbers safely while preserving alphanumeric & short service numbers."""
    raw = (number or "").strip()
    if not raw:
        return ""
    if ton_npi is not None and (ton_npi & 0x70) == 0x50:
        return raw
    if any(ch.isalpha() for ch in raw):
        return raw

    cleaned = re.sub(r"[\s\-()]", "", raw)
    if cleaned.startswith("+86"):
        rest = cleaned[3:]
        if len(rest) == 11 and rest.startswith("1"):
            return rest
        if rest.startswith(("10", "95", "123")):
            return rest
        return "+86" + rest
    if cleaned.startswith("0086") and len(cleaned) == 15 and cleaned[4] == "1":
        return cleaned[4:]
    if len(cleaned) == 13 and cleaned.startswith("861") and cleaned[2:].isdigit():
        return cleaned[2:]
    return cleaned


def can_encode_gsm7(text: str) -> bool:
    return all(ch in GSM7_BASIC_ENCODE or ch in GSM7_EXT_ENCODE for ch in text)


def encode_gsm7_septets(text: str) -> list[int]:
    out: list[int] = []
    for ch in text:
        if ch in GSM7_BASIC_ENCODE:
            out.append(GSM7_BASIC_ENCODE[ch])
        elif ch in GSM7_EXT_ENCODE:
            out.append(0x1B)
            out.append(GSM7_EXT_ENCODE[ch])
        else:
            raise ValueError(f"Character {ch!r} cannot be encoded in GSM-7")
    return out


def decode_gsm7_septets(septets: list[int]) -> str:
    chars: list[str] = []
    esc = False
    for code in septets:
        code &= 0x7F
        if esc:
            chars.append(GSM7_EXT_DECODE.get(code, GSM7_BASIC[code]))
            esc = False
        elif code == 0x1B:
            esc = True
        else:
            chars.append(GSM7_BASIC[code])
    if esc:
        chars.append(" ")
    return "".join(chars)


def pack_gsm7(septets: list[int], udh_full: bytes = b"") -> tuple[bytes, int]:
    """Pack GSM-7 septets with optional full UDH (UDHL + IEs). Returns (ud_bytes, tp_udl_septets)."""
    header_septets = (len(udh_full) * 8 + 6) // 7 if udh_full else 0
    total_septets = header_septets + len(septets)
    if total_septets == 0:
        return b"", 0
    acc = int.from_bytes(udh_full, "little") if udh_full else 0
    for idx, sep in enumerate(septets):
        acc |= (sep & 0x7F) << ((header_septets + idx) * 7)
    total_bytes = max(len(udh_full), (total_septets * 7 + 7) // 8)
    return acc.to_bytes(total_bytes, "little"), total_septets


def unpack_gsm7(ud: bytes, total_septets: int, udh_header_bytes: int = 0) -> str:
    header_septets = (udh_header_bytes * 8 + 6) // 7 if udh_header_bytes else 0
    text_count = max(0, total_septets - header_septets)
    if text_count == 0 or not ud:
        return ""
    bits = int.from_bytes(ud, "little")
    max_available = (len(ud) * 8) // 7
    end_septet = min(header_septets + text_count, max_available)
    septets = [(bits >> (i * 7)) & 0x7F for i in range(header_septets, end_septet)]
    return decode_gsm7_septets(septets)


def _decode_bcd_digits(raw: bytes) -> str:
    out: list[str] = []
    for b in raw:
        lo = b & 0x0F
        hi = (b >> 4) & 0x0F
        out.append(f"{lo:X}" if lo < 10 else ("*" if lo == 10 else "#" if lo == 11 else ""))
        if hi != 0x0F:
            out.append(f"{hi:X}" if hi < 10 else ("*" if hi == 10 else "#" if hi == 11 else ""))
    return "".join(out)


def _encode_bcd_digits(digits: str) -> bytes:
    buf = bytearray()
    padded = digits if len(digits) % 2 == 0 else (digits + "F")
    for i in range(0, len(padded), 2):
        lo = 0x0F if padded[i] == "F" else int(padded[i], 16)
        hi = 0x0F if padded[i + 1] == "F" else int(padded[i + 1], 16)
        buf.append((hi << 4) | lo)
    return bytes(buf)


def _decode_address(raw: bytes, semi_octets: int, ton_npi: int) -> str:
    ton = (ton_npi >> 4) & 0x07
    if ton == 0x05:  # Alphanumeric GSM-7 (exact septet count from semi-octets without stripping valid trailing '@')
        septet_count = (semi_octets * 4) // 7
        return unpack_gsm7(raw, septet_count, 0)
    digits = _decode_bcd_digits(raw)[:semi_octets]
    if ton == 0x01:
        return "+" + digits
    return digits


def decode_scts(scts: bytes) -> tuple[str, str, int]:
    """Decode 7-byte TS 23.040 SCTS where timezone byte is in 15-minute quarters with bit-3 sign."""
    if len(scts) != 7:
        raise ValueError("SCTS must be 7 bytes")

    def bcd(b: int) -> int:
        return (b & 0x0F) * 10 + ((b >> 4) & 0x0F)

    yy = bcd(scts[0])
    year = 2000 + yy if yy < 80 else 1900 + yy
    month = bcd(scts[1])
    day = bcd(scts[2])
    hour = bcd(scts[3])
    minute = bcd(scts[4])
    second = bcd(scts[5])

    tz_byte = scts[6]
    negative = bool(tz_byte & 0x08)
    quarters = (tz_byte & 0x07) * 10 + ((tz_byte >> 4) & 0x0F)
    signed_quarters = -quarters if negative else quarters
    tz = timezone(timedelta(minutes=signed_quarters * 15))

    dt = datetime(year, month, day, hour, minute, second, tzinfo=tz)
    return dt.isoformat(), dt.astimezone(timezone.utc).isoformat(), signed_quarters


def encode_scts(dt: datetime) -> bytes:
    """Encode datetime into 7-byte SCTS."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    offset = dt.utcoffset() or timedelta(0)
    total_minutes = int(offset.total_seconds() // 60)
    negative = total_minutes < 0
    quarters = abs(total_minutes) // 15

    def to_bcd(val: int) -> int:
        tens, units = divmod(val % 100, 10)
        return (units << 4) | tens

    tz_tens, tz_units = divmod(quarters, 10)
    tz_byte = (tz_units << 4) | ((0x08 if negative else 0x00) | (tz_tens & 0x07))
    return bytes(
        [
            to_bcd(dt.year % 100),
            to_bcd(dt.month),
            to_bcd(dt.day),
            to_bcd(dt.hour),
            to_bcd(dt.minute),
            to_bcd(dt.second),
            tz_byte,
        ]
    )


def _parse_udh_concat(udh: bytes) -> tuple[UdhConcat | None, bool]:
    """Parse UDH information elements; returns (concat_info, malformed_udh)."""
    i = 0
    concat: UdhConcat | None = None
    while i < len(udh):
        if i + 2 > len(udh):
            return None, True
        iei = udh[i]
        ielen = udh[i + 1]
        if i + 2 + ielen > len(udh):
            return None, True
        iedata = udh[i + 2 : i + 2 + ielen]
        if iei == 0x00 and ielen == 3:
            ref, total, seq = iedata[0], iedata[1], iedata[2]
            if total >= 1 and 1 <= seq <= total:
                concat = UdhConcat(ref=ref, total=total, seq=seq, bits=8)
        elif iei == 0x08 and ielen == 4:
            ref = (iedata[0] << 8) | iedata[1]
            total, seq = iedata[2], iedata[3]
            if total >= 1 and 1 <= seq <= total:
                concat = UdhConcat(ref=ref, total=total, seq=seq, bits=16)
        i += 2 + ielen
    return concat, False


def _classify_dcs(dcs: int) -> tuple[str, bool]:
    """Classify TS 23.038 DCS into ('gsm7'|'ucs2'|'8bit', unsupported_flag)."""
    # Compressed coding group (001x xxxx with bit 5 set = 0x20..0x3F) is unsupported in plain decode
    if (dcs & 0xC0) == 0x00 and (dcs & 0x20) != 0:
        return "8bit", True
    if (dcs & 0xC0) == 0x40 and (dcs & 0x20) != 0:
        return "8bit", True
    group = (dcs >> 4) & 0x0F
    if group in (0x0, 0x1) or (dcs & 0xC0) == 0x40:
        alphabet = (dcs >> 2) & 0x03
        if alphabet == 0x00:
            return "gsm7", False
        if alphabet == 0x01:
            return "8bit", False
        if alphabet == 0x02:
            return "ucs2", False
        return "8bit", True
    if group in (0xC, 0xD):
        return "gsm7", False
    if group == 0xE:
        return "ucs2", False
    if group == 0xF:
        return ("8bit" if (dcs & 0x04) else "gsm7"), False
    return "8bit", True


def decode_pdu(pdu_hex: str, expected_tpdu_len: int | None = None) -> DecodedPdu:
    """Decode a full SMS PDU hex string (SMSC + TPDU) with strict length and truncation validation."""
    clean_hex = re.sub(r"\s+", "", pdu_hex or "").upper()
    sha = hashlib.sha256(clean_hex.encode("ascii", errors="ignore")).hexdigest()
    try:
        if len(clean_hex) % 2 != 0:
            raise ValueError("Odd number of hex digits in PDU")
        raw = bytes.fromhex(clean_hex)
        if len(raw) < 2:
            raise ValueError("PDU too short")

        smsc_len = raw[0]
        if 1 + smsc_len > len(raw):
            raise ValueError(f"SMSC length {smsc_len} exceeds PDU byte count {len(raw)}")

        smsc: str | None = None
        if smsc_len >= 2:
            smsc_ton = raw[1]
            smsc_digits = _decode_bcd_digits(raw[2 : 1 + smsc_len])
            smsc = ("+" + smsc_digits) if ((smsc_ton >> 4) & 0x07) == 0x01 else smsc_digits

        tpdu = raw[1 + smsc_len :]
        tpdu_len = len(tpdu)
        warnings: list[str] = []
        truncated = False

        if expected_tpdu_len is not None and expected_tpdu_len > 0 and expected_tpdu_len != tpdu_len:
            truncated = tpdu_len < expected_tpdu_len
            warnings.append(f"TPDU length mismatch: header={expected_tpdu_len}, actual={tpdu_len}")

        if tpdu_len < 4:
            raise ValueError("TPDU too short")

        first = tpdu[0]
        mti = first & 0x03
        udhi = bool(first & 0x40)
        pos = 1

        if mti == 0x00:  # SMS-DELIVER
            addr_digits = tpdu[pos]
            pos += 1
            ton_npi = tpdu[pos]
            pos += 1
            addr_bytes_len = (addr_digits + 1) // 2
            if pos + addr_bytes_len + 10 > len(tpdu):
                raise ValueError("Truncated SMS-DELIVER header")
            addr_raw = tpdu[pos : pos + addr_bytes_len]
            pos += addr_bytes_len
            sender = _decode_address(addr_raw, addr_digits, ton_npi) if addr_digits > 0 else ""

            pid = tpdu[pos]
            dcs = tpdu[pos + 1]
            pos += 2
            scts_iso, scts_utc_iso, scts_q = decode_scts(tpdu[pos : pos + 7])
            pos += 7
            udl = tpdu[pos]
            pos += 1
            ud = tpdu[pos:]
        elif mti == 0x01:  # SMS-SUBMIT (stored draft/sent item on SIM)
            vpf = (first >> 3) & 0x03
            _mr = tpdu[pos]
            pos += 1
            addr_digits = tpdu[pos]
            pos += 1
            ton_npi = tpdu[pos]
            pos += 1
            addr_bytes_len = (addr_digits + 1) // 2
            vp_len = 0 if vpf == 0 else (1 if vpf == 2 else 7)
            if pos + addr_bytes_len + 2 + vp_len + 1 > len(tpdu):
                raise ValueError("Truncated SMS-SUBMIT header")
            addr_raw = tpdu[pos : pos + addr_bytes_len]
            pos += addr_bytes_len
            sender = _decode_address(addr_raw, addr_digits, ton_npi) if addr_digits > 0 else ""

            pid = tpdu[pos]
            dcs = tpdu[pos + 1]
            pos += 2 + vp_len
            scts_iso, scts_utc_iso, scts_q = None, None, None
            udl = tpdu[pos]
            pos += 1
            ud = tpdu[pos:]
        else:
            return DecodedPdu(
                raw_hex=clean_hex,
                sha256=sha,
                smsc=smsc,
                mti=mti,
                sender="",
                normalized_sender="",
                ton_npi=0,
                pid=0,
                dcs=0,
                encoding="8bit",
                scts_iso=None,
                scts_utc_iso=None,
                scts_tz_quarters=None,
                text=f"[SMS MTI={mti} RAW={tpdu.hex().upper()}]",
                binary_hex=tpdu.hex().upper(),
                concat=None,
                tpdu_length=tpdu_len,
                truncated=truncated,
                decode_error=f"Unsupported MTI={mti}",
            )

        encoding, unsupported_dcs = _classify_dcs(dcs)
        if unsupported_dcs:
            warnings.append(f"Unsupported/compressed DCS=0x{dcs:02X}")

        required_ud_bytes = (udl * 7 + 7) // 8 if encoding == "gsm7" else udl
        if len(ud) < required_ud_bytes:
            truncated = True
            warnings.append(f"Truncated user data: expected {required_ud_bytes} bytes for UDL={udl}, got {len(ud)}")

        concat: UdhConcat | None = None
        udh_header_bytes = 0
        payload_bytes = ud if encoding == "gsm7" else ud[: min(len(ud), udl)]

        if udhi:
            if len(payload_bytes) < 1:
                truncated = True
                warnings.append("UDHI set but user data is empty")
            else:
                udhl = payload_bytes[0]
                if 1 + udhl > len(payload_bytes):
                    truncated = True
                    warnings.append(f"Truncated UDH: UDHL={udhl} exceeds payload length {len(payload_bytes)}")
                else:
                    udh_header_bytes = 1 + udhl
                    concat, bad_udh = _parse_udh_concat(payload_bytes[1 : 1 + udhl])
                    if bad_udh:
                        warnings.append("Malformed UDH information element")

        binary_hex: str | None = None
        if unsupported_dcs:
            body = payload_bytes[udh_header_bytes:]
            binary_hex = body.hex().upper()
            text = f"[UNSUPPORTED DCS 0x{dcs:02X}: {binary_hex}]"
        elif encoding == "gsm7":
            text = unpack_gsm7(ud, udl, udh_header_bytes)
        elif encoding == "ucs2":
            body = payload_bytes[udh_header_bytes:]
            if len(body) % 2 != 0:
                truncated = True
                warnings.append("Odd byte count in UCS-2 payload")
            try:
                text = body.decode("utf-16-be")
            except UnicodeDecodeError as exc:
                text = body.decode("utf-16-be", errors="replace")
                warnings.append(f"UTF-16BE decode error: {exc}")
        else:
            body = payload_bytes[udh_header_bytes:]
            binary_hex = body.hex().upper()
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                text = f"[BINARY {len(body)}B: {binary_hex}]"

        return DecodedPdu(
            raw_hex=clean_hex,
            sha256=sha,
            smsc=smsc,
            mti=mti,
            sender=sender,
            normalized_sender=normalize_phone_number(sender, ton_npi),
            ton_npi=ton_npi,
            pid=pid,
            dcs=dcs,
            encoding=encoding,
            scts_iso=scts_iso,
            scts_utc_iso=scts_utc_iso,
            scts_tz_quarters=scts_q,
            text=text,
            binary_hex=binary_hex,
            concat=concat,
            tpdu_length=tpdu_len,
            truncated=truncated,
            decode_error="; ".join(warnings) if warnings else None,
        )
    except Exception as exc:
        return DecodedPdu(
            raw_hex=clean_hex,
            sha256=sha,
            smsc=None,
            mti=-1,
            sender="",
            normalized_sender="",
            ton_npi=0,
            pid=0,
            dcs=0,
            encoding="8bit",
            scts_iso=None,
            scts_utc_iso=None,
            scts_tz_quarters=None,
            text=f"[UNDECODABLE PDU: {clean_hex}]",
            binary_hex=clean_hex,
            concat=None,
            tpdu_length=max(0, len(clean_hex) // 2 - 1),
            truncated=True,
            decode_error=str(exc),
        )


def _split_gsm7_text(text: str, max_septets: int) -> list[tuple[str, list[int]]]:
    """Split text into chunks of <= max_septets without EVER splitting a 2-septet 0x1B extension char."""
    chunks: list[tuple[str, list[int]]] = []
    cur_chars: list[str] = []
    cur_sep: list[int] = []

    for ch in text:
        sep = [GSM7_BASIC_ENCODE[ch]] if ch in GSM7_BASIC_ENCODE else [0x1B, GSM7_EXT_ENCODE[ch]]
        if cur_sep and len(cur_sep) + len(sep) > max_septets:
            chunks.append(("".join(cur_chars), cur_sep))
            cur_chars = [ch]
            cur_sep = list(sep)
        else:
            cur_chars.append(ch)
            cur_sep.extend(sep)
    if cur_chars or not chunks:
        chunks.append(("".join(cur_chars), cur_sep))
    return chunks


def _split_utf16_units(text: str, max_units: int) -> list[tuple[str, bytes]]:
    """Split Unicode text into <= max_units UTF-16BE 16-bit code units without splitting surrogate pairs."""
    if not text:
        return [("", b"")]
    chunks: list[tuple[str, bytes]] = []
    cur_chars: list[str] = []
    cur_bytes = bytearray()
    cur_units = 0

    for ch in text:
        encoded = ch.encode("utf-16-be")
        units = len(encoded) // 2
        if cur_units > 0 and cur_units + units > max_units:
            chunks.append(("".join(cur_chars), bytes(cur_bytes)))
            cur_chars = [ch]
            cur_bytes = bytearray(encoded)
            cur_units = units
        else:
            cur_chars.append(ch)
            cur_bytes.extend(encoded)
            cur_units += units
    if cur_chars:
        chunks.append(("".join(cur_chars), bytes(cur_bytes)))
    return chunks


def _encode_destination_address(recipient: str) -> bytes:
    cleaned = re.sub(r"[\s\-()]", "", (recipient or "").strip())
    if not cleaned:
        raise Air4GError(ErrorCode.VALIDATION_ERROR, "Recipient phone number cannot be empty.")
    international = cleaned.startswith("+")
    digits = cleaned[1:] if international else cleaned
    if not digits.isdecimal() or not (3 <= len(digits) <= 20):
        raise Air4GError(
            ErrorCode.VALIDATION_ERROR,
            f"Invalid recipient phone number {recipient!r}: expected 3-20 digits (optional leading '+').",
        )
    ton_npi = 0x91 if international else 0x81
    bcd = _encode_bcd_digits(digits)
    return bytes([len(digits), ton_npi]) + bcd


def encode_submit_pdus(recipient: str, text: str, *, udh_ref: int = 1) -> list[EncodedPduPart]:
    """Encode an outbound SMS into 1 or more SMS-SUBMIT PDUs (GSM-7 or UCS-2 with 8-bit concat UDH)."""
    if text is None or len(text) == 0:
        raise Air4GError(ErrorCode.VALIDATION_ERROR, "SMS text cannot be empty.")

    da_bytes = _encode_destination_address(recipient)
    use_gsm7 = can_encode_gsm7(text)
    ref8 = udh_ref & 0xFF

    if use_gsm7:
        all_septets = encode_gsm7_septets(text)
        if len(all_septets) <= 160:
            ud_bytes, udl = pack_gsm7(all_septets)
            tpdu = bytes([0x11, 0x00]) + da_bytes + bytes([0x00, 0x00, 0xAA, udl]) + ud_bytes
            return [
                EncodedPduPart(
                    part_no=1,
                    total_parts=1,
                    udh_ref=None,
                    encoding="gsm7",
                    tpdu_length=len(tpdu),
                    pdu_hex="00" + tpdu.hex().upper(),
                    text_slice=text,
                )
            ]

        segments = _split_gsm7_text(text, 153)
        if len(segments) > 255:
            raise Air4GError(ErrorCode.VALIDATION_ERROR, f"SMS too long ({len(segments)} parts > 255).")
        total = len(segments)
        out: list[EncodedPduPart] = []
        for idx, (slice_str, seg_septets) in enumerate(segments, start=1):
            udh_full = bytes([0x05, 0x00, 0x03, ref8, total, idx])
            ud_bytes, udl = pack_gsm7(seg_septets, udh_full=udh_full)
            tpdu = bytes([0x51, 0x00]) + da_bytes + bytes([0x00, 0x00, 0xAA, udl]) + ud_bytes
            out.append(
                EncodedPduPart(
                    part_no=idx,
                    total_parts=total,
                    udh_ref=ref8,
                    encoding="gsm7",
                    tpdu_length=len(tpdu),
                    pdu_hex="00" + tpdu.hex().upper(),
                    text_slice=slice_str,
                )
            )
        return out

    raw_utf16 = text.encode("utf-16-be")
    if len(raw_utf16) // 2 <= 70:
        udl = len(raw_utf16)
        tpdu = bytes([0x11, 0x00]) + da_bytes + bytes([0x00, 0x08, 0xAA, udl]) + raw_utf16
        return [
            EncodedPduPart(
                part_no=1,
                total_parts=1,
                udh_ref=None,
                encoding="ucs2",
                tpdu_length=len(tpdu),
                pdu_hex="00" + tpdu.hex().upper(),
                text_slice=text,
            )
        ]

    u_segments = _split_utf16_units(text, 67)
    if len(u_segments) > 255:
        raise Air4GError(ErrorCode.VALIDATION_ERROR, f"SMS too long ({len(u_segments)} parts > 255).")
    total = len(u_segments)
    out = []
    for idx, (slice_str, seg_bytes) in enumerate(u_segments, start=1):
        udh_full = bytes([0x05, 0x00, 0x03, ref8, total, idx])
        ud_bytes = udh_full + seg_bytes
        udl = len(ud_bytes)
        tpdu = bytes([0x51, 0x00]) + da_bytes + bytes([0x00, 0x08, 0xAA, udl]) + ud_bytes
        out.append(
            EncodedPduPart(
                part_no=idx,
                total_parts=total,
                udh_ref=ref8,
                encoding="ucs2",
                tpdu_length=len(tpdu),
                pdu_hex="00" + tpdu.hex().upper(),
                text_slice=slice_str,
            )
        )
    return out


_OTP_KEYWORDS_RE = re.compile(
    r"(?:验证码|校验码|动态码|确认码|安全码|认证码|登录码|提取码|code|otp|pin|passcode|verification)",
    re.IGNORECASE,
)
_OTP_NEAR_KEYWORD_RE = re.compile(
    r"(?:验证码|校验码|动态码|确认码|安全码|认证码|code|otp|pin|passcode)"
    r"[^\dA-Za-z]{0,12}(?<![\dA-Za-z])(\d{4,8})(?![\dA-Za-z])",
    re.IGNORECASE,
)
_OTP_GENERIC_DIGITS_RE = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")


def extract_otp_code(text: str) -> str | None:
    """Extract likely 4-8 digit OTP verification code when SMS context indicates verification."""
    if not text:
        return None
    m_near = _OTP_NEAR_KEYWORD_RE.search(text)
    if m_near:
        return m_near.group(1)
    if not _OTP_KEYWORDS_RE.search(text):
        return None
    for m in _OTP_GENERIC_DIGITS_RE.finditer(text):
        candidate = m.group(1)
        start, end = m.span(1)
        before = text[max(0, start - 1) : start]
        after = text[end : min(len(text), end + 1)]
        if before in ("/", "-", ":") or after in ("/", "-", ":"):
            continue
        return candidate
    return None


def parse_cmgl_pdu_records(lines: list[str]) -> list[tuple[int, int, int | None, str]]:
    """Parse multi-line AT+CMGL=4 output into [(index, stat, tpdu_len, pdu_hex), ...]."""
    records: list[tuple[int, int, int | None, str]] = []
    header_re = re.compile(r"^\+CMGL:\s*(\d+)\s*,\s*(\d+)\s*,(?:[^,]*),\s*(\d+)\s*$")
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        m = header_re.match(line)
        if m and i + 1 < len(lines):
            idx = int(m.group(1))
            stat = int(m.group(2))
            tpdu_len = int(m.group(3))
            pdu_line = lines[i + 1].strip()
            if pdu_line and all(c in "0123456789ABCDEFabcdef" for c in pdu_line):
                records.append((idx, stat, tpdu_len, pdu_line.upper()))
                i += 2
                continue
        i += 1
    return records


def format_pdp_ipv6(raw_addr: str) -> str | None:
    """Convert Air780E CGCONTRDP/CGPADDR 16-decimal-dot IPv6 ('36.9.137.36...') into standard IPv6."""
    import ipaddress

    s = (raw_addr or "").strip().strip('"')
    if not s:
        return None
    parts = s.split(".")
    if len(parts) == 16 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return str(ipaddress.IPv6Address(bytes(int(p) for p in parts)))
    try:
        return str(ipaddress.IPv6Address(s))
    except ValueError:
        return None

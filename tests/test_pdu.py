"""Unit tests for 3GPP TS 23.040 / TS 23.038 SMS PDU codec, UDH multipart, and OTP extraction."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from air4g.errors import Air4GError
from air4g.pdu import (
    decode_pdu,
    decode_scts,
    encode_scts,
    encode_submit_pdus,
    extract_otp_code,
    format_pdp_ipv6,
    normalize_phone_number,
    pack_gsm7,
    unpack_gsm7,
)


def _build_deliver_pdu_from_submit(submit_hex: str, sender: str = "+8613800138000", dt: datetime | None = None) -> str:
    """Convert an encoded SMS-SUBMIT PDU into a synthetic SMS-DELIVER PDU for round-trip decode tests."""
    raw = bytes.fromhex(submit_hex)
    assert raw[0] == 0x00
    tpdu = raw[1:]
    first = tpdu[0]
    udhi = first & 0x40
    # Skip first_octet (1) + MR (1) + DA
    da_digits = tpdu[2]
    da_bytes_len = (da_digits + 1) // 2
    pos = 2 + 1 + 1 + da_bytes_len
    pid = tpdu[pos]
    dcs = tpdu[pos + 1]
    # VPF=10 -> 1 byte VP at pos+2
    udl = tpdu[pos + 3]
    ud = tpdu[pos + 4 :]

    # Encode OA
    clean = sender.lstrip("+")
    ton = 0x91 if sender.startswith("+") else 0x81
    padded = clean if len(clean) % 2 == 0 else clean + "F"
    oa_bcd = bytes((int(padded[i + 1], 16) << 4) | int(padded[i], 16) for i in range(0, len(padded), 2))
    oa = bytes([len(clean), ton]) + oa_bcd

    ts = dt or datetime(2026, 12, 19, 19, 30, 45, tzinfo=timezone(timedelta(hours=8)))
    scts = encode_scts(ts)

    # Public example SMSC +8613800100500
    smsc = bytes.fromhex("0891683108100005F0")
    deliver_first = 0x04 | udhi  # MTI=00 (DELIVER), MMS=1, optional UDHI
    deliver_tpdu = bytes([deliver_first]) + oa + bytes([pid, dcs]) + scts + bytes([udl]) + ud
    return (smsc + deliver_tpdu).hex().upper()


def test_scts_quarter_hour_timezone_positive_and_negative() -> None:
    # UTC+8 = +32 quarters (15 min each), NOT +16 hours
    tz_plus8 = timezone(timedelta(hours=8))
    dt_cn = datetime(2026, 12, 19, 19, 28, 9, tzinfo=tz_plus8)
    scts = encode_scts(dt_cn)
    iso_local, iso_utc, quarters = decode_scts(scts)
    assert quarters == 32
    assert iso_local.endswith("+08:00")
    assert "11:28:09+00:00" in iso_utc

    # UTC-5:30 = -22 quarters
    tz_neg = timezone(-timedelta(hours=5, minutes=30))
    dt_neg = datetime(2026, 6, 1, 8, 15, 0, tzinfo=tz_neg)
    iso_l2, _iso_u2, q2 = decode_scts(encode_scts(dt_neg))
    assert q2 == -22
    assert iso_l2.endswith("-05:30")


def test_gsm7_special_and_extension_roundtrip() -> None:
    msg = "Price $100_ok @home [code] {^~\\|} €50!"
    parts = encode_submit_pdus("10086", msg)
    assert len(parts) == 1
    assert parts[0].encoding == "gsm7"
    assert parts[0].tpdu_length == len(bytes.fromhex(parts[0].pdu_hex)) - 1

    deliver_hex = _build_deliver_pdu_from_submit(parts[0].pdu_hex, sender="+8610086")
    dec = decode_pdu(deliver_hex)
    assert dec.decode_error is None
    assert dec.text == msg
    assert dec.smsc == "+8613800100500"
    assert dec.sender == "+8610086"
    assert dec.normalized_sender == "10086"


def test_gsm7_multipart_never_splits_extension_escape_across_boundary() -> None:
    # 152 'A's (152 septets) + '€' (2 septets: 0x1B 0x65) = 154 septets -> '€' must move intact to part 2!
    msg = ("A" * 152) + "€" + ("B" * 20)
    parts = encode_submit_pdus("13800138000", msg, udh_ref=0x42)
    assert len(parts) == 2
    assert parts[0].text_slice == "A" * 152
    assert parts[1].text_slice.startswith("€")

    reconstructed = ""
    for p in parts:
        d = decode_pdu(_build_deliver_pdu_from_submit(p.pdu_hex))
        assert d.concat is not None
        assert d.concat.ref == 0x42
        assert d.concat.total == 2
        reconstructed += d.text
    assert reconstructed == msg


def test_ucs2_chinese_and_surrogate_pair_multipart() -> None:
    # 66 Chinese chars + emoji '😀' (2 UTF-16 units) = 68 units > 67 -> emoji must not be split in half!
    msg = ("合" * 66) + "😀" + "宙Air780E验证码测试"
    parts = encode_submit_pdus("+8613912345678", msg, udh_ref=7)
    assert len(parts) == 2
    assert parts[0].encoding == "ucs2"
    assert parts[0].text_slice == "合" * 66
    assert parts[1].text_slice.startswith("😀")

    decoded_slices = [decode_pdu(_build_deliver_pdu_from_submit(p.pdu_hex)).text for p in parts]
    assert "".join(decoded_slices) == msg


def test_alphanumeric_sender_pdu_decode() -> None:
    # Build SMS-DELIVER from alphanumeric sender "ACME@" (trailing '@' must NOT be stripped!)
    from air4g.pdu import encode_gsm7_septets

    sender_sep = encode_gsm7_septets("ACME@")
    oa_packed, _ = pack_gsm7(sender_sep)
    semi_octets = (len(sender_sep) * 7 + 3) // 4  # 5*7=35 bits -> 9 semi-octets (5 bytes; 9*4//7 = 5 septets)
    oa = bytes([semi_octets, 0xD0]) + oa_packed

    body_sep = encode_gsm7_septets("Your GitHub verification code is 839201")
    ud, udl = pack_gsm7(body_sep)
    scts = encode_scts(datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc))
    tpdu = bytes([0x04]) + oa + bytes([0x00, 0x00]) + scts + bytes([udl]) + ud
    pdu_hex = "00" + tpdu.hex().upper()

    dec = decode_pdu(pdu_hex)
    assert dec.sender == "ACME@"
    assert dec.normalized_sender == "ACME@"
    assert dec.text == "Your GitHub verification code is 839201"
    assert extract_otp_code(dec.text) == "839201"


def test_truncated_pdu_and_compressed_dcs_flagged() -> None:
    part = encode_submit_pdus("13800138000", "验证码 123456")[0]
    full_deliver = _build_deliver_pdu_from_submit(part.pdu_hex)
    # Truncate last 2 bytes (1 UCS-2 digit)
    truncated_hex = full_deliver[:-4]
    dec = decode_pdu(truncated_hex)
    assert dec.truncated is True
    assert dec.decode_error is not None

    # Compressed DCS 0x28 must be explicitly flagged rather than misdecoded
    raw = bytearray(bytes.fromhex(full_deliver))
    smsc_len = raw[0]
    oa_digits = raw[1 + smsc_len + 1]
    dcs_idx = 1 + smsc_len + 1 + 2 + ((oa_digits + 1) // 2) + 1
    raw[dcs_idx] = 0x28
    dec_comp = decode_pdu(raw.hex().upper())
    assert dec_comp.decode_error is not None
    assert "0x28" in dec_comp.decode_error


def test_otp_extraction_and_phone_normalization() -> None:
    assert extract_otp_code("【阿里云】您的验证码为 492817，请在5分钟内使用。") == "492817"
    assert extract_otp_code("Your login OTP: 7741. Do not share.") == "7741"
    assert extract_otp_code("普通通知：今天气温30度，订单编号20261219。") is None

    assert normalize_phone_number("+8613812345678") == "13812345678"
    assert normalize_phone_number("8613812345678") == "13812345678"
    assert normalize_phone_number("861234") == "861234"  # Short code starting with 86 NOT stripped!

    # Air780E CGCONTRDP 16-decimal-dot IPv6 format verification (RFC 3849 2001:db8::1)
    v6 = format_pdp_ipv6("32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1")
    assert v6 == "2001:db8::1"


def test_invalid_recipient_rejected() -> None:
    with pytest.raises(Air4GError):
        encode_submit_pdus("abc-invalid", "hello")
    with pytest.raises(Air4GError):
        encode_submit_pdus("1008²", "hello")

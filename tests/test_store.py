"""Unit tests for SQLite persistence, multipart assembly, missing-part OTP safety, and reference wraparound."""

from __future__ import annotations

from pathlib import Path

from air4g.pdu import decode_pdu, encode_submit_pdus
from air4g.store import StateStore
from test_pdu import _build_deliver_pdu_from_submit


def test_out_of_order_multipart_and_dedup(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "sms.db", multipart_window_sec=600, multipart_timeout_sec=30)
    try:
        full_text = "【测试平台】" + ("长短信内容片段" * 14) + "，您的动态验证码是 654321，请勿泄露。"
        parts = encode_submit_pdus("13800001111", full_text, udh_ref=0x19)
        assert len(parts) >= 2
        pdus = [decode_pdu(_build_deliver_pdu_from_submit(p.pdu_hex, sender="+8613800001111")) for p in parts]

        # Ingest last part first (out-of-order)
        msg_partial, notify1 = store.ingest_inbound_pdu(pdus[-1], storage="SM", sim_index=5, now_epoch=1000.0)
        assert notify1 is False
        assert msg_partial["complete"] is False
        assert msg_partial["status"] == "assembling"

        # Duplicate read of exact same slot/PDU (e.g. after USB reconnect before CMGD ack) is idempotent
        msg_dup, notify_dup = store.ingest_inbound_pdu(pdus[-1], storage="SM", sim_index=5, now_epoch=1001.0)
        assert notify_dup is False
        assert msg_dup["id"] == msg_partial["id"]

        # Ingest remaining parts
        final_msg = msg_partial
        final_notify = False
        for idx, p in enumerate(pdus[:-1]):
            final_msg, final_notify = store.ingest_inbound_pdu(p, storage="SM", sim_index=idx + 1, now_epoch=1002.0)

        assert final_notify is True
        assert final_msg["complete"] is True
        assert final_msg["status"] == "received"
        assert final_msg["text"] == full_text
        assert final_msg["otp_code"] == "654321"
        assert final_msg["otp_verified"] is True
    finally:
        store.close()


def test_missing_middle_part_does_not_fabricate_fake_otp_and_late_part_upgrades(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "sms2.db", multipart_window_sec=600, multipart_timeout_sec=30)
    try:
        # Construct 3-part SMS where part 1 ends with '12' and part 3 starts with '3456'
        p1_body = ("甲" * 60) + "验证码尾数12"      # 67 chars
        p2_body = "中间分隔文本不含数字" + ("乙" * 57)  # 67 chars
        p3_body = "3456请勿告诉他人"
        parts = encode_submit_pdus("13800002222", p1_body + p2_body + p3_body, udh_ref=0x77)
        assert len(parts) == 3
        assert parts[0].text_slice.endswith("12")
        assert parts[2].text_slice.startswith("3456")

        d1 = decode_pdu(_build_deliver_pdu_from_submit(parts[0].pdu_hex, sender="10690001"))
        d2 = decode_pdu(_build_deliver_pdu_from_submit(parts[1].pdu_hex, sender="10690001"))
        d3 = decode_pdu(_build_deliver_pdu_from_submit(parts[2].pdu_hex, sender="10690001"))

        store.ingest_inbound_pdu(d1, storage="SM", sim_index=1, now_epoch=2000.0)
        msg, notify = store.ingest_inbound_pdu(d3, storage="SM", sim_index=3, now_epoch=2001.0)
        assert notify is False

        # Timeout expires with part 2 still missing -> flush as partial
        flushed = store.flush_expired_multipart(now_epoch=2040.0)
        assert len(flushed) == 1
        partial = flushed[0]
        assert partial["status"] == "partial"
        assert partial["complete"] is False
        assert partial["missing_parts"] == [2]
        assert "[缺第2/3片]" in partial["text"]
        # Critical invariant: '12' and '3456' must NOT concatenate into fake 6-digit OTP '123456'!
        assert partial["otp_code"] != "123456"
        assert partial["otp_verified"] is False

        # Late arrival of part 2 completes the message and bumps version!
        completed, notify_late = store.ingest_inbound_pdu(d2, storage="SM", sim_index=2, now_epoch=2045.0)
        assert notify_late is True
        assert completed["id"] == partial["id"]
        assert completed["complete"] is True
        assert completed["status"] == "received"
        assert completed["missing_parts"] == []
        assert completed["text"] == p1_body + p2_body + p3_body
        assert completed["version"] > partial["version"]
    finally:
        store.close()


def test_udh_reference_reuse_creates_new_message_after_completion(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "sms3.db")
    try:
        txt_a = "第一条超长消息" * 15
        txt_b = "第二条不同超长消息" * 15
        parts_a = encode_submit_pdus("13900001111", txt_a, udh_ref=0x05)
        parts_b = encode_submit_pdus("13900001111", txt_b, udh_ref=0x05)  # Same ref 0x05 reused!

        msg_a = None
        for p in parts_a:
            msg_a, _ = store.ingest_inbound_pdu(
                decode_pdu(_build_deliver_pdu_from_submit(p.pdu_hex, sender="10698888")),
                now_epoch=3000.0,
            )
        assert msg_a is not None and msg_a["complete"] is True

        msg_b = None
        for p in parts_b:
            msg_b, _ = store.ingest_inbound_pdu(
                decode_pdu(_build_deliver_pdu_from_submit(p.pdu_hex, sender="10698888")),
                now_epoch=3010.0,
            )
        assert msg_b is not None and msg_b["complete"] is True
        assert msg_b["id"] != msg_a["id"]
        assert msg_b["text"] == txt_b
    finally:
        store.close()


def test_incomplete_udh_ref_collision_with_distinct_scts_never_mixes_messages(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone
    import pytest
    from air4g.errors import Air4GError

    store = StateStore(tmp_path / "sms4.db")
    try:
        tz = timezone(timedelta(hours=8))
        parts_old = encode_submit_pdus("13900001111", "旧消息甲" * 25, udh_ref=0x21)
        parts_new = encode_submit_pdus("13900001111", "新消息乙" * 25, udh_ref=0x21)

        # Old SMS part 1 arrived at 10:00 (missing part 2); new SMS part 2 arrived at 10:15 (both harvested together!)
        d_old_1 = decode_pdu(
            _build_deliver_pdu_from_submit(parts_old[0].pdu_hex, sender="10691111", dt=datetime(2026, 12, 19, 10, 0, 0, tzinfo=tz))
        )
        d_new_2 = decode_pdu(
            _build_deliver_pdu_from_submit(parts_new[1].pdu_hex, sender="10691111", dt=datetime(2026, 12, 19, 10, 15, 0, tzinfo=tz))
        )

        m1, n1 = store.ingest_inbound_pdu(d_old_1, now_epoch=5000.0)
        m2, n2 = store.ingest_inbound_pdu(d_new_2, now_epoch=5001.0)
        assert n1 is False and n2 is False
        assert m1["id"] != m2["id"]
        assert m1["complete"] is False and m2["complete"] is False

        # SIM draft/sent (sim_stat=2) stored as outbound, never matched by inbound wait query
        draft_pdu = decode_pdu(parts_old[0].pdu_hex)
        m_draft, n_draft = store.ingest_inbound_pdu(draft_pdu, storage="SM", sim_index=9, sim_stat=2)
        assert n_draft is False
        assert m_draft["direction"] == "outbound"
        assert store.find_matching_inbound_sms(since_visible_seq=0) is None

        # Active sending outbound SMS cannot be deleted mid-flight, and crash recovery settles it
        out_msg, _ = store.create_outbound_sms("10086", "hi", encode_submit_pdus("10086", "hi"), idempotency_key="k1")
        with pytest.raises(Air4GError):
            store.delete_sms(out_msg["id"])
        store.update_outbound_segment(out_msg["id"], 1, "submitting")
        recovered = store.recover_interrupted_outbound()
        assert recovered == 1
        settled = store.get_sms(out_msg["id"])
        assert settled is not None and settled["status"] == "unknown"

        # Ascending event replay pagination without skipping middle events (including since_id=0)
        e_ids = [store.record_event("test.ev", f"ev-{i}")["id"] for i in range(5)]
        page0 = store.list_events(since_id=0, limit=2, ascending=True)
        assert page0[0]["id"] < page0[1]["id"]
        page1 = store.list_events(since_id=e_ids[0], limit=2)
        assert [e["id"] for e in page1] == [e_ids[1], e_ids[2]]

        # Monotonic visible_seq never reuses IDs after deleting latest SMS!
        m_vis1, _ = store.ingest_inbound_pdu(
            decode_pdu(_build_deliver_pdu_from_submit(encode_submit_pdus("10086", "first")[0].pdu_hex, sender="10086"))
        )
        seq_before_del = store.latest_visible_seq()
        assert m_vis1["visible_seq"] == seq_before_del
        store.delete_sms(m_vis1["id"])
        m_vis2, _ = store.ingest_inbound_pdu(
            decode_pdu(_build_deliver_pdu_from_submit(encode_submit_pdus("10086", "验证码 889900")[0].pdu_hex, sender="10086"))
        )
        assert m_vis2["visible_seq"] > seq_before_del
        assert store.find_matching_inbound_sms(since_visible_seq=seq_before_del) is not None

        # Truncated direct (+CMT) PDU never sets complete=True or otp_verified=True
        full_del = _build_deliver_pdu_from_submit(encode_submit_pdus("10086", "验证码 123456")[0].pdu_hex)
        trunc_dec = decode_pdu(full_del[:-4])
        m_trunc, _ = store.ingest_inbound_pdu(trunc_dec, storage="CMT")
        assert m_trunc["complete"] is False
        assert m_trunc["otp_verified"] is False
        assert m_trunc["_event"]["kind"] == "sms.partial"
        assert m_trunc["_event"]["payload"]["complete"] is False

        # Opening a second StateStore instance MUST NOT mutate an in-flight 'sending'/'submitting' SMS!
        out2, _ = store.create_outbound_sms("10086", "inflight", encode_submit_pdus("10086", "inflight"), idempotency_key="k2")
        store.update_outbound_segment(out2["id"], 1, "submitting")
        second_handle = StateStore(tmp_path / "sms4.db")
        try:
            still_sending = store.get_sms(out2["id"])
            assert still_sending is not None and still_sending["status"] == "sending"
        finally:
            second_handle.close()

        # Idempotency key mismatch on recipient/text rejected with 409
        with pytest.raises(Air4GError):
            store.create_outbound_sms("10010", "different", encode_submit_pdus("10010", "different"), idempotency_key="k2")
    finally:
        store.close()


def test_read_and_search_only_match_visible_messages_and_literal_text(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "sms.db")
    try:
        parts = encode_submit_pdus("10086", "甲" * 72)
        first, last = [decode_pdu(_build_deliver_pdu_from_submit(p.pdu_hex)) for p in parts]
        hidden, _ = store.ingest_inbound_pdu(first)
        assert store.mark_sms_read(mark_all=True) == 0
        visible, _ = store.ingest_inbound_pdu(last)
        assert visible["id"] == hidden["id"] and not visible["is_read"]
        assert store.mark_sms_read([visible["id"]]) == 1
        assert store.mark_sms_read([visible["id"]]) == 0

        text = "余量 50%!_"
        single = encode_submit_pdus("10086", text)[0]
        expected, _ = store.ingest_inbound_pdu(decode_pdu(_build_deliver_pdu_from_submit(single.pdu_hex)))
        for term in ("%", "_", "%!_"):
            assert store.list_sms(search=term)["total"] == 1
            assert store.find_matching_inbound_sms(keyword=term)["id"] == expected["id"]
        assert store.find_matching_inbound_sms(sender="%") is None
    finally:
        store.close()


def test_incomplete_multipart_event_and_conflict_survive_late_parts(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "sms.db")
    try:
        def part(letter: str, index: int, ref: int):
            p = encode_submit_pdus("10086", letter * 67 + "验证码 654321", udh_ref=ref)[index]
            return decode_pdu(_build_deliver_pdu_from_submit(p.pdu_hex))

        store.ingest_inbound_pdu(part("甲", 0, 1))
        truncated = part("甲", 1, 1)
        msg, notify = store.ingest_inbound_pdu(decode_pdu(truncated.raw_hex[:-4]))
        assert notify and msg["status"] == "partial"
        assert msg["_event"] == store.list_events(limit=1)[0]
        assert msg["_event"]["kind"] == "sms.partial"
        assert msg["otp_code"] is None

        # 两个不同首片都缺第二片，同一引用号和时间戳下无法判定归属。
        store.ingest_inbound_pdu(part("甲", 0, 2))
        store.ingest_inbound_pdu(part("乙", 0, 2))
        ambiguous, _ = store.ingest_inbound_pdu(part("乙", 1, 2))
        assert ambiguous["conflict"]
        result, _ = store.ingest_inbound_pdu(part("丙", 0, 2))
        assert result["conflict"] and not result["complete"]
        assert not result["otp_verified"] and result["otp_code"] is None
    finally:
        store.close()


def test_outbound_empty_key_retry_and_restart_after_confirmation(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "sms.db")
    try:
        text = "甲" * 72
        parts = encode_submit_pdus("10086", text)
        for key in ("", "", "resend"):
            record, duplicate = store.create_outbound_sms("10086", text, parts, idempotency_key=key)
            assert not duplicate
            settled = store.finalize_outbound_sms(record["id"], "failed")
            assert [s["status"] for s in settled["segments"]] == ["failed", "failed"]

        updated = encode_submit_pdus("10086", text, udh_ref=9)
        retry, duplicate = store.create_outbound_sms("10086", text, updated, idempotency_key="resend")
        assert not duplicate and retry["id"] == record["id"]
        for p in updated:
            store.update_outbound_segment(retry["id"], p.part_no, "sent", mr=42)
        assert store.recover_interrupted_outbound() == 1
        confirmed, duplicate = store.create_outbound_sms("10086", text, parts, idempotency_key="resend")
        assert duplicate and confirmed["status"] == "sent"
        assert [s["udh_ref"] for s in confirmed["segments"]] == [9, 9]
    finally:
        store.close()

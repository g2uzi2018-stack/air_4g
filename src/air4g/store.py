"""SQLite (WAL + synchronous=FULL) persistence for SMS, multipart assembly, MQTT, and modem events."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import Air4GError, ErrorCode
from .pdu import DecodedPdu, EncodedPduPart, extract_otp_code, normalize_phone_number


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_epoch(iso_str: str | None) -> float | None:
    if not iso_str:
        return None
    try:
        return datetime.fromisoformat(iso_str).timestamp()
    except Exception:
        return None


class StateStore:
    """Thread-safe SQLite store guaranteeing crash-consistent SMS persistence & multipart reassembly."""

    def __init__(
        self,
        db_path: Path,
        *,
        multipart_window_sec: float = 600.0,
        multipart_timeout_sec: float = 45.0,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.multipart_window_sec = multipart_window_sec
        self.multipart_timeout_sec = multipart_timeout_sec
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sms_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    direction TEXT NOT NULL,          -- 'inbound' | 'outbound'
                    peer TEXT NOT NULL,
                    normalized_peer TEXT NOT NULL,
                    smsc TEXT,
                    encoding TEXT NOT NULL,
                    text TEXT NOT NULL,
                    otp_code TEXT,
                    otp_verified INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL,             -- 'received'|'assembling'|'partial'|'pending'|'sending'|'sent'|'failed'|'unknown'|'draft'
                    is_read INTEGER NOT NULL DEFAULT 0,
                    complete INTEGER NOT NULL DEFAULT 1,
                    total_parts INTEGER NOT NULL DEFAULT 1,
                    received_parts_json TEXT NOT NULL DEFAULT '[1]',
                    missing_parts_json TEXT NOT NULL DEFAULT '[]',
                    assembly_key TEXT,
                    assembly_opened_epoch REAL,
                    assembly_scts_epoch REAL,
                    conflict INTEGER NOT NULL DEFAULT 0,
                    idempotency_key TEXT UNIQUE,
                    decode_error TEXT,
                    scts_iso TEXT,
                    scts_utc_iso TEXT,
                    visible_seq INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1
                );

                CREATE INDEX IF NOT EXISTS idx_sms_messages_dir_id ON sms_messages(direction, id DESC);
                CREATE INDEX IF NOT EXISTS idx_sms_messages_peer ON sms_messages(normalized_peer, id DESC);
                CREATE INDEX IF NOT EXISTS idx_sms_messages_assembly ON sms_messages(assembly_key, complete);

                CREATE TABLE IF NOT EXISTS sms_segments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    message_id INTEGER NOT NULL REFERENCES sms_messages(id) ON DELETE CASCADE,
                    direction TEXT NOT NULL,
                    storage TEXT,
                    sim_index INTEGER,
                    part_no INTEGER NOT NULL,
                    total_parts INTEGER NOT NULL,
                    udh_ref INTEGER,
                    udh_bits INTEGER,
                    raw_pdu TEXT NOT NULL,
                    pdu_sha256 TEXT NOT NULL,
                    text_slice TEXT NOT NULL,
                    status TEXT NOT NULL,             -- 'received'|'pending'|'submitting'|'sent'|'failed'|'unknown'
                    mr INTEGER,
                    error_detail TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE UNIQUE INDEX IF NOT EXISTS idx_sms_segments_inbound_dedup
                    ON sms_segments(pdu_sha256, COALESCE(storage, ''), COALESCE(sim_index, -1))
                    WHERE direction = 'inbound';

                CREATE TABLE IF NOT EXISTS modem_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info',
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS meta_counters (
                    name TEXT PRIMARY KEY,
                    val INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS mqtt_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    direction TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    payload_text TEXT NOT NULL,
                    payload_b64 TEXT,
                    qos INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                """
            )
            # Lightweight schema migration if upgrading an earlier local DB
            cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(sms_messages)").fetchall()}
            if "visible_seq" not in cols:
                self._conn.execute("ALTER TABLE sms_messages ADD COLUMN visible_seq INTEGER NOT NULL DEFAULT 0;")
                self._conn.execute("UPDATE sms_messages SET visible_seq = id WHERE status != 'assembling';")
            if "assembly_scts_epoch" not in cols:
                self._conn.execute("ALTER TABLE sms_messages ADD COLUMN assembly_scts_epoch REAL;")
            seg_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(sms_segments)").fetchall()}
            if "is_truncated" not in seg_cols:
                self._conn.execute("ALTER TABLE sms_segments ADD COLUMN is_truncated INTEGER NOT NULL DEFAULT 0;")

            # Backfill assembly_scts_epoch on any upgraded rows that already had scts_utc_iso
            need_scts = self._conn.execute(
                "SELECT id, scts_utc_iso FROM sms_messages WHERE assembly_scts_epoch IS NULL AND scts_utc_iso IS NOT NULL"
            ).fetchall()
            for nr in need_scts:
                ep = _parse_iso_epoch(nr["scts_utc_iso"])
                if ep is not None:
                    self._conn.execute("UPDATE sms_messages SET assembly_scts_epoch = ? WHERE id = ?", (ep, nr["id"]))

            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_sms_messages_vis ON sms_messages(visible_seq);")
            self._conn.execute(
                "INSERT OR IGNORE INTO meta_counters(name, val) "
                "VALUES ('visible_seq', (SELECT COALESCE(MAX(visible_seq), 0) FROM sms_messages))"
            )

    def recover_interrupted_outbound(self) -> int:
        """Recover outbound SMS records interrupted by a daemon crash mid-transmission."""
        now_iso = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                rows = self._conn.execute(
                    "SELECT id FROM sms_messages WHERE direction = 'outbound' AND status IN ('pending', 'sending')"
                ).fetchall()
                if not rows:
                    self._conn.execute("COMMIT;")
                    return 0
                for r in rows:
                    mid = int(r["id"])
                    self._conn.execute(
                        "UPDATE sms_segments SET status = 'unknown', error_detail = 'Daemon restarted during submit' "
                        "WHERE message_id = ? AND status = 'submitting'",
                        (mid,),
                    )
                    self._conn.execute(
                        "UPDATE sms_segments SET status = 'failed', error_detail = 'Aborted before submit due to restart' "
                        "WHERE message_id = ? AND status = 'pending'",
                        (mid,),
                    )
                    segs = self._conn.execute(
                        "SELECT status FROM sms_segments WHERE message_id = ?", (mid,)
                    ).fetchall()
                    statuses = {s["status"] for s in segs}
                    new_st = "unknown" if ("unknown" in statuses or "sent" in statuses) else "failed"
                    self._conn.execute(
                        "UPDATE sms_messages SET status = ?, updated_at = ?, version = version + 1 WHERE id = ?",
                        (new_st, now_iso, mid),
                    )
                self._conn.execute("COMMIT;")
                return len(rows)
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _next_visible_seq_in_tx(self) -> int:
        # Strictly monotonic persistent sequence that NEVER decreases or reuses IDs after DELETE
        self._conn.execute("UPDATE meta_counters SET val = val + 1 WHERE name = 'visible_seq'")
        row = self._conn.execute("SELECT val FROM meta_counters WHERE name = 'visible_seq'").fetchone()
        return int(row["val"])

    def latest_visible_seq(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT val FROM meta_counters WHERE name = 'visible_seq'").fetchone()
            return int(row["val"]) if row else 0

    def record_event(
        self,
        kind: str,
        summary: str,
        payload: dict[str, Any] | None = None,
        *,
        severity: str = "info",
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        p_json = json.dumps(payload or {}, ensure_ascii=False)
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO modem_events(kind, severity, summary, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (kind, severity, summary, p_json, now),
            )
            ev_id = int(cur.lastrowid)
        return {
            "id": ev_id,
            "kind": kind,
            "severity": severity,
            "summary": summary,
            "payload": payload or {},
            "created_at": now,
        }

    def list_events(
        self,
        *,
        since_id: int = 0,
        kind: str | None = None,
        limit: int = 100,
        ascending: bool = False,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 500))
        with self._lock:
            if since_id > 0 or ascending:
                if kind:
                    rows = self._conn.execute(
                        "SELECT * FROM modem_events WHERE id > ? AND kind = ? ORDER BY id ASC LIMIT ?",
                        (since_id, kind, limit),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT * FROM modem_events WHERE id > ? ORDER BY id ASC LIMIT ?",
                        (since_id, limit),
                    ).fetchall()
            else:
                if kind:
                    rows = self._conn.execute(
                        "SELECT * FROM modem_events WHERE kind = ? ORDER BY id DESC LIMIT ?",
                        (kind, limit),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        "SELECT * FROM modem_events ORDER BY id DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
        return [
            {
                "id": r["id"],
                "kind": r["kind"],
                "severity": r["severity"],
                "summary": r["summary"],
                "payload": json.loads(r["payload_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def latest_event_id(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(id), 0) AS m FROM modem_events").fetchone()
            return int(row["m"]) if row else 0

    def latest_sms_id(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(id), 0) AS m FROM sms_messages").fetchone()
            return int(row["m"]) if row else 0

    @staticmethod
    def _assemble_parts(total_parts: int, part_map: dict[int, str]) -> tuple[str, list[int], list[int], bool]:
        received = sorted(part_map.keys())
        missing = [i for i in range(1, total_parts + 1) if i not in part_map]
        complete = len(missing) == 0
        pieces: list[str] = []
        for i in range(1, total_parts + 1):
            if i in part_map:
                pieces.append(part_map[i])
            else:
                pieces.append(f"[缺第{i}/{total_parts}片]")
        return "".join(pieces), received, missing, complete

    def ingest_inbound_pdu(
        self,
        decoded: DecodedPdu,
        *,
        storage: str | None = None,
        sim_index: int | None = None,
        sim_stat: int | None = None,
        now_epoch: float | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically persist SIM/URC PDU segment AND create/update sms_messages in one SQLite transaction.

        Returns `(message_dict, notify_ready)`. When `notify_ready` is True, `message_dict['_event']`
        carries the exact committed event record for lossless SSE broadcast.
        """
        now_ts = now_epoch if now_epoch is not None else time.time()
        now_iso = _utc_now_iso()
        scts_epoch = _parse_iso_epoch(decoded.scts_utc_iso)

        # Distinguish SIM stored drafts/sent messages (CMGL stat 2=STO UNSENT, 3=STO SENT, or MTI=1 SUBMIT)
        is_sim_outbound = (sim_stat in (2, 3)) or (decoded.mti == 1)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                dup = self._conn.execute(
                    """
                    SELECT message_id FROM sms_segments
                    WHERE pdu_sha256 = ?
                      AND COALESCE(storage, '') = COALESCE(?, '')
                      AND COALESCE(sim_index, -1) = COALESCE(?, -1)
                    """,
                    (decoded.sha256, storage, sim_index),
                ).fetchone()
                if dup:
                    msg_row = self._conn.execute(
                        "SELECT * FROM sms_messages WHERE id = ?", (dup["message_id"],)
                    ).fetchone()
                    self._conn.execute("COMMIT;")
                    return self._row_to_sms(msg_row), False

                if is_sim_outbound:
                    st_name = "draft" if sim_stat == 2 else "sent"
                    vis_seq = self._next_visible_seq_in_tx()
                    cur = self._conn.execute(
                        """
                        INSERT INTO sms_messages(
                            direction, peer, normalized_peer, smsc, encoding, text,
                            otp_code, otp_verified, status, is_read, complete, total_parts,
                            received_parts_json, missing_parts_json, decode_error,
                            scts_iso, scts_utc_iso, visible_seq, created_at, updated_at, version
                        ) VALUES ('outbound', ?, ?, ?, ?, ?, NULL, 1, ?, 1, 1, 1, '[1]', '[]', ?, ?, ?, ?, ?, ?, 1)
                        """,
                        (
                            decoded.sender,
                            decoded.normalized_sender,
                            decoded.smsc,
                            decoded.encoding,
                            decoded.text,
                            st_name,
                            decoded.decode_error,
                            decoded.scts_iso,
                            decoded.scts_utc_iso,
                            vis_seq,
                            now_iso,
                            now_iso,
                        ),
                    )
                    msg_id = int(cur.lastrowid)
                    self._conn.execute(
                        """
                        INSERT INTO sms_segments(
                            message_id, direction, storage, sim_index, part_no, total_parts,
                            raw_pdu, pdu_sha256, text_slice, status, created_at
                        ) VALUES (?, 'outbound', ?, ?, 1, 1, ?, ?, ?, ?, ?)
                        """,
                        (msg_id, storage, sim_index, decoded.raw_hex, decoded.sha256, decoded.text, st_name, now_iso),
                    )
                    msg_row = self._conn.execute("SELECT * FROM sms_messages WHERE id = ?", (msg_id,)).fetchone()
                    self._conn.execute("COMMIT;")
                    return self._row_to_sms(msg_row), False

                if decoded.concat is None or decoded.concat.total <= 1:
                    is_comp = 0 if decoded.truncated else 1
                    st_val = "partial" if decoded.truncated else "received"
                    otp = extract_otp_code(decoded.text) if not decoded.truncated else None
                    vis_seq = self._next_visible_seq_in_tx()
                    cur = self._conn.execute(
                        """
                        INSERT INTO sms_messages(
                            direction, peer, normalized_peer, smsc, encoding, text,
                            otp_code, otp_verified, status, is_read, complete, total_parts,
                            received_parts_json, missing_parts_json, assembly_key,
                            assembly_opened_epoch, assembly_scts_epoch, conflict, decode_error,
                            scts_iso, scts_utc_iso, visible_seq, created_at, updated_at, version
                        ) VALUES ('inbound', ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, '[1]', '[]',
                                  NULL, ?, ?, 0, ?, ?, ?, ?, ?, ?, 1)
                        """,
                        (
                            decoded.sender,
                            decoded.normalized_sender,
                            decoded.smsc,
                            decoded.encoding,
                            decoded.text,
                            otp,
                            is_comp,
                            st_val,
                            is_comp,
                            now_ts,
                            scts_epoch,
                            decoded.decode_error,
                            decoded.scts_iso,
                            decoded.scts_utc_iso,
                            vis_seq,
                            now_iso,
                            now_iso,
                        ),
                    )
                    msg_id = int(cur.lastrowid)
                    self._conn.execute(
                        """
                        INSERT INTO sms_segments(
                            message_id, direction, storage, sim_index, part_no, total_parts,
                            udh_ref, udh_bits, raw_pdu, pdu_sha256, text_slice, status, is_truncated, created_at
                        ) VALUES (?, 'inbound', ?, ?, 1, 1, NULL, NULL, ?, ?, ?, 'received', ?, ?)
                        """,
                        (
                            msg_id,
                            storage,
                            sim_index,
                            decoded.raw_hex,
                            decoded.sha256,
                            decoded.text,
                            1 if decoded.truncated else 0,
                            now_iso,
                        ),
                    )
                    ev = self._insert_event_in_tx(
                        "sms.received",
                        f"收到来自 {decoded.sender or '未知号码'} 的短信",
                        {"message_id": msg_id, "sender": decoded.sender, "complete": True, "otp_code": otp},
                        now_iso,
                    )
                    msg_row = self._conn.execute("SELECT * FROM sms_messages WHERE id = ?", (msg_id,)).fetchone()
                    self._conn.execute("COMMIT;")
                    dto = self._row_to_sms(msg_row)
                    dto["_event"] = ev
                    return dto, True

                # Multipart SMS assembly with SCTS correlation & ambiguous ref-collision protection
                c = decoded.concat
                akey = f"{decoded.sender}|{decoded.ton_npi}|{decoded.encoding}|{c.bits}|{c.ref}|{c.total}"
                cutoff = now_ts - self.multipart_window_sec

                candidates = self._conn.execute(
                    """
                    SELECT * FROM sms_messages
                    WHERE direction = 'inbound'
                      AND assembly_key = ?
                      AND complete = 0
                      AND assembly_opened_epoch >= ?
                    ORDER BY id ASC
                    """,
                    (akey, cutoff),
                ).fetchall()

                matching_open: list[sqlite3.Row] = []
                for cand in candidates:
                    # Correlate SMSC timestamp (segments of one SMS share SCTS within <= 120s)
                    cand_scts = cand["assembly_scts_epoch"]
                    if cand_scts is not None and scts_epoch is not None and abs(cand_scts - scts_epoch) > 120.0:
                        continue

                    existing_seg = self._conn.execute(
                        "SELECT pdu_sha256 FROM sms_segments WHERE message_id = ? AND part_no = ?",
                        (cand["id"], c.seq),
                    ).fetchone()
                    if existing_seg is not None:
                        if existing_seg["pdu_sha256"] == decoded.sha256:
                            self._conn.execute("COMMIT;")
                            return self._row_to_sms(cand), False
                        # Different payload for same part_no -> belongs to a distinct message reusing udh_ref!
                        continue
                    matching_open.append(cand)

                # If 2+ open incomplete assemblies simultaneously lack this exact part_no with same ref & SCTS,
                # ownership is genuinely ambiguous: keep separate rather than silently fabricating a hybrid SMS!
                ambiguous = len(matching_open) > 1
                target_msg = matching_open[0] if len(matching_open) == 1 else None
                conflict = 1 if ambiguous else 0

                if target_msg is None:
                    part_map = {c.seq: decoded.text}
                    assembled_text, rec_parts, miss_parts, is_complete = self._assemble_parts(c.total, part_map)
                    otp = extract_otp_code(assembled_text) if is_complete else None
                    status = "received" if is_complete else "assembling"
                    vis_seq = self._next_visible_seq_in_tx() if is_complete else 0
                    cur = self._conn.execute(
                        """
                        INSERT INTO sms_messages(
                            direction, peer, normalized_peer, smsc, encoding, text,
                            otp_code, otp_verified, status, is_read, complete, total_parts,
                            received_parts_json, missing_parts_json, assembly_key,
                            assembly_opened_epoch, assembly_scts_epoch, conflict, decode_error,
                            scts_iso, scts_utc_iso, visible_seq, created_at, updated_at, version
                        ) VALUES ('inbound', ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                        """,
                        (
                            decoded.sender,
                            decoded.normalized_sender,
                            decoded.smsc,
                            decoded.encoding,
                            assembled_text,
                            otp,
                            1 if (is_complete and not conflict) else 0,
                            status,
                            1 if is_complete else 0,
                            c.total,
                            json.dumps(rec_parts),
                            json.dumps(miss_parts),
                            akey,
                            now_ts,
                            scts_epoch,
                            conflict,
                            decoded.decode_error,
                            decoded.scts_iso,
                            decoded.scts_utc_iso,
                            vis_seq,
                            now_iso,
                            now_iso,
                        ),
                    )
                    msg_id = int(cur.lastrowid)
                else:
                    msg_id = int(target_msg["id"])

                self._conn.execute(
                    """
                    INSERT INTO sms_segments(
                        message_id, direction, storage, sim_index, part_no, total_parts,
                        udh_ref, udh_bits, raw_pdu, pdu_sha256, text_slice, status, is_truncated, created_at
                    ) VALUES (?, 'inbound', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'received', ?, ?)
                    """,
                    (
                        msg_id,
                        storage,
                        sim_index,
                        c.seq,
                        c.total,
                        c.ref,
                        c.bits,
                        decoded.raw_hex,
                        decoded.sha256,
                        decoded.text,
                        1 if decoded.truncated else 0,
                        now_iso,
                    ),
                )

                seg_rows = self._conn.execute(
                    "SELECT part_no, text_slice, COALESCE(is_truncated, 0) AS is_truncated "
                    "FROM sms_segments WHERE message_id = ? ORDER BY part_no ASC, id ASC",
                    (msg_id,),
                ).fetchall()
                part_map = {int(sr["part_no"]): sr["text_slice"] for sr in seg_rows}
                any_truncated = any(bool(sr["is_truncated"]) for sr in seg_rows)
                assembled_text, rec_parts, miss_parts, all_present = self._assemble_parts(c.total, part_map)
                is_complete = all_present and not any_truncated and not conflict
                otp = extract_otp_code(assembled_text) if not any_truncated else None
                prev_status = target_msg["status"] if target_msg is not None else "assembling"
                if is_complete:
                    new_status = "received"
                elif all_present and (any_truncated or conflict):
                    new_status = "partial"
                else:
                    new_status = "partial" if prev_status == "partial" else "assembling"
                notify = (new_status in ("received", "partial")) and (prev_status == "assembling" or is_complete)
                new_vis_seq = (
                    self._next_visible_seq_in_tx()
                    if notify
                    else (int(target_msg["visible_seq"]) if target_msg is not None else 0)
                )

                self._conn.execute(
                    """
                    UPDATE sms_messages
                    SET text = ?,
                        otp_code = ?,
                        otp_verified = ?,
                        status = ?,
                        complete = ?,
                        received_parts_json = ?,
                        missing_parts_json = ?,
                        visible_seq = ?,
                        updated_at = ?,
                        version = version + 1
                    WHERE id = ?
                    """,
                    (
                        assembled_text,
                        otp,
                        1 if (is_complete and not conflict) else 0,
                        new_status,
                        1 if is_complete else 0,
                        json.dumps(rec_parts),
                        json.dumps(miss_parts),
                        new_vis_seq,
                        now_iso,
                        msg_id,
                    ),
                )
                ev: dict[str, Any] | None = None
                if is_complete:
                    ev = self._insert_event_in_tx(
                        "sms.received",
                        f"收到来自 {decoded.sender or '未知号码'} 的长短信 ({c.total}片完整重组)",
                        {"message_id": msg_id, "sender": decoded.sender, "complete": True, "otp_code": otp},
                        now_iso,
                    )
                msg_row = self._conn.execute("SELECT * FROM sms_messages WHERE id = ?", (msg_id,)).fetchone()
                self._conn.execute("COMMIT;")
                dto = self._row_to_sms(msg_row)
                if ev is not None:
                    dto["_event"] = ev
                return dto, notify
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def flush_expired_multipart(self, *, now_epoch: float | None = None) -> list[dict[str, Any]]:
        """Promote incomplete `assembling` messages older than `multipart_timeout_sec` to `partial`."""
        now_ts = now_epoch if now_epoch is not None else time.time()
        deadline = now_ts - self.multipart_timeout_sec
        now_iso = _utc_now_iso()
        flushed: list[dict[str, Any]] = []

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                rows = self._conn.execute(
                    """
                    SELECT id, peer FROM sms_messages
                    WHERE direction = 'inbound'
                      AND status = 'assembling'
                      AND complete = 0
                      AND assembly_opened_epoch <= ?
                    """,
                    (deadline,),
                ).fetchall()
                for r in rows:
                    mid = int(r["id"])
                    vis_seq = self._next_visible_seq_in_tx()
                    self._conn.execute(
                        """
                        UPDATE sms_messages
                        SET status = 'partial', visible_seq = ?, updated_at = ?, version = version + 1
                        WHERE id = ?
                        """,
                        (vis_seq, now_iso, mid),
                    )
                    updated = self._conn.execute("SELECT * FROM sms_messages WHERE id = ?", (mid,)).fetchone()
                    dto = self._row_to_sms(updated)
                    ev = self._insert_event_in_tx(
                        "sms.partial",
                        f"来自 {r['peer']} 的长短信超时缺片降级输出",
                        {
                            "message_id": mid,
                            "received_parts": dto["received_parts"],
                            "missing_parts": dto["missing_parts"],
                        },
                        now_iso,
                    )
                    dto["_event"] = ev
                    flushed.append(dto)
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise
        return flushed

    def create_outbound_sms(
        self,
        recipient: str,
        text: str,
        parts: list[EncodedPduPart],
        *,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Persist outbound SMS and segment records BEFORE transmitting over AT+CMGS.

        If `idempotency_key` matches a prior record that failed BEFORE any segment was submitted
        (zero segments in sent/submitting/unknown), safely resets it for retry; otherwise returns
        `(existing_record, True)` to prevent duplicate sends.
        """
        now_iso = _utc_now_iso()
        norm = normalize_phone_number(recipient)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                if idempotency_key:
                    existing = self._conn.execute(
                        "SELECT * FROM sms_messages WHERE idempotency_key = ?",
                        (idempotency_key,),
                    ).fetchone()
                    if existing:
                        if existing["peer"] != recipient or existing["text"] != text:
                            raise Air4GError(
                                ErrorCode.VALIDATION_ERROR,
                                f"idempotency_key {idempotency_key!r} was already used for a different recipient or message body.",
                                http_status=409,
                            )
                        mid = int(existing["id"])
                        segs = self._conn.execute(
                            "SELECT status FROM sms_segments WHERE message_id = ?", (mid,)
                        ).fetchall()
                        seg_statuses = {s["status"] for s in segs}
                        if existing["status"] == "failed" and not (
                            seg_statuses & {"sent", "submitting", "unknown"}
                        ):
                            # Safe pre-submit failure retry: replace persisted segments with current parts so PDU/UDH match 100%!
                            self._conn.execute(
                                "UPDATE sms_messages SET status = 'sending', updated_at = ?, version = version + 1 WHERE id = ?",
                                (now_iso, mid),
                            )
                            self._conn.execute("DELETE FROM sms_segments WHERE message_id = ?", (mid,))
                            for p in parts:
                                sha = hashlib.sha256(p.pdu_hex.encode("ascii")).hexdigest()
                                self._conn.execute(
                                    """
                                    INSERT INTO sms_segments(
                                        message_id, direction, part_no, total_parts, udh_ref, udh_bits,
                                        raw_pdu, pdu_sha256, text_slice, status, created_at
                                    ) VALUES (?, 'outbound', ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                                    """,
                                    (
                                        mid,
                                        p.part_no,
                                        p.total_parts,
                                        p.udh_ref,
                                        8 if p.udh_ref is not None else None,
                                        p.pdu_hex,
                                        sha,
                                        p.text_slice,
                                        now_iso,
                                    ),
                                )
                            row = self._conn.execute("SELECT * FROM sms_messages WHERE id = ?", (mid,)).fetchone()
                            self._conn.execute("COMMIT;")
                            return self._row_to_sms(row), False

                        dto = self._row_to_sms(existing, include_segments=True)
                        self._conn.execute("COMMIT;")
                        return dto, True

                vis_seq = self._next_visible_seq_in_tx()
                cur = self._conn.execute(
                    """
                    INSERT INTO sms_messages(
                        direction, peer, normalized_peer, encoding, text,
                        otp_code, otp_verified, status, is_read, complete, total_parts,
                        received_parts_json, missing_parts_json, idempotency_key,
                        visible_seq, created_at, updated_at, version
                    ) VALUES ('outbound', ?, ?, ?, ?, NULL, 1, 'sending', 1, 1, ?, ?, '[]', ?, ?, ?, ?, 1)
                    """,
                    (
                        recipient,
                        norm,
                        parts[0].encoding,
                        text,
                        len(parts),
                        json.dumps([p.part_no for p in parts]),
                        idempotency_key,
                        vis_seq,
                        now_iso,
                        now_iso,
                    ),
                )
                msg_id = int(cur.lastrowid)
                for p in parts:
                    sha = hashlib.sha256(p.pdu_hex.encode("ascii")).hexdigest()
                    self._conn.execute(
                        """
                        INSERT INTO sms_segments(
                            message_id, direction, part_no, total_parts, udh_ref, udh_bits,
                            raw_pdu, pdu_sha256, text_slice, status, created_at
                        ) VALUES (?, 'outbound', ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                        """,
                        (
                            msg_id,
                            p.part_no,
                            p.total_parts,
                            p.udh_ref,
                            8 if p.udh_ref is not None else None,
                            p.pdu_hex,
                            sha,
                            p.text_slice,
                            now_iso,
                        ),
                    )
                row = self._conn.execute("SELECT * FROM sms_messages WHERE id = ?", (msg_id,)).fetchone()
                self._conn.execute("COMMIT;")
                return self._row_to_sms(row), False
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def update_outbound_segment(
        self,
        message_id: int,
        part_no: int,
        status: str,
        *,
        mr: int | None = None,
        error_detail: str | None = None,
    ) -> None:
        now_iso = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                UPDATE sms_segments
                SET status = ?, mr = COALESCE(?, mr), error_detail = COALESCE(?, error_detail)
                WHERE message_id = ? AND part_no = ?
                """,
                (status, mr, error_detail, message_id, part_no),
            )
            self._conn.execute(
                "UPDATE sms_messages SET updated_at = ? WHERE id = ?",
                (now_iso, message_id),
            )

    def finalize_outbound_sms(self, message_id: int, status: str) -> dict[str, Any]:
        now_iso = _utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                self._conn.execute(
                    "UPDATE sms_messages SET status = ?, updated_at = ?, version = version + 1 WHERE id = ?",
                    (status, now_iso, message_id),
                )
                row = self._conn.execute("SELECT * FROM sms_messages WHERE id = ?", (message_id,)).fetchone()
                ev = self._insert_event_in_tx(
                    f"sms.{status}",
                    f"发送至 {row['peer']} 的短信状态更新为 {status}",
                    {"message_id": message_id, "recipient": row["peer"], "status": status},
                    now_iso,
                )
                dto = self._row_to_sms(row, include_segments=True)
                dto["_event"] = ev
                self._conn.execute("COMMIT;")
                return dto
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def get_sms(self, message_id: int, *, include_segments: bool = True) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM sms_messages WHERE id = ?", (message_id,)).fetchone()
            if not row:
                return None
            return self._row_to_sms(row, include_segments=include_segments)

    def list_sms(
        self,
        *,
        direction: str | None = None,
        peer: str | None = None,
        unread_only: bool = False,
        search: str | None = None,
        since_id: int = 0,
        include_assembling: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(limit, 200))
        clauses = ["id > ?"]
        params: list[Any] = [since_id]

        if not include_assembling:
            clauses.append("status != 'assembling'")
        if direction in ("inbound", "outbound"):
            clauses.append("direction = ?")
            params.append(direction)
        if peer:
            norm = normalize_phone_number(peer)
            clauses.append("(normalized_peer = ? OR peer LIKE ?)")
            params.extend([norm, f"%{peer}%"])
        if unread_only:
            clauses.append("is_read = 0 AND direction = 'inbound'")
        if search:
            clauses.append("(text LIKE ? OR peer LIKE ? OR COALESCE(otp_code, '') LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])

        where_sql = " AND ".join(clauses)
        with self._lock:
            total_row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM sms_messages WHERE {where_sql}",
                params,
            ).fetchone()
            rows = self._conn.execute(
                f"SELECT * FROM sms_messages WHERE {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            items = [self._row_to_sms(r) for r in rows]
        return {"total": int(total_row["cnt"]), "items": items, "limit": limit, "offset": offset}

    def list_conversations(self, *, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 200))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    normalized_peer,
                    MAX(peer) AS display_peer,
                    COUNT(*) AS message_count,
                    SUM(CASE WHEN direction = 'inbound' AND is_read = 0 THEN 1 ELSE 0 END) AS unread_count,
                    MAX(id) AS latest_message_id
                FROM sms_messages
                WHERE status != 'assembling'
                GROUP BY normalized_peer
                ORDER BY latest_message_id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                latest = self._conn.execute(
                    "SELECT * FROM sms_messages WHERE id = ?", (r["latest_message_id"],)
                ).fetchone()
                out.append(
                    {
                        "normalized_peer": r["normalized_peer"],
                        "peer": r["display_peer"],
                        "message_count": int(r["message_count"]),
                        "unread_count": int(r["unread_count"] or 0),
                        "latest_message": self._row_to_sms(latest) if latest else None,
                    }
                )
        return out

    def find_matching_inbound_sms(
        self,
        *,
        since_id: int | None = None,
        since_visible_seq: int | None = None,
        sender: str | None = None,
        keyword: str | None = None,
        unread_only: bool = False,
    ) -> dict[str, Any] | None:
        clauses = ["direction = 'inbound'", "status IN ('received', 'partial')"]
        params: list[Any] = []
        if since_id is not None:
            clauses.append("id > ?")
            params.append(since_id)
        elif since_visible_seq is not None:
            clauses.append("visible_seq > ?")
            params.append(since_visible_seq)
        if unread_only:
            clauses.append("is_read = 0")
        if sender:
            norm = normalize_phone_number(sender)
            clauses.append("(normalized_peer = ? OR peer LIKE ?)")
            params.extend([norm, f"%{sender}%"])
        if keyword:
            clauses.append("text LIKE ?")
            params.append(f"%{keyword}%")
        order_col = "id" if since_id is not None else "visible_seq"
        sql = f"SELECT * FROM sms_messages WHERE {' AND '.join(clauses)} ORDER BY {order_col} ASC LIMIT 1"
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return self._row_to_sms(row) if row else None

    def mark_sms_read(self, message_ids: list[int] | None = None, *, mark_all: bool = False) -> int:
        now_iso = _utc_now_iso()
        with self._lock:
            if mark_all:
                cur = self._conn.execute(
                    "UPDATE sms_messages SET is_read = 1, updated_at = ? WHERE direction = 'inbound' AND is_read = 0",
                    (now_iso,),
                )
                return int(cur.rowcount)
            if not message_ids:
                return 0
            placeholders = ",".join("?" for _ in message_ids)
            cur = self._conn.execute(
                f"UPDATE sms_messages SET is_read = 1, updated_at = ? WHERE id IN ({placeholders})",
                [now_iso, *message_ids],
            )
            return int(cur.rowcount)

    def delete_sms(self, message_id: int) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT status FROM sms_messages WHERE id = ?", (message_id,)).fetchone()
            if not row:
                return False
            if row["status"] in ("pending", "sending"):
                raise Air4GError(
                    ErrorCode.VALIDATION_ERROR,
                    f"SMS #{message_id} is currently being transmitted and cannot be deleted until settled.",
                    http_status=409,
                )
            cur = self._conn.execute("DELETE FROM sms_messages WHERE id = ?", (message_id,))
            return cur.rowcount > 0

    def record_mqtt_message(
        self,
        direction: str,
        topic: str,
        payload_text: str,
        *,
        payload_b64: str | None = None,
        qos: int = 0,
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO mqtt_messages(direction, topic, payload_text, payload_b64, qos, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (direction, topic, payload_text, payload_b64, qos, now),
            )
            mid = int(cur.lastrowid)
        self.record_event(
            f"mqtt.{direction}",
            f"MQTT {direction} [{topic}]",
            {"mqtt_message_id": mid, "topic": topic, "preview": payload_text[:120]},
        )
        return {
            "id": mid,
            "direction": direction,
            "topic": topic,
            "payload_text": payload_text,
            "payload_b64": payload_b64,
            "qos": qos,
            "created_at": now,
        }

    def list_mqtt_messages(self, *, topic: str | None = None, since_id: int = 0, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 200))
        with self._lock:
            if topic:
                rows = self._conn.execute(
                    "SELECT * FROM mqtt_messages WHERE id > ? AND topic = ? ORDER BY id DESC LIMIT ?",
                    (since_id, topic, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM mqtt_messages WHERE id > ? ORDER BY id DESC LIMIT ?",
                    (since_id, limit),
                ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, int]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_sms,
                    SUM(CASE WHEN direction = 'inbound' THEN 1 ELSE 0 END) AS inbound_sms,
                    SUM(CASE WHEN direction = 'outbound' THEN 1 ELSE 0 END) AS outbound_sms,
                    SUM(CASE WHEN direction = 'inbound' AND is_read = 0 AND status != 'assembling' THEN 1 ELSE 0 END) AS unread_sms,
                    SUM(CASE WHEN status = 'assembling' THEN 1 ELSE 0 END) AS assembling_sms
                FROM sms_messages
                """
            ).fetchone()
            ev = self._conn.execute("SELECT COUNT(*) AS cnt FROM modem_events").fetchone()
        return {
            "total_sms": int(row["total_sms"] or 0),
            "inbound_sms": int(row["inbound_sms"] or 0),
            "outbound_sms": int(row["outbound_sms"] or 0),
            "unread_sms": int(row["unread_sms"] or 0),
            "assembling_sms": int(row["assembling_sms"] or 0),
            "total_events": int(ev["cnt"] or 0),
        }

    def _insert_event_in_tx(self, kind: str, summary: str, payload: dict[str, Any], now_iso: str) -> dict[str, Any]:
        cur = self._conn.execute(
            "INSERT INTO modem_events(kind, severity, summary, payload_json, created_at) VALUES (?, 'info', ?, ?, ?)",
            (kind, summary, json.dumps(payload, ensure_ascii=False), now_iso),
        )
        return {
            "id": int(cur.lastrowid),
            "kind": kind,
            "severity": "info",
            "summary": summary,
            "payload": payload,
            "created_at": now_iso,
        }

    def _row_to_sms(self, row: sqlite3.Row, *, include_segments: bool = False) -> dict[str, Any]:
        item: dict[str, Any] = {
            "id": int(row["id"]),
            "direction": row["direction"],
            "peer": row["peer"],
            "normalized_peer": row["normalized_peer"],
            "smsc": row["smsc"],
            "encoding": row["encoding"],
            "text": row["text"],
            "otp_code": row["otp_code"],
            "otp_verified": bool(row["otp_verified"]),
            "status": row["status"],
            "is_read": bool(row["is_read"]),
            "complete": bool(row["complete"]),
            "total_parts": int(row["total_parts"]),
            "received_parts": json.loads(row["received_parts_json"]),
            "missing_parts": json.loads(row["missing_parts_json"]),
            "conflict": bool(row["conflict"]),
            "idempotency_key": row["idempotency_key"],
            "decode_error": row["decode_error"],
            "scts_iso": row["scts_iso"],
            "scts_utc_iso": row["scts_utc_iso"],
            "visible_seq": int(row["visible_seq"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "version": int(row["version"]),
        }
        if include_segments:
            segs = self._conn.execute(
                """
                SELECT part_no, total_parts, udh_ref, storage, sim_index, status, mr, error_detail, text_slice, created_at
                FROM sms_segments WHERE message_id = ? ORDER BY part_no ASC, id ASC
                """,
                (row["id"],),
            ).fetchall()
            item["segments"] = [dict(s) for s in segs]
        return item

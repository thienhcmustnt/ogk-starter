"""
Local Offline SQLite Cache & Event Queue (Member A — `/agent/service/local_store.py`).

Location on Windows:
    `C:\\ProgramData\\OGK\\agent_cache.db`
    ACL MUST be restricted so ONLY `SYSTEM` and `Administrators` have Write permission
    (child's standard Windows user account gets denied Write access).

Responsibilities:
1. Persist enrolled credentials (`device_id`, `child_id`, `refresh_token`, `hmac_secret`).
2. Cache the latest `SignedPolicyEnvelope` and ALWAYS re-verify its HMAC-SHA256 signature
   via `contracts.shared_schemas.verify_policy_signature()` upon loading!
3. Queue `TelemetryEventItem` events offline with unique `idempotency_key`s and flush them
   in batches to `POST /api/v1/events/batch` when connectivity returns.
4. Implement `purge_local_cache()` invoked immediately upon receiving `PURGE_CACHE` command (F3).
"""
from __future__ import annotations

import json
import logging
import os
import platform
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from contracts.shared_schemas import (
    PolicyConfigPayload,
    SignedPolicyEnvelope,
    TelemetryEventItem,
    verify_policy_signature,
)

logger = logging.getLogger("ogk.agent.local_store")

DEFAULT_CACHE_PATH = Path(r"C:\ProgramData\OGK\agent_cache.db")

# ---------------------------------------------------------------------------
# SQL DDL — Tạo 3 bảng chính khi khởi tạo lần đầu
# ---------------------------------------------------------------------------
_DDL_KV_STATE = """
CREATE TABLE IF NOT EXISTS kv_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_DDL_CACHED_POLICY = """
CREATE TABLE IF NOT EXISTS cached_policy (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    envelope_json TEXT    NOT NULL,
    saved_at      TEXT    NOT NULL
);
"""

_DDL_EVENT_QUEUE = """
CREATE TABLE IF NOT EXISTS event_queue (
    idempotency_key TEXT PRIMARY KEY,
    payload_json    TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
"""


class LocalStore:
    """SQLite cache and offline sync queue for OGK Windows Service.

    Đây là "bộ nhớ cục bộ" của Agent, đảm bảo:
    - Agent vẫn hoạt động khi mất kết nối Internet (offline-first).
    - Mọi policy tải về đều được ký HMAC-SHA256 — nếu file DB bị sửa trộm,
      Agent phát hiện ngay và từ chối nạp policy giả.
    - Các sự kiện telemetry (chặn web, chặn app, thời gian sử dụng…) được xếp
      hàng đợi an toàn cho đến khi mạng có lại rồi mới gửi lên Server theo lô.
    """

    def __init__(self, db_path: Path = DEFAULT_CACHE_PATH) -> None:
        self.db_path = db_path
        self._conn: Optional[sqlite3.Connection] = None

    # ===================================================================
    # 1. KHỞI TẠO CƠ SỞ DỮ LIỆU
    # ===================================================================
    def initialize(self) -> None:
        """Tạo thư mục, mở SQLite ở chế độ WAL, dựng bảng và bảo vệ ACL.

        Chế độ WAL (Write-Ahead Logging) cho phép đọc song song trong khi
        ghi — quan trọng vì nhiều thread (DNS Proxy, AppController,
        TimeTracker, IPC Server) cùng đọc/ghi database đồng thời.
        """
        # --- 1a. Tạo thư mục cha nếu chưa tồn tại ---
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        # --- 1b. Thiết lập ACL trên Windows (chỉ SYSTEM + Admins ghi) ---
        self._apply_acl_if_windows()

        # --- 1c. Mở kết nối SQLite ---
        self._conn = sqlite3.connect(
            str(self.db_path),
            # check_same_thread=False vì Service dùng nhiều thread
            check_same_thread=False,
            # isolation_level=None để ta tự quản lý transaction (autocommit)
            isolation_level=None,
        )
        # Trả về Row dạng dict-like thay vì tuple
        self._conn.row_factory = sqlite3.Row

        # --- 1d. Bật WAL mode + foreign keys ---
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        # busy_timeout 5 giây — tránh lỗi "database is locked" khi nhiều
        # thread truy cập cùng lúc
        self._conn.execute("PRAGMA busy_timeout=5000;")

        # --- 1e. Tạo 3 bảng chính ---
        self._conn.execute(_DDL_KV_STATE)
        self._conn.execute(_DDL_CACHED_POLICY)
        self._conn.execute(_DDL_EVENT_QUEUE)

        logger.info("LocalStore initialized at %s (WAL mode)", self.db_path)

    # ===================================================================
    # 2. KHO KEY-VALUE CHO THÔNG TIN THIẾT BỊ (ENROLLMENT)
    # ===================================================================
    def set_state(self, key: str, value: str) -> None:
        """Lưu một cặp key-value vào bảng `kv_state`.

        Dùng để lưu thông tin đăng ký thiết bị:
        - device_id, child_id, child_name
        - access_token, refresh_token, hmac_secret
        - last_sync_ts (thời điểm đồng bộ cuối để tính offline_expiry)
        """
        self._ensure_connected()
        self._conn.execute(
            "INSERT INTO kv_state (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            (key, value),
        )

    def get_state(self, key: str) -> Optional[str]:
        """Đọc giá trị từ bảng `kv_state` theo key."""
        self._ensure_connected()
        row = self._conn.execute(
            "SELECT value FROM kv_state WHERE key = ?;", (key,)
        ).fetchone()
        return row["value"] if row else None

    def delete_state(self, key: str) -> None:
        """Xóa một key khỏi bảng `kv_state`."""
        self._ensure_connected()
        self._conn.execute("DELETE FROM kv_state WHERE key = ?;", (key,))

    # --- Convenience wrappers cho enrollment credentials ---

    def save_enrollment(
        self,
        device_id: str,
        child_id: int,
        child_name: str,
        access_token: str,
        refresh_token: str,
        hmac_secret: str,
    ) -> None:
        """Lưu toàn bộ thông tin enrollment sau khi ghép đôi thành công.

        Được gọi 1 lần sau `POST /api/v1/enroll/device` trả về thành công.
        """
        self.set_state("device_id", device_id)
        self.set_state("child_id", str(child_id))
        self.set_state("child_name", child_name)
        self.set_state("access_token", access_token)
        self.set_state("refresh_token", refresh_token)
        self.set_state("hmac_secret", hmac_secret)
        logger.info("Enrollment credentials saved for device %s", device_id)

    def get_device_id(self) -> Optional[str]:
        return self.get_state("device_id")

    def get_child_id(self) -> Optional[int]:
        val = self.get_state("child_id")
        return int(val) if val else None

    def get_child_name(self) -> Optional[str]:
        return self.get_state("child_name")

    def get_access_token(self) -> Optional[str]:
        return self.get_state("access_token")

    def get_refresh_token(self) -> Optional[str]:
        return self.get_state("refresh_token")

    def get_hmac_secret(self) -> Optional[str]:
        return self.get_state("hmac_secret")

    def update_access_token(self, new_token: str) -> None:
        """Cập nhật access_token sau khi refresh thành công."""
        self.set_state("access_token", new_token)

    def update_last_sync_ts(self, ts: datetime) -> None:
        """Ghi thời điểm đồng bộ server cuối cùng (dùng tính offline expiry)."""
        self.set_state("last_sync_ts", ts.isoformat())

    def get_last_sync_ts(self) -> Optional[datetime]:
        """Đọc thời điểm đồng bộ cuối."""
        val = self.get_state("last_sync_ts")
        if val is None:
            return None
        return datetime.fromisoformat(val)

    # ===================================================================
    # 3. LƯU TRỮ & XÁC THỰC POLICY (HMAC-SHA256)
    # ===================================================================
    def save_signed_policy(
        self, envelope: SignedPolicyEnvelope, hmac_secret: str
    ) -> None:
        """Lưu policy đã ký vào SQLite — CHỈ SAU KHI xác thực chữ ký HMAC.

        Luồng hoạt động:
        1. Agent tải policy mới từ `GET /api/v1/policy/{child_id}`.
        2. Server trả về `SignedPolicyEnvelope` gồm {policy, signature, ...}.
        3. Agent gọi `verify_policy_signature()` — nếu chữ ký hợp lệ →
           lưu vào SQLite; nếu không → ném ValueError, giữ policy cũ.

        Tại sao cần verify trước khi lưu?
        - Nếu ai đó (hacker/trẻ) chặn gói tin mạng và gửi policy giả
          (ví dụ: bỏ hết luật chặn), Agent sẽ phát hiện chữ ký sai và
          từ chối, tiếp tục dùng policy cũ đã kiểm chứng.
        """
        # Bước 1: Verify HMAC-SHA256 signature
        if not verify_policy_signature(
            envelope.policy, envelope.signature, hmac_secret
        ):
            raise ValueError(
                "Refusing to cache policy with invalid HMAC-SHA256 signature!"
            )

        self._ensure_connected()

        # Bước 2: Serialize thành JSON để lưu
        envelope_json = envelope.model_dump_json()
        now_iso = datetime.now(timezone.utc).isoformat()

        # Bước 3: Xóa policy cũ và lưu policy mới (chỉ giữ 1 bản)
        self._conn.execute("BEGIN;")
        try:
            self._conn.execute("DELETE FROM cached_policy;")
            self._conn.execute(
                "INSERT INTO cached_policy (envelope_json, saved_at) VALUES (?, ?);",
                (envelope_json, now_iso),
            )
            self._conn.execute("COMMIT;")
        except Exception:
            self._conn.execute("ROLLBACK;")
            raise

        logger.info(
            "Policy v%d cached (signature verified OK)",
            envelope.policy.version,
        )

    def load_verified_policy(
        self, hmac_secret: str
    ) -> Optional[PolicyConfigPayload]:
        """Đọc policy từ SQLite cache và xác thực lại chữ ký HMAC.

        Tại sao cần verify LẠI khi đọc từ đĩa?
        - Vì file `agent_cache.db` nằm trên đĩa cứng. Nếu trẻ (hoặc
          malware) sửa trực tiếp file DB (ví dụ: mở bằng SQLite browser
          và bỏ luật chặn tiktok.com), thì chữ ký HMAC sẽ không khớp
          → Agent phát hiện và TỪ CHỐI dùng policy bị giả mạo đó.
        - ACL (icacls) là tuyến phòng thủ đầu tiên (ngăn ghi), nhưng
          HMAC verify là tuyến phòng thủ thứ hai (phát hiện nếu bị vượt).
        """
        self._ensure_connected()

        row = self._conn.execute(
            "SELECT envelope_json FROM cached_policy ORDER BY id DESC LIMIT 1;"
        ).fetchone()

        if row is None:
            logger.info("No cached policy found in local store")
            return None

        # Bước 1: Deserialize JSON → SignedPolicyEnvelope object
        try:
            envelope = SignedPolicyEnvelope.model_validate_json(
                row["envelope_json"]
            )
        except Exception as exc:
            logger.warning("Cached policy JSON is corrupt: %s", exc)
            return None

        # Bước 2: Xác thực chữ ký HMAC-SHA256
        if not verify_policy_signature(
            envelope.policy, envelope.signature, hmac_secret
        ):
            logger.error(
                "SECURITY: Cached policy HMAC verification FAILED! "
                "Possible tampering detected. Rejecting cached policy."
            )
            return None

        logger.info(
            "Cached policy v%d loaded and verified OK", envelope.policy.version
        )
        return envelope.policy

    def load_signed_envelope(self) -> Optional[SignedPolicyEnvelope]:
        """Đọc raw SignedPolicyEnvelope (chưa verify) — dùng nội bộ."""
        self._ensure_connected()
        row = self._conn.execute(
            "SELECT envelope_json FROM cached_policy ORDER BY id DESC LIMIT 1;"
        ).fetchone()
        if row is None:
            return None
        try:
            return SignedPolicyEnvelope.model_validate_json(
                row["envelope_json"]
            )
        except Exception:
            return None

    # ===================================================================
    # 4. HÀNG ĐỢI SỰ KIỆN OFFLINE (Event Queue)
    # ===================================================================
    def enqueue_event(self, event: TelemetryEventItem) -> None:
        """Đẩy 1 sự kiện telemetry vào hàng đợi offline.

        Mỗi sự kiện có `idempotency_key` duy nhất (ví dụ: UUID). Khi
        mạng có lại, Agent gửi từng lô lên Server. Server dùng key này
        để lọc trùng → dù mạng chập chờn gửi lặp 2–3 lần, thời gian
        sử dụng KHÔNG BAO GIỜ bị cộng đúp.

        Quy trình:
        1. DNS Proxy chặn web → tạo TelemetryEventItem(type=blocked_domain)
        2. Gọi local_store.enqueue_event(event)
        3. Event nằm trong SQLite chờ
        4. Heartbeat worker gọi pop_event_batch() → POST /events/batch
        5. Server trả ok → mark_events_synced() xóa khỏi queue
        """
        self._ensure_connected()
        payload_json = event.model_dump_json()
        now_iso = datetime.now(timezone.utc).isoformat()

        try:
            self._conn.execute(
                "INSERT OR IGNORE INTO event_queue "
                "(idempotency_key, payload_json, created_at) VALUES (?, ?, ?);",
                (event.idempotency_key, payload_json, now_iso),
            )
        except sqlite3.IntegrityError:
            # Key đã tồn tại — bỏ qua an toàn (idempotent)
            logger.debug(
                "Event %s already in queue, skipping",
                event.idempotency_key,
            )

    def pop_event_batch(self, limit: int = 100) -> List[TelemetryEventItem]:
        """Lấy ra tối đa `limit` sự kiện cũ nhất chưa gửi.

        Lưu ý: Hàm này CHỈ ĐỌC, chưa xóa. Chỉ xóa sau khi Server
        xác nhận đã nhận thành công (gọi `mark_events_synced()`).
        Điều này đảm bảo không mất sự kiện nếu mạng đứt giữa chừng.
        """
        self._ensure_connected()
        rows = self._conn.execute(
            "SELECT payload_json FROM event_queue "
            "ORDER BY created_at ASC LIMIT ?;",
            (limit,),
        ).fetchall()

        events: List[TelemetryEventItem] = []
        for row in rows:
            try:
                event = TelemetryEventItem.model_validate_json(
                    row["payload_json"]
                )
                events.append(event)
            except Exception as exc:
                logger.warning("Skipping corrupt event in queue: %s", exc)
        return events

    def mark_events_synced(self, idempotency_keys: List[str]) -> None:
        """Xóa các sự kiện đã được Server nhận thành công.

        Chỉ gọi SAU KHI `POST /api/v1/events/batch` trả `200 OK`.
        Nếu Server trả lỗi hoặc mạng đứt, event vẫn còn trong queue
        để gửi lại lần sau.
        """
        if not idempotency_keys:
            return

        self._ensure_connected()
        # Dùng parameterized query với placeholder cho từng key
        placeholders = ",".join("?" for _ in idempotency_keys)
        self._conn.execute(
            f"DELETE FROM event_queue WHERE idempotency_key IN ({placeholders});",
            idempotency_keys,
        )
        logger.info("Marked %d events as synced", len(idempotency_keys))

    def pending_event_count(self) -> int:
        """Đếm số sự kiện đang chờ trong hàng đợi."""
        self._ensure_connected()
        row = self._conn.execute(
            "SELECT COUNT(*) AS cnt FROM event_queue;"
        ).fetchone()
        return row["cnt"] if row else 0

    # ===================================================================
    # 5. XÓA SẠCH CACHE (PURGE_CACHE — F3)
    # ===================================================================
    def purge_local_cache(self) -> None:
        """Xóa toàn bộ dữ liệu telemetry cục bộ.

        Được gọi ngay khi nhận lệnh `PURGE_CACHE` từ Server (khi phụ
        huynh bấm "Xóa toàn bộ dữ liệu của con tôi" trên Dashboard).

        Quyền xóa dữ liệu là quyền quan trọng được Nghị định 13/2023
        bảo vệ — phụ huynh có quyền yêu cầu xóa sạch mọi dữ liệu
        đã thu thập về con mình bất cứ lúc nào.

        Hàm này XÓA:
        - Toàn bộ event_queue (sự kiện chưa gửi)
        - Các key thống kê cục bộ trong kv_state (today_*)

        Hàm này KHÔNG XÓA:
        - enrollment credentials (device_id, tokens…) — thiết bị vẫn
          cần kết nối Server
        - cached_policy — để Agent vẫn hoạt động bình thường sau purge
        """
        self._ensure_connected()
        self._conn.execute("BEGIN;")
        try:
            # Xóa toàn bộ hàng đợi sự kiện
            self._conn.execute("DELETE FROM event_queue;")

            # Xóa các key thống kê cục bộ (giữ lại enrollment credentials)
            self._conn.execute(
                "DELETE FROM kv_state WHERE key LIKE 'today_%' "
                "OR key LIKE 'stat_%';"
            )
            self._conn.execute("COMMIT;")
        except Exception:
            self._conn.execute("ROLLBACK;")
            raise

        logger.info("Local cache purged (PURGE_CACHE command executed)")

    # ===================================================================
    # 6. THỐNG KÊ CỤC BỘ TRONG NGÀY (cho Tray UI "Hôm nay em đã dùng gì")
    # ===================================================================
    def increment_today_stat(self, stat_key: str, increment: int = 1) -> None:
        """Tăng bộ đếm thống kê ngày hôm nay.

        Ví dụ:
        - stat_key="today_blocked_count" — số lần chặn trong ngày
        - stat_key="today_domain:youtube.com" — tổng giây dùng youtube
        """
        self._ensure_connected()
        current = self.get_state(stat_key)
        new_val = (int(current) if current else 0) + increment
        self.set_state(stat_key, str(new_val))

    def reset_today_stats(self) -> None:
        """Xóa tất cả thống kê ngày cũ khi sang ngày mới."""
        self._ensure_connected()
        self._conn.execute(
            "DELETE FROM kv_state WHERE key LIKE 'today_%';"
        )

    # ===================================================================
    # 7. HELPERS NỘI BỘ
    # ===================================================================
    def _ensure_connected(self) -> None:
        """Kiểm tra đã gọi initialize() chưa."""
        if self._conn is None:
            raise RuntimeError(
                "LocalStore has not been initialized. "
                "Call initialize() first!"
            )

    def _apply_acl_if_windows(self) -> None:
        """Thiết lập ACL trên Windows: chỉ SYSTEM & Admins có quyền ghi.

        Trên Windows, tài khoản trẻ là Standard User (không thuộc
        Administrators). Lệnh icacls đảm bảo trẻ KHÔNG THỂ sửa trực
        tiếp file database, ngăn chặn việc tự mở SQLite browser để
        xóa luật chặn hoặc xóa log sử dụng.

        Đây là tuyến phòng thủ đầu tiên (ACL). Tuyến thứ hai là HMAC
        verification khi đọc policy (phát hiện nếu file bị sửa dù đã
        vượt qua ACL — ví dụ boot từ USB rồi sửa file).

        CHÚ Ý: Chỉ áp dụng ACL cho thư mục production thật
        (C:\\ProgramData\\OGK). Khi chạy unit test với tmp_path, bỏ qua
        để không khóa chính user đang chạy test.
        """
        if platform.system() != "Windows":
            return

        folder = str(self.db_path.parent)

        # Chỉ áp dụng ACL cho đường dẫn production, bỏ qua khi test
        production_prefix = os.path.normpath(r"C:\ProgramData\OGK")
        if not os.path.normpath(folder).startswith(production_prefix):
            logger.debug(
                "Skipping ACL for non-production path: %s", folder
            )
            return

        # Kiểm tra quyền Administrator trước khi khóa ACL (tránh tự khóa process không có quyền Admin)
        try:
            import ctypes

            if not ctypes.windll.shell32.IsUserAnAdmin():
                raise PermissionError(
                    f"Cần mở PowerShell/CMD bằng 'Run as Administrator' để ghi và khóa ACL cho {folder}."
                )
        except PermissionError:
            raise
        except Exception:
            pass

        try:
            # Bước 1: Xóa quyền kế thừa, chỉ giữ quyền tường minh
            subprocess.run(
                ["icacls", folder, "/inheritance:r"],
                capture_output=True,
                check=False,
            )
            # Bước 2: Cấp full control cho SYSTEM
            subprocess.run(
                ["icacls", folder, "/grant", "SYSTEM:(OI)(CI)F"],
                capture_output=True,
                check=False,
            )
            # Bước 3: Cấp full control cho Administrators
            subprocess.run(
                ["icacls", folder, "/grant", "Administrators:(OI)(CI)F"],
                capture_output=True,
                check=False,
            )
            # Bước 4: Chỉ cho Users quyền đọc (để Tray UI đọc ipc_token)
            subprocess.run(
                ["icacls", folder, "/grant", "Users:(OI)(CI)R"],
                capture_output=True,
                check=False,
            )
            logger.info("ACL applied to %s (SYSTEM+Admin=Full, Users=Read)", folder)
        except FileNotFoundError:
            # icacls không tồn tại — có thể đang chạy test trên non-Windows
            logger.warning("icacls not found, skipping ACL setup")

    def close(self) -> None:
        """Đóng kết nối SQLite sạch sẽ."""
        if self._conn is not None:
            self._conn.close()
            self._conn = None
            logger.info("LocalStore connection closed")

    def __del__(self) -> None:
        self.close()

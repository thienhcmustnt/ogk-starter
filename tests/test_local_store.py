"""
Unit tests for `agent.service.local_store` module.

Chạy: pytest tests/test_local_store.py -v
"""
from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

# Đảm bảo import được project root
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from contracts.shared_schemas import (
    EventType,
    PolicyConfigPayload,
    SignedPolicyEnvelope,
    TelemetryEventItem,
    sign_policy_payload,
    verify_policy_signature,
)
from agent.service.local_store import LocalStore


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
HMAC_SECRET = "test-hmac-secret-for-unit-tests-2026"


def _make_test_policy(version: int = 1) -> PolicyConfigPayload:
    """Tạo một PolicyConfigPayload hợp lệ dùng trong test."""
    return PolicyConfigPayload(
        child_id=1,
        version=version,
        weekday_quota_minutes=90,
        weekend_quota_minutes=120,
        grace_period_seconds=60,
        warning_thresholds_minutes=[10, 5, 1],
        idle_timeout_seconds=300,
        enforce_safesearch=True,
        block_doh_endpoints=True,
    )


def _make_signed_envelope(
    version: int = 1, secret: str = HMAC_SECRET
) -> SignedPolicyEnvelope:
    """Tạo một SignedPolicyEnvelope đã ký hợp lệ."""
    policy = _make_test_policy(version)
    signature = sign_policy_payload(policy, secret)
    return SignedPolicyEnvelope(
        policy=policy,
        updated_at=datetime.now(timezone.utc),
        signature_alg="HMAC-SHA256",
        signature=signature,
    )


def _make_event(key_suffix: str = "001") -> TelemetryEventItem:
    """Tạo một TelemetryEventItem hợp lệ."""
    return TelemetryEventItem(
        idempotency_key=f"test-event-{key_suffix}",
        ts=datetime.now(timezone.utc),
        device_id="dev_test123",
        child_id=1,
        type=EventType.BLOCKED_DOMAIN,
        subject="tiktok.com",
        duration_sec=0,
    )


@pytest.fixture()
def store(tmp_path) -> LocalStore:
    """Tạo một LocalStore tạm để test (không dùng C:\\ProgramData thật)."""
    db_path = tmp_path / "test_cache.db"
    s = LocalStore(db_path=db_path)
    s.initialize()
    yield s
    s.close()


# ---------------------------------------------------------------------------
# TEST 1: Khởi tạo database
# ---------------------------------------------------------------------------
class TestInitialize:
    def test_creates_db_file(self, tmp_path):
        """initialize() phải tạo file database."""
        db_path = tmp_path / "sub" / "dir" / "cache.db"
        s = LocalStore(db_path=db_path)
        s.initialize()
        assert db_path.exists()
        s.close()

    def test_wal_mode_enabled(self, store: LocalStore):
        """Database phải ở chế độ WAL."""
        row = store._conn.execute("PRAGMA journal_mode;").fetchone()
        assert row[0] == "wal"

    def test_tables_exist(self, store: LocalStore):
        """3 bảng chính phải tồn tại."""
        tables = store._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "ORDER BY name;"
        ).fetchall()
        table_names = {r["name"] for r in tables}
        assert "kv_state" in table_names
        assert "cached_policy" in table_names
        assert "event_queue" in table_names

    def test_double_initialize_is_safe(self, tmp_path):
        """Gọi initialize() 2 lần không gây lỗi."""
        db_path = tmp_path / "cache.db"
        s = LocalStore(db_path=db_path)
        s.initialize()
        s.initialize()  # Không ném exception
        s.close()


# ---------------------------------------------------------------------------
# TEST 2: Key-Value State (enrollment credentials)
# ---------------------------------------------------------------------------
class TestKeyValueState:
    def test_set_and_get(self, store: LocalStore):
        store.set_state("device_id", "dev_abc123")
        assert store.get_state("device_id") == "dev_abc123"

    def test_get_nonexistent_key(self, store: LocalStore):
        assert store.get_state("nonexistent") is None

    def test_overwrite_key(self, store: LocalStore):
        store.set_state("token", "old-token")
        store.set_state("token", "new-token")
        assert store.get_state("token") == "new-token"

    def test_delete_key(self, store: LocalStore):
        store.set_state("key1", "val1")
        store.delete_state("key1")
        assert store.get_state("key1") is None

    def test_save_and_read_enrollment(self, store: LocalStore):
        """save_enrollment() lưu tất cả credentials, đọc lại đúng."""
        store.save_enrollment(
            device_id="dev_test",
            child_id=42,
            child_name="Bé Minh",
            access_token="jwt-access",
            refresh_token="opaque-refresh",
            hmac_secret="hmac-hex-secret",
        )
        assert store.get_device_id() == "dev_test"
        assert store.get_child_id() == 42
        assert store.get_child_name() == "Bé Minh"
        assert store.get_access_token() == "jwt-access"
        assert store.get_refresh_token() == "opaque-refresh"
        assert store.get_hmac_secret() == "hmac-hex-secret"

    def test_update_access_token(self, store: LocalStore):
        store.set_state("access_token", "old")
        store.update_access_token("new-jwt")
        assert store.get_access_token() == "new-jwt"

    def test_last_sync_ts(self, store: LocalStore):
        now = datetime.now(timezone.utc)
        store.update_last_sync_ts(now)
        loaded = store.get_last_sync_ts()
        assert loaded is not None
        # So sánh với sai số nhỏ (do ISO format rounding)
        assert abs((loaded - now).total_seconds()) < 1


# ---------------------------------------------------------------------------
# TEST 3: Policy Cache với HMAC-SHA256
# ---------------------------------------------------------------------------
class TestPolicyCache:
    def test_save_and_load_valid_policy(self, store: LocalStore):
        """Lưu policy ký đúng → load lại thành công."""
        envelope = _make_signed_envelope(version=5)
        store.save_signed_policy(envelope, HMAC_SECRET)
        loaded = store.load_verified_policy(HMAC_SECRET)
        assert loaded is not None
        assert loaded.version == 5
        assert loaded.child_id == 1

    def test_reject_invalid_signature_on_save(self, store: LocalStore):
        """Từ chối lưu policy có chữ ký sai."""
        envelope = _make_signed_envelope()
        with pytest.raises(ValueError, match="invalid HMAC-SHA256"):
            store.save_signed_policy(envelope, "wrong-secret-key")

    def test_reject_tampered_policy_on_load(self, store: LocalStore):
        """Nếu policy trong DB bị sửa trộm → load trả None."""
        envelope = _make_signed_envelope(version=3)
        store.save_signed_policy(envelope, HMAC_SECRET)

        # Giả lập trẻ sửa file DB: thay đổi nội dung policy
        row = store._conn.execute(
            "SELECT id, envelope_json FROM cached_policy LIMIT 1;"
        ).fetchone()
        tampered = json.loads(row["envelope_json"])
        # Sửa quota từ 90 → 999 phút (gian lận!)
        tampered["policy"]["weekday_quota_minutes"] = 999
        store._conn.execute(
            "UPDATE cached_policy SET envelope_json = ? WHERE id = ?;",
            (json.dumps(tampered), row["id"]),
        )

        # Load lại — phải phát hiện chữ ký không khớp và trả None
        loaded = store.load_verified_policy(HMAC_SECRET)
        assert loaded is None

    def test_load_empty_cache_returns_none(self, store: LocalStore):
        """Chưa có policy nào → trả None (không crash)."""
        assert store.load_verified_policy(HMAC_SECRET) is None

    def test_save_overwrites_old_policy(self, store: LocalStore):
        """Lưu policy v2 thay thế v1 (chỉ giữ 1 bản)."""
        env_v1 = _make_signed_envelope(version=1)
        env_v2 = _make_signed_envelope(version=2)
        store.save_signed_policy(env_v1, HMAC_SECRET)
        store.save_signed_policy(env_v2, HMAC_SECRET)
        loaded = store.load_verified_policy(HMAC_SECRET)
        assert loaded is not None
        assert loaded.version == 2

        # Chỉ có 1 row trong bảng
        count = store._conn.execute(
            "SELECT COUNT(*) AS cnt FROM cached_policy;"
        ).fetchone()["cnt"]
        assert count == 1


# ---------------------------------------------------------------------------
# TEST 4: Event Queue (hàng đợi offline)
# ---------------------------------------------------------------------------
class TestEventQueue:
    def test_enqueue_and_pop(self, store: LocalStore):
        """Enqueue 1 event → pop lấy ra đúng."""
        event = _make_event("aaa")
        store.enqueue_event(event)
        batch = store.pop_event_batch(limit=10)
        assert len(batch) == 1
        assert batch[0].idempotency_key == "test-event-aaa"
        assert batch[0].subject == "tiktok.com"

    def test_idempotent_enqueue(self, store: LocalStore):
        """Enqueue cùng key 2 lần → chỉ có 1 bản."""
        event = _make_event("dup")
        store.enqueue_event(event)
        store.enqueue_event(event)  # Trùng key → bỏ qua
        assert store.pending_event_count() == 1

    def test_pop_respects_limit(self, store: LocalStore):
        """Pop(limit=3) khi có 5 event → chỉ lấy 3."""
        for i in range(5):
            store.enqueue_event(_make_event(f"batch-{i:03d}"))
        batch = store.pop_event_batch(limit=3)
        assert len(batch) == 3

    def test_pop_fifo_order(self, store: LocalStore):
        """Event cũ nhất được pop trước (FIFO)."""
        for i in range(3):
            store.enqueue_event(_make_event(f"order-{i}"))
        batch = store.pop_event_batch(limit=10)
        keys = [e.idempotency_key for e in batch]
        assert keys == [
            "test-event-order-0",
            "test-event-order-1",
            "test-event-order-2",
        ]

    def test_mark_synced_removes_events(self, store: LocalStore):
        """mark_events_synced() xóa đúng các key đã gửi thành công."""
        for i in range(5):
            store.enqueue_event(_make_event(f"sync-{i}"))
        assert store.pending_event_count() == 5

        # Server xác nhận nhận được 3 event đầu
        store.mark_events_synced([
            "test-event-sync-0",
            "test-event-sync-1",
            "test-event-sync-2",
        ])
        assert store.pending_event_count() == 2

        # 2 event còn lại vẫn trong queue
        remaining = store.pop_event_batch(limit=10)
        keys = [e.idempotency_key for e in remaining]
        assert "test-event-sync-3" in keys
        assert "test-event-sync-4" in keys

    def test_mark_synced_empty_list(self, store: LocalStore):
        """mark_events_synced([]) không gây lỗi."""
        store.mark_events_synced([])  # Không crash

    def test_pending_event_count(self, store: LocalStore):
        assert store.pending_event_count() == 0
        store.enqueue_event(_make_event("cnt-1"))
        store.enqueue_event(_make_event("cnt-2"))
        assert store.pending_event_count() == 2

    def test_pop_empty_queue(self, store: LocalStore):
        """Pop từ queue rỗng → trả list rỗng."""
        assert store.pop_event_batch() == []


# ---------------------------------------------------------------------------
# TEST 5: Purge Local Cache (F3)
# ---------------------------------------------------------------------------
class TestPurgeCache:
    def test_purge_clears_event_queue(self, store: LocalStore):
        """purge xóa sạch event_queue."""
        for i in range(10):
            store.enqueue_event(_make_event(f"purge-{i}"))
        assert store.pending_event_count() == 10
        store.purge_local_cache()
        assert store.pending_event_count() == 0

    def test_purge_clears_today_stats(self, store: LocalStore):
        """purge xóa các key today_*."""
        store.set_state("today_blocked_count", "15")
        store.set_state("today_domain:youtube.com", "3600")
        store.purge_local_cache()
        assert store.get_state("today_blocked_count") is None
        assert store.get_state("today_domain:youtube.com") is None

    def test_purge_keeps_enrollment(self, store: LocalStore):
        """purge KHÔNG xóa enrollment credentials."""
        store.save_enrollment(
            device_id="dev_keep",
            child_id=1,
            child_name="Test",
            access_token="jwt",
            refresh_token="ref",
            hmac_secret="sec",
        )
        store.purge_local_cache()
        assert store.get_device_id() == "dev_keep"
        assert store.get_access_token() == "jwt"
        assert store.get_hmac_secret() == "sec"

    def test_purge_keeps_cached_policy(self, store: LocalStore):
        """purge KHÔNG xóa cached policy (Agent cần nó để tiếp tục hoạt động)."""
        envelope = _make_signed_envelope(version=7)
        store.save_signed_policy(envelope, HMAC_SECRET)
        store.purge_local_cache()
        loaded = store.load_verified_policy(HMAC_SECRET)
        assert loaded is not None
        assert loaded.version == 7


# ---------------------------------------------------------------------------
# TEST 6: Today Stats
# ---------------------------------------------------------------------------
class TestTodayStats:
    def test_increment(self, store: LocalStore):
        store.increment_today_stat("today_blocked_count", 1)
        store.increment_today_stat("today_blocked_count", 1)
        store.increment_today_stat("today_blocked_count", 3)
        assert store.get_state("today_blocked_count") == "5"

    def test_reset(self, store: LocalStore):
        store.increment_today_stat("today_x", 10)
        store.set_state("device_id", "keep")
        store.reset_today_stats()
        assert store.get_state("today_x") is None
        assert store.get_state("device_id") == "keep"


# ---------------------------------------------------------------------------
# TEST 7: Error handling
# ---------------------------------------------------------------------------
class TestErrorHandling:
    def test_operations_before_initialize_raise(self, tmp_path):
        """Gọi method trước initialize() → RuntimeError."""
        s = LocalStore(db_path=tmp_path / "noinit.db")
        with pytest.raises(RuntimeError, match="not been initialized"):
            s.set_state("key", "val")

    def test_close_and_reopen(self, tmp_path):
        """Đóng và mở lại LocalStore — dữ liệu vẫn còn."""
        db_path = tmp_path / "reopen.db"

        # Phiên 1: lưu dữ liệu
        s1 = LocalStore(db_path=db_path)
        s1.initialize()
        s1.set_state("persist_key", "hello")
        s1.enqueue_event(_make_event("persist-evt"))
        s1.close()

        # Phiên 2: mở lại — dữ liệu vẫn tồn tại
        s2 = LocalStore(db_path=db_path)
        s2.initialize()
        assert s2.get_state("persist_key") == "hello"
        assert s2.pending_event_count() == 1
        s2.close()

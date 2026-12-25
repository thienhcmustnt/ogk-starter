"""
Unit tests for `agent.service.time_tracker`.

Chạy: pytest tests/test_time_tracker.py -v
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.service.time_tracker import TimeTracker
from contracts.shared_schemas import PolicyConfigPayload


class FakeClock:
    """Đồng hồ monotonic giả lập để test chính xác từng giây mà không cần sleep."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _make_policy(
    weekday_min: int = 3,
    weekend_min: int = 5,
    grace_sec: int = 60,
    allow_all_schedule: bool = True,
) -> PolicyConfigPayload:
    matrix = [[allow_all_schedule] * 48 for _ in range(7)]
    return PolicyConfigPayload(
        child_id=1,
        version=1,
        weekday_quota_minutes=weekday_min,
        weekend_quota_minutes=weekend_min,
        grace_period_seconds=grace_sec,
        warning_thresholds_minutes=[10, 5, 1],
        idle_timeout_seconds=300,
        schedule_matrix=matrix,
    )


class TestMonotonicAndIdle:
    def test_idle_and_locked_do_not_consume_quota(self):
        clock = FakeClock()
        tt = TimeTracker(monotonic_fn=clock)
        tt.update_policy(_make_policy(weekday_min=10))
        mon_10am = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)  # Thứ 2

        # 60s sử dụng thực
        clock.advance(60)
        s1 = tt.tick(is_user_idle=False, is_workstation_locked=False, now_local_override=mon_10am)
        assert s1.quota_used_seconds == 60

        # 300s idle -> không được tính thêm
        clock.advance(300)
        s2 = tt.tick(is_user_idle=True, is_workstation_locked=False, now_local_override=mon_10am)
        assert s2.quota_used_seconds == 60

        # 120s khóa màn hình -> không được tính thêm
        clock.advance(120)
        s3 = tt.tick(is_user_idle=False, is_workstation_locked=True, now_local_override=mon_10am)
        assert s3.quota_used_seconds == 60

    def test_anti_clock_tampering_back_3_hours(self):
        """M6: Lùi đồng hồ Windows 3 giờ KHÔNG làm tăng quota hay qua mặt lịch."""
        clock = FakeClock()
        tt = TimeTracker(monotonic_fn=clock, local_tz_offset=timezone.utc)
        tt.update_policy(_make_policy(weekday_min=3))

        # Đồng bộ mốc server: Thứ 2 10:00 UTC
        server_t0 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
        tt.sync_server_clock(server_t0)

        # Dùng 120s
        clock.advance(120)
        s1 = tt.tick(is_user_idle=False, is_workstation_locked=False)
        assert s1.quota_used_seconds == 120
        assert s1.quota_remaining_seconds == 60

        # Giả lập trẻ chỉnh lùi đồng hồ cục bộ 3 giờ -> authoritative_utc_now vẫn là 10:02 UTC!
        auth_dt = tt.get_authoritative_local_dt()
        assert auth_dt.hour == 10 and auth_dt.minute == 2


class TestWarningsAndGracePeriod:
    def test_warnings_10_5_1_and_60s_grace_period(self):
        clock = FakeClock()
        tt = TimeTracker(monotonic_fn=clock)
        tt.update_policy(_make_policy(weekday_min=15, grace_sec=60))
        t = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)

        # Dùng 5 phút -> còn 10 phút -> kích hoạt cảnh báo 10 phút
        clock.advance(5 * 60)
        s10 = tt.tick(is_user_idle=False, is_workstation_locked=False, now_local_override=t)
        assert s10.warning_minute_triggered == 10
        assert s10.is_locked is False

        # Dùng thêm 5 phút -> còn 5 phút -> cảnh báo 5 phút
        clock.advance(5 * 60)
        s5 = tt.tick(is_user_idle=False, is_workstation_locked=False, now_local_override=t)
        assert s5.warning_minute_triggered == 5

        # Dùng thêm 4 phút -> còn 1 phút -> cảnh báo 1 phút
        clock.advance(4 * 60)
        s1 = tt.tick(is_user_idle=False, is_workstation_locked=False, now_local_override=t)
        assert s1.warning_minute_triggered == 1

        # Dùng hết 1 phút cuối -> vào khoảng ân hạn 60s (chưa khóa ngay)
        clock.advance(60)
        s_grace = tt.tick(is_user_idle=False, is_workstation_locked=False, now_local_override=t)
        assert s_grace.in_grace_period is True
        assert s_grace.grace_remaining_seconds == 60
        assert s_grace.is_locked is False

        # Hết 60s ân hạn -> khóa!
        clock.advance(60)
        s_locked = tt.tick(is_user_idle=False, is_workstation_locked=False, now_local_override=t)
        assert s_locked.is_locked is True
        assert s_locked.in_grace_period is False


class TestScheduleAndRemoteOverrides:
    def test_7x48_schedule_matrix_locks_outside_allowed_slot(self):
        clock = FakeClock()
        tt = TimeTracker(monotonic_fn=clock)
        policy = _make_policy(weekday_min=90, allow_all_schedule=True)
        # Khóa Thứ 2 (weekday=0) khung 22:00-22:30 (slot = 22*2 = 44)
        policy.schedule_matrix[0][44] = False
        tt.update_policy(policy)

        allowed_dt = datetime(2026, 11, 30, 21, 45, tzinfo=timezone.utc)  # slot 43
        blocked_dt = datetime(2026, 11, 30, 22, 10, tzinfo=timezone.utc)  # slot 44

        assert tt.tick(False, False, now_local_override=allowed_dt).is_locked is False
        snap_blocked = tt.tick(False, False, now_local_override=blocked_dt)
        assert snap_blocked.is_locked is True
        assert "lịch tuần" in (snap_blocked.lock_reason or "")

    def test_force_lock_unlock_add_15m_and_pause_2h(self):
        clock = FakeClock()
        tt = TimeTracker(monotonic_fn=clock)
        tt.update_policy(_make_policy(weekday_min=1, grace_sec=0))
        t = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)

        # Hết 1 phút -> khóa
        clock.advance(60)
        assert tt.tick(False, False, now_local_override=t).is_locked is True

        # ADD_15M -> mở khóa & có thêm 15 phút
        tt.grant_bonus_minutes(15)
        snap = tt.tick(False, False, now_local_override=t)
        assert snap.is_locked is False
        assert snap.quota_remaining_seconds == 15 * 60

        # LOCK_NOW -> khóa ngay
        tt.force_lock("Đến giờ ăn tối")
        snap_lock = tt.tick(False, False, now_local_override=t)
        assert snap_lock.is_locked is True
        assert snap_lock.lock_reason == "Đến giờ ăn tối"

        # UNLOCK_NOW -> mở
        tt.force_unlock()
        assert tt.tick(False, False, now_local_override=t).is_locked is False

        # PAUSE_2H -> tạm nghỉ 2 giờ
        tt.pause_for_hours(2.0)
        assert tt.is_paused() is True
        clock.advance(2 * 3600 + 1)
        assert tt.is_paused() is False

    def test_add_15m_and_force_unlock_override_outside_7x48_schedule(self):
        clock = FakeClock()
        tt = TimeTracker(monotonic_fn=clock)
        policy = _make_policy(weekday_min=90, allow_all_schedule=True)
        # Khóa Thứ 2 khung 21:00-21:30 (slot 42)
        policy.schedule_matrix[0][42] = False
        tt.update_policy(policy)

        late_dt = datetime(2026, 11, 30, 21, 10, tzinfo=timezone.utc)
        assert tt.tick(False, False, now_local_override=late_dt).is_locked is True

        # ADD_15M mở tạm 15 phút ngay cả khi ngoài khung giờ 21:00
        tt.grant_bonus_minutes(15)
        assert tt.tick(False, False, now_local_override=late_dt).is_locked is False

        # Sau 15 phút -> tự khóa lại theo lịch tuần
        clock.advance(15 * 60 + 1)
        assert tt.tick(False, False, now_local_override=late_dt).is_locked is True

        # UNLOCK_NOW mở khóa ngay lập tức kể cả ngoài khung giờ
        tt.force_unlock()
        assert tt.tick(False, False, now_local_override=late_dt).is_locked is False

        # LOCK_NOW hủy mở tạm và khóa cứng lại ngay
        tt.force_lock("Khóa khẩn")
        assert tt.tick(False, False, now_local_override=late_dt).is_locked is True

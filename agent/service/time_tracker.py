"""
Anti-Clock-Tampering Screen-Time Tracker (Member A — `/agent/service/time_tracker.py`).

Responsibilities (F1 & M6):
1. Measure elapsed active screen time exclusively with `time.monotonic()` (NEVER wall-clock delta!),
   so setting Windows system clock back 3 hours CANNOT extend quota.
2. Pause counting when:
   - Workstation is locked, OR
   - User idle time (Windows `GetLastInputInfo`) exceeds `policy.idle_timeout_seconds` (default 300s = 5 min).
3. Evaluate weekly schedule matrix `7 x 48` (Mon=0..Sun=6, 30-min slots) using server-synced UTC
   anchored to `time.monotonic()`, so local clock manipulation cannot bypass allowed hours.
4. Emit warnings at 10, 5, and 1 minute remaining, and provide a 60-second grace period to save homework.
5. Support remote overrides (`ADD_15M`, `LOCK_NOW`, `UNLOCK_NOW`, `PAUSE_2H`).
"""
from __future__ import annotations

import ctypes
import logging
import platform
import threading
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Callable, Optional, Set

from contracts.shared_schemas import PolicyConfigPayload

logger = logging.getLogger("ogk.agent.time_tracker")


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def get_user_idle_seconds() -> float:
    """Trả về số giây người dùng không thao tác phím/chuột trên Windows (GetLastInputInfo)."""
    if platform.system() != "Windows":
        return 0.0
    try:
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            return 0.0
        now_tick = ctypes.windll.kernel32.GetTickCount()
        elapsed_ms = (now_tick - lii.dwTime) & 0xFFFFFFFF
        return elapsed_ms / 1000.0
    except Exception:
        return 0.0


def is_workstation_locked() -> bool:
    """Kiểm tra màn hình Windows đang bị khóa (Win+L / Lock Screen)."""
    if platform.system() != "Windows":
        return False
    try:
        # DESKTOP_SWITCHDESKTOP = 0x0100; trả về 0 khi đang ở Secure Desktop / Lock Screen
        hdesk = ctypes.windll.user32.OpenInputDesktop(0, False, 0x0100)
        if hdesk:
            ctypes.windll.user32.CloseDesktop(hdesk)
            return False
        return True
    except Exception:
        return False


@dataclass
class TimeTrackerSnapshot:
    quota_used_seconds: int
    quota_limit_seconds: int
    quota_remaining_seconds: int
    is_locked: bool
    lock_reason: Optional[str]
    in_grace_period: bool
    grace_remaining_seconds: int
    warning_minute_triggered: Optional[int]


class TimeTracker:
    """Monotonic screen-time & 7x48 schedule state machine."""

    def __init__(
        self,
        monotonic_fn: Callable[[], float] = time.monotonic,
        local_tz_offset: Optional[timezone] = None,
    ) -> None:
        self._monotonic = monotonic_fn
        self._local_tz_offset = local_tz_offset
        self._lock = threading.RLock()

        self._policy: Optional[PolicyConfigPayload] = None
        self._last_monotonic: float = self._monotonic()
        self._active_seconds_today: float = 0.0
        self._bonus_seconds_today: int = 0
        self._warned_minutes_today: Set[int] = set()
        self._current_date: Optional[date] = None

        # Đồng bộ đồng hồ server neo vào monotonic clock (chống lùi giờ Windows!)
        self._server_clock_offset_sec: float = 0.0
        self._synced_server_utc: Optional[datetime] = None
        self._synced_at_mono: Optional[float] = None

        # Trạng thái khóa / tạm nghỉ / gia hạn tạm ngoài khung giờ
        self._forced_locked: bool = False
        self._forced_lock_reason: Optional[str] = None
        self._grace_started_monotonic: Optional[float] = None
        self._pause_until_monotonic: Optional[float] = None
        self._schedule_override_until_mono: Optional[float] = None

    def update_policy(self, policy: PolicyConfigPayload) -> None:
        with self._lock:
            self._policy = policy

    def sync_server_clock(self, server_ts: datetime) -> None:
        """Lưu mốc thời gian chuẩn từ `POST /api/v1/heartbeat` và neo vào `time.monotonic()`."""
        server_utc = (
            server_ts.astimezone(timezone.utc)
            if server_ts.tzinfo
            else server_ts.replace(tzinfo=timezone.utc)
        )
        now_local = datetime.now(timezone.utc)
        with self._lock:
            self._server_clock_offset_sec = (server_utc - now_local).total_seconds()
            self._synced_server_utc = server_utc
            self._synced_at_mono = self._monotonic()

    def authoritative_utc_now(self) -> datetime:
        """Trả thời gian UTC chuẩn dựa trên `server_ts + (monotonic - synced_mono)`."""
        with self._lock:
            if self._synced_server_utc is not None and self._synced_at_mono is not None:
                elapsed = max(0.0, self._monotonic() - self._synced_at_mono)
                return self._synced_server_utc + timedelta(seconds=elapsed)
        return datetime.now(timezone.utc)

    def get_authoritative_local_dt(self) -> datetime:
        utc_now = self.authoritative_utc_now()
        if self._local_tz_offset is not None:
            return utc_now.astimezone(self._local_tz_offset)
        return utc_now.astimezone()

    def grant_bonus_minutes(self, minutes: int) -> None:
        extra_sec = max(0, int(minutes)) * 60
        now_mono = self._monotonic()
        local_dt = self.get_authoritative_local_dt()
        with self._lock:
            self._bonus_seconds_today += extra_sec
            # Nếu trẻ đã dùng vượt hoặc chạm hạn mức cũ, đảm bảo còn tối thiểu đủ `extra_sec`
            base_min = 90
            if self._policy is not None:
                base_min = (
                    self._policy.weekend_quota_minutes
                    if local_dt.weekday() >= 5
                    else self._policy.weekday_quota_minutes
                )
            current_limit = base_min * 60 + self._bonus_seconds_today
            used = int(self._active_seconds_today)
            if current_limit - used < extra_sec:
                self._bonus_seconds_today += extra_sec - (current_limit - used)

            self._forced_locked = False
            self._forced_lock_reason = None
            self._grace_started_monotonic = None
            # Cho phép dùng tạm thời ngay cả khi đang ngoài khung giờ lịch 7x48 (VD sau 21:00)
            if extra_sec > 0:
                prev_until = self._schedule_override_until_mono or now_mono
                self._schedule_override_until_mono = max(prev_until, now_mono) + extra_sec
            # Cho phép cảnh báo lại nếu cần sau khi được cộng giờ
            self._warned_minutes_today.clear()

    def force_lock(self, reason: str) -> None:
        with self._lock:
            self._forced_locked = True
            self._forced_lock_reason = reason
            self._pause_until_monotonic = None
            self._schedule_override_until_mono = None

    def force_unlock(self) -> None:
        now_mono = self._monotonic()
        local_dt = self.get_authoritative_local_dt()
        with self._lock:
            self._forced_locked = False
            self._forced_lock_reason = None
            self._grace_started_monotonic = None
            self._pause_until_monotonic = None
            # Mở tạm ngoài khung giờ lịch tuần tối thiểu 60 phút để nút "Mở khóa" luôn có hiệu lực ngay
            self._schedule_override_until_mono = max(
                self._schedule_override_until_mono or 0.0,
                now_mono + 3600.0,
            )
            # Nếu quota ngày đã về 0 thì cộng tối thiểu 15 phút để máy thực sự mở được
            if self._policy is not None:
                base_min = (
                    self._policy.weekend_quota_minutes
                    if local_dt.weekday() >= 5
                    else self._policy.weekday_quota_minutes
                )
                limit_sec = base_min * 60 + self._bonus_seconds_today
                if int(self._active_seconds_today) >= limit_sec:
                    self._bonus_seconds_today += (int(self._active_seconds_today) - limit_sec) + 15 * 60

    def pause_for_hours(self, hours: float = 2.0) -> None:
        """Chế độ 'tạm nghỉ của phụ huynh' (PAUSE_2H — F4)."""
        with self._lock:
            self._pause_until_monotonic = self._monotonic() + max(0.0, hours) * 3600.0
            self._forced_locked = False
            self._forced_lock_reason = None
            self._grace_started_monotonic = None

    def is_paused(self) -> bool:
        with self._lock:
            if self._pause_until_monotonic is None:
                return False
            if self._monotonic() < self._pause_until_monotonic:
                return True
            self._pause_until_monotonic = None
            return False

    def is_schedule_slot_allowed(self, local_dt: datetime) -> bool:
        """Check `schedule_matrix[weekday][half_hour_slot]` (0..6 x 0..47)."""
        with self._lock:
            policy = self._policy
        if policy is None:
            return True
        day_idx = local_dt.weekday()
        slot_idx = local_dt.hour * 2 + (1 if local_dt.minute >= 30 else 0)
        return bool(policy.schedule_matrix[day_idx][slot_idx])

    def restore_active_seconds_today(self, seconds: int) -> None:
        """Khôi phục bộ đếm đã dùng trong ngày khi Service khởi động lại."""
        with self._lock:
            self._active_seconds_today = max(0.0, float(seconds))

    def tick(
        self,
        is_user_idle: Optional[bool] = None,
        is_workstation_locked: Optional[bool] = None,
        now_local_override: Optional[datetime] = None,
    ) -> TimeTrackerSnapshot:
        """Cập nhật trạng thái sử dụng thực bằng `time.monotonic()`."""
        now_mono = self._monotonic()
        local_dt = now_local_override or self.get_authoritative_local_dt()

        with self._lock:
            policy = self._policy

            # Tự động xác định idle / locked nếu không truyền từ test
            if is_user_idle is None:
                idle_limit = policy.idle_timeout_seconds if policy else 300
                is_user_idle = get_user_idle_seconds() >= idle_limit
            if is_workstation_locked is None:
                is_workstation_locked = globals()["is_workstation_locked"]()

            # Reset bộ đếm khi sang ngày mới (theo giờ chuẩn)
            if self._current_date is None:
                self._current_date = local_dt.date()
            elif local_dt.date() != self._current_date:
                self._current_date = local_dt.date()
                self._active_seconds_today = 0.0
                self._bonus_seconds_today = 0
                self._warned_minutes_today.clear()
                self._grace_started_monotonic = None

            # Kiểm tra trạng thái tạm nghỉ PAUSE_2H
            paused = (
                self._pause_until_monotonic is not None
                and now_mono < self._pause_until_monotonic
            )
            if self._pause_until_monotonic is not None and not paused:
                self._pause_until_monotonic = None

            # 1. Tính delta chỉ bằng monotonic clock (không bao giờ âm dù lùi đồng hồ!)
            delta = max(0.0, now_mono - self._last_monotonic)
            self._last_monotonic = now_mono

            # 2. Chỉ đếm khi đang sử dụng thực (không idle, không khóa màn hình, không PAUSE_2H)
            if not is_user_idle and not is_workstation_locked and not paused:
                self._active_seconds_today += delta

            used_sec = int(self._active_seconds_today)

            # 3. Xác định hạn mức ngày thường / cuối tuần + giờ thưởng
            if policy is not None:
                is_weekend = local_dt.weekday() >= 5
                base_minutes = (
                    policy.weekend_quota_minutes
                    if is_weekend
                    else policy.weekday_quota_minutes
                )
                limit_sec = base_minutes * 60 + self._bonus_seconds_today
                grace_total = policy.grace_period_seconds
                thresholds = sorted(policy.warning_thresholds_minutes, reverse=True)
            else:
                limit_sec = 90 * 60 + self._bonus_seconds_today
                grace_total = 60
                thresholds = [10, 5, 1]

            remaining_sec = max(0, limit_sec - used_sec)

            # Nếu đang tạm nghỉ PAUSE_2H -> không khóa
            if paused:
                return TimeTrackerSnapshot(
                    quota_used_seconds=used_sec,
                    quota_limit_seconds=limit_sec,
                    quota_remaining_seconds=remaining_sec,
                    is_locked=False,
                    lock_reason=None,
                    in_grace_period=False,
                    grace_remaining_seconds=0,
                    warning_minute_triggered=None,
                )

            # 4. Kiểm tra khóa cưỡng bức (LOCK_NOW)
            if self._forced_locked:
                return TimeTrackerSnapshot(
                    quota_used_seconds=used_sec,
                    quota_limit_seconds=limit_sec,
                    quota_remaining_seconds=remaining_sec,
                    is_locked=True,
                    lock_reason=self._forced_lock_reason or "Phụ huynh đã tạm khóa máy.",
                    in_grace_period=False,
                    grace_remaining_seconds=0,
                    warning_minute_triggered=None,
                )

            # 5. Kiểm tra ma trận lịch tuần 7x48 (trừ khi phụ huynh vừa gia hạn/mở khóa tạm)
            in_schedule_override = (
                self._schedule_override_until_mono is not None
                and now_mono < self._schedule_override_until_mono
            )
            if self._schedule_override_until_mono is not None and not in_schedule_override:
                self._schedule_override_until_mono = None

            if policy is not None and not in_schedule_override:
                day_idx = local_dt.weekday()
                slot_idx = local_dt.hour * 2 + (1 if local_dt.minute >= 30 else 0)
                if not bool(policy.schedule_matrix[day_idx][slot_idx]):
                    return TimeTrackerSnapshot(
                        quota_used_seconds=used_sec,
                        quota_limit_seconds=limit_sec,
                        quota_remaining_seconds=remaining_sec,
                        is_locked=True,
                        lock_reason="Ngoài khung giờ được phép sử dụng trong lịch tuần.",
                        in_grace_period=False,
                        grace_remaining_seconds=0,
                        warning_minute_triggered=None,
                    )

            # 6. Kiểm tra cảnh báo 10, 5, 1 phút
            warning_triggered: Optional[int] = None
            if remaining_sec > 0:
                self._grace_started_monotonic = None
                for minute_mark in thresholds:
                    if (
                        remaining_sec <= minute_mark * 60
                        and minute_mark not in self._warned_minutes_today
                    ):
                        self._warned_minutes_today.add(minute_mark)
                        warning_triggered = minute_mark
                        break

                return TimeTrackerSnapshot(
                    quota_used_seconds=used_sec,
                    quota_limit_seconds=limit_sec,
                    quota_remaining_seconds=remaining_sec,
                    is_locked=False,
                    lock_reason=None,
                    in_grace_period=False,
                    grace_remaining_seconds=0,
                    warning_minute_triggered=warning_triggered,
                )

            # 7. Hết quota -> khoảng ân hạn 60s để trẻ lưu bài, rồi mới khóa
            if grace_total > 0:
                if self._grace_started_monotonic is None:
                    self._grace_started_monotonic = now_mono
                grace_elapsed = max(0.0, now_mono - self._grace_started_monotonic)
                grace_remaining = max(0, int(grace_total - grace_elapsed))
                if grace_remaining > 0:
                    return TimeTrackerSnapshot(
                        quota_used_seconds=used_sec,
                        quota_limit_seconds=limit_sec,
                        quota_remaining_seconds=0,
                        is_locked=False,
                        lock_reason=None,
                        in_grace_period=True,
                        grace_remaining_seconds=grace_remaining,
                        warning_minute_triggered=None,
                    )

            return TimeTrackerSnapshot(
                quota_used_seconds=used_sec,
                quota_limit_seconds=limit_sec,
                quota_remaining_seconds=0,
                is_locked=True,
                lock_reason="Đã hết thời gian sử dụng máy tính hôm nay.",
                in_grace_period=False,
                grace_remaining_seconds=0,
                warning_minute_triggered=None,
            )

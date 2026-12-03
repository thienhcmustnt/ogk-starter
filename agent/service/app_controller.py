"""
Process & Executable SHA-256 App Controller (Member A — `/agent/service/app_controller.py`).

Responsibilities (F2 + NT2 + NT4 + NT6):
1. Poll running user processes using `psutil.process_iter(['pid', 'name', 'exe'])`.
2. Compute and cache SHA-256 hash of each executable path (with mtime/size
   invalidation) so renaming `notepad.exe` -> `game.exe` (or vice-versa) is
   STILL accurately detected!
3. NEVER terminate NT6 immutable system/transparency apps (`NT6_IMMUTABLE_WHITELIST_APPS`).
4. When a blocked app is detected:
   - Terminate the process cleanly (`proc.terminate()`, fallback `proc.kill()`).
   - Emit `LocalIPCBlockNotice` with `reason` and `created_by` to Tray UI (NT4 — NEVER silent!).
   - Enqueue NT2-compliant `blocked_app` event (only executable filename, NEVER full path or window title).
5. Track application lifecycle (`app_start` / `app_stop` with `duration_sec`)
   for transparent reporting (F3 / NT2).
"""
from __future__ import annotations

import logging
import hashlib
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

import psutil

from contracts.shared_schemas import (
    EventType,
    LocalIPCBlockNotice,
    NT6_IMMUTABLE_WHITELIST_APPS,
    PolicyConfigPayload,
    RuleItem,
    TelemetryEventItem,
    is_valid_nt2_subject,
)

logger = logging.getLogger("ogk.agent.app_controller")

# Các tiến trình hệ thống/nền Windows cốt lõi không theo dõi hoặc chặn
_WINDOWS_CORE_SYSTEM_APPS: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "ctfmon.exe",
        "conhost.exe",
        "backgroundtaskhost.exe",
        "searchprotocolhost.exe",
        "searchhost.exe",
        "searchindexer.exe",
        "runtimebroker.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "textinputhost.exe",
        "applicationframehost.exe",
        "logonui.exe",
        "smartscreen.exe",
        "securityhealthsystray.exe",
        "dllhost.exe",
        "wmiprvse.exe",
        "taskhostw.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "msmpeng.exe",
        "systemsettings.exe",
        "lockapp.exe",
        "widgetservice.exe",
        "widgets.exe",
        "microsoftstartfeedprovider.exe",
    }
)


def compute_file_sha256(file_path: str | Path) -> Optional[str]:
    """Compute hex SHA-256 of an executable file in 64 KiB chunks."""
    try:
        hasher = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest().lower()
    except (OSError, PermissionError):
        return None


class AppController:
    """Monitors running applications and enforces allow/block rules by name + SHA-256."""

    def __init__(
        self,
        poll_interval_seconds: float = 2.0,
        on_block_callback: Optional[Callable[[LocalIPCBlockNotice], None]] = None,
        on_event_callback: Optional[Callable[[TelemetryEventItem], None]] = None,
        device_id: Optional[str] = None,
        child_id: Optional[int] = None,
    ) -> None:
        self.poll_interval_seconds = poll_interval_seconds
        self.on_block_callback = on_block_callback
        self.on_event_callback = on_event_callback
        self.device_id = device_id
        self.child_id = child_id

        self._policy: Optional[PolicyConfigPayload] = None
        self._lock = threading.Lock()
        self._paused: bool = False

        # Cache SHA-256: path -> hex digest (kèm metadata để tự invalidate nếu file đổi)
        self._sha256_cache: Dict[str, str] = {}
        self._sha256_meta: Dict[str, Tuple[int, int]] = {}  # path -> (mtime_ns, size)

        # Theo dõi tiến trình đang chạy để phát app_start / app_stop: pid -> (exe_name, start_mono)
        self._tracked_procs: Dict[int, Tuple[str, float]] = {}

        # Background worker thread
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def update_policy(self, policy: PolicyConfigPayload) -> None:
        """Atomically update active policy."""
        with self._lock:
            self._policy = policy

    def set_paused(self, paused: bool) -> None:
        """Tạm dừng hoặc tiếp tục thực thi (dùng cho NT1 tray guard hoặc PAUSE_2H)."""
        with self._lock:
            self._paused = paused
        logger.info("AppController paused=%s", paused)

    def is_protected_app(self, exe_name: str) -> bool:
        """Return True if `exe_name` is protected under NT6 or core OS invariants."""
        cleaned = Path(exe_name.strip()).name.lower()
        return cleaned in NT6_IMMUTABLE_WHITELIST_APPS or cleaned in _WINDOWS_CORE_SYSTEM_APPS

    def get_cached_sha256(self, exe_path: Optional[str]) -> Optional[str]:
        """Lấy SHA-256 của file .exe có cache theo (mtime_ns, size) để tiết kiệm CPU."""
        if not exe_path:
            return None
        try:
            st = os.stat(exe_path)
            meta = (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

        if exe_path in self._sha256_cache and self._sha256_meta.get(exe_path) == meta:
            return self._sha256_cache[exe_path]

        digest = compute_file_sha256(exe_path)
        if digest is not None:
            self._sha256_cache[exe_path] = digest
            self._sha256_meta[exe_path] = meta
        return digest

    def _find_matching_block_rule(
        self,
        policy: PolicyConfigPayload,
        exe_name: str,
        file_sha256: Optional[str],
    ) -> Optional[RuleItem]:
        """Kiểm tra tiến trình có khớp luật chặn nào theo tên file hoặc mã băm SHA-256."""
        normalized_name = Path(exe_name).name.lower()
        normalized_hash = file_sha256.lower() if file_sha256 else None

        for rule in policy.blocked_apps:
            if rule.target.lower() == normalized_name:
                return rule
            if rule.sha256 and normalized_hash and rule.sha256.lower() == normalized_hash:
                return rule
        return None

    def _emit_event(
        self,
        event_type: EventType,
        exe_name: str,
        duration_sec: int = 0,
    ) -> None:
        """Tạo và đẩy sự kiện chuẩn NT2 (chỉ lưu tên file .exe, không full path)."""
        if self.on_event_callback is None:
            return

        bare_name = Path(exe_name).name
        if not is_valid_nt2_subject(bare_name, event_type):
            logger.debug("Skipping non-NT2 app subject: %r", bare_name)
            return

        event = TelemetryEventItem(
            idempotency_key=f"app_{event_type.value}_{uuid.uuid4().hex[:16]}",
            ts=datetime.now(timezone.utc),
            device_id=self.device_id,
            child_id=self.child_id,
            type=event_type,
            subject=bare_name,
            duration_sec=max(0, duration_sec),
        )
        try:
            self.on_event_callback(event)
        except Exception as exc:
            logger.warning("on_event_callback failed: %s", exc)

    def _emit_block_notice(self, exe_name: str, rule: RuleItem) -> None:
        """Gửi thông báo giải thích lý do chặn sang Tray UI (NT4)."""
        if self.on_block_callback is None:
            return
        notice = LocalIPCBlockNotice(
            kind="app",
            subject=Path(exe_name).name,
            reason=rule.reason,
            created_by=rule.created_by,
            occurred_at=datetime.now(timezone.utc),
            can_request_unlock=True,
            can_report_false_positive=True,
        )
        try:
            self.on_block_callback(notice)
        except Exception as exc:
            logger.warning("on_block_callback failed: %s", exc)

    def _terminate_process(self, proc: psutil.Process, exe_name: str) -> bool:
        """Kết thúc tiến trình sạch sẽ (`terminate` -> `kill` fallback)."""
        try:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except psutil.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
            logger.info("Terminated blocked app: %s (pid=%s)", exe_name, proc.pid)
            return True
        except psutil.NoSuchProcess:
            return True
        except psutil.AccessDenied:
            logger.warning("AccessDenied terminating %s (pid=%s)", exe_name, proc.pid)
            return False
        except Exception as exc:
            logger.warning("Failed terminating %s (pid=%s): %s", exe_name, proc.pid, exc)
            return False

    def scan_once(self) -> int:
        """Quét một lượt các tiến trình đang chạy và thực thi chính sách.

        Returns:
            Số lượng tiến trình bị kết thúc trong lượt quét này.
        """
        with self._lock:
            policy = self._policy
            paused = self._paused

        if paused:
            return 0

        my_pid = os.getpid()
        terminated_count = 0
        current_pids: Dict[int, str] = {}

        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                pid = info.get("pid")
                raw_name = info.get("name") or ""
                exe_path = info.get("exe")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

            if not raw_name or pid is None or pid == my_pid:
                continue

            exe_name = Path(raw_name).name
            if self.is_protected_app(exe_name):
                continue

            # Kiểm tra luật chặn (nếu đã có policy)
            if policy is not None and policy.blocked_apps:
                file_hash = self.get_cached_sha256(exe_path)
                matched_rule = self._find_matching_block_rule(policy, exe_name, file_hash)
                if matched_rule is not None:
                    if self._terminate_process(proc, exe_name):
                        terminated_count += 1
                    self._emit_block_notice(exe_name, matched_rule)
                    self._emit_event(EventType.BLOCKED_APP, exe_name, duration_sec=0)
                    # Không tính vào active app_start
                    self._tracked_procs.pop(pid, None)
                    continue

            current_pids[pid] = exe_name

        # Phát hiện app mới mở (app_start)
        now_mono = time.monotonic()
        for pid, exe_name in current_pids.items():
            if pid not in self._tracked_procs:
                self._tracked_procs[pid] = (exe_name, now_mono)
                self._emit_event(EventType.APP_START, exe_name, duration_sec=0)

        # Phát hiện app đã đóng (app_stop + duration_sec)
        exited_pids = [pid for pid in self._tracked_procs if pid not in current_pids]
        for pid in exited_pids:
            exe_name, start_mono = self._tracked_procs.pop(pid)
            duration_sec = int(max(0.0, now_mono - start_mono))
            self._emit_event(EventType.APP_STOP, exe_name, duration_sec=duration_sec)

        return terminated_count

    def start(self) -> None:
        """Khởi chạy vòng lặp quét tiến trình nền."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="ogk-app-controller",
            daemon=True,
        )
        self._thread.start()
        logger.info("AppController started (interval=%.1fs)", self.poll_interval_seconds)

    def stop(self) -> None:
        """Dừng vòng lặp quét tiến trình."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        logger.info("AppController stopped")

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.scan_once()
            except Exception as exc:
                logger.exception("AppController scan_once error: %s", exc)
            self._stop_event.wait(self.poll_interval_seconds)

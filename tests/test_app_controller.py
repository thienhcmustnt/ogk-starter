"""
Unit tests for `agent.service.app_controller`.

Chạy: pytest tests/test_app_controller.py -v
"""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.service.app_controller import AppController, compute_file_sha256
from contracts.shared_schemas import (
    EventType,
    LocalIPCBlockNotice,
    PolicyConfigPayload,
    RuleItem,
    TelemetryEventItem,
)


def _make_mock_proc(pid: int, name: str, exe: str | None = None) -> MagicMock:
    proc = MagicMock(spec=psutil.Process)
    proc.pid = pid
    proc.info = {"pid": pid, "name": name, "exe": exe}
    return proc


def _make_policy(blocked_apps: list[RuleItem]) -> PolicyConfigPayload:
    return PolicyConfigPayload(
        child_id=1,
        version=1,
        blocked_apps=blocked_apps,
    )


class TestSHA256HelperAndCache:
    def test_compute_file_sha256_and_cache_invalidation(self, tmp_path):
        exe_file = tmp_path / "sample.exe"
        exe_file.write_bytes(b"original-binary-content")
        h1 = compute_file_sha256(exe_file)
        assert h1 is not None and len(h1) == 64

        ctrl = AppController()
        cached_1 = ctrl.get_cached_sha256(str(exe_file))
        assert cached_1 == h1

        # Sửa nội dung file -> cache phải tự invalidate theo mtime/size
        exe_file.write_bytes(b"modified-binary-content-longer")
        h2 = compute_file_sha256(exe_file)
        assert h2 != h1
        cached_2 = ctrl.get_cached_sha256(str(exe_file))
        assert cached_2 == h2

    def test_compute_file_sha256_missing_file_returns_none(self, tmp_path):
        assert compute_file_sha256(tmp_path / "missing.exe") is None


class TestNT6Protection:
    @pytest.mark.parametrize(
        "app_name",
        ["explorer.exe", "taskmgr.exe", "ogk-tray.exe", "ogk-service.exe", "EXPLORER.EXE"],
    )
    def test_nt6_apps_are_protected(self, app_name: str):
        ctrl = AppController()
        assert ctrl.is_protected_app(app_name) is True

    def test_nt6_app_never_terminated_in_scan(self):
        ctrl = AppController()
        # Dùng model_construct để giả lập tình huống policy bị lọt NT6 app
        bad_policy = PolicyConfigPayload.model_construct(
            child_id=1,
            version=1,
            blocked_apps=[
                RuleItem(
                    target="explorer.exe",
                    reason="Should never happen",
                    created_by="test",
                )
            ],
        )
        ctrl.update_policy(bad_policy)

        proc_explorer = _make_mock_proc(1001, "explorer.exe", r"C:\Windows\explorer.exe")
        with patch("agent.service.app_controller.psutil.process_iter", return_value=[proc_explorer]):
            terminated = ctrl.scan_once()

        assert terminated == 0
        proc_explorer.terminate.assert_not_called()


class TestAppBlockingAndAntiRename:
    def test_block_app_by_name_emits_nt4_and_nt2(self, tmp_path):
        notices: list[LocalIPCBlockNotice] = []
        events: list[TelemetryEventItem] = []

        ctrl = AppController(
            on_block_callback=notices.append,
            on_event_callback=events.append,
            device_id="dev_01",
            child_id=1,
        )
        policy = _make_policy(
            [
                RuleItem(
                    target="steam.exe",
                    reason="Không chơi game trong giờ học",
                    created_by="parent@ogk.local",
                )
            ]
        )
        ctrl.update_policy(policy)

        fake_exe = tmp_path / "steam.exe"
        fake_exe.write_bytes(b"steam-binary")
        proc_steam = _make_mock_proc(2002, "steam.exe", str(fake_exe))

        with patch("agent.service.app_controller.psutil.process_iter", return_value=[proc_steam]):
            terminated = ctrl.scan_once()

        assert terminated == 1
        proc_steam.terminate.assert_called_once()

        # Kiểm tra NT4 popup notice
        assert len(notices) == 1
        assert notices[0].kind == "app"
        assert notices[0].subject == "steam.exe"
        assert notices[0].reason == "Không chơi game trong giờ học"
        assert notices[0].created_by == "parent@ogk.local"

        # Kiểm tra NT2 telemetry event (chỉ lưu tên .exe, không full path)
        blocked_events = [e for e in events if e.type == EventType.BLOCKED_APP]
        assert len(blocked_events) == 1
        assert blocked_events[0].subject == "steam.exe"

    def test_block_renamed_exe_by_sha256(self, tmp_path):
        """Đổi tên game.exe -> notepad.exe vẫn bị nhận diện & chặn nhờ SHA-256."""
        original_game = tmp_path / "game.exe"
        original_game.write_bytes(b"real-game-executable-bytes")
        game_hash = compute_file_sha256(original_game)
        assert game_hash is not None

        # Trẻ copy/đổi tên game.exe thành notepad.exe
        renamed_exe = tmp_path / "notepad.exe"
        renamed_exe.write_bytes(b"real-game-executable-bytes")

        notices: list[LocalIPCBlockNotice] = []
        ctrl = AppController(on_block_callback=notices.append)
        policy = _make_policy(
            [
                RuleItem(
                    target="game.exe",
                    sha256=game_hash,
                    reason="Trò chơi bị chặn theo mã băm SHA-256",
                    created_by="parent@ogk.local",
                )
            ]
        )
        ctrl.update_policy(policy)

        proc_renamed = _make_mock_proc(3003, "notepad.exe", str(renamed_exe))
        with patch("agent.service.app_controller.psutil.process_iter", return_value=[proc_renamed]):
            terminated = ctrl.scan_once()

        assert terminated == 1
        proc_renamed.terminate.assert_called_once()
        assert len(notices) == 1
        assert notices[0].subject == "notepad.exe"

    def test_terminate_timeout_falls_back_to_kill(self, tmp_path):
        fake_exe = tmp_path / "stubborn.exe"
        fake_exe.write_bytes(b"stubborn")
        proc = _make_mock_proc(4004, "stubborn.exe", str(fake_exe))
        proc.wait.side_effect = [psutil.TimeoutExpired(2.0), None]

        ctrl = AppController()
        ctrl.update_policy(
            _make_policy(
                [
                    RuleItem(
                        target="stubborn.exe",
                        reason="Ứng dụng bị chặn",
                        created_by="parent@ogk.local",
                    )
                ]
            )
        )

        with patch("agent.service.app_controller.psutil.process_iter", return_value=[proc]):
            terminated = ctrl.scan_once()

        assert terminated == 1
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()


class TestLifecycleAndPause:
    def test_app_start_and_stop_events(self):
        events: list[TelemetryEventItem] = []
        ctrl = AppController(on_event_callback=events.append)

        proc_chrome = _make_mock_proc(5005, "chrome.exe", r"C:\Program Files\Google\Chrome\chrome.exe")

        # Lần quét 1: chrome.exe xuất hiện -> app_start
        with patch("agent.service.app_controller.psutil.process_iter", return_value=[proc_chrome]):
            ctrl.scan_once()
        assert any(e.type == EventType.APP_START and e.subject == "chrome.exe" for e in events)

        # Lần quét 2: chrome.exe đã đóng -> app_stop
        with patch("agent.service.app_controller.psutil.process_iter", return_value=[]):
            ctrl.scan_once()
        assert any(e.type == EventType.APP_STOP and e.subject == "chrome.exe" for e in events)

    def test_paused_controller_skips_enforcement(self):
        ctrl = AppController()
        ctrl.update_policy(
            _make_policy(
                [
                    RuleItem(
                        target="steam.exe",
                        reason="Blocked",
                        created_by="parent@ogk.local",
                    )
                ]
            )
        )
        ctrl.set_paused(True)

        proc_steam = _make_mock_proc(6006, "steam.exe", None)
        with patch("agent.service.app_controller.psutil.process_iter", return_value=[proc_steam]):
            terminated = ctrl.scan_once()

        assert terminated == 0
        proc_steam.terminate.assert_not_called()

"""
Unit & HTTP integration tests for `agent.service.ipc_server`.

Chạy: pytest tests/test_ipc_server.py -v
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.service.ipc_server import LocalIPCServer
from agent.service.local_store import LocalStore
from contracts.shared_schemas import LocalIPCBlockNotice, LocalIPCStatusResponse


@pytest.fixture()
def ipc_env(tmp_path):
    store = LocalStore(db_path=tmp_path / "agent_cache.db")
    store.initialize()
    store.save_enrollment(
        device_id="dev_ipc_01",
        child_id=1,
        child_name="Bé Minh",
        access_token="jwt-token",
        refresh_token="ref-token",
        hmac_secret="hmac-secret",
    )
    store.increment_today_stat("today_blocked_count", 3)
    store.increment_today_stat("today_app:chrome.exe", 1200)
    store.increment_today_stat("today_domain:khanacademy.org", 5)

    token_file = tmp_path / "ipc_token.txt"
    forwarded: list[dict] = []

    def _forwarder(payload: dict) -> dict:
        forwarded.append(payload)
        return {"id": 99, "status": "pending"}

    server = LocalIPCServer(
        host="127.0.0.1",
        port=0,
        token_path=token_file,
        local_store=store,
        request_forwarder=_forwarder,
    )
    server.start()
    try:
        base_url = f"http://127.0.0.1:{server.port}"
        yield server, store, token_file, base_url, forwarded
    finally:
        server.stop()
        store.close()


class TestIPCAuthAndTokenFile:
    def test_token_written_to_file_and_auth_enforced(self, ipc_env):
        server, _store, token_file, base_url, _fwd = ipc_env
        assert token_file.exists()
        token = token_file.read_text(encoding="utf-8").strip()
        assert token == server.ipc_token

        # Không có token -> 401
        resp_no_auth = httpx.get(f"{base_url}/ipc/status", timeout=2.0)
        assert resp_no_auth.status_code == 401

        # Sai token -> 401
        resp_bad_auth = httpx.get(
            f"{base_url}/ipc/status",
            headers={"X-OGK-IPC-Token": "wrong-token"},
            timeout=2.0,
        )
        assert resp_bad_auth.status_code == 401

        # Đúng token -> 200
        resp_ok = httpx.get(
            f"{base_url}/ipc/status",
            headers={"X-OGK-IPC-Token": token},
            timeout=2.0,
        )
        assert resp_ok.status_code == 200


class TestIPCStatusAndNotifications:
    def test_get_status_from_local_store(self, ipc_env):
        server, _store, _token_file, base_url, _fwd = ipc_env
        resp = httpx.get(
            f"{base_url}/ipc/status",
            headers={"X-OGK-IPC-Token": server.ipc_token},
            timeout=2.0,
        )
        assert resp.status_code == 200
        data = LocalIPCStatusResponse.model_validate(resp.json())
        assert data.device_id == "dev_ipc_01"
        assert data.child_name == "Bé Minh"
        assert data.service_running is True

    def test_notifications_push_and_drain(self, ipc_env):
        server, _store, _token_file, base_url, _fwd = ipc_env
        server.push_block_notice(
            LocalIPCBlockNotice(
                kind="domain",
                subject="tiktok.com",
                reason="Mạng xã hội chưa phù hợp",
                created_by="parent@ogk.local",
                occurred_at=datetime.now(timezone.utc),
            )
        )
        server.push_quota_warning(minutes_remaining=5)

        headers = {"X-OGK-IPC-Token": server.ipc_token}
        r1 = httpx.get(f"{base_url}/ipc/notifications", headers=headers, timeout=2.0)
        assert r1.status_code == 200
        body1 = r1.json()
        assert body1["count"] == 2
        assert body1["notifications"][0]["subject"] == "tiktok.com"
        assert body1["notifications"][1]["kind"] == "quota"

        # Lần poll thứ 2 phải rỗng vì đã drain
        r2 = httpx.get(f"{base_url}/ipc/notifications", headers=headers, timeout=2.0)
        assert r2.status_code == 200
        assert r2.json()["count"] == 0


class TestTrayHeartbeatAndTodaySummary:
    def test_tray_heartbeat_updates_nt1_liveness(self, ipc_env):
        server, _store, _token_file, base_url, _fwd = ipc_env
        assert server.is_tray_alive() is False

        resp = httpx.post(
            f"{base_url}/ipc/tray-heartbeat",
            headers={"X-OGK-IPC-Token": server.ipc_token},
            json={"tray_visible": True},
            timeout=2.0,
        )
        assert resp.status_code == 200
        assert resp.json()["tray_alive"] is True
        assert server.is_tray_alive(timeout_seconds=30.0) is True

    def test_today_summary_returns_local_stats(self, ipc_env):
        server, _store, _token_file, base_url, _fwd = ipc_env
        resp = httpx.get(
            f"{base_url}/ipc/today-summary",
            headers={"X-OGK-IPC-Token": server.ipc_token},
            timeout=2.0,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["child_name"] == "Bé Minh"
        assert data["blocked_count"] == 3
        assert data["top_apps"][0]["subject"] == "chrome.exe"
        assert data["top_domains"][0]["subject"] == "khanacademy.org"


class TestChildRequestsForwardingAndOffline:
    def test_valid_request_forwarded_online(self, ipc_env):
        server, _store, _token_file, base_url, forwarded = ipc_env
        resp = httpx.post(
            f"{base_url}/ipc/request",
            headers={"X-OGK-IPC-Token": server.ipc_token},
            json={
                "request_type": "unlock_request",
                "subject": "daily_quota",
                "message": "Cho con xin thêm 15 phút làm bài tập ạ",
                "requested_minutes": 15,
            },
            timeout=2.0,
        )
        assert resp.status_code == 201
        body = resp.json()
        assert body["queued_offline"] is False
        assert len(forwarded) == 1
        assert forwarded[0]["request_type"] == "unlock_request"

    def test_full_url_subject_rejected_by_nt2(self, ipc_env):
        server, _store, _token_file, base_url, _fwd = ipc_env
        resp = httpx.post(
            f"{base_url}/ipc/request",
            headers={"X-OGK-IPC-Token": server.ipc_token},
            json={
                "request_type": "false_positive_report",
                "subject": "https://example.com/secret/path?a=1",
                "message": "Trang này là trang học tập",
            },
            timeout=2.0,
        )
        assert resp.status_code == 422

    def test_offline_buffering_when_forwarder_fails(self, ipc_env):
        server, store, _token_file, base_url, _fwd = ipc_env

        def _failing_forwarder(_payload: dict) -> dict:
            raise ConnectionError("Server unreachable")

        server.request_forwarder = _failing_forwarder

        resp = httpx.post(
            f"{base_url}/ipc/request",
            headers={"X-OGK-IPC-Token": server.ipc_token},
            json={
                "request_type": "false_positive_report",
                "subject": "olm.vn",
                "message": "Trang học tập bị chặn nhầm",
            },
            timeout=2.0,
        )
        assert resp.status_code == 202
        assert resp.json()["queued_offline"] is True

        # Kiểm tra đã lưu xuống LocalStore & lấy ra được khi có mạng lại
        queued = server.pop_offline_requests()
        assert len(queued) == 1
        assert queued[0]["subject"] == "olm.vn"
        assert server.pop_offline_requests() == []

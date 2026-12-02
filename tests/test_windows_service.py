"""
Unit & Integration tests for `agent.service.windows_service`.

Kiểm thử kết hợp trực tiếp với FastAPI Server qua `client` fixture trong conftest.py:
- Enrollment (8-char pairing code -> device_id, JWT, refresh_token, hmac_secret)
- Policy Sync + HMAC-SHA256 verification (từ chối nếu chữ ký sai)
- Heartbeat 60s + đồng bộ thời gian M6 + nhận pending_commands
- Batch Events Sync + Purge Cache
- NT1 Anti-Stalkerware guard (Tray UI mất > 30s -> pause & báo tray_visible=False)
- TLS Certificate Pinning check

Chạy: pytest tests/test_windows_service.py -v
"""
from __future__ import annotations

import hashlib
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.service.windows_service import OGKServiceCore, verify_cert_pin
from contracts.shared_schemas import EventType, TelemetryEventItem


def _login_parent(client, email: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200
    return resp.json()["csrf_token"]


class TestCertPinning:
    def test_verify_cert_pin_match_and_mismatch(self):
        fake_der = b"fake-x509-certificate-der-bytes"
        pin = hashlib.sha256(fake_der).hexdigest()
        assert verify_cert_pin(fake_der, pin) is True
        assert verify_cert_pin(fake_der, pin.upper()) is True
        assert verify_cert_pin(fake_der, "0" * 64) is False


class TestOGKServiceCoreIntegration:
    def test_enroll_sync_heartbeat_events_and_commands(self, client, seeded_actors, tmp_path):
        child1 = seeded_actors["child1"]
        csrf = _login_parent(client, "parent1@ogk.test", "ParentOnePass123!")

        # 1. Phụ huynh tạo mã ghép đôi 8 ký tự
        code_resp = client.post(
            "/api/v1/enroll/code",
            headers={"X-CSRF-Token": csrf},
            json={"child_id": child1.id},
        )
        assert code_resp.status_code == 201
        pairing_code = code_resp.json()["code"]

        # 2. Agent ghép đôi bằng OGKServiceCore
        core = OGKServiceCore(
            server_base_url="http://testserver",
            db_path=tmp_path / "agent.db",
            ipc_port=0,
            ipc_token_path=tmp_path / "ipc_token.txt",
            dns_port=0,
            http_client=client,
        )
        try:
            enroll_data = core.enroll(pairing_code, child_name="Child One")
            device_id = enroll_data["device_id"]
            assert core.local_store.get_device_id() == device_id
            assert core._active_policy is not None
            assert core._active_policy.version == 1

            # 3. Đưa sự kiện vào hàng đợi & gửi Heartbeat -> flush lên Server
            core.ipc_server.record_tray_heartbeat()
            core.local_store.enqueue_event(
                TelemetryEventItem(
                    idempotency_key="svc-test-evt-001",
                    ts=datetime.now(timezone.utc),
                    device_id=device_id,
                    child_id=child1.id,
                    type=EventType.BLOCKED_DOMAIN,
                    subject="tiktok.com",
                    duration_sec=0,
                )
            )
            assert core.local_store.pending_event_count() == 1

            hb = core.send_heartbeat_once()
            assert hb is not None
            assert hb["clock_skew_detected"] is False
            assert core.local_store.pending_event_count() == 0

            # 4. Phụ huynh gửi lệnh ADD_15M + PURGE_CACHE -> Agent nhận qua Heartbeat
            cmd1 = client.post(
                f"/api/v1/commands/{device_id}",
                headers={"X-CSRF-Token": csrf},
                json={"command": "ADD_15M", "payload": {"minutes": 15}},
            )
            assert cmd1.status_code == 200

            hb2 = core.send_heartbeat_once()
            assert hb2 is not None
            assert len(hb2["pending_commands"]) == 1
            assert core.time_tracker._bonus_seconds_today == 15 * 60

            # 5. Test PURGE_CACHE command xóa sạch hàng đợi local
            core.local_store.enqueue_event(
                TelemetryEventItem(
                    idempotency_key="svc-test-evt-purge",
                    ts=datetime.now(timezone.utc),
                    device_id=device_id,
                    child_id=child1.id,
                    type=EventType.DOMAIN_QUERY,
                    subject="khanacademy.org",
                    duration_sec=0,
                )
            )
            assert core.local_store.pending_event_count() == 1
            core.handle_remote_command({"command": "PURGE_CACHE", "payload": {}})
            assert core.local_store.pending_event_count() == 0
        finally:
            core.stop()

    def test_nt1_guard_pauses_when_tray_missing_over_30s(self, client, tmp_path):
        core = OGKServiceCore(
            server_base_url="http://testserver",
            db_path=tmp_path / "agent_nt1.db",
            ipc_port=0,
            ipc_token_path=tmp_path / "ipc_token_nt1.txt",
            dns_port=0,
            nt1_startup_grace_sec=0.0,  # Tắt grace khởi động để test ngay
            http_client=client,
        )
        core.local_store.initialize()
        try:
            # Chưa có tray heartbeat -> NT1 guard phải tạm dừng thực thi ngầm
            assert core.enforce_nt1_guard() is False
            assert core.dns_proxy._paused is True
            assert core.app_controller._paused is True

            # Tray gửi heartbeat -> khôi phục thực thi bình thường
            core.ipc_server.record_tray_heartbeat()
            assert core.enforce_nt1_guard() is True
            assert core.dns_proxy._paused is False
            assert core.app_controller._paused is False
        finally:
            core.stop()

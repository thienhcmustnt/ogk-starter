"""
Leader Completion & Full 3-Module Integration Tests:
1. Pure-Python TLS 1.2+ self-signed cert generation & SHA-256 Certificate Pinning match with Agent
2. Multi-child profile management (`POST /api/v1/children` + `GET /api/v1/children` + Anti-IDOR)
3. F4 Legitimate Uninstall verification (`POST /api/v1/auth/verify-uninstall`) + audit log + revocation
4. Real Cross-Module Integration A <-> B: Member A's `LocalIPCServer` <-> Member B's `OGKTrayApp`
5. Real Cross-Module Integration Leader <-> A: Leader's FastAPI Server <-> Member A's `OGKServiceCore`
"""
from __future__ import annotations

from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from agent.service.ipc_server import LocalIPCServer
from agent.service.local_store import LocalStore
from agent.service.windows_service import OGKServiceCore, verify_cert_pin
from agent.tray_ui.main_tray import OGKTrayApp
from contracts.shared_schemas import EventType, LocalIPCBlockNotice, TelemetryEventItem
from server.app.models.domain import AuditLog
from server.scripts.generate_tls_cert import compute_pem_cert_pin, generate_self_signed_cert
from tests.conftest import enroll_device_helper, login_helper


def test_tls_cert_generator_matches_agent_cert_pinning(tmp_path):
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    pin_path = tmp_path / "cert_pin_sha256.txt"

    out_cert, out_key, pin_hex = generate_self_signed_cert(
        cert_path=cert_path,
        key_path=key_path,
        pin_path=pin_path,
        extra_ips=["192.168.1.99"],
        days_valid=30,
    )
    assert out_cert.exists() and out_key.exists() and pin_path.exists()
    assert len(pin_hex) == 64
    assert compute_pem_cert_pin(out_cert) == pin_hex

    # Verify DER certificate directly against Member A's `verify_cert_pin`
    cert_obj = x509.load_pem_x509_certificate(out_cert.read_bytes())
    der_bytes = cert_obj.public_bytes(serialization.Encoding.DER)
    assert verify_cert_pin(der_bytes, pin_hex) is True
    assert verify_cert_pin(der_bytes, "0" * 64) is False


def test_multi_child_creation_with_policy_and_child_view(client, seeded_actors):
    p1 = login_helper(client, seeded_actors["parent1"].email, seeded_actors["parent1_password"])
    csrf = p1["csrf_token"]

    res = client.post(
        "/api/v1/children",
        json={
            "display_name": "Bé Na",
            "age_group": "6-11",
            "child_view_email": "bena@ogk.test",
            "child_view_password": "BeNaChildPass2026!",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 201, res.text
    created = res.json()
    new_child_id = created["child"]["id"]
    assert created["policy_version"] == 1
    assert created["child_view_email"] == "bena@ogk.test"

    # Parent 1 now sees 2 children
    children_list = client.get("/api/v1/children").json()
    assert len(children_list) == 2

    # Signed default policy automatically exists for new child
    pol_res = client.get(f"/api/v1/policy/{new_child_id}")
    assert pol_res.status_code == 200
    assert pol_res.json()["policy"]["version"] == 1

    # New child-view account can log in and read its own report
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    cv_login = login_helper(client, "bena@ogk.test", "BeNaChildPass2026!")
    assert cv_login["user"]["role"] == "child-view"
    assert client.get(f"/api/v1/reports/{new_child_id}/summary").status_code == 200
    # Anti-IDOR: Bé Na cannot access Child 1
    assert client.get(f"/api/v1/reports/{seeded_actors['child1'].id}/summary").status_code == 403


def test_legitimate_uninstall_requires_owning_parent_password(client, seeded_actors, db_session):
    db, _ = db_session
    p1 = login_helper(client, seeded_actors["parent1"].email, seeded_actors["parent1_password"])
    child1_id = seeded_actors["child1"].id
    enrolled = enroll_device_helper(client, child1_id, p1["csrf_token"], device_name="UNINSTALL-PC")
    dev_headers = {"Authorization": f"Bearer {enrolled['access_token']}"}

    # Wrong password -> 401
    bad_pw = client.post(
        "/api/v1/auth/verify-uninstall",
        json={
            "parent_email": seeded_actors["parent1"].email,
            "parent_password": "WrongPassword999!",
        },
        headers=dev_headers,
    )
    assert bad_pw.status_code == 401

    # Different parent's valid credentials (IDOR attempt) -> 403
    wrong_parent = client.post(
        "/api/v1/auth/verify-uninstall",
        json={
            "parent_email": seeded_actors["parent2"].email,
            "parent_password": seeded_actors["parent2_password"],
        },
        headers=dev_headers,
    )
    assert wrong_parent.status_code == 403

    # Owning parent's valid credentials -> 200, revokes device, writes AuditLog
    ok = client.post(
        "/api/v1/auth/verify-uninstall",
        json={
            "parent_email": seeded_actors["parent1"].email,
            "parent_password": seeded_actors["parent1_password"],
            "reason": "Đổi sang máy tính mới cho con",
        },
        headers=dev_headers,
    )
    assert ok.status_code == 200
    assert ok.json()["authorized"] is True

    # Audit log recorded
    audit = (
        db.query(AuditLog)
        .filter(AuditLog.child_id == child1_id, AuditLog.action == "AGENT_UNINSTALL_AUTHORIZED")
        .first()
    )
    assert audit is not None

    # Device token is immediately rejected after uninstall
    after_hb = client.post(
        "/api/v1/heartbeat",
        json={
            "device_id": enrolled["device_id"],
            "device_ts": datetime.now(timezone.utc).isoformat(),
            "policy_version": 1,
        },
        headers=dev_headers,
    )
    assert after_hb.status_code == 401


def test_cross_module_ipc_server_to_tray_ui_real_http(tmp_path):
    """Verify Member A's LocalIPCServer and Member B's OGKTrayApp interoperate cleanly over localhost HTTP."""
    store = LocalStore(db_path=tmp_path / "agent_cache.db")
    store.initialize()
    store.increment_today_stat("today_app:chrome.exe", 900)
    store.increment_today_stat("today_domain:olm.vn", 7)
    store.increment_today_stat("today_blocked_count", 2)

    forwarded_requests = []
    token_file = tmp_path / "ipc_token.txt"
    ipc = LocalIPCServer(
        host="127.0.0.1",
        port=0,
        token_path=token_file,
        local_store=store,
        request_forwarder=lambda payload: (forwarded_requests.append(payload) or {"id": 99, "status": "pending"}),
    )
    ipc.start()
    try:
        tray = OGKTrayApp(
            ipc_base_url=f"http://127.0.0.1:{ipc.port}",
            token_path=token_file,
            mock_mode=False,
        )

        # 1. NT1 tray heartbeat
        assert tray.send_tray_heartbeat() is True
        assert ipc.is_tray_alive() is True

        # 2. Poll status
        st = tray.poll_status()
        assert st.service_running is True

        # 3. Push NT4 block notice from Service -> Tray polls & parses it
        ipc.push_block_notice(
            LocalIPCBlockNotice(
                kind="domain",
                subject="tiktok.com",
                reason="Mạng xã hội chưa phù hợp lứa tuổi",
                created_by="Phụ huynh Minh Anh",
                occurred_at=datetime.now(timezone.utc),
            )
        )
        notices = tray.poll_notifications()
        assert len(notices) == 1
        assert notices[0].subject == "tiktok.com"

        # 4. Today summary compatibility (both duration_sec and total_duration_sec present)
        summary = tray.fetch_today_summary()
        assert summary["blocked_count"] == 2
        assert summary["top_apps"][0]["subject"] == "chrome.exe"
        assert summary["top_apps"][0]["total_duration_sec"] == 900
        assert summary["top_domains"][0]["subject"] == "olm.vn"

        # 5. Child submits NT3 request from Tray -> Service forwards cleanly
        resp = tray.submit_child_request("unlock_request", "daily_quota", "Xin thêm 15 phút làm bài", 15)
        assert resp["accepted"] is True
        assert len(forwarded_requests) == 1
        assert forwarded_requests[0]["request_type"] == "unlock_request"
    finally:
        ipc.stop()
        store.close()


def test_cross_module_agent_service_core_against_real_fastapi_server(client, seeded_actors, tmp_path):
    """Verify Member A's OGKServiceCore works end-to-end against Leader's real FastAPI Server."""
    p1 = login_helper(client, seeded_actors["parent1"].email, seeded_actors["parent1_password"])
    child1_id = seeded_actors["child1"].id

    # Parent generates 8-char pairing code on Server
    code_resp = client.post(
        "/api/v1/enroll/code",
        json={"child_id": child1_id},
        headers={"X-CSRF-Token": p1["csrf_token"]},
    )
    assert code_resp.status_code == 201
    pairing_code = code_resp.json()["code"]

    # Member A's OGKServiceCore points directly to Leader's FastAPI TestClient
    core = OGKServiceCore(
        server_base_url="http://testserver",
        db_path=tmp_path / "core_cache.db",
        ipc_token_path=tmp_path / "core_ipc.txt",
        http_client=client,
    )
    try:
        enrolled = core.enroll(pairing_code, child_name="Child One", device_name="INTEGRATION-PC")
        assert enrolled["device_id"].startswith("dev_")
        assert core._active_policy is not None
        assert core._active_policy.version == 1

        # Enqueue an NT2 event and run a full heartbeat + batch sync cycle
        core._on_telemetry_event(
            TelemetryEventItem(
                idempotency_key="cross-mod-ev-0001",
                ts=datetime.now(timezone.utc),
                type=EventType.DOMAIN_QUERY,
                subject="khanacademy.org",
                duration_sec=300,
            )
        )
        hb_data = core.send_heartbeat_once()
        assert hb_data is not None
        assert hb_data["clock_skew_detected"] is False
        assert hb_data["latest_policy_version"] == 1

        # Confirm event reached Leader's Server report API!
        summary = client.get(f"/api/v1/reports/{child1_id}/summary?days=7").json()
        assert any(d["subject"] == "khanacademy.org" for d in summary["top_domains"])
    finally:
        core.stop()


def test_dashboard_console_new_endpoints_and_anti_idor(client, seeded_actors):
    """Verify new console endpoints (/events, /network-status, /commands/child/{id}/history) + Anti-IDOR."""
    child1_id = seeded_actors["child1"].id
    child2_id = seeded_actors["child2"].id

    # Parent 1 logs in and checks all 3 endpoints on own child
    login_r = client.post(
        "/api/v1/auth/login",
        json={"email": seeded_actors["parent1"].email, "password": seeded_actors["parent1_password"]},
    )
    assert login_r.status_code == 200

    ev_r = client.get(f"/api/v1/reports/{child1_id}/events?limit=20")
    assert ev_r.status_code == 200
    assert isinstance(ev_r.json(), list)

    ns_r = client.get(f"/api/v1/reports/{child1_id}/network-status")
    assert ns_r.status_code == 200
    ns = ns_r.json()
    assert ns["policy_version"] >= 1
    assert len(ns["policy_signature"]) == 64
    assert ns["retention_days"] == 90

    ch_r = client.get(f"/api/v1/commands/child/{child1_id}/history?limit=20")
    assert ch_r.status_code == 200
    assert isinstance(ch_r.json(), list)

    # Anti-IDOR: Parent 1 MUST be forbidden (403) from reading Child 2 on all 3 new endpoints
    assert client.get(f"/api/v1/reports/{child2_id}/events").status_code == 403
    assert client.get(f"/api/v1/reports/{child2_id}/network-status").status_code == 403
    assert client.get(f"/api/v1/commands/child/{child2_id}/history").status_code == 403

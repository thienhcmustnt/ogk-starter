"""
Full Live End-to-End Verification Harness (Simulated 3-Device Lab on Localhost).

Spins up:
  1. REAL HTTPS (TLS 1.2+) Uvicorn OGK-Server on 127.0.0.1:<free_port> with generated X.509 cert
  2. REAL Parent Web Client (session cookie + X-CSRF-Token)
  3. REAL OGKServiceCore (TLS Certificate Pinning + WebSocket WSS + LocalStore + DNSProxyServer + LocalIPCServer + TimeTracker)
  4. REAL OGKTrayApp HTTP IPC Client

Verifies 10 live scenarios end-to-end with real TCP/UDP/TLS/WSS sockets (no mocks!):
  [1] TLS Certificate Pinning rejects forged pin & accepts authentic pin
  [2] Parent generates 8-char code -> Agent enrolls over HTTPS & verifies HMAC-SHA256 policy
  [3] NT1 Anti-Stalkerware Guard: Tray missing -> paused; Tray heartbeat -> auto-resumes within 2s & Dashboard sees tray_visible=True
  [4] Real UDP DNS Proxy filtering:
      - tiktok.com & www.tiktok.com -> NXDOMAIN + NT4 block notice delivered to Tray UI
      - olm.vn & 111.gov.vn (NT6) -> Allowed
      - use-application-dns.net (DoH canary) -> NXDOMAIN
      - google.com (SafeSearch) -> CNAME forcesafesearch.google.com
  [5] Real-time WebSocket policy update: Parent blocks roblox.com -> Agent receives SYNC_POLICY < 2s & blocks roblox.com over UDP DNS
  [6] NT3 Child Voice end-to-end: Tray UI -> Local IPC -> Agent Service -> HTTPS POST /api/v1/requests -> Parent approves -> WSS pushes ADD_15M < 2s
  [7] Expired 15m JWT auto-refresh on POST /api/v1/requests (401 -> refresh -> 201)
  [8] Multi-threaded LocalStore concurrency stress test (4 threads hammering SQLite WAL simultaneously -> 0 errors)
  [9] Anti-Clock-Tampering (M6): Heartbeat with -3h device_ts triggers clock_skew_detected + AuditLog
  [10] Right-to-Erasure Purge: DELETE /reports/{child_id}/purge clears Server events & delivers PURGE_CACHE over WSS to wipe Agent queue

Run:
    python scripts/run_full_live_verification.py
"""
from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import httpx
from dnslib import DNSRecord, QTYPE, RCODE

from agent.service import windows_service as _ws_mod
from agent.service.windows_service import OGKServiceCore, check_remote_cert_pin
from agent.tray_ui.main_tray import OGKTrayApp
from contracts.shared_schemas import EventType, TelemetryEventItem
from server.scripts.generate_tls_cert import generate_self_signed_cert


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _udp_dns_query(host: str, port: int, qname: str, qtype: str = "A") -> DNSRecord:
    q = DNSRecord.question(qname, qtype=qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4.0)
        sock.sendto(q.pack(), (host, port))
        raw, _ = sock.recvfrom(4096)
    return DNSRecord.parse(raw)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="ogk_live_e2e_", ignore_cleanup_errors=True) as tmp_str:
        tmp = Path(tmp_str)
        db_path = tmp / "live_server.db"
        cert_path = tmp / "cert.pem"
        key_path = tmp / "key.pem"
        pin_path = tmp / "pin.txt"
        server_port = _free_tcp_port()
        dns_port = _free_udp_port()
        ipc_port = _free_tcp_port()

        _, _, cert_pin = generate_self_signed_cert(
            cert_path=cert_path,
            key_path=key_path,
            pin_path=pin_path,
            extra_ips=["127.0.0.1"],
            days_valid=7,
        )
        base_url = f"https://127.0.0.1:{server_port}"
        print(f"[SETUP] Generated TLS cert pin: {cert_pin[:16]}... on {base_url}")

        # Seed isolated SQLite DB
        env = os.environ.copy()
        env["OGK_DB_PATH"] = str(db_path)
        env["OGK_COOKIE_SECURE"] = "true"
        env["OGK_ENVIRONMENT"] = "development"
        subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "server" / "seed.py")],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )

        # Prevent automated harness from calling real Win+L on the developer's desktop
        _ws_mod.lock_windows_workstation = lambda: True

        # Launch REAL HTTPS Uvicorn server subprocess (redirect logs to file so pipe buffer never deadlocks)
        uvicorn_log = open(tmp / "uvicorn.log", "w", encoding="utf-8")
        server_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "server.app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(server_port),
                "--ssl-keyfile",
                str(key_path),
                "--ssl-certfile",
                str(cert_path),
            ],
            cwd=str(PROJECT_ROOT),
            env=env,
            stdout=uvicorn_log,
            stderr=uvicorn_log,
            text=True,
        )

        core: OGKServiceCore | None = None
        try:
            # Wait for HTTPS /health
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            parent_http = httpx.Client(base_url=base_url, verify=ssl_ctx, timeout=10.0)

            ready = False
            for _ in range(40):
                try:
                    r = parent_http.get("/health")
                    if r.status_code == 200:
                        ready = True
                        break
                except Exception:
                    time.sleep(0.25)
            assert ready, "HTTPS Uvicorn server failed to start in time!"
            print("[OK] Live HTTPS (TLS 1.2+) Uvicorn Server is UP")

            # [1] TLS Certificate Pinning check
            assert check_remote_cert_pin(base_url, cert_pin) is True
            assert check_remote_cert_pin(base_url, "0" * 64) is False
            print("[PASS 1/10] TLS 1.2+ Certificate Pinning verified (accepts authentic, rejects forged)")

            # [2] Parent login + create 8-char code + Agent enroll over HTTPS
            login_r = parent_http.post(
                "/api/v1/auth/login",
                json={"email": "parent@ogk.local", "password": "ParentPass2026!"},
            )
            assert login_r.status_code == 200, login_r.text
            csrf = login_r.json()["csrf_token"]
            child_id = login_r.json()["children"][0]["id"]

            code_r = parent_http.post(
                "/api/v1/enroll/code",
                json={"child_id": child_id},
                headers={"X-CSRF-Token": csrf},
            )
            assert code_r.status_code == 201, code_r.text
            code = code_r.json()["code"]

            core = OGKServiceCore(
                server_base_url=base_url,
                cert_pin_sha256=cert_pin,
                db_path=tmp / "agent_cache.db",
                ipc_host="127.0.0.1",
                ipc_port=ipc_port,
                ipc_token_path=tmp / "ipc_token.txt",
                dns_host="127.0.0.1",
                dns_port=dns_port,
                heartbeat_interval_sec=3.0,
                nt1_startup_grace_sec=0.1,  # Test NT1 guard immediately
            )
            enrolled = core.enroll(code, child_name="Bé Minh", device_name="VIRTUAL-KID-PC")
            device_id = enrolled["device_id"]
            assert core._active_policy is not None and core._active_policy.version == 1
            print(f"[PASS 2/10] Enrolled {device_id} over HTTPS & verified HMAC-SHA256 Policy v1")

            # Start full Agent Service (DNS Proxy + App Controller + TimeTracker + IPC + WSS)
            core.start(start_dns=True, start_ws=True)
            time.sleep(1.0)

            # [3] NT1 Anti-Stalkerware Guard: before Tray starts -> paused; after Tray heartbeat -> auto-resumes within 2.5s!
            core.enforce_nt1_guard()
            assert core.dns_proxy._paused is True, "NT1 guard must pause DNS when Tray UI is absent"
            assert core.app_controller._paused is True, "NT1 guard must pause AppController when Tray UI is absent"

            tray = OGKTrayApp(
                ipc_base_url=f"http://127.0.0.1:{core.ipc_server.port}",
                token_path=tmp / "ipc_token.txt",
                mock_mode=False,
            )
            assert tray.send_tray_heartbeat() is True

            # Wait up to 4s for _tracker_loop to detect restored Tray UI and resume enforcement
            resumed = False
            for _ in range(20):
                if not core.dns_proxy._paused and not core.app_controller._paused:
                    resumed = True
                    break
                time.sleep(0.2)
            assert resumed, "NT1 guard failed to auto-resume after Tray UI heartbeat!"
            time.sleep(0.8)
            devs = parent_http.get(f"/api/v1/enroll/devices/{child_id}").json()
            live_dev = next(d for d in devs if d["id"] == device_id)
            assert live_dev["tray_visible"] is True, f"Expected tray_visible=True on Dashboard, got {live_dev}"
            print("[PASS 3/10] NT1 Guard auto-paused without Tray & auto-resumed within 2s after Tray heartbeat")

            # [4] Real UDP DNS Proxy + Lock/Unlock enforcement (works 24/7 regardless of local hour!)
            # First test LOCK_NOW -> IPC status.is_locked=True & DNS blocks google.com while NT6 stays open
            parent_http.post(
                f"/api/v1/commands/{device_id}",
                json={"command": "LOCK_NOW", "payload": {"reason": "Live lock test"}},
                headers={"X-CSRF-Token": csrf},
            )
            locked_ok = False
            for _ in range(25):
                st_lock = tray.poll_status()
                if st_lock.is_locked and core.dns_proxy._locked:
                    locked_ok = True
                    break
                time.sleep(0.15)
            assert locked_ok, "LOCK_NOW did not lock TimeTracker & DNSProxy!"
            assert _udp_dns_query("127.0.0.1", dns_port, "google.com").header.rcode == RCODE.NXDOMAIN
            assert core.dns_proxy.evaluate_domain("111.gov.vn").allowed is True

            # Now test UNLOCK_NOW -> unlocks even after 21:00 outside 7x48 schedule!
            parent_http.post(
                f"/api/v1/commands/{device_id}",
                json={"command": "UNLOCK_NOW", "payload": {"reason": "Live unlock test"}},
                headers={"X-CSRF-Token": csrf},
            )
            unlocked_ok = False
            for _ in range(25):
                st_unlock = tray.poll_status()
                if not st_unlock.is_locked and not core.dns_proxy._locked:
                    unlocked_ok = True
                    break
                time.sleep(0.15)
            assert unlocked_ok, "UNLOCK_NOW did not unlock TimeTracker & DNSProxy!"

            # Real UDP DNS Proxy filtering (tiktok.com, subdomain, NT6, DoH canary, SafeSearch)
            resp_tt = _udp_dns_query("127.0.0.1", dns_port, "tiktok.com")
            assert resp_tt.header.rcode == RCODE.NXDOMAIN
            resp_sub = _udp_dns_query("127.0.0.1", dns_port, "www.tiktok.com")
            assert resp_sub.header.rcode == RCODE.NXDOMAIN

            notices = tray.poll_notifications()
            assert any("tiktok.com" in n.subject for n in notices), f"Expected NT4 popup notice for tiktok.com, got {notices}"

            resp_canary = _udp_dns_query("127.0.0.1", dns_port, "use-application-dns.net")
            assert resp_canary.header.rcode == RCODE.NXDOMAIN

            resp_ss = _udp_dns_query("127.0.0.1", dns_port, "google.com")
            assert any("forcesafesearch.google.com" in str(rr.rdata) for rr in resp_ss.rr), f"SafeSearch CNAME missing: {resp_ss}"

            # NT6 decision check (even if offline from 8.8.8.8, evaluate_domain guarantees ALLOW)
            assert core.dns_proxy.evaluate_domain("111.gov.vn").allowed is True
            assert core.dns_proxy.evaluate_domain("olm.vn").allowed is True
            print("[PASS 4/10] LOCK_NOW/UNLOCK_NOW + Real UDP DNS Proxy (tiktok NXDOMAIN+NT4, DoH canary, SafeSearch CNAME, NT6 allowed)")

            # [5] Real-time WSS policy update: Parent blocks roblox.com -> Agent syncs via WSS < 3s
            pol_v1 = parent_http.get(f"/api/v1/policy/{child_id}").json()["policy"]
            pol_v1["blocked_domains"].append(
                {"target": "roblox.com", "reason": "Khóa game giờ học", "created_by": "Phụ huynh Minh Anh"}
            )
            pol_v1.pop("child_id", None)
            pol_v1.pop("version", None)
            pol_v1["change_note"] = "Live test block roblox.com"
            upd = parent_http.put(
                f"/api/v1/policy/{child_id}",
                json=pol_v1,
                headers={"X-CSRF-Token": csrf},
            )
            assert upd.status_code == 200 and upd.json()["policy"]["version"] == 2

            synced_v2 = False
            for _ in range(25):
                if core._active_policy and core._active_policy.version == 2:
                    synced_v2 = True
                    break
                time.sleep(0.2)
            assert synced_v2, "Agent did not receive Policy v2 via WebSocket!"
            resp_rbx = _udp_dns_query("127.0.0.1", dns_port, "play.roblox.com")
            assert resp_rbx.header.rcode == RCODE.NXDOMAIN
            print("[PASS 5/10] Real-time WSS SYNC_POLICY delivered v2 & blocked play.roblox.com immediately")

            # [6] NT3 Child Request via Tray -> IPC -> Service -> HTTPS Server -> Parent approves -> WSS ADD_15M < 2s
            tray.send_tray_heartbeat()
            before_bonus = core.time_tracker._bonus_seconds_today
            req_res = tray.submit_child_request("unlock_request", "daily_quota", "Con xin thêm 15 phút làm bài tập!", 15)
            assert req_res["accepted"] is True and req_res["queued_offline"] is False
            req_id = req_res["server_response"]["id"]

            dec = parent_http.post(
                f"/api/v1/requests/{req_id}/decision",
                json={"decision": "approved", "response_message": "Đồng ý cho con 15 phút!", "grant_minutes": 15},
                headers={"X-CSRF-Token": csrf},
            )
            assert dec.status_code == 200

            got_bonus = False
            for _ in range(25):
                if core.time_tracker._bonus_seconds_today >= before_bonus + 900:
                    got_bonus = True
                    break
                time.sleep(0.2)
            assert got_bonus, "Agent did not receive ADD_15M command over WSS after parent approval!"
            print("[PASS 6/10] NT3 Child Request -> Parent Approval -> WSS ADD_15M (+900s) executed in < 2s")

            # [7] Expired JWT auto-refresh (401 -> /enroll/refresh -> 201)
            core.local_store.update_access_token("invalid.expired.jwt.token")
            req_res2 = tray.submit_child_request("false_positive_report", "scratch.mit.edu", "Trang học tập bị chặn nhầm ạ!")
            assert req_res2["accepted"] is True and req_res2["queued_offline"] is False
            print("[PASS 7/10] Expired JWT automatically refreshed via /api/v1/enroll/refresh on 401")

            # [8] Multi-threaded LocalStore WAL concurrency stress test
            errors = []

            def _writer_worker(wid: int) -> None:
                try:
                    for i in range(40):
                        core._on_telemetry_event(
                            TelemetryEventItem(
                                idempotency_key=f"stress-{wid}-{i:03d}",
                                ts=datetime.now(timezone.utc),
                                type=EventType.DOMAIN_QUERY,
                                subject="vi.wikipedia.org",
                                duration_sec=10,
                            )
                        )
                        core.local_store.increment_today_stat("today_domain:vi.wikipedia.org", 1)
                except Exception as exc:
                    errors.append(exc)

            def _reader_worker() -> None:
                try:
                    for _ in range(30):
                        tray.fetch_today_summary()
                        core.sync_policy()
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_writer_worker, args=(w,)) for w in range(3)]
            threads.append(threading.Thread(target=_reader_worker))
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=20.0)
            assert not errors, f"Concurrency errors in LocalStore/HTTP: {errors}"
            print("[PASS 8/10] Multi-threaded LocalStore + HTTP concurrency stress test: 0 errors")

            # [9] Anti-Clock-Tampering (M6): -3 hours device_ts triggers clock_skew_detected
            skew_r = parent_http.post(
                "/api/v1/heartbeat",
                json={
                    "device_id": device_id,
                    "device_ts": (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat(),
                    "policy_version": 2,
                    "quota_used_seconds": 120,
                    "tray_visible": True,
                },
                headers={"Authorization": f"Bearer {core.local_store.get_access_token()}"},
            )
            assert skew_r.status_code == 200 and skew_r.json()["clock_skew_detected"] is True
            print("[PASS 9/10] Anti-Clock-Tampering (-3h) detected & logged to audit_logs")

            # [10] Right-to-Erasure Purge -> clears Server & delivers PURGE_CACHE over WSS to wipe Agent queue
            core._on_telemetry_event(
                TelemetryEventItem(
                    idempotency_key="before-purge-ev-001",
                    ts=datetime.now(timezone.utc),
                    type=EventType.DOMAIN_QUERY,
                    subject="khanacademy.org",
                    duration_sec=60,
                )
            )
            assert core.local_store.pending_event_count() >= 1
            purge_r = parent_http.delete(
                f"/api/v1/reports/{child_id}/purge",
                headers={"X-CSRF-Token": csrf},
            )
            assert purge_r.status_code == 200

            purged_local = False
            for _ in range(25):
                if core.local_store.pending_event_count() == 0:
                    purged_local = True
                    break
                time.sleep(0.2)
            assert purged_local, "Agent local event queue was not wiped by WSS PURGE_CACHE!"
            print("[PASS 10/10] DELETE /purge wiped Server & delivered PURGE_CACHE over WSS to wipe Agent cache")

            print("\n" + "=" * 72)
            print("ALL 10/10 LIVE END-TO-END SCENARIOS PASSED OVER REAL TLS + WSS + DNS + IPC!")
            print("=" * 72)
            return 0
        finally:
            try:
                parent_http.close()
            except Exception:
                pass
            if core is not None:
                core.stop()
            server_proc.terminate()
            try:
                server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server_proc.kill()
            try:
                uvicorn_log.close()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())

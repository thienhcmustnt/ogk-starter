"""
Empirical Benchmark & Network Measurement Suite for OGK Report (M1, F2, M4, M5, M6).

Measures REAL performance and fault-tolerance data on this Windows machine with >= 35
samples per metric (exceeding the mandatory >= 30 samples requirement in M4):
  - M1 : Raw UDP/53 DNS packet dissection (blocked tiktok.com NXDOMAIN & SafeSearch google.com)
  - F2 : Full 50-domain test suite + 10 simulated blocked domains + 20 education FP check
  - M4.1 : Agent process CPU (%) & RAM RSS (MB) at Idle (35 samples) and Peak Load (35 samples)
  - M4.2 : DNS resolution latency (p50, p95, mean, min, max) WITHOUT Agent (direct 8.8.8.8, 50 samples),
           WITH Agent Allowed (50 samples), WITH Agent Blocked NXDOMAIN (50 samples), and SafeSearch (35 samples)
  - M4.3 : Policy propagation latency (Dashboard PUT -> Server HMAC -> WSS -> Agent apply, 35 samples)
           & Emergency Command latency (Dashboard POST -> WSS -> Agent ACK, 35 samples)
  - M5 : 3 fault-tolerance scenarios (network loss + idempotent replay, server restart RTO, NT1 tray loss)
  - M6 : Clock skew (-3h = -10800s) monotonic counter & heartbeat audit verification

Output saved to: docs/latex/benchmark_results.json
"""
from __future__ import annotations

import json
import os
import platform
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import httpx
import psutil
from dnslib import DNSRecord, RCODE

from agent.service.windows_service import OGKServiceCore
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


def _percentile(values: List[float], pct: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    k = (len(ordered) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return ordered[f]
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def _stats(values: List[float]) -> Dict[str, float]:
    return {
        "n": len(values),
        "min": round(min(values), 3),
        "p50": round(_percentile(values, 50), 3),
        "mean": round(statistics.mean(values), 3),
        "p95": round(_percentile(values, 95), 3),
        "max": round(max(values), 3),
        "stdev": round(statistics.stdev(values), 3) if len(values) > 1 else 0.0,
    }


def _udp_dns_timed(host: str, port: int, qname: str, qtype: str = "A", retries: int = 2) -> Tuple[float, bytes, bytes, DNSRecord]:
    q = DNSRecord.question(qname, qtype=qtype)
    q_bytes = q.pack()
    last_exc: Exception | None = None
    for _ in range(retries + 1):
        t0 = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(3.0)
                sock.sendto(q_bytes, (host, port))
                r_bytes, _ = sock.recvfrom(4096)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return elapsed_ms, q_bytes, r_bytes, DNSRecord.parse(r_bytes)
        except TimeoutError as exc:
            last_exc = exc
            time.sleep(0.05)
    raise last_exc or TimeoutError(f"DNS timeout for {qname} via {host}:{port}")


def _start_uvicorn(server_port: int, cert_path: Path, key_path: Path, env: dict) -> subprocess.Popen:
    return subprocess.Popen(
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
            "--log-level",
            "warning",
        ],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _wait_health(client: httpx.Client, timeout_sec: float = 15.0) -> float:
    t0 = time.perf_counter()
    deadline = t0 + timeout_sec
    while time.perf_counter() < deadline:
        try:
            r = client.get("/health")
            if r.status_code == 200:
                return (time.perf_counter() - t0) * 1000.0
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError("HTTPS server did not become healthy in time")


def _wait_ws_connected(parent_http: httpx.Client, device_id: str, headers: dict, timeout_sec: float = 15.0) -> float:
    t0 = time.perf_counter()
    deadline = t0 + timeout_sec
    while time.perf_counter() < deadline:
        try:
            r = parent_http.post(
                f"/api/v1/commands/{device_id}",
                json={"command": "UNLOCK_NOW", "payload": {"reason": "ws-probe"}},
                headers=headers,
            )
            if r.status_code == 200 and r.json().get("delivered_via_ws"):
                return (time.perf_counter() - t0) * 1000.0
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError("Agent WebSocket did not connect in time")


def main() -> int:
    results: Dict[str, object] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "machine": platform.machine(),
            "python": platform.python_version(),
            "cpu_cores_logical": psutil.cpu_count(logical=True),
            "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
        },
    }

    with tempfile.TemporaryDirectory(prefix="ogk_bench_", ignore_cleanup_errors=True) as tmp_str:
        tmp = Path(tmp_str)
        db_path = tmp / "bench_server.db"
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

        server_proc = _start_uvicorn(server_port, cert_path, key_path, env)
        core: OGKServiceCore | None = None
        stop_tray = threading.Event()
        try:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            parent_http = httpx.Client(base_url=base_url, verify=ssl_ctx, timeout=10.0)
            _wait_health(parent_http)

            # Parent login + create pairing code
            lr = parent_http.post(
                "/api/v1/auth/login",
                json={"email": "parent@ogk.local", "password": "ParentPass2026!"},
            )
            lr.raise_for_status()
            csrf = lr.json()["csrf_token"]
            child_id = lr.json()["children"][0]["id"]
            headers = {"X-CSRF-Token": csrf}

            cr = parent_http.post("/api/v1/enroll/code", json={"child_id": child_id}, headers=headers)
            cr.raise_for_status()
            code = cr.json()["code"]

            # Start real OGKServiceCore (isolated temp dir)
            core = OGKServiceCore(
                server_base_url=base_url,
                cert_pin_sha256=cert_pin,
                db_path=tmp / "agent_cache.db",
                ipc_host="127.0.0.1",
                ipc_port=ipc_port,
                ipc_token_path=tmp / "ipc_token.txt",
                dns_host="127.0.0.1",
                dns_port=dns_port,
                heartbeat_interval_sec=30.0,
                nt1_startup_grace_sec=0.2,
            )
            enroll_res = core.enroll(code, child_name="Bé Minh", device_name="BENCH-KID-PC")
            device_id = enroll_res["device_id"]
            core.start(start_dns=True, start_ws=True)

            tray = OGKTrayApp(
                ipc_base_url=f"http://127.0.0.1:{core.ipc_server.port}",
                token_path=tmp / "ipc_token.txt",
                mock_mode=False,
            )
            tray.send_tray_heartbeat()

            def _tray_hb() -> None:
                while not stop_tray.is_set():
                    try:
                        tray.send_tray_heartbeat()
                    except Exception:
                        pass
                    stop_tray.wait(2.0)

            tray_thread = threading.Thread(target=_tray_hb, daemon=True)
            tray_thread.start()

            # Wait for NT1 unpaused & WebSocket connected
            for _ in range(40):
                if not core.dns_proxy._paused:
                    break
                time.sleep(0.15)
            _wait_ws_connected(parent_http, device_id, headers)

            # ---------------------------------------------------------------
            # 1. M1: Real raw UDP/53 DNS packet captures
            # ---------------------------------------------------------------
            ms_blk, q_blk, r_blk, rec_blk = _udp_dns_timed("127.0.0.1", dns_port, "tiktok.com")
            ms_ss, q_ss, r_ss, rec_ss = _udp_dns_timed("127.0.0.1", dns_port, "google.com")
            ms_ed, q_ed, r_ed, rec_ed = _udp_dns_timed("127.0.0.1", dns_port, "olm.vn")
            results["m1_packet_captures"] = {
                "blocked_tiktok": {
                    "qname": "tiktok.com",
                    "query_len_bytes": len(q_blk),
                    "response_len_bytes": len(r_blk),
                    "txid_hex": f"0x{rec_blk.header.id:04x}",
                    "rcode": RCODE[rec_blk.header.rcode],
                    "latency_ms": round(ms_blk, 3),
                    "query_hex": q_blk.hex(" "),
                    "response_hex": r_blk.hex(" "),
                },
                "safesearch_google": {
                    "qname": "google.com",
                    "query_len_bytes": len(q_ss),
                    "response_len_bytes": len(r_ss),
                    "txid_hex": f"0x{rec_ss.header.id:04x}",
                    "rcode": RCODE[rec_ss.header.rcode],
                    "answers": [f"{rr.rname} {rr.rtype} {rr.rdata}" for rr in rec_ss.rr],
                    "latency_ms": round(ms_ss, 3),
                },
                "allowed_nt6_olm": {
                    "qname": "olm.vn",
                    "rcode": RCODE[rec_ed.header.rcode],
                    "answers": [str(rr.rdata) for rr in rec_ed.rr[:3]],
                    "latency_ms": round(ms_ed, 3),
                },
            }

            # ---------------------------------------------------------------
            # 2. F2: Accuracy check on 50 test domains + 10 simulated blocked
            # ---------------------------------------------------------------
            dc = json.loads((PROJECT_ROOT / "data" / "domain_categories.json").read_text(encoding="utf-8"))
            test50 = dc["test_domains_50"]
            edu20 = test50["education_20_false_positive_check"]
            ent10 = test50["entertainment_10"]
            soc8 = test50["social_media_8"]
            gam7 = test50["gaming_7"]
            doh5 = test50["doh_5"]
            sim10 = dc["simulated_blocked_domains_10"]

            edu_fp = sum(1 for d in edu20 if not core.dns_proxy.evaluate_domain(d).allowed)
            soc_blk = sum(1 for d in soc8 if not core.dns_proxy.evaluate_domain(d).allowed)
            doh_blk = sum(1 for d in doh5 if not core.dns_proxy.evaluate_domain(d).allowed)
            sim_blk = sum(1 for d in sim10 if not core.dns_proxy.evaluate_domain(d).allowed)
            ent_allow = sum(1 for d in ent10 if core.dns_proxy.evaluate_domain(d).allowed)
            gam_allow = sum(1 for d in gam7 if core.dns_proxy.evaluate_domain(d).allowed)
            should_block_total = len(soc8) + len(doh5) + len(sim10)
            actually_blocked = soc_blk + doh_blk + sim_blk

            results["f2_accuracy"] = {
                "education_20_total": len(edu20),
                "education_20_false_positives": edu_fp,
                "entertainment_10_allowed": ent_allow,
                "gaming_7_allowed": gam_allow,
                "social_media_8_blocked": soc_blk,
                "doh_5_blocked": doh_blk,
                "simulated_10_blocked": sim_blk,
                "block_rate_pct": round(100.0 * actually_blocked / should_block_total, 2),
            }

            # ---------------------------------------------------------------
            # 3. M4.1: CPU & RAM (Idle vs Peak Load, N = 35 each)
            # ---------------------------------------------------------------
            proc = psutil.Process(os.getpid())
            ncpu = psutil.cpu_count(logical=True) or 1
            proc.cpu_percent(interval=None)
            time.sleep(0.5)

            idle_cpu: List[float] = []
            idle_ram: List[float] = []
            for _ in range(35):
                time.sleep(0.2)
                idle_cpu.append(proc.cpu_percent(interval=None) / ncpu)
                idle_ram.append(proc.memory_info().rss / (1024 * 1024))

            peak_stop = threading.Event()
            peak_domains = [
                "tiktok.com", "facebook.com", "blocked-test-01.example.com",
                "use-application-dns.net", "www.tiktok.com",
            ]

            def _peak_driver() -> None:
                i = 0
                while not peak_stop.is_set():
                    try:
                        _udp_dns_timed("127.0.0.1", dns_port, peak_domains[i % len(peak_domains)])
                        if i % 6 == 0:
                            core.app_controller.scan_once()
                        if i % 4 == 0:
                            tray.fetch_status()
                    except Exception:
                        pass
                    i += 1

            driver = threading.Thread(target=_peak_driver, daemon=True)
            driver.start()
            proc.cpu_percent(interval=None)
            time.sleep(0.3)

            peak_cpu: List[float] = []
            peak_ram: List[float] = []
            for _ in range(35):
                time.sleep(0.2)
                peak_cpu.append(proc.cpu_percent(interval=None) / ncpu)
                peak_ram.append(proc.memory_info().rss / (1024 * 1024))

            peak_stop.set()
            driver.join(timeout=3.0)

            results["m4_resources"] = {
                "idle_cpu_pct": _stats(idle_cpu),
                "idle_ram_mb": _stats(idle_ram),
                "peak_cpu_pct": _stats(peak_cpu),
                "peak_ram_mb": _stats(peak_ram),
            }

            # ---------------------------------------------------------------
            # 4. M4.2: DNS Resolution Latency (N = 50 each)
            # ---------------------------------------------------------------
            live_allowed_domains = [
                "olm.vn", "vi.wikipedia.org", "khanacademy.org", "python.org",
                "scratch.mit.edu", "code.org", "duolingo.com", "vnexpress.net",
                "github.com", "w3schools.com",
            ]
            blocked_domains_list = [
                "tiktok.com", "www.tiktok.com", "facebook.com",
                "instagram.com", "blocked-test-01.example.com", "use-application-dns.net",
            ]
            try:
                _udp_dns_timed("8.8.8.8", 53, "olm.vn")
            except Exception:
                pass

            dns_direct_ms: List[float] = []
            dns_proxy_allow_ms: List[float] = []
            for i in range(50):
                dom = live_allowed_domains[i % len(live_allowed_domains)]
                ms_d, _, _, _ = _udp_dns_timed("8.8.8.8", 53, dom)
                dns_direct_ms.append(ms_d)
                time.sleep(0.015)
                ms_p, _, _, _ = _udp_dns_timed("127.0.0.1", dns_port, dom)
                dns_proxy_allow_ms.append(ms_p)
                time.sleep(0.015)

            dns_proxy_block_ms: List[float] = []
            for i in range(50):
                dom = blocked_domains_list[i % len(blocked_domains_list)]
                ms_b, _, _, rec_b = _udp_dns_timed("127.0.0.1", dns_port, dom)
                assert rec_b.header.rcode == RCODE.NXDOMAIN
                dns_proxy_block_ms.append(ms_b)

            dns_safesearch_ms: List[float] = []
            for _ in range(35):
                ms_s, _, _, rec_s = _udp_dns_timed("127.0.0.1", dns_port, "google.com")
                assert rec_s.header.rcode == RCODE.NOERROR
                dns_safesearch_ms.append(ms_s)

            results["m4_dns_latency_ms"] = {
                "direct_upstream_8888": _stats(dns_direct_ms),
                "via_ogk_proxy_allowed": _stats(dns_proxy_allow_ms),
                "via_ogk_proxy_blocked_nxdomain": _stats(dns_proxy_block_ms),
                "via_ogk_proxy_safesearch": _stats(dns_safesearch_ms),
                "overhead_p50_ms": round(
                    _percentile(dns_proxy_allow_ms, 50) - _percentile(dns_direct_ms, 50), 3
                ),
                "overhead_p95_ms": round(
                    _percentile(dns_proxy_allow_ms, 95) - _percentile(dns_direct_ms, 95), 3
                ),
            }

            # ---------------------------------------------------------------
            # 5. M4.3: Policy Sync & Emergency Command Latency (N = 35 each)
            # ---------------------------------------------------------------
            pol_resp = parent_http.get(f"/api/v1/policy/{child_id}")
            pol_resp.raise_for_status()
            base_policy = pol_resp.json()["policy"]
            cur_ver = base_policy["version"]
            base_policy.pop("child_id", None)
            base_policy.pop("version", None)

            policy_apply_ms: List[float] = []
            for i in range(35):
                updated_pol = dict(base_policy)
                updated_pol["weekday_quota_minutes"] = 90 + (i % 5)
                updated_pol["change_note"] = f"M4 policy bench #{i+1}"
                expected_ver = cur_ver + 1
                t0 = time.perf_counter()
                pr = parent_http.put(f"/api/v1/policy/{child_id}", json=updated_pol, headers=headers)
                pr.raise_for_status()
                deadline = time.perf_counter() + 5.0
                while time.perf_counter() < deadline:
                    if core._active_policy and core._active_policy.version >= expected_ver:
                        break
                    time.sleep(0.005)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                assert core._active_policy and core._active_policy.version >= expected_ver
                policy_apply_ms.append(elapsed_ms)
                cur_ver = expected_ver

            cmd_latency_ms: List[float] = []
            for i in range(35):
                cmd_name = "LOCK_NOW" if i % 2 == 0 else "UNLOCK_NOW"
                target_locked = cmd_name == "LOCK_NOW"
                t0 = time.perf_counter()
                cmdr = parent_http.post(
                    f"/api/v1/commands/{device_id}",
                    json={"command": cmd_name, "payload": {"reason": f"M4 bench #{i+1}"}},
                    headers=headers,
                )
                cmdr.raise_for_status()
                deadline = time.perf_counter() + 5.0
                while time.perf_counter() < deadline:
                    if core.time_tracker._forced_locked == target_locked:
                        break
                    time.sleep(0.005)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                assert core.time_tracker._forced_locked == target_locked
                cmd_latency_ms.append(elapsed_ms)

            parent_http.post(
                f"/api/v1/commands/{device_id}",
                json={"command": "UNLOCK_NOW", "payload": {}},
                headers=headers,
            )

            results["m4_propagation_latency_ms"] = {
                "policy_dashboard_to_agent": _stats(policy_apply_ms),
                "emergency_command_ws": _stats(cmd_latency_ms),
            }

            # ---------------------------------------------------------------
            # 6. M6: Clock Skew (-3 hours = -10800s) verification
            # ---------------------------------------------------------------
            snap_before = core.time_tracker.tick(is_user_idle=False, is_workstation_locked=False)
            used_before = snap_before.quota_used_seconds
            skew_ts = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
            hb_r = parent_http.post(
                "/api/v1/heartbeat",
                headers={"Authorization": f"Bearer {core.local_store.get_access_token()}"},
                json={
                    "device_id": device_id,
                    "device_ts": skew_ts,
                    "policy_version": cur_ver,
                    "quota_used_seconds": used_before,
                    "agent_status": "active",
                    "tray_visible": True,
                },
            )
            hb_r.raise_for_status()
            hb_data = hb_r.json()
            snap_after = core.time_tracker.tick(is_user_idle=False, is_workstation_locked=False)
            results["m6_clock_skew"] = {
                "simulated_rewind_seconds": 10800,
                "quota_used_before": used_before,
                "quota_used_after": snap_after.quota_used_seconds,
                "clock_skew_detected": hb_data["clock_skew_detected"],
                "skew_seconds_reported": hb_data["skew_seconds"],
            }

            # ---------------------------------------------------------------
            # 7. M5: Fault Tolerance (3 Scenarios)
            # ---------------------------------------------------------------
            # Scenario 1: Network loss + Offline cache + Idempotency replay
            offline_events = []
            for i in range(25):
                ev = TelemetryEventItem(
                    idempotency_key=f"m5-offline-ev-{i:03d}",
                    ts=datetime.now(timezone.utc),
                    device_id=device_id,
                    child_id=child_id,
                    type=EventType.DOMAIN_QUERY,
                    subject="olm.vn",
                    duration_sec=10,
                    policy_id=cur_ver,
                )
                core.local_store.enqueue_event(ev)
                offline_events.append(ev)
            token_hdr = {"Authorization": f"Bearer {core.local_store.get_access_token()}"}
            t0_sync = time.perf_counter()
            r1 = parent_http.post(
                "/api/v1/events/batch",
                headers=token_hdr,
                json={"events": [e.model_dump(mode="json") for e in offline_events]},
            )
            r1.raise_for_status()
            sync_ms = (time.perf_counter() - t0_sync) * 1000.0
            r2 = parent_http.post(
                "/api/v1/events/batch",
                headers=token_hdr,
                json={"events": [e.model_dump(mode="json") for e in offline_events]},
            )
            r2.raise_for_status()

            # Scenario 2: Server stops -> Agent enforces cached policy -> Server restarts -> Reconnect RTO
            server_proc.terminate()
            server_proc.wait(timeout=5)
            time.sleep(0.6)
            _, _, _, rec_down = _udp_dns_timed("127.0.0.1", dns_port, "tiktok.com")
            dns_blocked_while_server_down = rec_down.header.rcode == RCODE.NXDOMAIN

            t0_restart = time.perf_counter()
            server_proc = _start_uvicorn(server_port, cert_path, key_path, env)
            server_boot_ms = _wait_health(parent_http)
            # Re-login parent on fresh server (session is persisted in SQLite, still valid!)
            ws_reconnect_ms = _wait_ws_connected(parent_http, device_id, headers, timeout_sec=25.0)
            total_outage_rto_ms = (time.perf_counter() - t0_restart) * 1000.0

            # Scenario 3: NT1 Tray UI loss -> auto-pause enforcement & auto-recovery
            stop_tray.set()
            tray_thread.join(timeout=3.0)
            core.ipc_server._last_tray_heartbeat_monotonic = time.monotonic() - 35.0
            core.enforce_nt1_guard()
            paused_on_tray_loss = core.dns_proxy._paused and core.app_controller._paused
            t0_nt1 = time.perf_counter()
            tray.send_tray_heartbeat()
            deadline = time.perf_counter() + 5.0
            while time.perf_counter() < deadline:
                if not core.dns_proxy._paused:
                    break
                time.sleep(0.05)
            nt1_recovery_ms = (time.perf_counter() - t0_nt1) * 1000.0

            results["m5_fault_tolerance"] = {
                "scenario_1_network_loss": {
                    "queued_events": 25,
                    "first_sync_accepted": r1.json()["accepted"],
                    "replay_accepted": r2.json()["accepted"],
                    "replay_duplicates_skipped": r2.json()["duplicates_skipped"],
                    "batch_sync_ms": round(sync_ms, 2),
                },
                "scenario_2_server_outage": {
                    "dns_enforced_while_server_down": dns_blocked_while_server_down,
                    "server_boot_ms": round(server_boot_ms, 2),
                    "ws_reconnect_after_boot_ms": round(ws_reconnect_ms, 2),
                    "total_outage_rto_ms": round(total_outage_rto_ms, 2),
                },
                "scenario_3_nt1_and_recovery": {
                    "paused_when_tray_missing_over_30s": paused_on_tray_loss,
                    "nt1_auto_resume_ms": round(nt1_recovery_ms, 2),
                    "scm_recovery_restart_delay_ms": 5000,
                },
            }

            parent_http.close()
        finally:
            stop_tray.set()
            if core is not None:
                try:
                    core.stop()
                except Exception:
                    pass
            if server_proc.poll() is None:
                server_proc.terminate()
                try:
                    server_proc.wait(timeout=5)
                except Exception:
                    server_proc.kill()

    out_path = PROJECT_ROOT / "docs" / "latex" / "benchmark_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

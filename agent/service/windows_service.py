"""
OGK Windows Service Orchestrator (Member A — `/agent/service/windows_service.py`).

Responsibilities:
1. Run under `LocalSystem` via `pywin32` (`win32serviceutil.ServiceFramework`) or foreground CLI.
2. Configure SCM Recovery Options (`sc failure OGKAgentService reset= 86400 actions= restart/5000/restart/5000/restart/10000`).
3. Orchestrate sub-components:
   - `LocalStore`: Load HMAC-verified cached policy from `C:\\ProgramData\\OGK\\agent_cache.db`
   - `DNSProxyServer`: Start UDP/TCP DNS proxy at `127.0.0.1:53`
   - `AppController`: Scan running processes + SHA-256 executable hashes
   - `TimeTracker`: Track screen time via `time.monotonic()` & 7x48 schedule matrix
   - `LocalIPCServer`: Serve `127.0.0.1:47891` for Tray UI (Member B)
   - Server Sync Worker: 60s `POST /api/v1/heartbeat`, WS `/ws/device/{id}`, batch `POST /api/v1/events/batch`
4. Anti-Stalkerware Rule (NT1):
   - NEVER hide this service or process.
   - Monitor Tray UI heartbeat via `LocalIPCServer`; if Tray UI cannot display its icon
     in the active user session (> 30s), pause stealth enforcement and report `tray_visible=false`.
5. Security (F5):
   - TLS 1.2+ with SHA-256 Certificate Pinning (`cert_pin_sha256`).
   - Automatic JWT refresh via `POST /api/v1/enroll/refresh`.
"""
from __future__ import annotations

import argparse
import asyncio
import atexit
import ctypes
import hashlib
import hmac
import json
import logging
import os
import platform
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import httpx
import websockets

from agent.service.app_controller import AppController
from agent.service.dns_proxy import DNSProxyServer
from agent.service.ipc_server import IPC_HOST, IPC_PORT, IPC_TOKEN_PATH, LocalIPCServer
from agent.service.local_store import DEFAULT_CACHE_PATH, LocalStore
from agent.service.time_tracker import TimeTracker, TimeTrackerSnapshot
from contracts.shared_schemas import (
    EventType,
    LocalIPCBlockNotice,
    LocalIPCStatusResponse,
    PolicyConfigPayload,
    RemoteCommandType,
    SignedPolicyEnvelope,
    TelemetryEventItem,
)

logger = logging.getLogger("ogk.agent.service")

try:
    import servicemanager  # type: ignore
    import win32event  # type: ignore
    import win32service  # type: ignore
    import win32serviceutil  # type: ignore

    HAS_PYWIN32 = True
except ImportError:
    HAS_PYWIN32 = False


# ---------------------------------------------------------------------------
# TLS 1.2+ Certificate Pinning & Windows Helpers
# ---------------------------------------------------------------------------
def verify_cert_pin(der_cert: bytes, expected_pin_sha256: str) -> bool:
    """Kiểm tra SHA-256 của chứng chỉ TLS (DER) có khớp pin đã cấu hình không."""
    if not expected_pin_sha256:
        return True
    actual = hashlib.sha256(der_cert).hexdigest().lower()
    expected = expected_pin_sha256.strip().lower().replace(":", "")
    return hmac.compare_digest(actual, expected)


def build_tls_ssl_context(
    cert_pin_sha256: Optional[str] = None,
    ca_file: Optional[str] = None,
) -> ssl.SSLContext:
    """Tạo SSLContext ép TLS 1.2+ (hỗ trợ self-signed lab cert khi có pinning)."""
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert_pin_sha256 and not ca_file:
        # Với cert tự ký phòng lab, xác thực bằng SHA-256 fingerprint thay vì system CA
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def check_remote_cert_pin(
    base_url: str,
    expected_pin_sha256: Optional[str],
    timeout: float = 5.0,
) -> bool:
    """Kết nối TLS thử tới Server và đối chiếu SHA-256 chứng chỉ trước khi truyền dữ liệu."""
    if not expected_pin_sha256:
        return True
    parsed = urlparse(base_url)
    if parsed.scheme.lower() != "https":
        return True

    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 443
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            der_cert = tls_sock.getpeercert(binary_form=True)
            if not der_cert:
                return False
            return verify_cert_pin(der_cert, expected_pin_sha256)


def compute_device_fingerprint() -> str:
    """Sinh mã định danh phần cứng SHA-256 cho thiết bị Windows."""
    raw = f"{platform.node()}|{platform.machine()}|{uuid.getnode()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def lock_windows_workstation() -> bool:
    """Khóa phiên màn hình Windows (vẫn giữ nút gọi khẩn cấp của OS theo NT6)."""
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.user32.LockWorkStation())
    except Exception as exc:
        logger.warning("LockWorkStation failed: %s", exc)
        return False


def configure_scm_recovery(service_name: str = "OGKAgentService") -> bool:
    """Cấu hình Windows SCM tự khởi động lại dịch vụ nếu bị dừng bất thường (F4/M5)."""
    if platform.system() != "Windows":
        return False
    try:
        res = subprocess.run(
            [
                "sc",
                "failure",
                service_name,
                "reset=",
                "86400",
                "actions=",
                "restart/5000/restart/5000/restart/10000",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0
    except OSError:
        return False


class WindowsDNSRedirector:
    """Automatically points active Windows adapters to 127.0.0.1 (and restores on exit)."""

    def __init__(self) -> None:
        self._modified_indices: list[int] = []
        self._active: bool = False

    @staticmethod
    def _is_admin() -> bool:
        if platform.system() != "Windows":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def enable(self) -> bool:
        if self._active or not self._is_admin():
            return False
        try:
            ps_find = (
                "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and "
                "$_.InterfaceDescription -notmatch 'Loopback|Virtual|Tailscale|TAP|VPN' } | "
                "Select-Object -ExpandProperty ifIndex"
            )
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_find],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            indices = [int(line.strip()) for line in res.stdout.splitlines() if line.strip().isdigit()]
            if not indices:
                return False

            applied: list[int] = []
            for idx in indices:
                # Set IPv4 DNS to 127.0.0.1 and IPv6 DNS to ::1 so ISP IPv6 DNS cannot bypass OGK
                cmd = (
                    f"Set-DnsClientServerAddress -InterfaceIndex {idx} "
                    f"-ServerAddresses ('127.0.0.1','::1')"
                )
                r = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", cmd],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if r.returncode == 0:
                    applied.append(idx)

            if applied:
                self._modified_indices = applied
                self._active = True
                subprocess.run(["ipconfig", "/flushdns"], capture_output=True, check=False)
                atexit.register(self.restore)
                logger.info(
                    "Windows DNS redirected to 127.0.0.1 on adapter indices %s (cache flushed)",
                    applied,
                )
                return True
        except Exception as exc:
            logger.warning("Auto Windows DNS redirect failed: %s", exc)
        return False

    def restore(self) -> None:
        if not self._active or not self._modified_indices:
            return
        indices = list(self._modified_indices)
        self._modified_indices.clear()
        self._active = False
        for idx in indices:
            try:
                subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-Command",
                        f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses",
                    ],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
            except Exception:
                pass
        try:
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, check=False)
        except Exception:
            pass
        logger.info("Restored Windows DNS back to automatic on adapter indices %s", indices)


# ---------------------------------------------------------------------------
# OGKServiceCore — Bộ điều phối trung tâm của Windows Service
# ---------------------------------------------------------------------------
class OGKServiceCore:
    """Platform-independent orchestrator coordinating all Member A service components."""

    def __init__(
        self,
        server_base_url: str = "https://127.0.0.1:8443",
        cert_pin_sha256: Optional[str] = None,
        db_path: Path = DEFAULT_CACHE_PATH,
        ipc_host: str = IPC_HOST,
        ipc_port: int = IPC_PORT,
        ipc_token_path: Path = IPC_TOKEN_PATH,
        dns_host: str = "127.0.0.1",
        dns_port: int = 53,
        upstream_dns: str = "8.8.8.8",
        heartbeat_interval_sec: float = 60.0,
        nt1_startup_grace_sec: float = 30.0,
        auto_configure_dns: bool = False,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.server_base_url = server_base_url.rstrip("/")
        self.cert_pin_sha256 = cert_pin_sha256
        self.heartbeat_interval_sec = heartbeat_interval_sec
        self.nt1_startup_grace_sec = nt1_startup_grace_sec
        self.auto_configure_dns = auto_configure_dns
        self._dns_redirector = WindowsDNSRedirector()

        self._stop_event = threading.Event()
        self._http_lock = threading.RLock()
        self._revoked_by_parent: bool = False
        self._started_monotonic: float = time.monotonic()
        self._offline_mode: bool = False
        self._last_snapshot: Optional[TimeTrackerSnapshot] = None
        self._was_locked: bool = False
        self._last_grace_notified: bool = False
        self._last_nt1_tray_visible: Optional[bool] = None
        self._active_policy: Optional[PolicyConfigPayload] = None
        self._threads: list[threading.Thread] = []

        # Khởi tạo 5 thành phần con
        self.local_store = LocalStore(db_path=db_path)
        self.time_tracker = TimeTracker()
        self.dns_proxy = DNSProxyServer(
            listen_host=dns_host,
            listen_port=dns_port,
            upstream_dns=upstream_dns,
            on_block_callback=self._on_block_notice,
            on_event_callback=self._on_telemetry_event,
        )
        self.app_controller = AppController(
            poll_interval_seconds=2.0,
            on_block_callback=self._on_block_notice,
            on_event_callback=self._on_telemetry_event,
        )
        self.ipc_server = LocalIPCServer(
            host=ipc_host,
            port=ipc_port,
            token_path=ipc_token_path,
            local_store=self.local_store,
            status_provider=self._build_ipc_status,
            request_forwarder=self._forward_child_request,
        )

        self._owns_http_client = http_client is None
        if http_client is not None:
            self._http = http_client
        else:
            ssl_ctx = build_tls_ssl_context(cert_pin_sha256=cert_pin_sha256)
            self._http = httpx.Client(
                base_url=self.server_base_url,
                timeout=10.0,
                verify=ssl_ctx if self.server_base_url.startswith("https://") else True,
            )

    # -------------------------------------------------------------------
    # Callbacks nối các module nội bộ
    # -------------------------------------------------------------------
    def _on_block_notice(self, notice: LocalIPCBlockNotice) -> None:
        self.ipc_server.push_block_notice(notice)
        try:
            self.local_store.increment_today_stat("today_blocked_count", 1)
        except Exception as exc:
            logger.debug("increment_today_stat error: %s", exc)

    def _on_telemetry_event(self, event: TelemetryEventItem) -> None:
        if event.device_id is None:
            event.device_id = self.local_store.get_device_id()
        if event.child_id is None:
            event.child_id = self.local_store.get_child_id()
        if self._active_policy is not None and event.policy_id is None:
            event.policy_id = self._active_policy.version

        self.local_store.enqueue_event(event)

        # Cập nhật thống kê cục bộ trong ngày cho màn hình "Hôm nay em đã dùng gì" (NT5)
        try:
            if event.type == EventType.APP_STOP and event.duration_sec > 0:
                self.local_store.increment_today_stat(
                    f"today_app:{event.subject}", event.duration_sec
                )
            elif event.type == EventType.DOMAIN_QUERY:
                self.local_store.increment_today_stat(f"today_domain:{event.subject}", 1)
        except Exception as exc:
            logger.debug("today stat update failed: %s", exc)

    def _build_ipc_status(self) -> LocalIPCStatusResponse:
        snap = self._last_snapshot or self.time_tracker.tick(
            is_user_idle=True, is_workstation_locked=False
        )
        device_id = self.local_store.get_device_id() or "unpaired"
        child_name = self.local_store.get_child_name() or "Em"
        last_sync_ts = self.local_store.get_last_sync_ts()
        policy_version = self._active_policy.version if self._active_policy else 1

        return LocalIPCStatusResponse(
            service_running=True,
            device_id=device_id,
            child_name=child_name,
            policy_version=policy_version,
            quota_used_seconds=snap.quota_used_seconds,
            quota_limit_seconds=snap.quota_limit_seconds,
            quota_remaining_seconds=snap.quota_remaining_seconds,
            is_locked=snap.is_locked,
            lock_reason=snap.lock_reason,
            in_grace_period=snap.in_grace_period,
            grace_remaining_seconds=snap.grace_remaining_seconds,
            offline_mode=self._offline_mode,
            last_sync_ts=last_sync_ts,
        )

    def _verify_pin_before_connect(self) -> None:
        if self.cert_pin_sha256 and self.server_base_url.startswith("https://"):
            if not check_remote_cert_pin(self.server_base_url, self.cert_pin_sha256):
                raise ConnectionError(
                    "TLS Certificate Pinning mismatch! Refusing connection to untrusted server."
                )

    def _auth_headers(self) -> Dict[str, str]:
        token = self.local_store.get_access_token() or ""
        return {"Authorization": f"Bearer {token}"}

    def _request_with_refresh(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Gửi HTTP request thread-safe với JWT và tự làm mới nếu access_token 15 phút hết hạn."""
        self._verify_pin_before_connect()
        extra_headers = kwargs.pop("headers", {})
        with self._http_lock:
            headers = {**extra_headers, **self._auth_headers()}
            resp = self._http.request(method, path, headers=headers, **kwargs)
            if resp.status_code == 401 and self.refresh_access_token():
                headers = {**extra_headers, **self._auth_headers()}
                resp = self._http.request(method, path, headers=headers, **kwargs)
            return resp

    # -------------------------------------------------------------------
    # Enrollment & Token Refresh (Mục 2 api_contract.md)
    # -------------------------------------------------------------------
    def enroll(
        self,
        pairing_code: str,
        child_name: str = "Em",
        device_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ghép đôi thiết bị lần đầu bằng mã 8 ký tự (Nghị định 13/2023)."""
        self.local_store.initialize()
        self._verify_pin_before_connect()

        payload = {
            "code": pairing_code.strip().upper(),
            "device_name": device_name or platform.node() or "OGK-WINDOWS-PC",
            "device_fingerprint": compute_device_fingerprint(),
            "os_version": f"{platform.system()} {platform.release()}",
        }
        resp = self._http.post("/api/v1/enroll/device", json=payload)
        resp.raise_for_status()
        data = resp.json()

        self.local_store.save_enrollment(
            device_id=data["device_id"],
            child_id=int(data["child_id"]),
            child_name=child_name,
            access_token=data["access_token"],
            refresh_token=data["refresh_token"],
            hmac_secret=data["hmac_secret"],
        )
        self.local_store.set_state("server_base_url", self.server_base_url)
        if self.cert_pin_sha256:
            self.local_store.set_state("cert_pin_sha256", self.cert_pin_sha256)
        self.dns_proxy.device_id = data["device_id"]
        self.dns_proxy.child_id = int(data["child_id"])
        self.app_controller.device_id = data["device_id"]
        self.app_controller.child_id = int(data["child_id"])

        self.sync_policy()
        return data

    def refresh_access_token(self) -> bool:
        """Đổi refresh_token lấy access_token mới (15 phút)."""
        device_id = self.local_store.get_device_id()
        refresh_token = self.local_store.get_refresh_token()
        if not device_id or not refresh_token:
            return False

        try:
            with self._http_lock:
                resp = self._http.post(
                    "/api/v1/enroll/refresh",
                    json={"device_id": device_id, "refresh_token": refresh_token},
                )
            if resp.status_code == 200:
                new_token = resp.json()["access_token"]
                self.local_store.update_access_token(new_token)
                logger.info("Refreshed device access_token successfully")
                return True
            if resp.status_code == 401:
                logger.warning("Device has been REVOKED by parent (401 on refresh)! Stopping enforcement and restoring DNS.")
                self._handle_device_revoked()
        except Exception as exc:
            logger.warning("Failed refreshing access_token: %s", exc)
        return False

    def _handle_device_revoked(self) -> None:
        """Parent revoked this device -> immediately unblock DNS/Apps, restore Windows DNS, and stop."""
        if self._revoked_by_parent:
            return
        self._revoked_by_parent = True
        self.dns_proxy.set_paused(True)
        self.app_controller.set_paused(True)
        self._dns_redirector.restore()
        self._stop_event.set()

    # -------------------------------------------------------------------
    # Policy Sync & HMAC Verification (Mục 3)
    # -------------------------------------------------------------------
    def apply_policy(self, policy: PolicyConfigPayload) -> None:
        """Cập nhật chính sách xuống toàn bộ các module thực thi."""
        self._active_policy = policy
        self.dns_proxy.update_policy(policy)
        self.app_controller.update_policy(policy)
        self.time_tracker.update_policy(policy)
        logger.info("Applied policy v%d for child_id=%d", policy.version, policy.child_id)

    def sync_policy(self) -> Optional[PolicyConfigPayload]:
        """Tải `SignedPolicyEnvelope` từ Server, kiểm tra HMAC-SHA256 và áp dụng."""
        child_id = self.local_store.get_child_id()
        hmac_secret = self.local_store.get_hmac_secret()
        if not child_id or not hmac_secret:
            return None

        resp = self._request_with_refresh("GET", f"/api/v1/policy/{child_id}")
        resp.raise_for_status()
        envelope = SignedPolicyEnvelope.model_validate(resp.json())

        # BẮT BUỘC verify HMAC-SHA256 trước khi lưu và áp dụng
        self.local_store.save_signed_policy(envelope, hmac_secret)
        self.apply_policy(envelope.policy)
        return envelope.policy

    # -------------------------------------------------------------------
    # Heartbeat, Batch Events, NT3 Request Forwarding (Mục 4, 6, 8)
    # -------------------------------------------------------------------
    def _forward_child_request(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        resp = self._request_with_refresh("POST", "/api/v1/requests", json=payload)
        resp.raise_for_status()
        return resp.json()

    def flush_event_batch(self) -> int:
        """Gửi các sự kiện trong hàng đợi offline lên `POST /api/v1/events/batch`."""
        batch = self.local_store.pop_event_batch(limit=100)
        if not batch:
            return 0

        payload = {"events": [e.model_dump(mode="json") for e in batch]}
        resp = self._request_with_refresh("POST", "/api/v1/events/batch", json=payload)
        resp.raise_for_status()
        self.local_store.mark_events_synced([e.idempotency_key for e in batch])
        return len(batch)

    def flush_offline_requests(self) -> int:
        """Gửi lại các yêu cầu NT3 của trẻ đã đệm khi mất mạng."""
        pending = self.ipc_server.peek_offline_requests()
        if not pending:
            return 0

        sent_count = 0
        all_items = self.ipc_server.pop_offline_requests()
        for item in all_items:
            body = {k: v for k, v in item.items() if k != "queued_at"}
            try:
                self._forward_child_request(body)
                sent_count += 1
            except Exception:
                # Nếu lỗi lại, giữ lại phần chưa gửi được
                self.ipc_server._buffer_offline_request(body)
                break
        return sent_count

    def is_nt1_tray_visible(self) -> bool:
        """Kiểm tra Tray UI có đang hiện không; cho phép thời gian khởi động ban đầu."""
        if self.ipc_server.is_tray_alive(timeout_seconds=30.0):
            return True
        if (time.monotonic() - self._started_monotonic) < self.nt1_startup_grace_sec:
            return True
        return False

    def enforce_nt1_guard(self) -> bool:
        """NT1 anti-stalkerware: Nếu Tray UI mất > 30s -> ngừng thực thi ngầm; mở lại ngay khi Tray hoạt động."""
        tray_ok = self.is_nt1_tray_visible()
        prev_ok = self._last_nt1_tray_visible
        self._last_nt1_tray_visible = tray_ok

        if not tray_ok:
            if prev_ok is not False:
                logger.warning("NT1 guard: Tray UI not visible > 30s; pausing stealth enforcement!")
            self.dns_proxy.set_paused(True)
            self.app_controller.set_paused(True)
        else:
            if prev_ok is False:
                logger.info("NT1 guard: Tray UI restored! Resuming DNS & App enforcement immediately.")
            if not self.time_tracker.is_paused():
                self.dns_proxy.set_paused(False)
                self.app_controller.set_paused(False)
        return tray_ok

    def send_heartbeat_once(self) -> Optional[Dict[str, Any]]:
        """Thực hiện 1 chu kỳ Heartbeat 60s + đối chiếu thời gian Server (M6) + đồng bộ lô."""
        device_id = self.local_store.get_device_id()
        if not device_id:
            return None

        tray_visible = self.enforce_nt1_guard()
        snap = self._last_snapshot or self.time_tracker.tick(
            is_user_idle=True, is_workstation_locked=False
        )
        policy_ver = self._active_policy.version if self._active_policy else 0

        body = {
            "device_id": device_id,
            "device_ts": datetime.now(timezone.utc).isoformat(),
            "policy_version": policy_ver,
            "quota_used_seconds": snap.quota_used_seconds,
            "agent_status": "paused_nt1" if not tray_visible else "active",
            "tray_visible": tray_visible,
        }

        try:
            resp = self._request_with_refresh("POST", "/api/v1/heartbeat", json=body)
            resp.raise_for_status()
            data = resp.json()
            self._offline_mode = False
            self.dns_proxy.set_offline_expired(False)

            server_ts = datetime.fromisoformat(data["server_ts"])
            self.local_store.update_last_sync_ts(server_ts)
            self.time_tracker.sync_server_clock(server_ts)

            if data.get("clock_skew_detected"):
                logger.warning(
                    "Server detected clock skew (%ss); corrected authoritative clock.",
                    data.get("skew_seconds"),
                )

            if data.get("policy_update_required"):
                self.sync_policy()

            for cmd in data.get("pending_commands", []):
                self.handle_remote_command(cmd)

            self.flush_event_batch()
            self.flush_offline_requests()
            return data
        except Exception as exc:
            logger.warning("Heartbeat failed (entering offline mode): %s", exc)
            self._offline_mode = True
            self._check_offline_expiry()
            return None

    def _check_offline_expiry(self) -> None:
        """Kiểm tra đã mất mạng quá `offline_expiry_days` ngày chưa (mục 4.3)."""
        if self._active_policy is None:
            return
        last_sync = self.local_store.get_last_sync_ts()
        if last_sync is None:
            return
        now_utc = self.time_tracker.authoritative_utc_now()
        last_utc = last_sync.astimezone(timezone.utc) if last_sync.tzinfo else last_sync.replace(tzinfo=timezone.utc)
        if (now_utc - last_utc) > timedelta(days=self._active_policy.offline_expiry_days):
            self.dns_proxy.set_offline_expired(True)

    # -------------------------------------------------------------------
    # Remote Commands (< 5s qua WebSocket hoặc qua Heartbeat)
    # -------------------------------------------------------------------
    def handle_remote_command(self, cmd_msg: Dict[str, Any]) -> str:
        """Thực thi lệnh khẩn từ phụ huynh (`LOCK_NOW`, `UNLOCK_NOW`, `ADD_15M`, `PURGE_CACHE`, `PAUSE_2H`, `SYNC_POLICY`)."""
        cmd_name = str(cmd_msg.get("command", "")).upper()
        payload = cmd_msg.get("payload") or {}
        logger.info("Executing remote command: %s", cmd_name)

        if cmd_name == RemoteCommandType.LOCK_NOW.value:
            reason = str(payload.get("reason") or "Phụ huynh đã yêu cầu khóa máy ngay.")
            self.time_tracker.force_lock(reason)
            self.dns_proxy.set_paused(False)
            self.app_controller.set_paused(False)
            self.dns_proxy.set_locked(True)
            self._last_snapshot = self.time_tracker.tick(is_user_idle=True, is_workstation_locked=False)
            self.ipc_server.push_block_notice(
                LocalIPCBlockNotice(
                    kind="schedule",
                    subject="lock_now",
                    reason=reason,
                    created_by=str(cmd_msg.get("issued_by") or "Phụ huynh"),
                    occurred_at=datetime.now(timezone.utc),
                )
            )
            # Khi Tray UI đang chạy: Màn hình khóa toàn màn hình + khóa DNS thực thi ngay (<1.5s)
            # mà không đẩy laptop vào Modern Standby (tránh rớt Wi-Fi/WebSocket & giữ khung NT3 Xin thêm giờ)
            if not self.ipc_server.is_tray_alive(timeout_seconds=15.0):
                lock_windows_workstation()
        elif cmd_name == RemoteCommandType.UNLOCK_NOW.value:
            self.time_tracker.force_unlock()
            self.dns_proxy.set_paused(False)
            self.app_controller.set_paused(False)
            self.dns_proxy.set_locked(False)
            self._last_snapshot = self.time_tracker.tick(is_user_idle=True, is_workstation_locked=False)
        elif cmd_name == RemoteCommandType.ADD_15M.value:
            minutes = int(payload.get("minutes", 15))
            self.time_tracker.grant_bonus_minutes(minutes)
            self.dns_proxy.set_locked(False)
            self._last_snapshot = self.time_tracker.tick(is_user_idle=True, is_workstation_locked=False)
            self._on_telemetry_event(
                TelemetryEventItem(
                    idempotency_key=f"override_{uuid.uuid4().hex[:16]}",
                    ts=datetime.now(timezone.utc),
                    type=EventType.OVERRIDE_GRANTED,
                    subject="daily_quota",
                    duration_sec=minutes * 60,
                )
            )
        elif cmd_name == RemoteCommandType.PURGE_CACHE.value:
            self.local_store.purge_local_cache()
        elif cmd_name == RemoteCommandType.PAUSE_2H.value:
            self.time_tracker.pause_for_hours(2.0)
            self.dns_proxy.set_locked(False)
            self.dns_proxy.set_paused(True)
            self.app_controller.set_paused(True)
            self._last_snapshot = self.time_tracker.tick(is_user_idle=True, is_workstation_locked=False)
        elif cmd_name == RemoteCommandType.SYNC_POLICY.value:
            self.sync_policy()

        return "executed"

    # -------------------------------------------------------------------
    # Background Loops & Lifecycle
    # -------------------------------------------------------------------
    def start(self, start_dns: bool = True, start_ws: bool = True) -> None:
        """Khởi động toàn bộ dịch vụ OGK Windows Service."""
        logger.info("OGKServiceCore starting (server=%s)", self.server_base_url)
        self._started_monotonic = time.monotonic()
        self._stop_event.clear()

        self.local_store.initialize()

        device_id = self.local_store.get_device_id()
        child_id = self.local_store.get_child_id()
        hmac_secret = self.local_store.get_hmac_secret()
        self.dns_proxy.device_id = device_id
        self.dns_proxy.child_id = child_id
        self.app_controller.device_id = device_id
        self.app_controller.child_id = child_id

        # Nạp chính sách cache đã verify HMAC ngay lập tức (offline-ready)
        if hmac_secret:
            cached_policy = self.local_store.load_verified_policy(hmac_secret)
            if cached_policy is not None:
                self.apply_policy(cached_policy)

        self.ipc_server.start()
        if start_dns:
            self.dns_proxy.start()
            if self.auto_configure_dns and self.dns_proxy.listen_port == 53:
                self._dns_redirector.enable()
        self.app_controller.start()

        tracker_thread = threading.Thread(
            target=self._tracker_loop, name="ogk-time-tracker", daemon=True
        )
        hb_thread = threading.Thread(
            target=self._heartbeat_loop, name="ogk-heartbeat", daemon=True
        )
        self._threads = [tracker_thread, hb_thread]
        tracker_thread.start()
        hb_thread.start()

        if start_ws and device_id:
            ws_thread = threading.Thread(
                target=self._ws_thread_entry, name="ogk-ws-client", daemon=True
            )
            self._threads.append(ws_thread)
            ws_thread.start()

    def _tracker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                prev_tray = self._last_nt1_tray_visible
                tray_now = self.enforce_nt1_guard()
                if prev_tray is False and tray_now is True:
                    # Immediately report restored Tray UI status to Dashboard
                    threading.Thread(target=self.send_heartbeat_once, daemon=True).start()

                snap = self.time_tracker.tick()
                self._last_snapshot = snap
                self.dns_proxy.set_locked(bool(snap.is_locked and tray_now))

                if snap.warning_minute_triggered is not None:
                    self.ipc_server.push_quota_warning(snap.warning_minute_triggered)
                    self._on_telemetry_event(
                        TelemetryEventItem(
                            idempotency_key=f"warn_{snap.warning_minute_triggered}_{uuid.uuid4().hex[:12]}",
                            ts=datetime.now(timezone.utc),
                            type=EventType.QUOTA_WARNING,
                            subject="daily_quota",
                            duration_sec=snap.quota_remaining_seconds,
                        )
                    )

                if snap.in_grace_period and not self._last_grace_notified:
                    self._last_grace_notified = True
                    self.ipc_server.push_quota_warning(0, in_grace_period=True)
                elif not snap.in_grace_period:
                    self._last_grace_notified = False

                if snap.is_locked and not self._was_locked:
                    self._was_locked = True
                    self._on_telemetry_event(
                        TelemetryEventItem(
                            idempotency_key=f"locked_{uuid.uuid4().hex[:16]}",
                            ts=datetime.now(timezone.utc),
                            type=EventType.LOCKED,
                            subject="daily_quota",
                            duration_sec=snap.quota_used_seconds,
                        )
                    )
                    if self.is_nt1_tray_visible():
                        self.ipc_server.push_block_notice(
                            LocalIPCBlockNotice(
                                kind="quota",
                                subject="daily_quota",
                                reason=snap.lock_reason or "Đã hết thời gian sử dụng.",
                                created_by="OGK TimeTracker",
                                occurred_at=datetime.now(timezone.utc),
                            )
                        )
                    if not self.ipc_server.is_tray_alive(timeout_seconds=15.0):
                        lock_windows_workstation()
                elif not snap.is_locked:
                    self._was_locked = False
            except Exception as exc:
                logger.exception("TimeTracker loop error: %s", exc)

            self._stop_event.wait(2.0)

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.send_heartbeat_once()
            except Exception as exc:
                logger.exception("Unexpected error in heartbeat loop (continuing): %s", exc)
            self._stop_event.wait(self.heartbeat_interval_sec)

    def _ws_thread_entry(self) -> None:
        asyncio.run(self._ws_listen_forever())

    async def _ws_listen_forever(self) -> None:
        backoff = 1.0
        while not self._stop_event.is_set():
            device_id = self.local_store.get_device_id()
            token = self.local_store.get_access_token()
            if not device_id or not token:
                await asyncio.sleep(2.0)
                continue

            ws_base = (
                self.server_base_url.replace("https://", "wss://", 1)
                .replace("http://", "ws://", 1)
            )
            ws_url = f"{ws_base}/ws/device/{device_id}?token={token}"
            ssl_ctx = (
                build_tls_ssl_context(self.cert_pin_sha256)
                if ws_url.startswith("wss://")
                else None
            )

            try:
                self._verify_pin_before_connect()
                async with websockets.connect(ws_url, ssl=ssl_ctx) as ws:
                    backoff = 1.0
                    logger.info("WebSocket connected to %s/ws/device/%s", ws_base, device_id)
                    while not self._stop_event.is_set():
                        try:
                            raw = await asyncio.wait_for(ws.recv(), timeout=20.0)
                        except asyncio.TimeoutError:
                            await ws.send(json.dumps({"type": "PING"}))
                            continue

                        msg = json.loads(raw)
                        if msg.get("type") == "REVOKED":
                            logger.warning("Received REVOKED notification over WebSocket — restoring DNS and stopping.")
                            self._handle_device_revoked()
                            return
                        if msg.get("type") == "COMMAND":
                            status_str = self.handle_remote_command(msg)
                            await ws.send(
                                json.dumps(
                                    {
                                        "type": "ACK",
                                        "command_id": msg["command_id"],
                                        "status": status_str,
                                    }
                                )
                            )
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                logger.warning("WebSocket disconnected (%s); refreshing token & reconnecting in %.0fs", exc, backoff)
                self.refresh_access_token()
                await asyncio.sleep(backoff)
                backoff = min(30.0, backoff * 2.0)

    def stop(self) -> None:
        """Gracefully shut down DNS proxy, flush offline event queue, and close resources."""
        logger.info("OGKServiceCore stopping...")
        self._stop_event.set()
        try:
            self.flush_event_batch()
        except Exception:
            pass
        self.app_controller.stop()
        self._dns_redirector.restore()
        self.dns_proxy.stop()
        self.ipc_server.stop()
        for t in self._threads:
            t.join(timeout=3.0)
        self._threads.clear()
        if self._owns_http_client:
            self._http.close()
        self.local_store.close()
        logger.info("OGKServiceCore stopped cleanly.")


# ---------------------------------------------------------------------------
# Windows SCM Service Wrapper
# ---------------------------------------------------------------------------
if HAS_PYWIN32:

    class OGKWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = "OGKAgentService"
        _svc_display_name_ = "OGK Companion Safety Service"
        _svc_description_ = (
            "OGK transparent parental companion service (NT1-NT6). "
            "Not stealth software; always paired with OGK Tray UI."
        )

        def __init__(self, args) -> None:
            win32serviceutil.ServiceFramework.__init__(self, args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            server_url = os.getenv("OGK_SERVER_URL")
            cert_pin = os.getenv("OGK_CERT_PIN_SHA256")
            if not server_url or not cert_pin:
                try:
                    tmp_store = LocalStore(db_path=DEFAULT_CACHE_PATH)
                    tmp_store.initialize()
                    server_url = server_url or tmp_store.get_state("server_base_url")
                    cert_pin = cert_pin or tmp_store.get_state("cert_pin_sha256")
                    tmp_store.close()
                except Exception:
                    pass
            self.core = OGKServiceCore(
                server_base_url=server_url or "https://127.0.0.1:8443",
                cert_pin_sha256=cert_pin,
                auto_configure_dns=True,
            )

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.core.stop()
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self) -> None:
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            configure_scm_recovery(self._svc_name_)
            self.core.start()
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)


def _cli_main() -> None:
    parser = argparse.ArgumentParser(description="OGK Windows Service CLI")
    parser.add_argument("--server", default="https://127.0.0.1:8443", help="OGK Server URL")
    parser.add_argument("--cert-pin", default=None, help="SHA-256 fingerprint of server TLS cert")
    parser.add_argument("--enroll", default=None, help="8-character pairing code from parent dashboard")
    parser.add_argument("--child-name", default="Em", help="Child display name")
    parser.add_argument("--foreground", "--run", dest="foreground", action="store_true", help="Run interactively without SCM")
    parser.add_argument(
        "--with-tray",
        action="store_true",
        help="Automatically launch the visible OGK Tray UI alongside foreground service (NT1)",
    )
    parser.add_argument(
        "--no-auto-dns",
        action="store_true",
        help="Skip automatic Windows DNS redirection to 127.0.0.1",
    )
    args, remaining = parser.parse_known_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.enroll:
        core = OGKServiceCore(server_base_url=args.server, cert_pin_sha256=args.cert_pin)
        result = core.enroll(args.enroll, child_name=args.child_name)
        print(f"Enrolled successfully! device_id={result['device_id']} child_id={result['child_id']}")
        core.stop()
        return

    if args.foreground:
        core = OGKServiceCore(
            server_base_url=args.server,
            cert_pin_sha256=args.cert_pin,
            auto_configure_dns=not args.no_auto_dns,
        )
        core.start()
        tray_proc: Optional[subprocess.Popen] = None
        if args.with_tray:
            dev_id = core.local_store.get_device_id()
            portal_url = f"{args.server.rstrip('/')}/child-view" + (f"?device={dev_id}" if dev_id else "")
            tray_proc = subprocess.Popen(
                [sys.executable, "-m", "agent.tray_ui.main_tray", "--portal-url", portal_url],
                cwd=_PROJECT_ROOT,
            )
            logger.info("Launched OGK Tray UI automatically (pid=%s, portal=%s)", tray_proc.pid, portal_url)
        # Register Windows console close handler so clicking red 'X' still restores Wi-Fi DNS
        _win_ctrl_handler = None
        if platform.system() == "Windows":
            try:
                _HANDLER_FUNC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)

                def _on_console_ctrl(_ctrl_type: int) -> bool:
                    core._dns_redirector.restore()
                    core._stop_event.set()
                    return False

                _win_ctrl_handler = _HANDLER_FUNC(_on_console_ctrl)
                ctypes.windll.kernel32.SetConsoleCtrlHandler(_win_ctrl_handler, True)
            except Exception:
                pass

        print("OGKServiceCore running in foreground. Press Ctrl+C to stop (DNS will auto-restore).")
        try:
            while not core._stop_event.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            if tray_proc is not None and tray_proc.poll() is None:
                tray_proc.terminate()
            core.stop()
        return

    if HAS_PYWIN32 and remaining:
        sys.argv = [sys.argv[0], *remaining]
        win32serviceutil.HandleCommandLine(OGKWindowsService)
    elif HAS_PYWIN32:
        win32serviceutil.HandleCommandLine(OGKWindowsService)
    else:
        print("pywin32 not installed. Use `--foreground` or install `agent/requirements.txt` on Windows.")


if __name__ == "__main__":
    _cli_main()

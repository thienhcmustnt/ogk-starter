"""
Local IPC Server (Member A <-> Member B Bridge — `/agent/service/ipc_server.py`).

Implements the local-only HTTP JSON protocol documented in `contracts/api_contract.md` Section 9:
- Binds strictly to `127.0.0.1:47891`.
- Authenticated by a random local token written to `C:\\ProgramData\\OGK\\ipc_token.txt`
  (ACL: SYSTEM/Admin Write, Users Read) sent in header `X-OGK-IPC-Token`.
- Endpoints:
  - `GET  /ipc/status`         -> returns `LocalIPCStatusResponse`
  - `GET  /ipc/notifications`  -> returns pending `LocalIPCBlockNotice` list (NT4 + quota warnings)
  - `POST /ipc/tray-heartbeat` -> Tray UI confirms visible icon every 10s (NT1)
  - `POST /ipc/request`        -> Forward child's NT3 request to Server (with offline queue fallback)
  - `GET  /ipc/today-summary`  -> Today's local usage for child's transparency window (NT5)
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import platform
import secrets
import subprocess
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from contracts.shared_schemas import (
    ChildRequestType,
    LocalIPCBlockNotice,
    LocalIPCStatusResponse,
    is_valid_nt2_subject,
)

if TYPE_CHECKING:
    from agent.service.local_store import LocalStore

logger = logging.getLogger("ogk.agent.ipc_server")

IPC_HOST = "127.0.0.1"
IPC_PORT = 47891
IPC_TOKEN_PATH = Path(r"C:\ProgramData\OGK\ipc_token.txt")
_OFFLINE_REQUESTS_STATE_KEY = "ipc_offline_child_requests"


class _OGKHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, ipc: "LocalIPCServer") -> None:
        self.ipc = ipc
        super().__init__(server_address, RequestHandlerClass)


class _IPCHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.debug("IPC HTTP: " + format, *args)

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        ipc: LocalIPCServer = self.server.ipc  # type: ignore[attr-defined]
        provided = self.headers.get("X-OGK-IPC-Token", "")
        if not provided or not hmac.compare_digest(provided.strip(), ipc.ipc_token):
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"detail": "Invalid or missing X-OGK-IPC-Token"},
            )
            return False
        return True

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        content_len = int(self.headers.get("Content-Length", "0") or "0")
        if content_len <= 0:
            return {}
        if content_len > 65536:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"detail": "Payload too large"})
            return None
        raw = self.rfile.read(content_len)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "Invalid JSON payload"})
            return None
        if not isinstance(data, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"detail": "JSON body must be an object"})
            return None
        return data

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_auth():
            return

        ipc: LocalIPCServer = self.server.ipc  # type: ignore[attr-defined]
        path = urlparse(self.path).path

        if path == "/ipc/status":
            status_obj = ipc.get_status()
            self._send_json(HTTPStatus.OK, status_obj.model_dump(mode="json"))
            return

        if path == "/ipc/notifications":
            notices = ipc.pop_notifications()
            self._send_json(
                HTTPStatus.OK,
                {
                    "notifications": [n.model_dump(mode="json") for n in notices],
                    "count": len(notices),
                },
            )
            return

        if path == "/ipc/today-summary":
            summary = ipc.get_today_summary()
            self._send_json(HTTPStatus.OK, summary)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"detail": f"Unknown IPC endpoint: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_auth():
            return

        ipc: LocalIPCServer = self.server.ipc  # type: ignore[attr-defined]
        path = urlparse(self.path).path

        if path == "/ipc/tray-heartbeat":
            body = self._read_json_body()
            if body is None:
                return
            tray_visible = bool(body.get("tray_visible", True))
            if tray_visible:
                ipc.record_tray_heartbeat()
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "tray_alive": ipc.is_tray_alive(),
                },
            )
            return

        if path == "/ipc/request":
            body = self._read_json_body()
            if body is None:
                return
            try:
                result = ipc.handle_child_request(body)
            except ValueError as exc:
                self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"detail": str(exc)})
                return
            status_code = HTTPStatus.ACCEPTED if result.get("queued_offline") else HTTPStatus.CREATED
            self._send_json(status_code, result)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"detail": f"Unknown IPC endpoint: {path}"})


class LocalIPCServer:
    """Bridge server running inside Windows Service for Tray UI communication."""

    def __init__(
        self,
        host: str = IPC_HOST,
        port: int = IPC_PORT,
        token_path: Path = IPC_TOKEN_PATH,
        local_store: Optional["LocalStore"] = None,
        status_provider: Optional[Callable[[], LocalIPCStatusResponse]] = None,
        request_forwarder: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        today_summary_provider: Optional[Callable[[], Dict[str, Any]]] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.token_path = token_path
        self.local_store = local_store
        self.status_provider = status_provider
        self.request_forwarder = request_forwarder
        self.today_summary_provider = today_summary_provider

        self.ipc_token = secrets.token_hex(24)
        self._lock = threading.Lock()
        self._last_tray_heartbeat_monotonic: float = 0.0
        self._pending_notices: List[LocalIPCBlockNotice] = []
        self._offline_requests: List[Dict[str, Any]] = []

        self._httpd: Optional[_OGKHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    # -------------------------------------------------------------------
    # Notifications & Tray Heartbeat (NT1 / NT4)
    # -------------------------------------------------------------------
    def push_block_notice(self, notice: LocalIPCBlockNotice) -> None:
        """Đưa một thông báo chặn (NT4) hoặc cảnh báo thời lượng vào hàng chờ Tray UI."""
        with self._lock:
            # Giới hạn tối đa 100 thông báo chờ tránh phình RAM nếu Tray chưa mở
            if len(self._pending_notices) >= 100:
                self._pending_notices.pop(0)
            self._pending_notices.append(notice)

    def push_quota_warning(self, minutes_remaining: int, in_grace_period: bool = False) -> None:
        """Tạo thông báo cảnh báo 10/5/1 phút hoặc ân hạn 60s cho Tray UI."""
        if in_grace_period:
            reason = (
                "Hết thời gian sử dụng hôm nay! Em có 60 giây ân hạn để lưu bài học trước khi máy khóa."
            )
        else:
            reason = f"Em còn {minutes_remaining} phút sử dụng máy tính hôm nay."
        self.push_block_notice(
            LocalIPCBlockNotice(
                kind="quota",
                subject="daily_quota",
                reason=reason,
                created_by="OGK TimeTracker",
                occurred_at=datetime.now(timezone.utc),
                can_request_unlock=True,
                can_report_false_positive=False,
            )
        )

    def pop_notifications(self) -> List[LocalIPCBlockNotice]:
        """Lấy và xóa toàn bộ thông báo đang chờ để Tray UI hiển thị."""
        with self._lock:
            items = list(self._pending_notices)
            self._pending_notices.clear()
        return items

    def record_tray_heartbeat(self) -> None:
        """Ghi nhận Tray UI vừa xác nhận đang hiển thị icon (NT1)."""
        with self._lock:
            self._last_tray_heartbeat_monotonic = time.monotonic()

    def is_tray_alive(self, timeout_seconds: float = 30.0) -> bool:
        """NT1 anti-stalkerware guard: True only if Tray UI checked in recently."""
        with self._lock:
            last_hb = self._last_tray_heartbeat_monotonic
        if last_hb == 0.0:
            return False
        return (time.monotonic() - last_hb) <= timeout_seconds

    # -------------------------------------------------------------------
    # Status & Today Summary (NT1 / NT5)
    # -------------------------------------------------------------------
    def get_status(self) -> LocalIPCStatusResponse:
        """Trả trạng thái hiện tại cho Tray UI (`GET /ipc/status`)."""
        if self.status_provider is not None:
            return self.status_provider()

        device_id = "unpaired"
        child_name = "Em"
        last_sync_ts: Optional[datetime] = None
        policy_version = 1
        quota_limit_seconds = 90 * 60

        if self.local_store is not None:
            try:
                device_id = self.local_store.get_device_id() or device_id
                child_name = self.local_store.get_child_name() or child_name
                last_sync_ts = self.local_store.get_last_sync_ts()
                env = self.local_store.load_signed_envelope()
                if env is not None:
                    policy_version = env.policy.version
                    is_weekend = datetime.now().weekday() >= 5
                    minutes = (
                        env.policy.weekend_quota_minutes
                        if is_weekend
                        else env.policy.weekday_quota_minutes
                    )
                    quota_limit_seconds = minutes * 60
            except Exception as exc:
                logger.warning("Failed reading status from LocalStore: %s", exc)

        return LocalIPCStatusResponse(
            service_running=True,
            device_id=device_id,
            child_name=child_name,
            policy_version=policy_version,
            quota_used_seconds=0,
            quota_limit_seconds=quota_limit_seconds,
            quota_remaining_seconds=quota_limit_seconds,
            is_locked=False,
            lock_reason=None,
            in_grace_period=False,
            grace_remaining_seconds=0,
            offline_mode=last_sync_ts is None,
            last_sync_ts=last_sync_ts,
        )

    def get_today_summary(self) -> Dict[str, Any]:
        """Trả thống kê sử dụng hôm nay cho màn hình 'Hôm nay em đã dùng gì' (NT5)."""
        if self.today_summary_provider is not None:
            return self.today_summary_provider()

        status = self.get_status()
        blocked_count = 0
        top_apps: List[Dict[str, Any]] = []
        top_domains: List[Dict[str, Any]] = []

        if self.local_store is not None and self.local_store._conn is not None:
            try:
                rows = self.local_store._conn.execute(
                    "SELECT key, value FROM kv_state WHERE key LIKE 'today_%';"
                ).fetchall()
                for row in rows:
                    k = row["key"]
                    v = int(row["value"])
                    if k == "today_blocked_count":
                        blocked_count = v
                    elif k.startswith("today_app:"):
                        top_apps.append(
                            {
                                "subject": k.split(":", 1)[1],
                                "duration_sec": v,
                                "total_duration_sec": v,
                            }
                        )
                    elif k.startswith("today_domain:"):
                        top_domains.append({"subject": k.split(":", 1)[1], "count": v})
            except Exception as exc:
                logger.warning("Failed reading today stats from LocalStore: %s", exc)

        top_apps.sort(key=lambda x: x["duration_sec"], reverse=True)
        top_domains.sort(key=lambda x: x["count"], reverse=True)

        return {
            "child_name": status.child_name,
            "total_duration_sec": status.quota_used_seconds,
            "quota_used_seconds": status.quota_used_seconds,
            "quota_limit_seconds": status.quota_limit_seconds,
            "quota_remaining_seconds": status.quota_remaining_seconds,
            "blocked_count": blocked_count,
            "top_apps": top_apps[:10],
            "top_domains": top_domains[:10],
            "pending_offline_requests": len(self.peek_offline_requests()),
            "nt2_guarantee": (
                "OGK chỉ ghi tên ứng dụng, tên miền và thời gian sử dụng — "
                "không đọc tin nhắn, không chụp màn hình, không ghi phím bấm."
            ),
        }

    # -------------------------------------------------------------------
    # Child NT3 Requests Forwarding + Offline Queue
    # -------------------------------------------------------------------
    def handle_child_request(self, raw_body: Dict[str, Any]) -> Dict[str, Any]:
        """Kiểm định yêu cầu NT3 từ trẻ và chuyển tiếp về Server (hoặc đệm offline)."""
        req_type_raw = str(raw_body.get("request_type", "")).strip()
        try:
            req_type = ChildRequestType(req_type_raw)
        except ValueError as exc:
            raise ValueError(
                "request_type phải là 'unlock_request' hoặc 'false_positive_report'"
            ) from exc

        subject = str(raw_body.get("subject", "")).strip().lower()
        if not is_valid_nt2_subject(subject):
            raise ValueError(
                "NT2 violation: subject chỉ được là tên miền hoặc tên tệp .exe, không chứa URL đầy đủ."
            )

        message = str(raw_body.get("message", "")).strip()
        if len(message) < 2 or len(message) > 500:
            raise ValueError("message phải có độ dài từ 2 đến 500 ký tự.")

        payload: Dict[str, Any] = {
            "request_type": req_type.value,
            "subject": subject,
            "message": message,
        }
        if req_type == ChildRequestType.UNLOCK_REQUEST:
            minutes = int(raw_body.get("requested_minutes", 15))
            payload["requested_minutes"] = max(5, min(120, minutes))

        if self.request_forwarder is not None:
            try:
                server_resp = self.request_forwarder(payload)
                return {
                    "accepted": True,
                    "queued_offline": False,
                    "request": payload,
                    "server_response": server_resp,
                }
            except Exception as exc:
                logger.warning("Forwarding NT3 request failed, buffering offline: %s", exc)

        self._buffer_offline_request(payload)
        return {
            "accepted": True,
            "queued_offline": True,
            "request": payload,
            "detail": "Đang mất kết nối Server; yêu cầu đã được lưu và sẽ tự động gửi khi có mạng.",
        }

    def _buffer_offline_request(self, payload: Dict[str, Any]) -> None:
        item = {**payload, "queued_at": datetime.now(timezone.utc).isoformat()}
        with self._lock:
            self._offline_requests.append(item)
            self._persist_offline_requests_locked()

    def peek_offline_requests(self) -> List[Dict[str, Any]]:
        """Xem các yêu cầu NT3 đang chờ gửi lên Server."""
        with self._lock:
            if not self._offline_requests and self.local_store is not None:
                try:
                    raw = self.local_store.get_state(_OFFLINE_REQUESTS_STATE_KEY)
                    if raw:
                        self._offline_requests = json.loads(raw)
                except Exception:
                    pass
            return list(self._offline_requests)

    def pop_offline_requests(self) -> List[Dict[str, Any]]:
        """Lấy và xóa hàng đợi yêu cầu NT3 offline để gửi lên Server khi có mạng."""
        with self._lock:
            items = list(self._offline_requests)
            self._offline_requests.clear()
            self._persist_offline_requests_locked()
            return items

    def _persist_offline_requests_locked(self) -> None:
        if self.local_store is not None and self.local_store._conn is not None:
            try:
                self.local_store.set_state(
                    _OFFLINE_REQUESTS_STATE_KEY,
                    json.dumps(self._offline_requests, ensure_ascii=False),
                )
            except Exception as exc:
                logger.warning("Failed persisting offline requests: %s", exc)

    # -------------------------------------------------------------------
    # Lifecycle & Token File Security
    # -------------------------------------------------------------------
    def _write_ipc_token_file(self) -> None:
        """Ghi `ipc_token` ra `C:\\ProgramData\\OGK\\ipc_token.txt` (Users=Read, SYSTEM/Admin=Full)."""
        self.token_path.parent.mkdir(parents=True, exist_ok=True)
        self.token_path.write_text(self.ipc_token, encoding="utf-8")

        if platform.system() != "Windows":
            return

        folder = os.path.normpath(str(self.token_path.parent))
        production_prefix = os.path.normpath(r"C:\ProgramData\OGK")
        if not folder.startswith(production_prefix):
            return

        try:
            subprocess.run(["icacls", str(self.token_path), "/inheritance:r"], capture_output=True, check=False)
            subprocess.run(["icacls", str(self.token_path), "/grant", "SYSTEM:F"], capture_output=True, check=False)
            subprocess.run(["icacls", str(self.token_path), "/grant", "Administrators:F"], capture_output=True, check=False)
            subprocess.run(["icacls", str(self.token_path), "/grant", "Users:R"], capture_output=True, check=False)
        except FileNotFoundError:
            logger.warning("icacls not found; skipping token ACL setup")

    def start(self) -> None:
        """Ghi `ipc_token` vào ProgramData và khởi chạy ThreadingHTTPServer trên 127.0.0.1."""
        if self._httpd is not None:
            return

        self._write_ipc_token_file()
        self._httpd = _OGKHTTPServer((self.host, self.port), _IPCHandler, self)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="ogk-local-ipc",
            daemon=True,
        )
        self._thread.start()
        logger.info("LocalIPCServer listening on http://%s:%d", self.host, self.port)

    def stop(self) -> None:
        """Dừng LocalIPCServer sạch sẽ."""
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        logger.info("LocalIPCServer stopped")

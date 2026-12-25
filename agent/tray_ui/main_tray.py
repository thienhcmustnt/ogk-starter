"""
OGK Transparent Child Tray UI (Member B — `/agent/tray_ui/main_tray.py`).

Runs in the child's normal Windows user session (NO Administrator privileges needed!).
Communicates with Windows Service over `http://127.0.0.1:47891` (`X-OGK-IPC-Token`),
with an optional `--mock` local server mode so Member B can run and test independently
before Member A's Windows Service is running.

Mandatory Transparency Features (NT1, NT2, NT3, NT4, NT5, NT6):
1. Always-visible System Tray Icon (`pystray`) — if icon creation fails, exit with
   RuntimeError so the Service knows Tray UI is not visible (anti-stalkerware NT1).
2. Send `POST /ipc/tray-heartbeat` every 10 seconds to prove visibility to Service.
3. Poll `GET /ipc/status` and `GET /ipc/notifications`.
4. Popup Windows (`tkinter`):
   - **Block Explanation Dialog (NT4):** Shows blocked app/domain, `reason`, `created_by`,
     and two buttons: "Xin thêm giờ" (`unlock_request`) and "Em nghĩ trang này bị chặn nhầm"
     (`false_positive_report`) calling `POST /ipc/request`.
   - **Quota Warning Popup (F1):** Alerts at 10, 5, and 1 minute remaining + live 60s grace countdown.
   - **"Hôm nay em đã dùng gì" (NT5):** Simple kid-friendly view of today's apps & time.
   - **"Ứng dụng này ghi nhận gì về em" (NT1/NT2):** Elementary-school language explanation
     reassuring the child that OGK NEVER reads messages, keystrokes, or screenshots.
   - **Emergency Info Banner/Dialog (NT6):** Always displays National Child Protection Hotline `111`
     and rescue numbers `113 / 114 / 115` + protected education portals.
"""
from __future__ import annotations

import argparse
import ctypes
import http.server
import json
import logging
import os
import queue
import secrets
import socketserver
import sys
import tempfile
import threading
import time
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import tkinter as tk
from tkinter import messagebox, ttk

import httpx
from PIL import Image, ImageDraw
import pystray

_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from contracts.shared_schemas import (  # noqa: E402
    LocalIPCBlockNotice,
    LocalIPCStatusResponse,
    NT6_EMERGENCY_HOTLINES,
    NT6_IMMUTABLE_WHITELIST_DOMAINS,
    is_valid_nt2_subject,
)

logger = logging.getLogger("ogk.tray_ui")

IPC_BASE_URL = "http://127.0.0.1:47891"
IPC_TOKEN_PATH = Path(r"C:\ProgramData\OGK\ipc_token.txt")
DEFAULT_CHILD_PORTAL_URL = "http://127.0.0.1:8000/child-view"

HEARTBEAT_INTERVAL_SEC = 10.0
STATUS_POLL_INTERVAL_SEC = 1.5
NOTIF_POLL_INTERVAL_SEC = 1.5
GRACE_POLL_INTERVAL_SEC = 1.0
WARNING_THRESHOLDS_MIN = (10, 5, 1)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_local_time(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone().strftime("%H:%M:%S · %d/%m/%Y")


def _sanitize_nt2_subject(raw_subject: str) -> str:
    cleaned = raw_subject.strip().lower()
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0].rstrip(".")
    if not is_valid_nt2_subject(cleaned):
        raise ValueError("Chỉ nhập tên miền (VD: olm.vn), tên file .exe (VD: chrome.exe) hoặc daily_quota.")
    return cleaned


def _format_mm_ss(total_seconds: int) -> str:
    sec = max(0, int(total_seconds))
    mins, rem = divmod(sec, 60)
    hours, mins = divmod(mins, 60)
    if hours > 0:
        return f"{hours}g {mins:02d}p"
    return f"{mins:02d}:{rem:02d}"


def _enable_windows_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _create_tray_icon_image(state_name: str = "active") -> Image.Image:
    """Render a crisp 64x64 companion shield icon so OGK is always visibly recognizable (NT1)."""
    palette = {
        "active": ("#059669", "#d1fae5", "#065f46"),   # Emerald green
        "warning": ("#d97706", "#fef3c7", "#92400e"),  # Amber warning/grace
        "locked": ("#e11d48", "#ffe4e6", "#9f1239"),   # Rose locked
        "offline": ("#475569", "#e2e8f0", "#1e293b"),  # Slate disconnected
    }
    outer, inner, accent = palette.get(state_name, palette["active"])
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Rounded shield badge
    draw.rounded_rectangle([4, 4, 60, 60], radius=16, fill=outer)
    draw.rounded_rectangle([10, 10, 54, 54], radius=12, fill=inner)
    # Friendly eyes + smile representing the companion shield
    draw.ellipse([20, 22, 27, 29], fill=accent)
    draw.ellipse([37, 22, 44, 29], fill=accent)
    draw.arc([21, 28, 43, 44], start=15, end=165, fill=accent, width=4)
    return img


# ---------------------------------------------------------------------------
# Embedded Local Mock IPC Server (for standalone Member B testing / demo)
# ---------------------------------------------------------------------------
class MockIPCState:
    """In-memory mock state simulating Member A's LocalIPCServer."""

    def __init__(self, token: str) -> None:
        self.token = token
        self.lock = threading.Lock()
        self.device_id = "dev_mock_kid_01"
        self.child_name = "Bé Minh (Mock Demo)"
        self.policy_version = 1
        self.quota_limit_seconds = 90 * 60
        self.quota_used_seconds = 35 * 60
        self.is_locked = False
        self.lock_reason: Optional[str] = None
        self.in_grace_period = False
        self.grace_remaining_seconds = 0
        self.offline_mode = False
        self.last_tray_heartbeat_ts: Optional[datetime] = None
        self.notifications: List[Dict[str, Any]] = []
        self.submitted_requests: List[Dict[str, Any]] = []
        self._last_tick = time.monotonic()

    def _tick(self) -> None:
        now = time.monotonic()
        elapsed = int(now - self._last_tick)
        if elapsed < 1:
            return
        self._last_tick = now

        if self.in_grace_period:
            self.grace_remaining_seconds = max(0, self.grace_remaining_seconds - elapsed)
            if self.grace_remaining_seconds == 0:
                self.in_grace_period = False
                self.is_locked = True
                self.lock_reason = "Đã hết thời gian ân hạn lưu bài 60 giây."
        elif not self.is_locked:
            self.quota_used_seconds = min(self.quota_limit_seconds, self.quota_used_seconds + elapsed)
            if self.quota_used_seconds >= self.quota_limit_seconds:
                self.in_grace_period = True
                self.grace_remaining_seconds = 60

    def get_status_dict(self) -> Dict[str, Any]:
        with self.lock:
            self._tick()
            remaining = max(0, self.quota_limit_seconds - self.quota_used_seconds)
            return LocalIPCStatusResponse(
                service_running=True,
                device_id=self.device_id,
                child_name=self.child_name,
                policy_version=self.policy_version,
                quota_used_seconds=self.quota_used_seconds,
                quota_limit_seconds=self.quota_limit_seconds,
                quota_remaining_seconds=remaining,
                is_locked=self.is_locked,
                lock_reason=self.lock_reason,
                in_grace_period=self.in_grace_period,
                grace_remaining_seconds=self.grace_remaining_seconds,
                offline_mode=self.offline_mode,
                last_sync_ts=_utc_now(),
            ).model_dump(mode="json")

    def pop_notifications(self) -> List[Dict[str, Any]]:
        with self.lock:
            items = list(self.notifications)
            self.notifications.clear()
            return items

    def push_notice(self, kind: str, subject: str, reason: str, created_by: str) -> None:
        notice = LocalIPCBlockNotice(
            kind=kind,
            subject=subject,
            reason=reason,
            created_by=created_by,
            occurred_at=_utc_now(),
            can_request_unlock=True,
            can_report_false_positive=(kind in ("domain", "app")),
        )
        with self.lock:
            self.notifications.append(notice.model_dump(mode="json"))

    def simulate_warning_remaining(self, minutes_left: int) -> None:
        with self.lock:
            self.is_locked = False
            self.lock_reason = None
            self.in_grace_period = False
            self.grace_remaining_seconds = 0
            self.quota_used_seconds = max(0, self.quota_limit_seconds - (minutes_left * 60 - 2))
            self._last_tick = time.monotonic()

    def simulate_grace_period(self, seconds: int = 60) -> None:
        with self.lock:
            self.is_locked = False
            self.lock_reason = None
            self.quota_used_seconds = self.quota_limit_seconds
            self.in_grace_period = True
            self.grace_remaining_seconds = seconds
            self._last_tick = time.monotonic()

    def simulate_lock(self, reason: str = "Ba mẹ tạm khóa thiết bị để nghỉ ngơi.") -> None:
        with self.lock:
            self.in_grace_period = False
            self.grace_remaining_seconds = 0
            self.is_locked = True
            self.lock_reason = reason

    def record_request(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            req_id = len(self.submitted_requests) + 1
            entry = {"id": req_id, "status": "pending", "created_at": _utc_now().isoformat(), **payload}
            self.submitted_requests.append(entry)
            return entry

    def get_today_summary(self) -> Dict[str, Any]:
        with self.lock:
            self._tick()
            remaining = max(0, self.quota_limit_seconds - self.quota_used_seconds)
            return {
                "child_name": self.child_name,
                "date": _utc_now().date().isoformat(),
                "total_duration_sec": self.quota_used_seconds,
                "quota_limit_seconds": self.quota_limit_seconds,
                "quota_remaining_seconds": remaining,
                "blocked_count": 2,
                "top_apps": [
                    {"subject": "chrome.exe", "total_duration_sec": 1320, "count": 3},
                    {"subject": "winword.exe", "total_duration_sec": 780, "count": 1},
                ],
                "top_domains": [
                    {"subject": "olm.vn", "total_duration_sec": 900, "count": 14},
                    {"subject": "vi.wikipedia.org", "total_duration_sec": 420, "count": 6},
                ],
            }


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def start_mock_ipc_server(host: str = "127.0.0.1", port: int = 47891) -> Tuple[_ThreadedHTTPServer, MockIPCState, str]:
    """Start an embedded local HTTP mock server implementing Section 9 of api_contract.md."""
    token = secrets.token_hex(24)
    state = MockIPCState(token)

    class MockHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.debug("MockIPC: " + format, *args)

        def _send_json(self, code: int, body: Any) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            if self.headers.get("X-OGK-IPC-Token") != state.token:
                self._send_json(401, {"detail": "Invalid or missing X-OGK-IPC-Token"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorized():
                return
            path = self.path.split("?")[0]
            if path == "/ipc/status":
                self._send_json(200, state.get_status_dict())
            elif path == "/ipc/notifications":
                self._send_json(200, state.pop_notifications())
            elif path == "/ipc/today-summary":
                self._send_json(200, state.get_today_summary())
            else:
                self._send_json(404, {"detail": "Unknown IPC endpoint"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorized():
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"detail": "Invalid JSON"})
                return

            path = self.path.split("?")[0]
            if path == "/ipc/tray-heartbeat":
                with state.lock:
                    state.last_tray_heartbeat_ts = _utc_now()
                self._send_json(200, {"status": "ok", "tray_visible": True})
            elif path == "/ipc/request":
                req_type = payload.get("request_type", "")
                subject = str(payload.get("subject", "")).strip().lower()
                message = str(payload.get("message", "")).strip()
                if req_type not in ("unlock_request", "false_positive_report"):
                    self._send_json(422, {"detail": "Invalid request_type"})
                    return
                if not is_valid_nt2_subject(subject):
                    self._send_json(422, {"detail": "NT2 violation on subject"})
                    return
                if len(message) < 2:
                    self._send_json(422, {"detail": "Message too short"})
                    return
                entry = state.record_request(payload)
                self._send_json(201, entry)
            else:
                self._send_json(404, {"detail": "Unknown IPC endpoint"})

    try:
        server = _ThreadedHTTPServer((host, port), MockHandler)
    except OSError:
        server = _ThreadedHTTPServer((host, 0), MockHandler)

    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, name="ogk-mock-ipc", daemon=True)
    thread.start()
    base_url = f"http://{host}:{actual_port}"
    return server, state, base_url


# ---------------------------------------------------------------------------
# OGKTrayApp: Main Transparent User-Session Client
# ---------------------------------------------------------------------------
class OGKTrayApp:
    """User-session Tray UI client communicating with LocalIPCServer."""

    def __init__(
        self,
        ipc_base_url: str = IPC_BASE_URL,
        token_path: Path = IPC_TOKEN_PATH,
        mock_mode: bool = False,
        child_portal_url: str = DEFAULT_CHILD_PORTAL_URL,
        http_transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.ipc_base_url = ipc_base_url.rstrip("/")
        self.token_path = Path(token_path)
        self.mock_mode = mock_mode or os.getenv("OGK_TRAY_MOCK", "").lower() in ("1", "true", "yes")
        self.child_portal_url = child_portal_url
        self._http_transport = http_transport
        self._ipc_token: Optional[str] = None

        self._stop_event = threading.Event()
        self._ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._tk_root: Optional[tk.Tk] = None
        self._tk_thread_id: Optional[int] = None
        self._icon: Optional[pystray.Icon] = None
        self._icon_state_name: str = "offline"

        # State tracking for alerts & deduplication
        self._last_status: Optional[LocalIPCStatusResponse] = None
        self._alerted_thresholds: set[int] = set()
        self._was_locked: bool = False
        self._recent_notice_times: Dict[Tuple[str, str], float] = {}

        # Active singleton windows to avoid duplicate dialogs
        self._grace_window: Optional[tk.Toplevel] = None
        self._grace_label: Optional[tk.Label] = None
        self._grace_bar: Optional[ttk.Progressbar] = None
        self._grace_remaining_local: int = 0
        self._grace_total_local: int = 60
        self._lock_overlay: Optional[tk.Toplevel] = None
        self._lock_reason_label: Optional[tk.Label] = None
        self._lock_feedback_label: Optional[tk.Label] = None

        self._records_dialog: Optional[tk.Toplevel] = None
        self._today_dialog: Optional[tk.Toplevel] = None
        self._emergency_dialog: Optional[tk.Toplevel] = None

        # Mock server handles (only used when mock_mode=True)
        self._mock_server: Optional[_ThreadedHTTPServer] = None
        self._mock_state: Optional[MockIPCState] = None

    # ------------------------------------------------------------------
    # Token & HTTP IPC Client Helpers
    # ------------------------------------------------------------------
    def load_ipc_token(self) -> str:
        """Read local IPC token generated by OGK Windows Service."""
        if not self.token_path.exists():
            raise FileNotFoundError(
                f"Không tìm thấy tệp IPC token tại {self.token_path}. "
                "Hãy đảm bảo OGK Windows Service đang chạy (hoặc chạy với --mock để thử nghiệm độc lập)."
            )
        token = self.token_path.read_text(encoding="utf-8").strip()
        if not token:
            raise ValueError(f"IPC token tại {self.token_path} bị rỗng.")
        self._ipc_token = token
        return token

    def _ensure_token(self) -> str:
        if self._ipc_token:
            return self._ipc_token
        return self.load_ipc_token()

    def _create_http_client(self) -> httpx.Client:
        kwargs: Dict[str, Any] = {"base_url": self.ipc_base_url, "timeout": 5.0}
        if self._http_transport is not None:
            kwargs["transport"] = self._http_transport
        return httpx.Client(**kwargs)

    def _ipc_headers(self) -> Dict[str, str]:
        return {"X-OGK-IPC-Token": self._ensure_token()}

    def _setup_mock_backend_if_needed(self) -> None:
        if not self.mock_mode or self._mock_server is not None:
            return
        server, mock_state, base_url = start_mock_ipc_server()
        self._mock_server = server
        self._mock_state = mock_state
        self.ipc_base_url = base_url

        mock_token_path = Path(tempfile.gettempdir()) / "ogk_mock_ipc_token.txt"
        mock_token_path.write_text(mock_state.token, encoding="utf-8")
        self.token_path = mock_token_path
        self._ipc_token = mock_state.token
        logger.info("Started embedded Mock IPC Server at %s (token file: %s)", base_url, mock_token_path)

    # ------------------------------------------------------------------
    # IPC Endpoints (contracts/api_contract.md Section 9)
    # ------------------------------------------------------------------
    def send_tray_heartbeat(self) -> bool:
        """Send POST /ipc/tray-heartbeat every 10s so Service knows Tray UI is visible (NT1)."""
        payload = {
            "tray_visible": True,
            "pid": os.getpid(),
            "ts": _utc_now().isoformat(),
        }
        with self._create_http_client() as client:
            resp = client.post("/ipc/tray-heartbeat", json=payload, headers=self._ipc_headers())
            resp.raise_for_status()
            return True

    def poll_status(self) -> LocalIPCStatusResponse:
        """Call `GET /ipc/status` with `X-OGK-IPC-Token`."""
        with self._create_http_client() as client:
            resp = client.get("/ipc/status", headers=self._ipc_headers())
            resp.raise_for_status()
            status_obj = LocalIPCStatusResponse.model_validate(resp.json())
            self._last_status = status_obj
            return status_obj

    def poll_notifications(self) -> List[LocalIPCBlockNotice]:
        """Call `GET /ipc/notifications` and parse pending `LocalIPCBlockNotice` events."""
        with self._create_http_client() as client:
            resp = client.get("/ipc/notifications", headers=self._ipc_headers())
            resp.raise_for_status()
            data = resp.json()
            raw_items = data.get("notifications", []) if isinstance(data, dict) else data
            if not isinstance(raw_items, list):
                return []
            return [LocalIPCBlockNotice.model_validate(item) for item in raw_items]

    def submit_child_request(
        self,
        request_type: str,
        subject: str,
        message: str,
        requested_minutes: int = 15,
    ) -> Dict[str, Any]:
        """Forward child's NT3 request via `POST /ipc/request`."""
        clean_subject = _sanitize_nt2_subject(subject)
        clean_message = message.strip()
        if len(clean_message) < 2:
            raise ValueError("Em hãy viết lời nhắn dài hơn một chút để ba mẹ dễ hiểu nhé (ít nhất 2 ký tự).")

        payload = {
            "request_type": request_type,
            "subject": clean_subject,
            "message": clean_message,
            "requested_minutes": requested_minutes if request_type == "unlock_request" else None,
        }
        with self._create_http_client() as client:
            resp = client.post("/ipc/request", json=payload, headers=self._ipc_headers())
            resp.raise_for_status()
            return resp.json()

    def fetch_today_summary(self) -> Dict[str, Any]:
        """Call `GET /ipc/today-summary` for the kid-friendly usage report (NT5)."""
        with self._create_http_client() as client:
            resp = client.get("/ipc/today-summary", headers=self._ipc_headers())
            resp.raise_for_status()
            return resp.json()

    # ------------------------------------------------------------------
    # Thread-Safe UI Dispatch Helpers
    # ------------------------------------------------------------------
    def _dispatch_ui(self, fn: Callable[[], None]) -> None:
        if self._tk_root is not None and threading.get_ident() == self._tk_thread_id:
            fn()
        else:
            self._ui_queue.put(fn)

    def _drain_ui_queue(self) -> None:
        if self._tk_root is None:
            return
        if self._stop_event.is_set():
            self._tk_root.quit()
            return
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception as exc:
                logger.exception("Error executing Tray UI action: %s", exc)
        if not self._stop_event.is_set():
            self._tk_root.after(150, self._drain_ui_queue)

    def _make_window(self, title: str, width: int = 480, height: int = 420, topmost: bool = False) -> tk.Toplevel:
        if self._tk_root is None:
            _enable_windows_dpi_awareness()
            self._tk_root = tk.Tk()
            self._tk_root.withdraw()
            self._tk_thread_id = threading.get_ident()
        win = tk.Toplevel(self._tk_root)
        win.title(title)
        win.configure(bg="#f8fafc")
        win.resizable(True, True)
        if topmost:
            win.attributes("-topmost", True)

        # Center on screen
        win.update_idletasks()
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        x = max(20, (sw - width) // 2)
        y = max(20, (sh - height) // 2)
        win.geometry(f"{width}x{height}+{x}+{y}")
        win.lift()
        win.focus_force()
        return win

    # ------------------------------------------------------------------
    # Popup 1: NT4 Block Explanation + NT3 Child Request Buttons
    # ------------------------------------------------------------------
    def show_block_explanation_popup(self, notice: LocalIPCBlockNotice) -> None:
        """
        Display friendly Vietnamese explanation window (NT4):
        - Tên ứng dụng / trang web: `notice.subject`
        - Lý do chặn: `notice.reason`
        - Người đặt luật: `notice.created_by`
        - Nút 1: "Xin thêm giờ" -> POST /ipc/request (unlock_request)
        - Nút 2: "Em nghĩ trang này bị chặn nhầm" -> POST /ipc/request (false_positive_report)
        """
        self._dispatch_ui(lambda: self._render_block_explanation_popup(notice))

    def _render_block_explanation_popup(self, notice: LocalIPCBlockNotice) -> None:
        kind_labels = {
            "domain": ("Trang web đang tạm khóa", "#e11d48"),
            "app": ("Ứng dụng đang tạm khóa", "#d97706"),
            "quota": ("Đã hết thời gian sử dụng hôm nay", "#4338ca"),
            "schedule": ("Ngoài khung giờ sử dụng máy", "#0369a1"),
        }
        header_text, header_bg = kind_labels.get(notice.kind, ("Thông báo từ OGK", "#334155"))

        win = self._make_window(f"OGK — {header_text}", width=520, height=470, topmost=True)

        # Top colored banner
        banner = tk.Frame(win, bg=header_bg, padx=18, pady=14)
        banner.pack(fill="x")
        tk.Label(
            banner,
            text=header_text,
            bg=header_bg,
            fg="white",
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            banner,
            text="OGK luôn giải thích rõ lý do theo quy định minh bạch (NT4)",
            bg=header_bg,
            fg="#f1f5f9",
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        body = tk.Frame(win, bg="#f8fafc", padx=18, pady=14)
        body.pack(fill="both", expand=True)

        # Details Card
        card = tk.Frame(body, bg="white", highlightbackground="#cbd5e1", highlightthickness=1, padx=14, pady=12)
        card.pack(fill="x")

        local_time = _format_local_time(notice.occurred_at)
        details = [
            ("Đối tượng:", notice.subject),
            ("Lý do (NT4):", notice.reason),
            ("Người đặt luật:", notice.created_by),
            ("Thời điểm:", local_time),
        ]
        for label_txt, val_txt in details:
            row = tk.Frame(card, bg="white")
            row.pack(fill="x", pady=3)
            tk.Label(row, text=label_txt, bg="white", fg="#475569", font=("Segoe UI", 9, "bold"), width=15, anchor="nw").pack(side="left")
            tk.Label(
                row,
                text=val_txt,
                bg="white",
                fg="#0f172a",
                font=("Segoe UI", 10 if label_txt == "Đối tượng:" else 9, "bold" if label_txt == "Đối tượng:" else "normal"),
                wraplength=320,
                justify="left",
                anchor="w",
            ).pack(side="left", fill="x", expand=True)

        # Kid message input (NT3)
        tk.Label(
            body,
            text="Em có thể gửi lời nhắn trực tiếp tới ba mẹ (NT3):",
            bg="#f8fafc",
            fg="#1e293b",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(12, 4))

        msg_var = tk.StringVar(
            value=(
                "Con đang làm dở bài tập, ba mẹ cho con xin thêm 15 phút ạ!"
                if notice.kind in ("quota", "schedule")
                else f"Em nghĩ {notice.subject} dùng cho việc học, ba mẹ xem giúp em nhé!"
            )
        )
        msg_entry = tk.Entry(body, textvariable=msg_var, font=("Segoe UI", 10), relief="solid", bd=1)
        msg_entry.pack(fill="x", ipady=5)

        feedback_lbl = tk.Label(body, text="", bg="#f8fafc", fg="#047857", font=("Segoe UI", 9), wraplength=470, justify="left")
        feedback_lbl.pack(fill="x", pady=(6, 0))

        def _send_nt3(req_type: str) -> None:
            btn_unlock.config(state="disabled")
            btn_fp.config(state="disabled")
            feedback_lbl.config(fg="#475569", text="Đang gửi lời nhắn tới ba mẹ...")

            def _worker() -> None:
                try:
                    self.submit_child_request(
                        request_type=req_type,
                        subject=notice.subject,
                        message=msg_var.get(),
                        requested_minutes=15,
                    )
                    self._dispatch_ui(
                        lambda: win.winfo_exists()
                        and feedback_lbl.config(
                            fg="#047857",
                            text="Đã gửi thành công! Ba mẹ sẽ nhận được ngay (hoặc tự đồng bộ khi có mạng).",
                        )
                    )
                except Exception as exc:
                    self._dispatch_ui(
                        lambda err=str(exc): (
                            win.winfo_exists()
                            and (
                                feedback_lbl.config(fg="#be123c", text=f"Chưa gửi được: {err}"),
                                btn_unlock.config(state="normal" if notice.can_request_unlock else "disabled"),
                                btn_fp.config(state="normal" if notice.can_report_false_positive else "disabled"),
                            )
                        )
                    )

            threading.Thread(target=_worker, daemon=True).start()

        btn_row = tk.Frame(body, bg="#f8fafc")
        btn_row.pack(fill="x", pady=(10, 6))

        btn_unlock = tk.Button(
            btn_row,
            text="Xin thêm giờ (+15 phút)",
            bg="#4338ca",
            fg="white",
            activebackground="#3730a3",
            activeforeground="white",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=7,
            relief="flat",
            state="normal" if notice.can_request_unlock else "disabled",
            command=lambda: _send_nt3("unlock_request"),
        )
        btn_unlock.pack(side="left", padx=(0, 8))

        btn_fp = tk.Button(
            btn_row,
            text="Em nghĩ trang này bị chặn nhầm",
            bg="#0284c7",
            fg="white",
            activebackground="#0369a1",
            activeforeground="white",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=7,
            relief="flat",
            state="normal" if notice.can_report_false_positive else "disabled",
            command=lambda: _send_nt3("false_positive_report"),
        )
        btn_fp.pack(side="left", padx=(0, 8))

        tk.Button(
            btn_row,
            text="Đóng",
            bg="#e2e8f0",
            fg="#1e293b",
            font=("Segoe UI", 9),
            padx=12,
            pady=7,
            relief="flat",
            command=win.destroy,
        ).pack(side="right")

        # NT6 Safety Footer
        footer = tk.Frame(win, bg="#fffbeb", highlightbackground="#fcd34d", highlightthickness=1, padx=14, pady=8)
        footer.pack(fill="x", side="bottom")
        tk.Label(
            footer,
            text="An toàn ưu tiên (NT6): Tổng đài bảo vệ trẻ em 111, cứu hộ 113/114/115 và olm.vn luôn mở.",
            bg="#fffbeb",
            fg="#92400e",
            font=("Segoe UI", 8, "bold"),
            anchor="w",
        ).pack(fill="x")

    # ------------------------------------------------------------------
    # Popup 2: 10 / 5 / 1 Minute Quota Warning & 60s Grace Countdown
    # ------------------------------------------------------------------
    def show_quota_warning_popup(self, minutes_left: int, status: Optional[LocalIPCStatusResponse] = None) -> None:
        self._dispatch_ui(lambda: self._render_quota_warning_popup(minutes_left, status))

    def _render_quota_warning_popup(self, minutes_left: int, status: Optional[LocalIPCStatusResponse]) -> None:
        win = self._make_window(f"OGK — Nhắc nhở còn {minutes_left} phút", width=430, height=250, topmost=True)
        # Position near bottom-right corner
        win.update_idletasks()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        win.geometry(f"430x250+{max(10, sw - 450)}+{max(10, sh - 310)}")

        accent = "#be123c" if minutes_left <= 1 else "#d97706"
        header = tk.Frame(win, bg=accent, padx=14, pady=10)
        header.pack(fill="x")
        tk.Label(
            header,
            text=f"Cảnh báo thời gian: Còn khoảng {minutes_left} phút",
            bg=accent,
            fg="white",
            font=("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill="x")

        body = tk.Frame(win, bg="#f8fafc", padx=16, pady=12)
        body.pack(fill="both", expand=True)

        child_name = status.child_name if status else "em"
        tk.Label(
            body,
            text=(
                f"{child_name} ơi, thời gian dùng máy hôm nay sắp hết!\n"
                "Hãy tranh thủ lưu lại bài tập đang làm và nhớ cho mắt nghỉ ngơi theo quy tắc 20-20-20 nhé."
            ),
            bg="#f8fafc",
            fg="#1e293b",
            font=("Segoe UI", 9),
            wraplength=390,
            justify="left",
            anchor="w",
        ).pack(fill="x")

        btns = tk.Frame(body, bg="#f8fafc")
        btns.pack(fill="x", side="bottom", pady=(12, 0))
        tk.Button(
            btns,
            text="Xin thêm giờ (NT3)",
            bg="#4338ca",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=6,
            relief="flat",
            command=lambda: (win.destroy(), self.show_child_request_dialog("unlock_request", "daily_quota")),
        ).pack(side="left")
        tk.Button(
            btns,
            text="Em đã hiểu",
            bg="#e2e8f0",
            fg="#1e293b",
            font=("Segoe UI", 9),
            padx=12,
            pady=6,
            relief="flat",
            command=win.destroy,
        ).pack(side="right")

    def _show_or_update_grace_window(self, grace_seconds: int, reason: str) -> None:
        self._grace_remaining_local = max(0, int(grace_seconds))
        if self._grace_window is not None and self._grace_window.winfo_exists():
            if self._grace_label is not None:
                self._grace_label.config(text=f"Còn {self._grace_remaining_local} giây để lưu bài tập!")
            if self._grace_bar is not None:
                self._grace_bar["value"] = min(self._grace_total_local, self._grace_remaining_local)
            return

        self._grace_total_local = max(60, self._grace_remaining_local)
        win = self._make_window("OGK — Ân hạn lưu bài 60 giây", width=440, height=235, topmost=True)
        win.update_idletasks()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        win.geometry(f"440x235+{max(10, sw - 460)}+{max(10, sh - 295)}")
        self._grace_window = win

        header = tk.Frame(win, bg="#ea580c", padx=14, pady=10)
        header.pack(fill="x")
        tk.Label(
            header,
            text="Thời gian ân hạn lưu bài (60 giây)",
            bg="#ea580c",
            fg="white",
            font=("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill="x")

        body = tk.Frame(win, bg="#fff7ed", padx=16, pady=12)
        body.pack(fill="both", expand=True)

        self._grace_label = tk.Label(
            body,
            text=f"Còn {self._grace_remaining_local} giây để lưu bài tập!",
            bg="#fff7ed",
            fg="#9a3412",
            font=("Segoe UI", 14, "bold"),
            anchor="w",
        )
        self._grace_label.pack(fill="x")

        tk.Label(
            body,
            text=reason or "Hãy lưu tệp đang mở trước khi máy chuyển sang chế độ nghỉ ngơi.",
            bg="#fff7ed",
            fg="#431407",
            font=("Segoe UI", 9),
            wraplength=400,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(4, 8))

        self._grace_bar = ttk.Progressbar(body, maximum=self._grace_total_local, value=self._grace_remaining_local)
        self._grace_bar.pack(fill="x")

        btns = tk.Frame(body, bg="#fff7ed")
        btns.pack(fill="x", pady=(10, 0))
        tk.Button(
            btns,
            text="Xin thêm giờ (NT3)",
            bg="#4338ca",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            relief="flat",
            command=lambda: self.show_child_request_dialog("unlock_request", "daily_quota"),
        ).pack(side="left")
        tk.Button(
            btns,
            text="Thu nhỏ",
            bg="#fed7aa",
            fg="#7c2d12",
            font=("Segoe UI", 9),
            padx=10,
            pady=5,
            relief="flat",
            command=self._close_grace_window,
        ).pack(side="right")

        def _tick_local() -> None:
            if self._grace_window is None or not self._grace_window.winfo_exists():
                return
            if self._grace_remaining_local > 0:
                self._grace_remaining_local -= 1
            if self._grace_label is not None:
                self._grace_label.config(text=f"Còn {self._grace_remaining_local} giây để lưu bài tập!")
            if self._grace_bar is not None:
                self._grace_bar["value"] = self._grace_remaining_local
            if self._grace_remaining_local > 0:
                win.after(1000, _tick_local)

        win.after(1000, _tick_local)

    def _close_grace_window(self) -> None:
        if self._grace_window is not None and self._grace_window.winfo_exists():
            self._grace_window.destroy()
        self._grace_window = None
        self._grace_label = None
        self._grace_bar = None

    # ------------------------------------------------------------------
    # Popup 3: NT1/NT2 "Ứng dụng này ghi nhận gì về em"
    # ------------------------------------------------------------------
    def show_what_ogk_records_dialog(self) -> None:
        """Display NT1/NT2 'Ứng dụng này ghi nhận gì về em' window."""
        self._dispatch_ui(self._render_what_ogk_records_dialog)

    def _render_what_ogk_records_dialog(self) -> None:
        if self._records_dialog is not None and self._records_dialog.winfo_exists():
            self._records_dialog.lift()
            self._records_dialog.focus_force()
            return

        win = self._make_window("OGK — Ứng dụng này ghi nhận gì về em?", width=540, height=490)
        self._records_dialog = win

        header = tk.Frame(win, bg="#0284c7", padx=18, pady=14)
        header.pack(fill="x")
        tk.Label(
            header,
            text="Ứng dụng này ghi nhận gì về em?",
            bg="#0284c7",
            fg="white",
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            header,
            text="Chào em! OGK là người bạn đồng hành công khai — KHÔNG bao giờ theo dõi lén (NT1 & NT2).",
            bg="#0284c7",
            fg="#e0f2fe",
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        body = tk.Frame(win, bg="#f8fafc", padx=18, pady=14)
        body.pack(fill="both", expand=True)

        yes_card = tk.Frame(body, bg="#ecfdf5", highlightbackground="#6ee7b7", highlightthickness=1, padx=12, pady=10)
        yes_card.pack(fill="x")
        tk.Label(
            yes_card,
            text="OGK chỉ ghi nhớ 3 việc nhỏ (giống đồng hồ bấm giờ):",
            bg="#ecfdf5",
            fg="#065f46",
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x")
        for line in (
            "• Tên ứng dụng em mở (ví dụ: chrome.exe, winword.exe)",
            "• Tên trang web chính em vào (ví dụ: olm.vn, vi.wikipedia.org)",
            "• Em dùng máy trong bao nhiêu phút mỗi ngày",
        ):
            tk.Label(yes_card, text=line, bg="#ecfdf5", fg="#064e3b", font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=1)

        no_card = tk.Frame(body, bg="#fff1f2", highlightbackground="#fda4af", highlightthickness=1, padx=12, pady=10)
        no_card.pack(fill="x", pady=(10, 0))
        tk.Label(
            no_card,
            text="OGK TUYỆT ĐỐI KHÔNG BAO GIỜ:",
            bg="#fff1f2",
            fg="#9f1239",
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x")
        for line in (
            "• Không đọc tin nhắn, email, hay bài tập của em",
            "• Không chụp ảnh màn hình máy tính",
            "• Không ghi lại những phím em gõ (không keylogger)",
            "• Không lưu đường link chi tiết hay từ khóa em tìm kiếm",
            "• Không chạy ẩn giấu: biểu tượng OGK luôn hiện ở góc màn hình!",
        ):
            tk.Label(no_card, text=line, bg="#fff1f2", fg="#881337", font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=1)

        voice_card = tk.Frame(body, bg="#eef2ff", highlightbackground="#c7d2fe", highlightthickness=1, padx=12, pady=10)
        voice_card.pack(fill="x", pady=(10, 0))
        tk.Label(
            voice_card,
            text="Em luôn có tiếng nói & được bảo vệ (NT3 & NT6):",
            bg="#eef2ff",
            fg="#3730a3",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            voice_card,
            text="Em luôn xem được chính xác những gì ba mẹ xem, có thể bấm 'Xin thêm giờ' hoặc 'Báo trang bị chặn nhầm', và Tổng đài bảo vệ trẻ em 111 luôn mở 24/7.",
            bg="#eef2ff",
            fg="#312e81",
            font=("Segoe UI", 9),
            wraplength=475,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        btn_row = tk.Frame(body, bg="#f8fafc")
        btn_row.pack(fill="x", side="bottom", pady=(12, 0))
        tk.Button(
            btn_row,
            text="Mở Góc minh bạch trên Web",
            bg="#0284c7",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            relief="flat",
            command=lambda: webbrowser.open(self.child_portal_url),
        ).pack(side="left")
        tk.Button(
            btn_row,
            text="Đóng",
            bg="#e2e8f0",
            fg="#1e293b",
            font=("Segoe UI", 9),
            padx=14,
            pady=6,
            relief="flat",
            command=win.destroy,
        ).pack(side="right")

    # ------------------------------------------------------------------
    # Popup 4: NT5 "Hôm nay em đã dùng gì"
    # ------------------------------------------------------------------
    def show_today_usage_dialog(self) -> None:
        """Fetch `/ipc/today-summary` in background and render kid-friendly today usage window."""

        def _fetch_and_show() -> None:
            summary: Dict[str, Any] = {}
            status = self._last_status
            try:
                summary = self.fetch_today_summary()
            except Exception as exc:
                logger.warning("Failed to fetch /ipc/today-summary: %s", exc)
            try:
                status = self.poll_status()
            except Exception:
                pass
            self._dispatch_ui(lambda: self._render_today_usage_dialog(summary, status))

        threading.Thread(target=_fetch_and_show, daemon=True).start()

    def _render_today_usage_dialog(self, summary: Dict[str, Any], status: Optional[LocalIPCStatusResponse]) -> None:
        if self._today_dialog is not None and self._today_dialog.winfo_exists():
            self._today_dialog.destroy()

        win = self._make_window("OGK — Hôm nay em đã dùng gì?", width=520, height=470)
        self._today_dialog = win

        child_name = summary.get("child_name") or (status.child_name if status else "Bé Minh")
        used_sec = int(
            summary.get(
                "total_duration_sec",
                summary.get("quota_used_seconds", status.quota_used_seconds if status else 0),
            )
        )
        limit_sec = int(summary.get("quota_limit_seconds", status.quota_limit_seconds if status else 5400))
        remain_sec = int(summary.get("quota_remaining_seconds", status.quota_remaining_seconds if status else max(0, limit_sec - used_sec)))
        blocked_count = int(summary.get("blocked_count", 0))

        header = tk.Frame(win, bg="#0f766e", padx=18, pady=14)
        header.pack(fill="x")
        tk.Label(
            header,
            text=f"Hôm nay {child_name} đã dùng gì? (NT5)",
            bg="#0f766e",
            fg="white",
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        ).pack(fill="x")
        mode_txt = "Đang ngoại tuyến (dùng bộ đệm an toàn)" if (status and status.offline_mode) else "Đang kết nối bình thường"
        ver_txt = f"Policy v{status.policy_version}" if status else "Chưa rõ phiên bản"
        tk.Label(
            header,
            text=f"{ver_txt} · {mode_txt}",
            bg="#0f766e",
            fg="#ccfbf1",
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        body = tk.Frame(win, bg="#f8fafc", padx=18, pady=14)
        body.pack(fill="both", expand=True)

        # Quota card
        q_card = tk.Frame(body, bg="white", highlightbackground="#cbd5e1", highlightthickness=1, padx=14, pady=10)
        q_card.pack(fill="x")
        tk.Label(
            q_card,
            text=f"Đã dùng: {_format_mm_ss(used_sec)} / Hạn mức: {_format_mm_ss(limit_sec)}   ·   Còn lại: {_format_mm_ss(remain_sec)}",
            bg="white",
            fg="#0f172a",
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x")
        bar = ttk.Progressbar(q_card, maximum=max(1, limit_sec), value=min(limit_sec, used_sec))
        bar.pack(fill="x", pady=(6, 4))
        tk.Label(
            q_card,
            text=f"Số lần gặp trang/ứng dụng đang tạm khóa hôm nay: {blocked_count} lần",
            bg="white",
            fg="#475569",
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x")

        # Top apps and domains
        lists_frame = tk.Frame(body, bg="#f8fafc")
        lists_frame.pack(fill="both", expand=True, pady=(12, 0))

        apps_box = tk.Frame(lists_frame, bg="white", highlightbackground="#bae6fd", highlightthickness=1, padx=10, pady=8)
        apps_box.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(apps_box, text="Ứng dụng em đã mở (NT2):", bg="white", fg="#0369a1", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        top_apps = summary.get("top_apps") or []
        if top_apps:
            for item in top_apps[:6]:
                subj = item.get("subject", "?")
                dur = int(item.get("total_duration_sec", item.get("duration_sec", 0)))
                tk.Label(apps_box, text=f"• {subj} ({max(1, dur // 60)} phút)", bg="white", fg="#334155", font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=1)
        else:
            tk.Label(apps_box, text="Chưa có dữ liệu hôm nay.", bg="white", fg="#94a3b8", font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=2)

        dom_box = tk.Frame(lists_frame, bg="white", highlightbackground="#c7d2fe", highlightthickness=1, padx=10, pady=8)
        dom_box.pack(side="left", fill="both", expand=True, padx=(6, 0))
        tk.Label(dom_box, text="Trang web em đã vào (NT2):", bg="white", fg="#4338ca", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        top_domains = summary.get("top_domains") or []
        if top_domains:
            for item in top_domains[:6]:
                subj = item.get("subject", "?")
                cnt = int(item.get("count", 0))
                tk.Label(dom_box, text=f"• {subj} ({cnt} lượt)", bg="white", fg="#334155", font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=1)
        else:
            tk.Label(dom_box, text="Chưa có dữ liệu hôm nay.", bg="white", fg="#94a3b8", font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=2)

        btns = tk.Frame(body, bg="#f8fafc")
        btns.pack(fill="x", side="bottom", pady=(12, 0))
        tk.Button(
            btns,
            text="Xin thêm giờ (NT3)",
            bg="#4338ca",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=6,
            relief="flat",
            command=lambda: self.show_child_request_dialog("unlock_request", "daily_quota"),
        ).pack(side="left")
        tk.Button(
            btns,
            text="Mở /child-view",
            bg="#0284c7",
            fg="white",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=6,
            relief="flat",
            command=lambda: webbrowser.open(self.child_portal_url),
        ).pack(side="left", padx=(8, 0))
        tk.Button(
            btns,
            text="Đóng",
            bg="#e2e8f0",
            fg="#1e293b",
            font=("Segoe UI", 9),
            padx=12,
            pady=6,
            relief="flat",
            command=win.destroy,
        ).pack(side="right")

    # ------------------------------------------------------------------
    # Popup 5: Direct NT3 Request Dialog & NT6 Emergency Hotline Dialog
    # ------------------------------------------------------------------
    def show_child_request_dialog(self, default_type: str = "unlock_request", default_subject: str = "daily_quota") -> None:
        self._dispatch_ui(lambda: self._render_child_request_dialog(default_type, default_subject))

    def _render_child_request_dialog(self, default_type: str, default_subject: str) -> None:
        win = self._make_window("OGK — Gửi lời nhắn cho ba mẹ (NT3)", width=460, height=340, topmost=True)

        header = tk.Frame(win, bg="#4338ca", padx=16, pady=12)
        header.pack(fill="x")
        tk.Label(header, text="Gửi lời nhắn tới ba mẹ (NT3)", bg="#4338ca", fg="white", font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x")

        body = tk.Frame(win, bg="#f8fafc", padx=16, pady=12)
        body.pack(fill="both", expand=True)

        req_type_var = tk.StringVar(value=default_type)
        tk.Label(body, text="Loại yêu cầu:", bg="#f8fafc", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        type_frame = tk.Frame(body, bg="#f8fafc")
        type_frame.pack(fill="x", pady=(2, 8))
        tk.Radiobutton(type_frame, text="Xin thêm 15 phút", variable=req_type_var, value="unlock_request", bg="#f8fafc").pack(side="left", padx=(0, 12))
        tk.Radiobutton(type_frame, text="Báo trang bị chặn nhầm", variable=req_type_var, value="false_positive_report", bg="#f8fafc").pack(side="left")

        tk.Label(body, text="Tên trang web / ứng dụng (hoặc daily_quota):", bg="#f8fafc", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        subj_var = tk.StringVar(value=default_subject)
        tk.Entry(body, textvariable=subj_var, font=("Segoe UI", 10)).pack(fill="x", ipady=4, pady=(2, 8))

        tk.Label(body, text="Lời nhắn của em:", bg="#f8fafc", font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        msg_var = tk.StringVar(value="Ba mẹ cho con xin thêm 15 phút để làm nốt bài tập ạ!")
        tk.Entry(body, textvariable=msg_var, font=("Segoe UI", 10)).pack(fill="x", ipady=4, pady=(2, 6))

        status_lbl = tk.Label(body, text="", bg="#f8fafc", font=("Segoe UI", 9), anchor="w", wraplength=420, justify="left")
        status_lbl.pack(fill="x", pady=(4, 0))

        def _submit() -> None:
            btn_send.config(state="disabled")
            status_lbl.config(fg="#475569", text="Đang gửi...")

            def _worker() -> None:
                try:
                    self.submit_child_request(req_type_var.get(), subj_var.get(), msg_var.get(), requested_minutes=15)
                    self._dispatch_ui(
                        lambda: win.winfo_exists()
                        and status_lbl.config(fg="#047857", text="Đã gửi lời nhắn thành công cho ba mẹ!")
                    )
                except Exception as exc:
                    self._dispatch_ui(
                        lambda err=str(exc): (
                            win.winfo_exists()
                            and (
                                status_lbl.config(fg="#be123c", text=f"Lỗi: {err}"),
                                btn_send.config(state="normal"),
                            )
                        )
                    )

            threading.Thread(target=_worker, daemon=True).start()

        btns = tk.Frame(body, bg="#f8fafc")
        btns.pack(fill="x", side="bottom", pady=(10, 0))
        btn_send = tk.Button(btns, text="Gửi cho ba mẹ", bg="#4338ca", fg="white", font=("Segoe UI", 9, "bold"), padx=14, pady=6, relief="flat", command=_submit)
        btn_send.pack(side="left")
        tk.Button(btns, text="Đóng", bg="#e2e8f0", fg="#1e293b", font=("Segoe UI", 9), padx=12, pady=6, relief="flat", command=win.destroy).pack(side="right")

    def show_emergency_hotline_dialog(self) -> None:
        self._dispatch_ui(self._render_emergency_hotline_dialog)

    def _render_emergency_hotline_dialog(self) -> None:
        if self._emergency_dialog is not None and self._emergency_dialog.winfo_exists():
            self._emergency_dialog.lift()
            self._emergency_dialog.focus_force()
            return

        win = self._make_window("OGK — Tổng đài bảo vệ trẻ em 111 (NT6)", width=480, height=350)
        self._emergency_dialog = win

        header = tk.Frame(win, bg="#b45309", padx=16, pady=12)
        header.pack(fill="x")
        tk.Label(header, text="An toàn ưu tiên tuyệt đối (NT6)", bg="#b45309", fg="white", font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x")

        body = tk.Frame(win, bg="#fffbeb", padx=16, pady=14)
        body.pack(fill="both", expand=True)

        tk.Label(
            body,
            text="Tổng đài quốc gia bảo vệ trẻ em: 111 (Miễn phí 24/7)",
            bg="#fffbeb",
            fg="#92400e",
            font=("Segoe UI", 12, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            body,
            text=f"Các số cứu hộ khẩn cấp luôn được ưu tiên: {', '.join(NT6_EMERGENCY_HOTLINES)}",
            bg="#fffbeb",
            fg="#78350f",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(4, 10))

        tk.Label(
            body,
            text="Các trang web bảo vệ trẻ em & học tập KHÔNG BAO GIỜ bị chặn:",
            bg="#fffbeb",
            fg="#78350f",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            body,
            text=" • ".join(NT6_IMMUTABLE_WHITELIST_DOMAINS),
            bg="#fef3c7",
            fg="#78350f",
            font=("Consolas", 9),
            wraplength=430,
            justify="left",
            padx=10,
            pady=8,
        ).pack(fill="x", pady=(4, 10))

        tk.Label(
            body,
            text="Nhớ quy tắc 20-20-20: Mỗi 20 phút học máy tính, nhìn xa 6m trong 20 giây để bảo vệ mắt!",
            bg="#fffbeb",
            fg="#065f46",
            font=("Segoe UI", 9, "bold"),
            wraplength=430,
            justify="left",
            anchor="w",
        ).pack(fill="x")

        tk.Button(body, text="Đóng", bg="#fde68a", fg="#78350f", font=("Segoe UI", 9, "bold"), padx=14, pady=6, relief="flat", command=win.destroy).pack(side="bottom", anchor="e")

    # ------------------------------------------------------------------
    # Background IPC Worker (Heartbeat 10s, Status, Notifications)
    # ------------------------------------------------------------------
    def _update_tray_visuals(self, state_name: str, tooltip: str) -> None:
        if self._icon is None:
            return
        try:
            if state_name != self._icon_state_name:
                self._icon.icon = _create_tray_icon_image(state_name)
                self._icon_state_name = state_name
            self._icon.title = tooltip[:120]
        except Exception as exc:
            logger.debug("Could not update tray icon visual: %s", exc)

    # ------------------------------------------------------------------
    # Full-Screen Lock Overlay (Enforces LOCK_NOW / Quota / 7x48 Schedule)
    # ------------------------------------------------------------------
    def _close_lock_overlay(self) -> None:
        if self._lock_overlay is not None:
            try:
                if self._lock_overlay.winfo_exists():
                    self._lock_overlay.destroy()
            except Exception:
                pass
        self._lock_overlay = None
        self._lock_reason_label = None
        self._lock_feedback_label = None

    def _keep_lock_overlay_on_top(self) -> None:
        win = self._lock_overlay
        if win is None or not self._was_locked or self._stop_event.is_set():
            return
        try:
            if not win.winfo_exists():
                return
            if win.state() == "iconic":
                win.deiconify()
                win.attributes("-fullscreen", True)
            win.attributes("-topmost", True)
            win.lift()
            win.after(450, self._keep_lock_overlay_on_top)
        except Exception:
            pass

    def _show_or_update_lock_overlay(self, status: LocalIPCStatusResponse) -> None:
        reason_text = (
            status.lock_reason
            or "Đã hết thời gian sử dụng hôm nay hoặc phụ huynh đã tạm khóa máy."
        )
        if self._lock_overlay is not None and self._lock_overlay.winfo_exists():
            if self._lock_reason_label is not None:
                self._lock_reason_label.config(text=reason_text)
            try:
                self._lock_overlay.attributes("-topmost", True)
                self._lock_overlay.lift()
            except Exception:
                pass
            return

        if self._tk_root is None:
            return

        win = tk.Toplevel(self._tk_root)
        win.title("OGK — Máy tính đang tạm nghỉ ngơi")
        win.configure(bg="#0f172a")
        win.attributes("-fullscreen", True)
        win.attributes("-topmost", True)
        win.protocol("WM_DELETE_WINDOW", lambda: None)
        win.bind("<Alt-F4>", lambda _e: "break")
        win.bind("<Escape>", lambda _e: "break")
        self._lock_overlay = win

        container = tk.Frame(win, bg="#0f172a")
        container.place(relx=0.5, rely=0.5, anchor="center")

        card = tk.Frame(container, bg="#ffffff", padx=34, pady=28, bd=0, highlightthickness=2, highlightbackground="#38bdf8")
        card.pack()

        tk.Label(
            card,
            text="OGK · BẢO VỆ & ĐỒNG HÀNH",
            bg="#e0f2fe",
            fg="#0369a1",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=4,
        ).pack(pady=(0, 12))

        tk.Label(
            card,
            text=f"{status.child_name} ơi, đến giờ cho máy tính nghỉ ngơi rồi!",
            bg="#ffffff",
            fg="#0f172a",
            font=("Segoe UI", 18, "bold"),
            wraplength=540,
            justify="center",
        ).pack(pady=(0, 10))

        reason_box = tk.Frame(card, bg="#fef2f2", padx=16, pady=12, highlightthickness=1, highlightbackground="#fecaca")
        reason_box.pack(fill="x", pady=(0, 16))
        tk.Label(
            reason_box,
            text="Lý do tạm khóa (NT4):",
            bg="#fef2f2",
            fg="#991b1b",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x")
        self._lock_reason_label = tk.Label(
            reason_box,
            text=reason_text,
            bg="#fef2f2",
            fg="#7f1d1d",
            font=("Segoe UI", 11, "bold"),
            wraplength=500,
            justify="left",
            anchor="w",
        )
        self._lock_reason_label.pack(fill="x", pady=(3, 0))

        # Built-in NT3 Request Box directly on Lock Screen
        req_box = tk.Frame(card, bg="#eef2ff", padx=16, pady=14, highlightthickness=1, highlightbackground="#c7d2fe")
        req_box.pack(fill="x", pady=(0, 14))
        tk.Label(
            req_box,
            text="Cần làm nốt bài tập? Em gửi lời nhắn xin thêm giờ ngay tại đây (NT3):",
            bg="#eef2ff",
            fg="#312e81",
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        msg_var = tk.StringVar(value="Ba mẹ ơi cho con xin thêm 15 phút để làm nốt bài tập ạ!")
        entry = tk.Entry(
            req_box,
            textvariable=msg_var,
            font=("Segoe UI", 10),
            bg="#ffffff",
            fg="#0f172a",
            relief="solid",
            bd=1,
            width=56,
        )
        entry.pack(fill="x", ipady=6, pady=(0, 8))

        feedback_lbl = tk.Label(
            req_box,
            text="",
            bg="#eef2ff",
            fg="#047857",
            font=("Segoe UI", 9, "bold"),
            anchor="w",
            wraplength=500,
        )
        self._lock_feedback_label = feedback_lbl

        def _send_unlock_req() -> None:
            txt = msg_var.get().strip()
            if len(txt) < 2:
                feedback_lbl.config(text="Em hãy viết lời nhắn ngắn gửi ba mẹ nhé!", fg="#b91c1c")
                return
            feedback_lbl.config(text="Đang gửi lời nhắn cho ba mẹ...", fg="#4338ca")

            def _worker() -> None:
                try:
                    self.submit_child_request("unlock_request", "daily_quota", txt, 15)
                    self._dispatch_ui(
                        lambda: feedback_lbl.config(
                            text="Đã gửi lời nhắn! Máy sẽ tự mở ngay lập tức khi ba mẹ bấm Duyệt / +15 phút.",
                            fg="#047857",
                        )
                    )
                except Exception as exc:
                    self._dispatch_ui(
                        lambda e=exc: feedback_lbl.config(
                            text=f"Chưa gửi được lúc này ({e}). Thử lại sau vài giây nhé.",
                            fg="#b91c1c",
                        )
                    )

            threading.Thread(target=_worker, daemon=True).start()

        tk.Button(
            req_box,
            text="Gửi yêu cầu xin thêm 15 phút cho ba mẹ",
            bg="#4f46e5",
            fg="#ffffff",
            activebackground="#4338ca",
            activeforeground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padx=16,
            pady=8,
            relief="flat",
            cursor="hand2",
            command=_send_unlock_req,
        ).pack(anchor="w")
        feedback_lbl.pack(fill="x", pady=(6, 0))

        # NT6 Emergency Safety Banner directly visible on Lock Screen
        nt6_box = tk.Frame(card, bg="#fffbeb", padx=14, pady=10, highlightthickness=1, highlightbackground="#fde68a")
        nt6_box.pack(fill="x", pady=(0, 8))
        tk.Label(
            nt6_box,
            text="An toàn ưu tiên (NT6): Tổng đài quốc gia bảo vệ trẻ em 111 (miễn phí 24/7) · Cứu hộ 113 / 114 / 115 luôn sẵn sàng.",
            bg="#fffbeb",
            fg="#92400e",
            font=("Segoe UI", 9, "bold"),
            wraplength=500,
            justify="left",
            anchor="w",
        ).pack(fill="x")

        tk.Label(
            card,
            text="Màn hình sẽ tự động mở lại ngay khi ba mẹ bấm 'Mở khóa', '+15 phút' hoặc 'Tạm nghỉ 2h' trên Web Phụ huynh.",
            bg="#ffffff",
            fg="#64748b",
            font=("Segoe UI", 9),
        ).pack(pady=(4, 0))

        win.focus_force()
        win.after(450, self._keep_lock_overlay_on_top)

    def _handle_status_update(self, status: LocalIPCStatusResponse) -> None:
        remaining_min = max(0, status.quota_remaining_seconds // 60)

        if status.is_locked:
            self._update_tray_visuals("locked", f"OGK — Đã khóa ({status.child_name})")
            self._dispatch_ui(self._close_grace_window)
            self._was_locked = True
            self._dispatch_ui(lambda s=status: self._show_or_update_lock_overlay(s))
            return

        if self._was_locked:
            self._was_locked = False
            self._dispatch_ui(self._close_lock_overlay)

        if status.in_grace_period:
            self._update_tray_visuals("warning", f"OGK — Ân hạn lưu bài: {status.grace_remaining_seconds}s")
            self._dispatch_ui(
                lambda s=status: self._show_or_update_grace_window(
                    s.grace_remaining_seconds,
                    s.lock_reason or "Hết giờ sử dụng hôm nay — hãy lưu bài ngay!",
                )
            )
            return

        self._dispatch_ui(self._close_grace_window)

        # Reset warning flags if parent granted extra minutes (quota increased)
        for thr in WARNING_THRESHOLDS_MIN:
            if status.quota_remaining_seconds > thr * 60 + 15:
                self._alerted_thresholds.discard(thr)

        # Trigger 10, 5, 1 minute warning once per threshold crossing
        for thr in WARNING_THRESHOLDS_MIN:
            if 0 < status.quota_remaining_seconds <= thr * 60 and thr not in self._alerted_thresholds:
                # Mark larger thresholds as already passed too so jumping straight to 1m doesn't spam 3 popups
                for t in WARNING_THRESHOLDS_MIN:
                    if t >= thr:
                        self._alerted_thresholds.add(t)
                self._update_tray_visuals("warning", f"OGK — Còn {thr} phút ({status.child_name})")
                self.show_quota_warning_popup(thr, status)
                break
        else:
            icon_state = "warning" if status.quota_remaining_seconds <= 600 else "active"
            self._update_tray_visuals(icon_state, f"OGK — {status.child_name}: còn {remaining_min} phút")

    def _should_display_notice(self, notice: LocalIPCBlockNotice) -> bool:
        key = (notice.kind, notice.subject.lower())
        now = time.monotonic()
        last = self._recent_notice_times.get(key, 0.0)
        if now - last < 8.0:
            return False
        self._recent_notice_times[key] = now
        return True

    def _ipc_worker_loop(self) -> None:
        last_hb = 0.0
        last_status = 0.0
        last_notif = 0.0

        while not self._stop_event.is_set():
            now = time.monotonic()

            if now - last_hb >= HEARTBEAT_INTERVAL_SEC:
                last_hb = now
                try:
                    self.send_tray_heartbeat()
                except Exception as exc:
                    logger.warning("IPC tray-heartbeat failed: %s", exc)
                    self._update_tray_visuals("offline", "OGK — Đang chờ kết nối Service...")

            status_interval = (
                GRACE_POLL_INTERVAL_SEC
                if (self._last_status and (self._last_status.in_grace_period or self._last_status.is_locked))
                else STATUS_POLL_INTERVAL_SEC
            )
            if now - last_status >= status_interval:
                last_status = now
                try:
                    st = self.poll_status()
                    self._handle_status_update(st)
                except Exception as exc:
                    logger.warning("IPC poll_status failed: %s", exc)
                    self._update_tray_visuals("offline", "OGK — Mất kết nối tạm thời với Service")

            if now - last_notif >= NOTIF_POLL_INTERVAL_SEC:
                last_notif = now
                try:
                    notices = self.poll_notifications()
                    for notice in notices:
                        if self._was_locked:
                            continue
                        if self._should_display_notice(notice):
                            self.show_block_explanation_popup(notice)
                except Exception as exc:
                    logger.debug("IPC poll_notifications failed: %s", exc)

            self._stop_event.wait(0.5)

    # ------------------------------------------------------------------
    # Tray Menu & Application Lifecycle
    # ------------------------------------------------------------------
    def _status_menu_label(self, _item: pystray.MenuItem) -> str:
        st = self._last_status
        if st is None:
            return "Trạng thái: Đang kết nối Service..."
        if st.is_locked:
            return f"{st.child_name} · ĐANG KHÓA"
        if st.in_grace_period:
            return f"{st.child_name} · Ân hạn {st.grace_remaining_seconds}s"
        return f"{st.child_name} · Còn {_format_mm_ss(st.quota_remaining_seconds)}"

    def _build_tray_menu(self) -> pystray.Menu:
        items: List[pystray.MenuItem] = [
            pystray.MenuItem(self._status_menu_label, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Hôm nay em đã dùng gì (NT5)", lambda _i, _m: self.show_today_usage_dialog(), default=True),
            pystray.MenuItem("Ứng dụng này ghi nhận gì về em (NT1/NT2)", lambda _i, _m: self.show_what_ogk_records_dialog()),
            pystray.MenuItem("Xin thêm giờ / Báo chặn nhầm (NT3)", lambda _i, _m: self.show_child_request_dialog()),
            pystray.MenuItem("Tổng đài bảo vệ trẻ em 111 (NT6)", lambda _i, _m: self.show_emergency_hotline_dialog()),
            pystray.MenuItem("Mở Góc minh bạch trên Web (/child-view)", lambda _i, _m: webbrowser.open(self.child_portal_url)),
        ]

        if self.mock_mode and self._mock_state is not None:
            ms = self._mock_state
            demo_menu = pystray.Menu(
                pystray.MenuItem(
                    "Giả lập chặn Web (tiktok.com — NT4)",
                    lambda _i, _m: ms.push_notice(
                        "domain",
                        "tiktok.com",
                        "Mạng xã hội video ngắn chưa phù hợp lứa tuổi 6-11.",
                        "Phụ huynh Minh Anh",
                    ),
                ),
                pystray.MenuItem(
                    "Giả lập chặn App (steam.exe — NT4)",
                    lambda _i, _m: ms.push_notice(
                        "app",
                        "steam.exe",
                        "Trò chơi chỉ được mở vào cuối tuần sau khi học xong.",
                        "Phụ huynh Minh Anh",
                    ),
                ),
                pystray.MenuItem("Giả lập cảnh báo còn 10 phút", lambda _i, _m: ms.simulate_warning_remaining(10)),
                pystray.MenuItem("Giả lập cảnh báo còn 5 phút", lambda _i, _m: ms.simulate_warning_remaining(5)),
                pystray.MenuItem("Giả lập cảnh báo còn 1 phút", lambda _i, _m: ms.simulate_warning_remaining(1)),
                pystray.MenuItem("Giả lập đếm ngược ân hạn 60 giây", lambda _i, _m: ms.simulate_grace_period(60)),
                pystray.MenuItem("Giả lập khóa máy (LOCK_NOW)", lambda _i, _m: ms.simulate_lock()),
            )
            items.append(pystray.Menu.SEPARATOR)
            items.append(pystray.MenuItem("Kiểm thử Mock Demo", demo_menu))

        items.append(pystray.Menu.SEPARATOR)
        items.append(pystray.MenuItem("Thoát Tray UI", lambda _i, _m: self.stop()))
        return pystray.Menu(*items)

    def stop(self) -> None:
        """Gracefully stop Tray UI, worker threads, and tkinter loop."""
        self._stop_event.set()
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass
        if self._mock_server is not None:
            try:
                self._mock_server.shutdown()
                self._mock_server.server_close()
            except Exception:
                pass
        if self._tk_root is not None:
            try:
                self._tk_root.after(0, self._close_lock_overlay)
                self._tk_root.after(10, self._tk_root.quit)
            except Exception:
                pass

    def run(self) -> None:
        """
        1. Load IPC token (or start embedded Mock IPC server in --mock mode).
        2. Create visible `pystray.Icon` (if creation fails, raise RuntimeError per NT1!).
        3. Start background thread polling `/ipc/status`, `/ipc/notifications`, and sending `/ipc/tray-heartbeat`.
        4. Show startup notification: 'OGK đang đồng hành cùng em hôm nay!'.
        """
        self._setup_mock_backend_if_needed()
        self._ensure_token()

        _enable_windows_dpi_awareness()
        self._tk_root = tk.Tk()
        self._tk_root.withdraw()
        self._tk_thread_id = threading.get_ident()
        self._tk_root.protocol("WM_DELETE_WINDOW", self.stop)

        icon_ready = threading.Event()
        startup_error: List[BaseException] = []

        try:
            initial_img = _create_tray_icon_image("active")
            self._icon = pystray.Icon(
                name="ogk_companion_tray",
                icon=initial_img,
                title="OGK đang đồng hành cùng em hôm nay!",
                menu=self._build_tray_menu(),
            )
        except Exception as exc:
            raise RuntimeError(f"NT1 violation: Cannot initialize mandatory System Tray icon: {exc}") from exc

        def _on_icon_setup(icon: pystray.Icon) -> None:
            try:
                icon.visible = True
                if not icon.visible:
                    raise RuntimeError("System Tray icon refused to become visible.")
                try:
                    icon.notify("OGK đang đồng hành cùng em hôm nay!", "OGK Minh bạch (NT1)")
                except Exception as notify_exc:
                    logger.debug("Tray balloon notify unsupported: %s", notify_exc)
            except BaseException as exc:  # pragma: no cover
                startup_error.append(exc)
            finally:
                icon_ready.set()

        def _run_icon() -> None:
            try:
                assert self._icon is not None
                self._icon.run(setup=_on_icon_setup)
            except BaseException as exc:  # pragma: no cover
                startup_error.append(exc)
                icon_ready.set()

        tray_thread = threading.Thread(target=_run_icon, name="ogk-pystray", daemon=True)
        tray_thread.start()

        if not icon_ready.wait(timeout=8.0) or startup_error:
            err_msg = str(startup_error[0]) if startup_error else "Timed out creating System Tray icon."
            self.stop()
            raise RuntimeError(f"NT1 violation: Mandatory OGK Tray Icon failed to display: {err_msg}")

        worker_thread = threading.Thread(target=self._ipc_worker_loop, name="ogk-ipc-worker", daemon=True)
        worker_thread.start()

        self._tk_root.after(150, self._drain_ui_queue)
        try:
            self._tk_root.mainloop()
        finally:
            self.stop()


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OGK Transparent Child Windows Tray UI (Member B)")
    parser.add_argument("--ipc-url", default=IPC_BASE_URL, help="Local IPC base URL (default: http://127.0.0.1:47891)")
    parser.add_argument("--token-path", default=str(IPC_TOKEN_PATH), help="Path to ipc_token.txt")
    parser.add_argument("--portal-url", default=DEFAULT_CHILD_PORTAL_URL, help="URL of /child-view web page")
    parser.add_argument("--mock", action="store_true", help="Run standalone with embedded Mock IPC Server")
    parser.add_argument(
        "--demo-popup",
        choices=["block", "records", "today", "grace", "hotline"],
        default=None,
        help="With --mock, automatically trigger a demo popup shortly after launch",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    args = _parse_args(argv)
    app = OGKTrayApp(
        ipc_base_url=args.ipc_url,
        token_path=Path(args.token_path),
        mock_mode=args.mock,
        child_portal_url=args.portal_url,
    )

    if args.demo_popup:
        def _trigger_demo() -> None:
            time.sleep(1.2)
            if args.demo_popup == "block":
                app.show_block_explanation_popup(
                    LocalIPCBlockNotice(
                        kind="domain",
                        subject="tiktok.com",
                        reason="Mạng xã hội video ngắn chưa phù hợp với trẻ 6-11 tuổi.",
                        created_by="Phụ huynh Minh Anh",
                        occurred_at=_utc_now(),
                    )
                )
            elif args.demo_popup == "records":
                app.show_what_ogk_records_dialog()
            elif args.demo_popup == "today":
                app.show_today_usage_dialog()
            elif args.demo_popup == "grace":
                if app._mock_state is not None:
                    app._mock_state.simulate_grace_period(60)
                else:
                    app._dispatch_ui(
                        lambda: app._show_or_update_grace_window(
                            60, "Hết thời gian sử dụng hôm nay — hãy lưu bài ngay!"
                        )
                    )
            elif args.demo_popup == "hotline":
                app.show_emergency_hotline_dialog()

        threading.Thread(target=_trigger_demo, daemon=True).start()

    try:
        app.run()
        return 0
    except RuntimeError as exc:
        logger.error("%s", exc)
        try:
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror("OGK Lỗi Minh Bạch (NT1)", str(exc))
            root.destroy()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

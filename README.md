# OGK — Công cụ đồng hành hỗ trợ quản lý sử dụng máy tính của trẻ em

> **Triết lý thiết kế bắt buộc:** *"Công cụ đồng hành, không phải phần mềm theo dõi lén"* — tuân thủ tuyệt đối 6 nguyên tắc minh bạch **NT1–NT6** và Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân của trẻ em.

- **Môn học:** Mạng máy tính — Khoa Công nghệ Thông tin, ĐH Khoa học Tự nhiên, ĐHQG-HCM
- **Giảng viên hướng dẫn:** ThS. Đỗ Hoàng Cường
- **Nhóm thực hiện (03 sinh viên):**
  - **Nguyễn Long Thiên** (`25122089`) — Leader: Server, Giao thức, Bảo mật
  - **Huỳnh Hoàng Nguyên** (`25122081`) — Agent: Windows Service, DNS Proxy, App/Time
  - **Phan Chấn Viễn** (`25122093`) — UI/QA: Web Dashboard, Child View, Tray UI
- **Video Demo (YouTube):** https://www.youtube.com/watch?v=Bd9Jxhi2_I0&feature=youtu.be

---

## 1. Cấu trúc Monorepo (Đã tích hợp hoàn chỉnh 3 phân hệ)

```text
ogk-starter/
├── contracts/               # API Contract, Local IPC Contract & Shared Pydantic Schemas (HMAC-SHA256, NT2, NT6)
├── data/                    # 236 tên miền an toàn (6 nhóm + DoH + NT6) & Policy mặc định 6-11 tuổi
├── server/                  # FastAPI Backend, SQLite WAL, Auth/Security, WebSocket, Reports, TLS Cert Generator
├── agent/
│   ├── service/             # Windows Service (LocalSystem), DNS Proxy 127.0.0.1:53, App SHA-256, TimeTracker, LocalStore, IPC
│   └── tray_ui/             # Windows Tray UI minh bạch (pystray + tkinter popup NT4, Màn hình khóa toàn màn hình + NT3)
├── dashboard/               # Web Dashboard Phụ huynh (6 phân hệ, mobile responsive) & Góc minh bạch Trẻ (/child-view)
├── scripts/                 # benchmark_m4_m5.py & run_full_live_verification.py (10 kịch bản socket thật)
├── docs/                    # BaoCao.docx, NhatKySuDungAI.docx, THREATMODEL.md, PRIVACY.md, AI_USAGE.md, AI_INTERACTION_LOG.md
└── tests/                   # 116 bài kiểm thử tự động pytest (Unit Tests + Full Cross-Module Integration Tests)
```

---

## 2. Cài đặt & Chạy toàn hệ thống trên máy Windows sạch (< 15 phút)

### Yêu cầu môi trường
- Windows 10/11 (x64) · Python **3.11+** (tương thích 3.10–3.13)

### Bước 1: Tạo môi trường ảo và cài thư viện
```powershell
git clone https://github.com/thienhcmustnt/ogk-starter.git
cd ogk-starter
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r server/requirements.txt
pip install -r agent/requirements.txt
```

### Bước 2: Khởi tạo cơ sở dữ liệu mẫu (`seed.py`)
```powershell
python server/seed.py
```
Tạo DB SQLite chế độ `WAL` (`server/ogk.db`), nạp 236 tên miền an toàn, khởi tạo Policy mặc định (đã ký HMAC-SHA256) và 4 tài khoản demo:

| Vai trò | Email | Mật khẩu | Ghi chú |
|---|---|---|---|
| `parent` | `parent@ogk.local` | `ParentPass2026!` | Phụ huynh của Bé Minh |
| `parent` | `parent2@ogk.local` | `ParentTwoPass2026!` | Phụ huynh 2 (kiểm thử Anti-IDOR) |
| `child-view` | `child@ogk.local` | `ChildView2026!` | Chế độ minh bạch hai chiều của Bé Minh (NT5) |
| `admin` | `admin@ogk.local` | `AdminOGK2026!` | Quản trị hệ thống |

### Bước 3: Chạy OGK-Server

**Cách A — Chạy HTTPS / TLS 1.2+ chuẩn chấm điểm F5 (Tự sinh chứng chỉ + SHA-256 Pin, không cần cài OpenSSL):**
```powershell
python server/run_tls_server.py --port 8443
```
*(Script tự sinh `server/cert.pem`, `server/key.pem`, bật `OGK_COOKIE_SECURE=true`, và in ra mã **SHA-256 Cert Pin** cùng lệnh ghép đôi sẵn cho máy trẻ!)*

**Cách B — Chạy HTTP nhanh để phát triển / test LAN:**
```powershell
uvicorn server.app.main:app --host 0.0.0.0 --port 8000 --reload
```
- **Dashboard Phụ huynh:** `http://127.0.0.1:8000/` (hoặc `https://<IP-SERVER>:8443/`)
- **Góc minh bạch cho trẻ:** `http://127.0.0.1:8000/child-view`
- **Tài liệu OpenAPI (Swagger UI):** `http://127.0.0.1:8000/docs`

### Bước 4: Ghép đôi & Chạy OGK-Agent trên máy của trẻ (Windows)
1. Mở Dashboard Phụ huynh trên điện thoại/máy chủ → Tab **4. Thiết bị & Lệnh khẩn** → bấm **"+ Tạo mã ghép đôi 8 ký tự"**.
2. Trên máy trẻ (PowerShell **Run as Administrator** để mở cổng DNS `53` và tạo ACL `C:\ProgramData\OGK`):
   ```powershell
   # Ghép đôi lần đầu (chế độ HTTPS + Certificate Pinning):
   python -m agent.service.windows_service --server https://<IP-SERVER>:8443 --cert-pin <SHA256_PIN> --enroll <MA_8_KY_TU> --child-name "Bé Minh"

   # Chạy thử trực tiếp (foreground):
   python -m agent.service.windows_service --server https://<IP-SERVER>:8443 --cert-pin <SHA256_PIN> --foreground

   # Hoặc cài chạy nền chuẩn Windows Service (LocalSystem + tự động khôi phục SCM):
   python -m agent.service.windows_service install
   python -m agent.service.windows_service start
   ```
3. Mở **Windows Tray UI** trong phiên người dùng của trẻ (không cần quyền Admin):
   ```powershell
   python agent/tray_ui/main_tray.py
   # Hoặc chạy thử độc lập không cần Service:
   python agent/tray_ui/main_tray.py --mock
   ```
4. Cấu hình DNS của card mạng máy trẻ trỏ về `127.0.0.1` để lưu lượng tên miền đi qua DNS Proxy của OGK.

---

## 3. Chạy Bộ Kiểm thử Tự động (`pytest`)

```powershell
pytest tests/ -v
```
Bộ kiểm thử tự động bao phủ đầy đủ Server, Agent Service, Local IPC, Tray UI, TLS Certificate Pinning và kịch bản tích hợp đầu-cuối (E2E):
- **Bảo mật & Auth:** `tests/test_security_auth.py`
- **Giao thức, HMAC, Clock-Skew & WebSocket:** `tests/test_protocol_sync.py`
- **Quyền riêng tư NT1–NT6 & Retention 90 ngày:** `tests/test_privacy_nt.py`
- **Agent Service (DNS 50 miền, App SHA-256, TimeTracker, LocalStore, IPC, Service):** `tests/test_dns_proxy.py`, `tests/test_app_controller.py`, `tests/test_time_tracker.py`, `tests/test_local_store.py`, `tests/test_ipc_server.py`, `tests/test_windows_service.py`
- **Tích hợp E2E & TLS Pinning & Cross-Module:** `tests/test_integration_e2e.py`, `tests/test_leader_tls_and_integration.py`

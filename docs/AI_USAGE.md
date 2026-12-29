# Khai báo Sử dụng Công cụ AI (AI_USAGE.md)

- **Đề tài:** Xây dựng Ứng dụng Hỗ trợ Quản lý Việc sử dụng Máy tính của Trẻ em (**OpenGuard Kids — OGK**)
- **Giảng viên hướng dẫn:** ThS. Đỗ Hoàng Cường
- **Nhóm thực hiện (03 sinh viên):**
  - **Thành viên 1 (Leader):** Nguyễn Long Thiên — MSSV: `25122089` *(Server, Giao thức, Bảo mật)*
  - **Thành viên 2 (Agent):** Huỳnh Hoàng Nguyên — MSSV: `25122081` *(Windows Service, DNS, App/Time)*
  - **Thành viên 3 (UI/QA):** Phan Chấn Viễn — MSSV: `25122093` *(Web Dashboard, Child View, Tray UI)*

Tài liệu này khai báo minh bạch việc nhóm 03 sinh viên sử dụng công cụ AI hỗ trợ trong quá trình thực hiện đồ án Mạng máy tính.

---

## 1. Nguyên tắc sử dụng AI của nhóm
1. **Con người làm chủ kiến trúc và quyết định bảo mật:** Mọi ràng buộc **NT1–NT6**, danh mục cấm, cấu trúc phân tầng Client–Server, chính sách hết hạn offline (`fail_open_with_education_only`), và ranh giới phân công 3 thành viên do nhóm đọc hiểu đề cương và chốt trước khi viết mã.
2. **Không sao chép mù quáng:** Mọi đoạn mã do AI gợi ý đều được rà soát từng dòng, chạy kiểm thử tự động (`pytest`), và kiểm chứng thực nghiệm trên môi trường Windows thật.
3. **Tuyệt đối không dùng dữ liệu nhạy cảm hay nội dung người lớn thật** trong bất kỳ prompt hay bộ dữ liệu kiểm thử nào.

---

## 2. Bảng khai báo chi tiết từng hạng mục

| Phân hệ / Tài liệu | Công cụ AI hỗ trợ | Mức độ hỗ trợ | Cách nhóm tự kiểm chứng & chỉnh sửa |
|---|---|---|---|
| **Khung monorepo, `contracts/` & `/server`** *(Nguyễn Long Thiên — 25122089)* | Antigravity / AI Coding Assistant | Sinh mã khung FastAPI, SQLAlchemy ORM (WAL), security primitives (Argon2id, AES-256-GCM, HMAC-SHA256, Anti-IDOR, CSRF), script sinh TLS cert & `pytest`. | Tự rà soát toàn bộ dependency chống IDOR, sửa lỗi serialize Pydantic `ValidationError` khi kiểm thử NT6, sửa thứ tự mount `/static` khi reload Uvicorn, xác minh **100% test tự động PASS** và test HTTP/WebSocket trực tiếp qua mạng LAN. |
| **Bộ dữ liệu `data/domain_categories.json`** *(Nguyễn Long Thiên — 25122089)* | AI hỗ trợ tổng hợp danh sách tên miền giáo dục/phổ thông an toàn | Gợi ý 220+ tên miền chia 6 nhóm + 5 DoH canary + 50 test domains. | Tự kiểm định bằng unit test `test_domain_categories_dataset_meets_count_and_safety_rules`: xác nhận `>= 220` miền, không trùng lặp, 100% miền nhóm `age_inappropriate` dùng tên miền mô phỏng chuẩn RFC 2606 (`.example.*`). |
| **Windows Agent Service (`/agent/service/*`)** *(Huỳnh Hoàng Nguyên — 25122081)* | AI Coding Assistant | Hỗ trợ hiện thực `dns_proxy.py` (`dnslib`), `app_controller.py` (`psutil` + SHA-256), `time_tracker.py` (`time.monotonic`), `local_store.py`, `ipc_server.py`, `windows_service.py` và bộ unit test Agent. | Tự chạy kiểm thử đơn vị cho từng module (DNS 50 miền, 0 dương tính giả trên 20 miền giáo dục, chống đổi tên `.exe`, lùi đồng hồ, ACL `ProgramData`), chụp gói Wireshark (M1) và chạy thử 8 kịch bản bypass thực tế (M3). |
| **Web Dashboard & Tray UI (`/dashboard/*`, `/agent/tray_ui/main_tray.py`)** *(Phan Chấn Viễn — 25122093)* | AI Coding Assistant | Hỗ trợ giao diện responsive Tailwind + Chart.js, ma trận `7×48`, bảng 6 nhóm danh mục, tra cứu 220+ tên miền và giao diện `pystray`/`tkinter`. | Tự kiểm tra thực tế trên trình duyệt điện thoại, kiểm tra khớp nối Local IPC với `ipc_server.py`, xây dựng Màn hình khóa toàn màn hình, đo thực nghiệm M4 (≥35 mẫu) và chịu lỗi M5. |
| **Tài liệu kỹ thuật (`PRIVACY.md`, `THREATMODEL.md`, `BaoCao.docx`)** *(Cả nhóm)* | AI hỗ trợ cấu trúc dàn ý & soát chính tả | Gợi ý cấu trúc bảng STRIDE (9 mối đe dọa), OWASP ASVS và bảng ánh xạ Nghị định 13/2023. | Cả 3 thành viên rà soát đối chiếu từng dòng với mã nguồn thực tế, tự biên tập nội dung báo cáo, bổ sung số liệu đo đạc thực nghiệm M4/M5 và quay video demo thuyết trình. |

---

## 3. Nhật ký tương tác chi tiết (50 lượt triển khai + 10 chủ đề tự kiểm chứng Mạng máy tính)
Xem đầy đủ 50 lượt trao đổi kỹ thuật, học tập và gỡ lỗi thực tế trên 2 máy tính LAN cùng 10 chủ đề rà soát chuyên sâu kiến thức Mạng máy tính trước bảo vệ (ghi nhận từ lịch sử làm việc thật từ `26/11/2026` đến `28/12/2026`) tại tệp: **[AI_INTERACTION_LOG.md](AI_INTERACTION_LOG.md)**.

---

## 4. Cam kết trách nhiệm cá nhân
Cả 03 thành viên đều nắm rõ toàn bộ kiến trúc hệ thống, mã nguồn thuộc phần phụ trách của mình và sẵn sàng giải thích, sửa mã trực tiếp cũng như bảo vệ các quyết định kỹ thuật trước giảng viên trong buổi vấn đáp cá nhân.

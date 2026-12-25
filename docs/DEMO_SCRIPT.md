# KỊCH BẢN DEMO TOÀN DIỆN (FULL DEMO SCRIPT) — ĐỒ ÁN OGK

> **Tên đề tài:** OpenGuard Kids (OGK) — *Công cụ hỗ trợ quản lý việc sử dụng máy tính của trẻ em*  
> **Triết lý cốt lõi:** *"Công cụ đồng hành, không phải phần mềm theo dõi lén"* (NT1–NT6 & Nghị định 13/2023/NĐ-CP)  
> **Phạm vi tài liệu này:** Dùng cho cả **(A) Demo trực tiếp + Vấn đáp trước giảng viên (12–15 phút)** và **(B) Quay Video Demo nộp bài 5–7 phút (`/demo/video.mp4`)**.

---

## PHẦN 0: SƠ ĐỒ BỐ TRÍ 3 THIẾT BỊ & PHÂN VAI NHÓM 3 SINH VIÊN

### 0.1. Bố trí phần cứng (chung 1 mạng Wi-Fi / Hotspot điện thoại)
> **Mẹo quan trọng tại phòng bảo vệ:** Wi-Fi trường đại học thường bật *AP Client Isolation* (các laptop không ping thấy nhau). **Hãy phát 4G/5G Hotspot từ 1 chiếc điện thoại** và cho cả **Laptop Server + Laptop Máy trẻ** bắt cùng Hotspot đó — kết nối ổn định 100%, không bao giờ bị chặn cổng `8443`!

| Thiết bị | Vai trò trong Demo | Địa chỉ mẫu (ví dụ) | Người vận hành |
|---|---|---|---|
| **Laptop 1** | **OGK-Server** (HTTPS TLS 1.2+ cổng `8443`, SQLite WAL) + trình chiếu **Web Console Phụ huynh** / Swagger Docs / chạy `pytest` | `https://192.168.43.10:8443` | **Leader (Bạn)** |
| **Laptop 2** | **Máy tính của trẻ (Windows 10/11)** chạy **OGK-Agent Service** (Admin) + **Tray UI** + **Wireshark** + trình duyệt Chrome/Edge | `192.168.43.25` (DNS trỏ `127.0.0.1`) | **Bạn A** (Agent/Mạng) & **Bạn B** (Tray UI) |
| **Điện thoại** | **Dashboard Phụ huynh (Mobile Responsive)** hoặc **Góc của trẻ (`/child-view`)** | `https://192.168.43.10:8443/` | **Bạn B** (UI/Trải nghiệm) |

### 0.2. Tài khoản Demo mặc định (`python server/seed.py`)

| Vai trò | Email | Mật khẩu | Dùng ở Màn nào |
|---|---|---|---|
| Phụ huynh 1 (Bé Minh) | `parent@ogk.local` | `ParentPass2026!` | Xuyên suốt toàn bộ demo |
| Phụ huynh 2 (Bé An) | `parent2@ogk.local` | `ParentTwoPass2026!` | Màn 1 (Chứng minh chống IDOR) |
| Góc của trẻ (NT5) | `child@ogk.local` | `ChildView2026!` | Màn 6 (Minh bạch hai chiều) |
| Quản trị viên | `admin@ogk.local` | `AdminOGK2026!` | Giới thiệu phân quyền 3 vai trò |

---

## PHẦN 1: CHECKLIST CHUẨN BỊ TRƯỚC GIỜ DEMO (T-15 PHÚT)

Thực hiện trọn bộ 6 bước này **trước khi giảng viên bước vào hoặc trước khi bấm nút Record OBS**:

### Bước 1 — Trên Laptop 1 (Server): Reset DB sạch & mở tường lửa
Mở **PowerShell (Run as Administrator)**:
```powershell
cd C:\Users\Admin\.gemini\antigravity\scratch\ogk-project

# 1. Xóa DB cũ (nếu có dữ liệu test rác) và nạp lại dữ liệu chuẩn
Remove-Item server\ogk.db, server\ogk.db-wal, server\ogk.db-shm -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe server\seed.py

# 2. Mở Firewall cổng 8443 (chỉ cần làm 1 lần trên máy)
New-NetFirewallRule -DisplayName "OGK Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow -ErrorAction SilentlyContinue

# 3. Khởi động OGK-Server chế độ HTTPS / TLS 1.2+
.\.venv\Scripts\python.exe server\run_tls_server.py --port 8443
```
> **Ghi lại ngay 2 thông số in trên màn hình console:**
> - **LAN URL:** `https://<IP-SERVER>:8443` (ví dụ `https://192.168.43.10:8443`)
> - **SHA-256 Cert Pin:** chuỗi 64 ký tự hex (ví dụ `e058ada147...`)

### Bước 2 — Trên Laptop 1 & Điện thoại: Chấp nhận chứng chỉ tự ký lab
- Mở `https://<IP-SERVER>:8443/` trên Chrome/Edge → bấm **Advanced (Nâng cao) → Proceed (Tiếp tục)** 1 lần để trình duyệt ghi nhớ chứng chỉ lab.
- Mở sẵn 2 tab trên Laptop 1:
  - Tab 1: `https://<IP-SERVER>:8443/` (Web Console Phụ huynh)
  - Tab 2: `https://<IP-SERVER>:8443/docs` (OpenAPI / Swagger UI)

### Bước 3 — Trên Laptop 2 (Máy trẻ): Chuẩn bị môi trường sạch
1. Mở **PowerShell (Run as Administrator)** tại thư mục `ogk-starter`:
   ```powershell
   cd "C:\Users\<TEN_MAY>\ogk-starter"
   git pull origin main

   # Xóa cache ghép đôi cũ để demo ghép đôi mới từ đầu
   Remove-Item C:\ProgramData\OGK\agent_cache.db* -ErrorAction SilentlyContinue
   ```
2. **Chuẩn bị sẵn tệp kiểm thử SHA-256 (`game.exe`) cho Màn 4:**
   ```powershell
   Copy-Item C:\Windows\System32\notepad.exe "$env:USERPROFILE\Desktop\game.exe" -Force
   (Get-FileHash "$env:USERPROFILE\Desktop\game.exe" -Algorithm SHA256).Hash.ToLower()
   ```
   *(Lưu chuỗi SHA-256 này vào Notepad hoặc Clipboard sẵn để dán trong 1 giây ở Màn 4!)*
3. **Tắt Secure DNS (DoH) trên Chrome/Edge của Laptop 2 trước khi demo Màn 3:**
   - Chrome: `chrome://settings/security` → **Use secure DNS → Tắt (Off)** (sau đó ở phần test DoH của Màn 3 sẽ giải thích + test `nslookup use-application-dns.net` và `dns.google`).
   - Xóa cache DNS trình duyệt sẵn (`chrome://net-internals/#dns` → **Clear host cache**) và chạy `ipconfig /flushdns`.
4. **Mở sẵn Wireshark trên Laptop 2:**
   - Chọn interface **`Adapter for loopback traffic capture`** (Npcap Loopback) — hoặc card Wi-Fi nếu muốn quay thêm TLS.
   - Gõ sẵn Display Filter: `dns` (chưa cần bấm Start, tới Màn 3 mới bấm).

---

## PHẦN 2: KỊCH BẢN DEMO TRỰC TIẾP 10 MÀN CHI TIẾT (12–15 PHÚT)

---

### MÀN 1 — Khởi động HTTPS Server, Kiến trúc & Bảo mật Xác thực / Chống IDOR (1 phút 30 giây)
- **Tiêu chí ghi điểm:** `LO1`, `LO4`, `F4`, `F5` (TLS 1.2+, Argon2id, Cookie `HttpOnly/Secure/SameSite=Lax`, CSRF, Anti-IDOR).
- **Người thực hiện:** **Leader**.

#### Thao tác từng bước:
1. Chỉ vào cửa sổ PowerShell đang chạy `server\run_tls_server.py --port 8443` → chỉ rõ:
   - Giao thức **HTTPS (TLS 1.2+)** với chứng chỉ X.509 tự ký cho phòng lab.
   - Chuỗi **SHA-256 Cert Pin** in ra để Agent ghim chứng chỉ.
2. Mở trình duyệt vào `https://<IP-SERVER>:8443/`.
3. **Chứng minh màn hình đăng nhập & tài khoản:**
   - Giới thiệu màn hình đăng nhập chia đôi (chỉ rõ 3 vai trò: `parent`, `child-view`, `admin`).
   - Bấm nút điền nhanh **Phụ huynh 1** (`parent@ogk.local` / `ParentPass2026!`) → bấm **Đăng nhập**.
   - *(Mở nhanh F12 → Application → Cookies)* chỉ nhanh cookie `ogk_session` có cờ **`HttpOnly`**, **`Secure`**, **`SameSite=Lax`**, và cookie `ogk_csrf` để bảo vệ chống CSRF cho mọi lệnh ghi.
4. **Chứng minh Anti-IDOR ở tầng truy vấn (F5):**
   - Trong F12 Console (hoặc tab trình duyệt mới đang đăng nhập `parent@ogk.local`), gõ:
     ```javascript
     fetch('/api/v1/policy/2').then(r => console.log('HTTP Status:', r.status))
     ```
   - **Kết quả kỳ vọng:** Console in **`HTTP Status: 403`** (`Forbidden`) — phụ huynh của Bé Minh (`child_id=1`) tuyệt đối không thể đọc/sửa dữ liệu của Bé An (`child_id=2`), không chỉ ẩn nút trên giao diện.
5. Điểm nhanh thanh sidebar tối màu gồm **6 phân hệ** (`Tổng quan & Báo cáo`, `Hạn mức & Lịch 7×48`, `Bộ lọc Web/App`, `Thiết bị & Lệnh khẩn`, `Yêu cầu & Nhật ký`, `Mạng & Bảo mật`) và nút **`+ Thêm trẻ`** (hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị`).

#### Lời thoại gợi ý (Leader):
> *"Em chào thầy/cô. Toàn bộ hệ thống OGK chạy trên kênh mã hóa TLS 1.2+. Mật khẩu được băm bằng Argon2id, khóa tài khoản 15 phút nếu sai 5 lần, phiên đăng nhập dùng cookie HttpOnly + Secure + CSRF token. Đặc biệt mọi endpoint đều kiểm tra quyền sở hữu ở tầng truy vấn SQLAlchemy: khi Phụ huynh 1 cố truy cập `/api/v1/policy/2` của gia đình khác, Server lập tức trả về 403 Forbidden."*

---

### MÀN 2 — Ghép đôi thiết bị 3 bước, Certificate Pinning & Nguyên tắc NT1 (2 phút)
- **Tiêu chí ghi điểm:** `F4`, `F5` (Enrollment 8 ký tự, Nghị định 13/2023, Cert Pinning, HMAC-SHA256), `NT1` (không ẩn mình).
- **Người thực hiện:** **Leader** (Web) + **Bạn A** (Laptop 2).

#### Thao tác từng bước:
1. **[Laptop 1 / Điện thoại — Leader]:** Vào tab **`4. Thiết bị & Lệnh khẩn`** → bấm **`+ Tạo mã ghép đôi 8 ký tự`**.
   - Modal **Ghép đôi 3 bước** bật lên, hiển thị **mã 8 ký tự** (ví dụ `K8M4P2XQ`), **đồng hồ đếm ngược 10:00**, và 2 dòng lệnh đã điền sẵn `--server` + `--cert-pin` + `--enroll`.
2. **[Laptop 2 — Bạn A] (Tùy chọn ăn điểm cao — Test Certificate Pinning F5):**
   - Chạy thử lệnh ghép đôi nhưng cố tình sửa 1 ký tự trong `--cert-pin` (ví dụ `0000...0000`):
     ```powershell
     .\.venv\Scripts\python.exe -m agent.service.windows_service --server https://<IP-SERVER>:8443 --cert-pin 0000000000000000000000000000000000000000000000000000000000000000 --enroll <MA_8_KY_TU> --child-name "Bé Minh"
     ```
   - **Kết quả kỳ vọng:** Agent báo lỗi **`Certificate Pin Mismatch`** và **từ chối kết nối ngay lập tức** (chống tấn công MITM).
3. **[Laptop 2 — Bạn A]:** Dán đúng lệnh bước 1 (Copy từ Modal) có `--cert-pin` chuẩn:
   ```powershell
   .\.venv\Scripts\python.exe -m agent.service.windows_service --server https://<IP-SERVER>:8443 --cert-pin <SHA256_PIN> --enroll <MA_8_KY_TU> --child-name "Bé Minh"
   ```
   - **Kết quả kỳ vọng:**
     - `ACL applied to C:\ProgramData\OGK (SYSTEM+Admin=Full, Users=Read)` (F5: bảo vệ đặc quyền cục bộ).
     - `Enrolled successfully! device_id=dev_... child_id=1`.
     - Nhận Access Token (15 phút) + Refresh Token + `hmac_secret`, tải Policy v1 và xác thực chữ ký **HMAC-SHA256**.
4. **[Laptop 2 — Bạn A]:** Chạy Agent Service + Tray UI đồng thời:
   ```powershell
   .\.venv\Scripts\python.exe -m agent.service.windows_service --server https://<IP-SERVER>:8443 --cert-pin <SHA256_PIN> --foreground --with-tray
   ```
   - **Kết quả kỳ vọng:**
     - Console báo `DNS Proxy listening on 127.0.0.1:53`, `Windows DNS redirected to 127.0.0.1`, `WebSocket connected to wss://.../ws/device/dev_...`.
     - Góc phải thanh taskbar Windows lập tức hiện **biểu tượng OGK Tray UI** và thông báo khởi động minh bạch (**NT1**).
5. **[Laptop 1 — Leader]:**
   - Quay lại tab **`4. Thiết bị & Lệnh khẩn`**: thiết bị mới xuất hiện với badge xanh **`WebSocket Online`** và **`Tray UI: Đang hiện (NT1)`**.
   - Bấm sang tab **`6. Mạng & Bảo mật`**: chỉ ra **Chữ ký toàn vẹn HMAC-SHA256 (64 ký tự hex)**, **TLS Cert Pin**, và bấm nút **`Xem Canonical JSON`** để giảng viên thấy cấu trúc JSON chuẩn hóa trước khi ký.

#### Lời thoại gợi ý (Bạn A):
> *"Quá trình ghép đôi dùng mã 8 ký tự có hạn 10 phút — đây cũng là điểm ghi nhận sự đồng ý của phụ huynh theo Nghị định 13/2023. Như thầy/cô thấy, khi cố tình đưa sai SHA-256 Cert Pin, Agent từ chối kết nối ngay. Khi ghép đôi đúng, thư mục `C:\ProgramData\OGK` được đặt ACL chỉ SYSTEM và Administrators có quyền ghi; đồng thời biểu tượng khay hệ thống bắt buộc phải hiện lên theo nguyên tắc NT1."*

---

### MÀN 3 — Lọc Web bằng DNS Proxy `127.0.0.1:53`, SafeSearch, DoH, NT6 & Wireshark M1 (2 phút 30 giây)
- **Tiêu chí ghi điểm:** `LO2`, `F2`, `NT4`, `NT6`, `M1` (Wireshark), `M3` (DoH canary).
- **Người thực hiện:** **Bạn A** (Laptop 2 + Wireshark) + **Leader** (Web Console).

#### Thao tác từng bước:
1. **[Laptop 2 — Bạn A]:** Trên **Wireshark** (interface *Adapter for loopback traffic capture*, filter `dns`), bấm **Start Capturing** (vây cá mập màu xanh).
2. Mở 1 cửa sổ PowerShell thứ hai trên Laptop 2, chạy lần lượt 4 lệnh kiểm chứng (rất trực quan và không bị cache trình duyệt làm nhiễu):
   ```powershell
   # (a) Giáo dục & Miễn chặn vĩnh viễn NT6 -> PHẢI CHO QUA (0 dương tính giả)
   nslookup olm.vn 127.0.0.1
   nslookup 111.gov.vn 127.0.0.1

   # (b) Mạng xã hội bị chặn + tên miền con -> PHẢI TRẢ NXDOMAIN + BẬT POPUP NT4
   nslookup tiktok.com 127.0.0.1
   nslookup www.tiktok.com 127.0.0.1

   # (c) Cưỡng chế SafeSearch bằng bản ghi CNAME DNS (F2)
   nslookup www.google.com 127.0.0.1

   # (d) Đối phó DNS-over-HTTPS (DoH Canary & Endpoint)
   nslookup use-application-dns.net 127.0.0.1
   nslookup dns.google 127.0.0.1
   ```
   - **Kết quả kỳ vọng:**
     - `olm.vn` & `111.gov.vn`: trả IP thật bình thường.
     - `tiktok.com` & `www.tiktok.com`: trả **`Non-existent domain (NXDOMAIN)`** trong ~1–2 ms; **ngay lập tức trên màn hình máy trẻ bật cửa sổ Popup NT4** ghi rõ: *"Trang `tiktok.com` tạm thời chưa mở"* + **Lý do** (*"Mạng xã hội video ngắn chưa phù hợp với trẻ 6–11 tuổi..."*) + **Người đặt luật** + 2 nút **Xin thêm giờ / Em nghĩ trang này bị chặn nhầm**.
     - `www.google.com`: hiện rõ **`Name: forcesafesearch.google.com`** (`Address: 216.239.38.120`).
     - `use-application-dns.net` & `dns.google`: trả **`NXDOMAIN`** (ép Firefox/trình duyệt tắt DoH tự động và chặn endpoint DoH phổ biến).
3. **[Laptop 2 — Bạn A]:** Mở trình duyệt Chrome/Edge thử vào `https://olm.vn` (vào bình thường) và thử vào `https://tiktok.com` (bị chặn ngay + bật Popup NT4).
4. **[Laptop 2 — Bạn A]:** Chuyển sang cửa sổ **Wireshark**, bấm Stop và click vào cặp gói truy vấn `tiktok.com`:
   - Chỉ cho giảng viên thấy rõ **Standard query `A tiktok.com`** (UDP port 53 tới `127.0.0.1`) và gói phản hồi **`Standard query response ... No such name (NXDOMAIN)`** với thời gian phản hồi chỉ ~1–2 ms (khớp hoàn toàn mục **M1** trong báo cáo kỹ thuật!).
5. **[Laptop 1 — Leader] (Chứng minh cập nhật chính sách Real-time < 60s & khóa cứng NT6):**
   - Vào tab **`3. Bộ lọc Web/App (NT4)`** → tab con **`Tên miền chặn & ngoại lệ`**:
     - **Thử vi phạm NT6:** nhập `tongdai111.vn`, lý do `"Thử chặn"`, bấm Thêm → Server **từ chối ngay bằng thông báo đỏ** vì nằm trong danh sách miễn chặn vĩnh viễn NT6 (`111`, cứu hộ, cổng giáo dục).
     - **Chặn tên miền mới thật:** nhập `roblox.com` (hoặc chọn nhanh từ tab con **Kho 220+ tên miền an toàn**), lý do `"Tạm khóa trò chơi trong giờ học buổi tối"`, bấm **Thêm & Lưu chính sách**.
     - Chỉ lên góc trên thấy Policy tự tăng phiên bản **`v1 → v2`** và ký lại HMAC-SHA256.
   - **[Laptop 2 — Bạn A]:** Đợi ~2 giây, chạy lại `nslookup roblox.com 127.0.0.1` → trả ngay **`NXDOMAIN`** + bật Popup NT4 có đúng lý do *"Tạm khóa trò chơi trong giờ học buổi tối"*!

#### Lời thoại gợi ý (Bạn A):
> *"Toàn bộ truy vấn DNS của máy trẻ đi qua DNS Proxy cục bộ tại `127.0.0.1:53`. Như trên Wireshark, với miền bị chặn như `tiktok.com` hay subdomain `www.tiktok.com`, DNS Proxy cắt ngay tại chỗ bằng `NXDOMAIN` trong chưa đầy 2 ms và gửi thông báo qua Local IPC sang Tray UI để hiện rõ lý do theo nguyên tắc NT4. Với Google, bản ghi được ánh xạ CNAME sang `forcesafesearch.google.com`. Còn khi phụ huynh thêm chặn `roblox.com` trên Web, lệnh đồng bộ đẩy qua WebSocket giúp máy trẻ áp luật mới chỉ sau khoảng 1–2 giây."*

---

### MÀN 4 — Kiểm soát Ứng dụng bằng mã băm SHA-256 (Chống đổi tên `.exe`) (1 phút 30 giây)
- **Tiêu chí ghi điểm:** `LO2`, `F2` (Đổi tên `notepad.exe` thành `game.exe` vẫn nhận diện và chặn đúng + Popup NT4).
- **Người thực hiện:** **Leader** (Web) + **Bạn A** (Laptop 2).

#### Thao tác từng bước:
1. **[Laptop 1 — Leader]:** Vào tab **`3. Bộ lọc Web/App (NT4)`** → tab con **`Ứng dụng chặn & cho phép`**.
2. Trong mục **Chặn ứng dụng**:
   - Tên tiến trình: `notepad.exe`
   - Mã băm SHA-256: dán mã SHA-256 của `notepad.exe` (đã copy ở Phần 1)
   - Lý do (NT4): `Không mở ứng dụng ngoài bài học trong giờ ôn tập`
   - Bấm **Thêm ứng dụng chặn** (Policy tăng phiên bản & tự đồng bộ xuống máy trẻ trong ~2s).
3. **[Laptop 2 — Bạn A]:**
   - Mở tệp **`game.exe`** trên Desktop (chính là bản copy đổi tên từ `notepad.exe`).
   - **Kết quả kỳ vọng:** Chỉ trong **1–2 giây**, `AppController` quét tiến trình bằng `psutil`, tính `SHA-256` của `game.exe` khớp với quy tắc `notepad.exe` → **tự động đóng cửa sổ `game.exe`** và **bật ngay Popup giải thích NT4** ghi rõ lý do *"Không mở ứng dụng ngoài bài học trong giờ ôn tập"*!
4. *(Ghi chú gọn)*: Xóa lại luật chặn `notepad.exe` sau khi test xong để không ảnh hưởng nếu cần mở Notepad.

#### Lời thoại gợi ý (Bạn A):
> *"Nếu chỉ kiểm tra theo tên tiến trình, trẻ chỉ cần copy `notepad.exe` đổi thành `game.exe` là qua mặt được. Vì vậy `AppController` tính mã băm SHA-256 của file thực thi có bộ đệm cache theo mtime/size. Khi mở `game.exe`, tiến trình vẫn bị nhận diện đúng, kết thúc sạch sẽ và luôn kèm cửa sổ giải thích lý do."*

---

### MÀN 5 — Quản lý Thời gian, Lịch $7\times 48$, Lệnh khẩn WebSocket (< 5s) & Tiếng nói của trẻ NT3 (2 phút 30 giây)
- **Tiêu chí ghi điểm:** `F1`, `F4` (lệnh khẩn < 5s, chế độ tạm nghỉ 2h), `NT3` (trẻ xin thêm giờ / báo chặn nhầm và phụ huynh duyệt).
- **Người thực hiện:** **Bạn B** (Tray UI + Điện thoại) + **Leader** (Web Console).

#### Thao tác từng bước:
1. **[Laptop 1 — Leader]:** Mở tab **`2. Hạn mức & Lịch 7×48`**:
   - Chỉ nhanh các tham số chuẩn F1: Hạn mức ngày thường (`90 phút`) / cuối tuần (`120 phút`), **thời gian ân hạn lưu bài (`60 giây`)**, ngưỡng cảnh báo (`10, 5, 1 phút`), ngưỡng không thao tác (`300 giây`), và **chính sách hết hạn ngoại tuyến (`7 ngày` — `fail_open_with_education_only`)**.
   - Click/kéo minh họa 2 ô trên **ma trận lịch tuần $7 \times 48$** (độ phân giải 30 phút, tự cộng tổng giờ/ngày).
2. **[Laptop 2 — Bạn B] (Luồng NT3 — Trẻ gửi yêu cầu):**
   - Nhấp phải vào biểu tượng **OGK Tray UI** ở khay hệ thống (hoặc ngay trên Popup chặn) → chọn **`Xin thêm giờ`** (hoặc **`Em nghĩ trang này bị chặn nhầm`**).
   - Nhập tin nhắn: *"Ba mẹ ơi cho con xin thêm 15 phút để làm nốt bài toán trên OLM ạ"* → bấm **Gửi yêu cầu**.
3. **[Điện thoại / Laptop 1 — Bạn B hoặc Leader] (Phụ huynh duyệt trên Mobile/Web):**
   - Vào tab **`5. Yêu cầu & Nhật ký`** → thấy yêu cầu mới hiện ngay trạng thái **`pending`**.
   - Chọn mức thời gian **`+15 phút`**, sửa lời nhắn *"Đồng ý, làm xong bài rồi nghỉ mắt con nhé!"*, bấm **`Duyệt`**.
   - **Kết quả kỳ vọng:** Server tự động đẩy lệnh **`ADD_15M`** qua WebSocket xuống máy trẻ trong **< 2 giây** → trên Laptop 2, **Tray UI bật thông báo phản hồi của ba mẹ** và đồng hồ thời gian còn lại tăng thêm 15 phút!
4. **[Điện thoại / Laptop 1 — Leader] (Lệnh khẩn WebSocket < 5s & Bảng ACK):**
   - Vào tab **`4. Thiết bị & Lệnh khẩn`** → bấm thử nút **`Tạm nghỉ 2h`** (hoặc **`Khóa ngay`** — lưu ý nếu bấm `Khóa ngay`, máy trẻ sẽ khóa màn hình Windows `LockWorkStation()` đúng yêu cầu F1; nên báo trước với Bạn A để nhập PIN mở lại nhanh, hoặc ưu tiên bấm `+15 phút` + `Tạm nghỉ 2h` rồi mới bấm `Khóa ngay` nếu giảng viên muốn xem khóa thật!).
   - Cuộn xuống bảng **Lịch sử lệnh WebSocket & phản hồi ACK**: chỉ cho giảng viên thấy trạng thái xanh **`Đã thực thi (ACK · ~12 ms)`** — vượt xa yêu cầu `< 5 giây` của đề bài!

#### Lời thoại gợi ý (Bạn B):
> *"Khác với các phần mềm giám sát áp đặt một chiều, nguyên tắc NT3 cho phép trẻ có tiếng nói. Khi cần thêm giờ học, trẻ gửi yêu cầu trực tiếp từ Tray UI. Phụ huynh có thể duyệt ngay trên trình duyệt điện thoại, hệ thống đẩy lệnh `ADD_15M` qua kết nối WebSocket tức thời với độ trễ ACK thực tế chỉ vài chục mili-giây."*

---

### MÀN 6 — Minh bạch hai chiều (NT1, NT2, NT5), Báo cáo & Quyền riêng tư (2 phút)
- **Tiêu chí ghi điểm:** `F3`, `NT1`, `NT2`, `NT5`, `NT6` (Ngôn ngữ cấp 1, 7 trường sự kiện tối thiểu, Audit Log công khai cho trẻ, Xuất CSV/PDF, Đồng hồ 20-20-20).
- **Người thực hiện:** **Bạn B** (Tray UI + `/child-view`) + **Leader** (Web Console).

#### Thao tác từng bước:
1. **[Laptop 2 — Bạn B]:** Nhấp phải vào icon **OGK Tray UI**, mở nhanh 3 cửa sổ minh bạch viết bằng ngôn ngữ học sinh tiểu học:
   - **`Ứng dụng này ghi nhận gì về em?`** (NT1/NT2: nêu rõ *chỉ ghi tên app, tên miền, thời lượng — KHÔNG chụp màn hình, KHÔNG đọc tin nhắn, KHÔNG lưu gõ phím*).
   - **`Hôm nay em đã dùng gì?`** (xem trực tiếp thời gian còn lại & top ứng dụng/web).
   - **`Đường dây nóng hỗ trợ khẩn cấp 111`** (NT6: luôn mở trong mọi tình huống).
2. **[Laptop 2 hoặc Điện thoại — Bạn B]:** Mở trang **`https://<IP-SERVER>:8443/child-view`**, đăng nhập tài khoản **`child@ogk.local`** / **`ChildView2026!`**:
   - Chỉ rõ giao diện thân thiện cho học sinh tiểu học:
     - **Hôm nay Bé Minh đã dùng gì?** (cùng số liệu với phụ huynh — NT5).
     - **Quy định hiện tại ba mẹ đang đặt cho em (NT4)** (hiện đầy đủ hạn mức và lý do từng trang/app bị chặn).
     - **Nhật ký thay đổi luật của ba mẹ (NT5)** (ba mẹ vừa chặn `roblox.com` hay đổi quota đều hiện minh bạch, không sửa lén được!).
     - **Gợi ý nghỉ mắt 20-20-20** (tính năng cộng điểm F3).
3. **[Laptop 1 — Leader]:**
   - Vào tab **`5. Yêu cầu & Nhật ký`** → kéo xuống **Bảng Sự kiện tối thiểu (NT2)** → lọc thử loại `blocked_domain`: chứng minh mỗi bản ghi **chỉ có đúng 7 trường** (`ts, device_id, child_id, type, subject, duration_sec, policy_id`) và cột `subject` chỉ lưu `tiktok.com` / `roblox.com`, **tuyệt đối không lưu full URL hay query string**.
   - Vào tab **`1. Tổng quan & Báo cáo`** → chuyển đổi nhanh `Hôm nay / 7 ngày / 30 ngày`, chỉ biểu đồ cột + biểu đồ tròn + Top 10 app/domain, rồi bấm **`Xuất CSV`** và **`Xuất PDF`** (tải xuống trực tiếp file báo cáo tuần).

#### Lời thoại gợi ý (Bạn B):
> *"Đây là điểm khác biệt lớn nhất của OGK so với phần mềm gián điệp. Trong Góc của trẻ `/child-view`, em xem được đúng dữ liệu mà cha mẹ xem, biết chính xác quy định và lý do ba mẹ đặt ra, thậm chí xem được cả Nhật ký kiểm toán mỗi khi ba mẹ thay đổi luật — đảm bảo minh bạch hai chiều theo NT5."*

---

### MÀN 7 — Chống ẩn mình NT1, Chống lùi đồng hồ M6 & Chịu lỗi ngoại tuyến M5 (2 phút)
- **Tiêu chí ghi điểm:** `F1` (anti-clock-tampering), `F5` (chống stalkerware), `M5`, `M6`.
- **Người thực hiện:** **Bạn A** (Laptop 2) + **Leader** (Web Console).

#### Thao tác từng bước:
1. **[Chứng minh chống biến tướng thành Stalkerware — NT1]:**
   - Trên Laptop 2, nhấp phải **OGK Tray UI → Thoát** (hoặc End Task tiến trình Tray UI).
   - Quan sát trong **2–3 giây**:
     - Console Agent log: `NT1 Guard triggered: Tray UI heartbeat missing -> pausing enforcement` (Agent **tự động dừng cưỡng chế** thay vì lén lút chạy ngầm!).
     - Trên Dashboard Tab `4` và Tab `6. Mạng & Bảo mật`: hiện cảnh báo đỏ **`Tray UI: Cảnh báo ẩn!`** và tăng bộ đếm **`Cảnh báo NT1`**.
   - Khởi động lại Tray UI (`.\.venv\Scripts\python.exe -m agent.tray_ui.main_tray`) → trong **< 2 giây**, Agent tự khôi phục cưỡng chế và Dashboard xanh trở lại!
2. **[Chứng minh chịu lỗi khi mất mạng — M5]:**
   - Trên Laptop 2, tắt Wi-Fi tạm thời (hoặc ngắt kết nối tới Server).
   - Chạy `nslookup tiktok.com 127.0.0.1` → **vẫn trả `NXDOMAIN`** nhờ bản sao Policy đã xác thực lưu trong SQLite `C:\ProgramData\OGK\agent_cache.db`! Các sự kiện chặn mới được xếp vào hàng đợi ngoại tuyến.
   - Bật lại Wi-Fi → trong ~2–5 giây, WebSocket tự nối lại và hàng đợi ngoại tuyến đồng bộ theo lô lên Server kèm `idempotency_key` (đảm bảo không đếm trùng).
3. **[Chứng minh chống chỉnh lùi đồng hồ hệ thống — M6]:**
   - *Cách an toàn nhất (không làm hỏng chứng chỉ TLS khi đang demo):* chạy trực tiếp kiểm chứng live từ script thực nghiệm ở Màn 9 (hoặc trên máy ảo Windows: lùi giờ hệ thống 3 tiếng → chỉ ra `TimeTracker` dùng `time.monotonic()` nên quota không hề bị giảm, đồng thời Heartbeat phát hiện `|server_ts - device_ts| > 120s`, ghi `CLOCK_SKEW_DETECTED` lên Tab `6. Mạng & Bảo mật` và Audit Log).

---

### MÀN 8 — Quyền xóa dữ liệu toàn hệ thống (Right-to-Erasure) & Thu hồi thiết bị (1 phút)
- **Tiêu chí ghi điểm:** `F3` (xóa đồng thời trên Server & bộ đệm Agent — Nghị định 13/2023), `F5` (Revocation + trả sạch cấu hình mạng).
- **Người thực hiện:** **Leader** + **Bạn A**.

#### Thao tác từng bước:
1. **[Laptop 1 — Leader]:** Vào tab **`1. Tổng quan & Báo cáo`** → bấm nút đỏ **`Xóa toàn bộ dữ liệu của con tôi`** → xác nhận.
   - **Kết quả kỳ vọng:**
     - Toàn bộ sự kiện trên Server về `0` (biểu đồ & bảng sự kiện sạch trống).
     - Server đẩy ngay lệnh **`PURGE_CACHE`** qua WebSocket xuống Laptop 2 → console Agent log đã xóa sạch hàng đợi trong `agent_cache.db`.
2. **[Laptop 1 — Leader]:** Vào tab **`4. Thiết bị & Lệnh khẩn`** → bấm nút **`Thu hồi`** trên thẻ thiết bị Laptop 2.
   - **Kết quả kỳ vọng:**
     - WebSocket đẩy thông báo **`REVOKED`** xuống Laptop 2.
     - Agent nhận lệnh, **tự động khôi phục DNS Wi-Fi gốc của Windows** (không để máy trẻ bị kẹt DNS `127.0.0.1` gây mất mạng!) và tự dừng sạch sẽ.
     - Refresh Token của thiết bị bị thu hồi vĩnh viễn trên Server.

---

### MÀN 9 — Chốt hạ bằng Kiểm thử Tự động (114 Tests) & Live E2E Harness (1 phút)
- **Tiêu chí ghi điểm:** `LO6`, Mục 8 Đề cương (tối thiểu 15 unit test + 5 integration test — nhóm đạt **114 passed**).
- **Người thực hiện:** **Leader**.

#### Thao tác từng bước:
Mở PowerShell trên Laptop 1, chạy 2 lệnh chốt:
```powershell
cd C:\Users\Admin\.gemini\antigravity\scratch\ogk-project

# 1. Toàn bộ 114 Unit Tests & Integration Tests (Server + Agent + IPC + Tray + TLS)
.\.venv\Scripts\python.exe -m pytest tests/ -q

# 2. Kịch bản xác minh đầu-cuối 10 bước trên socket thật (TLS + WSS + UDP DNS + M6 Clock Skew + Purge)
.\.venv\Scripts\python.exe scripts\run_full_live_verification.py
```
- **Kết quả kỳ vọng:**
  - `114 passed` (0 failed).
  - `run_full_live_verification.py`: hiển thị **`10/10 PASS`** (bao gồm kiểm chứng trực tiếp Certificate Pinning, DNS 50 miền, SafeSearch, DoH canary, NT3 approve + WSS `ADD_15M`, token refresh 401→201, **M6 Clock Skew -3h**, và `PURGE_CACHE`).

---

## PHẦN 3: KỊCH BẢN QUAY VIDEO DEMO NỘP BÀI (`/demo/video.mp4` — 6 PHÚT 30 GIÂY)

> **Yêu cầu đề bài (Mục 8):** Thời lượng **5–7 phút**, có **thuyết minh tiếng Việt** (hoặc phụ đề).  
> **Bố cục quay khuyến nghị bằng OBS Studio:** Quay độ phân giải `1920×1080` (30 fps), dùng cảnh **Split-Screen / Picture-in-Picture** (hoặc cắt dựng mượt bằng CapCut) để người xem thấy rõ tương tác 2 chiều giữa **Web Phụ huynh** và **Máy trẻ**.

| Mốc thời gian | Phân cảnh (Visual trên màn hình) | Người đọc & Nội dung thuyết minh mẫu (ngắn gọn, rõ ý) |
|---|---|---|
| **00:00 – 00:35** *(35s)* | **Mở đầu & Kiến trúc:** Hiện Slide/Sơ đồ tổng thể 3 thành phần (Agent Windows ↔ Server FastAPI TLS ↔ Web Console) + 6 nguyên tắc NT1–NT6. | **Leader:** *"Chào thầy cô, nhóm em xin giới thiệu đồ án OpenGuard Kids — công cụ đồng hành hỗ trợ phụ huynh quản lý việc dùng máy tính của trẻ 6–11 tuổi trên Windows, tuân thủ tuyệt đối 6 nguyên tắc minh bạch NT1–NT6 và Nghị định 13/2023."* |
| **00:35 – 01:25** *(50s)* | **Khởi động Server TLS & Ghép đôi 3 bước:** Chạy `run_tls_server.py`, đăng nhập Web Console, thử Anti-IDOR `403`, tạo mã 8 ký tự → trên máy trẻ chạy `--enroll` với `--cert-pin` → hiện badge `WebSocket Online` & Tray UI NT1. | **Leader:** *"Server chạy HTTPS TLS 1.2+ kèm SHA-256 Certificate Pinning và chống IDOR ở tầng truy vấn. Phụ huynh tạo mã ghép đôi 8 ký tự hạn 10 phút. Sau khi máy trẻ ghép đôi, thư mục dữ liệu được khóa ACL chỉ SYSTEM/Admin được ghi và biểu tượng khay hệ thống bắt buộc phải hiện theo NT1."* |
| **01:25 – 02:45** *(80s)* | **DNS Proxy `127.0.0.1:53`, SafeSearch, DoH & Wireshark M1:** Chia 2 khung: PowerShell `nslookup` (`olm.vn`, `111.gov.vn`, `tiktok.com`, `google.com`, `use-application-dns.net`) + Wireshark hiện rõ cặp gói `Query → NXDOMAIN` + Popup giải thích NT4 bật lên; Phụ huynh chặn mới `roblox.com` → bị chặn sau 2 giây; thử chặn `tongdai111.vn` bị từ chối NT6. | **Bạn A:** *"Mọi truy vấn tên miền đi qua DNS Proxy cục bộ cổng 53. Miền giáo dục và tổng đài 111 luôn được mở với 0 dương tính giả. Miền bị chặn và tên miền con trả NXDOMAIN trong 1–2 ms trên Wireshark, đồng thời bật cửa sổ giải thích lý do theo NT4. Google được cưỡng chế sang `forcesafesearch.google.com`, còn DoH canary bị chặn. Luật mới từ Web đồng bộ xuống máy trẻ chỉ sau 2 giây và không thể ghi đè danh sách khẩn cấp NT6."* |
| **02:45 – 03:30** *(45s)* | **Chặn ứng dụng theo SHA-256:** Chặn `notepad.exe` kèm SHA-256 → mở file đã đổi tên `game.exe` trên máy trẻ → tự đóng sau 2s và hiện Popup NT4. | **Bạn A:** *"Ở tầng tiến trình, `AppController` đối chiếu cả tên tiến trình lẫn mã băm SHA-256. Dù đổi tên `notepad.exe` thành `game.exe`, ứng dụng vẫn bị nhận diện đúng, đóng lại và hiển thị lý do minh bạch."* |
| **03:30 – 04:30** *(60s)* | **Lịch $7\times 48$, Tiếng nói NT3 & Lệnh khẩn WebSocket < 5s:** Xem lưới lịch $7\times 48$ → trẻ bấm `Xin thêm giờ` trên Tray UI → phụ huynh duyệt trên giao diện điện thoại → lệnh `ADD_15M` bắn qua WebSocket + bảng ACK hiện độ trễ vài chục ms. | **Bạn B:** *"Phụ huynh thiết lập hạn mức ngày thường, cuối tuần, ân hạn 60 giây và lưới lịch 7×48. Khi trẻ bấm 'Xin thêm giờ' theo nguyên tắc NT3, phụ huynh duyệt ngay trên điện thoại và lệnh cộng 15 phút truyền qua WebSocket trong dưới 1 giây."* |
| **04:30 – 05:25** *(55s)* | **Minh bạch hai chiều NT5 & Tối thiểu dữ liệu NT2:** Mở Tray UI (`Ứng dụng ghi nhận gì về em`), mở `/child-view` (xem báo cáo, quy định NT4, nhật ký thay đổi luật NT5, đồng hồ 20-20-20), quay lại Web phụ huynh chỉ bảng NT2 7 trường & xuất CSV/PDF. | **Bạn B:** *"Trên Góc của trẻ `/child-view`, em xem được chính xác báo cáo sử dụng, quy định ba mẹ đặt và nhật ký thay đổi luật — đảm bảo minh bạch hai chiều NT5. Dữ liệu thu thập tối thiểu chỉ gồm 7 trường, tuyệt đối không lưu URL đầy đủ hay chụp màn hình."* |
| **05:25 – 06:30** *(65s)* | **Chịu lỗi M5, Anti-Clock-Tampering M6, Chống ẩn NT1, Purge & 114 Tests:** Tắt Tray UI thấy cảnh báo NT1; mở Tab `6. Mạng & Bảo mật` xem HMAC-SHA256 & Clock Skew; bấm `Xóa toàn bộ dữ liệu` + `Thu hồi`; chạy nhanh `pytest tests/ -q` (`114 passed`) + `run_full_live_verification.py` (`10/10 PASS`). | **Leader:** *"Hệ thống chặn triệt để kịch bản theo dõi lén bằng cơ chế tự dừng khi ẩn Tray UI, chống lùi đồng hồ bằng `time.monotonic()`, giữ bộ lọc khi mất mạng và đồng bộ chống trùng bằng idempotency key. Cuối cùng, phụ huynh có thể xóa sạch dữ liệu hai chiều và thu hồi thiết bị an toàn. Toàn bộ 114 kiểm thử tự động đều đạt 100%. Cảm ơn thầy cô đã theo dõi!"* |

---

## PHẦN 4: PHƯƠNG ÁN CỨU CÁNH KHI GẶP SỰ CỐ (PLAN B TẠI PHÒNG DEMO)

| Sự cố thực tế hay gặp | Nguyên nhân | Cách xử lý trong 10 giây |
|---|---|---|
| **Laptop 2 không kết nối được `https://<IP>:8443`** | Wi-Fi trường bật Client Isolation hoặc đổi IP LAN | Bật Hotspot điện thoại cho 2 máy bắt chung → kiểm tra `ipconfig` trên Laptop 1 → chạy lại `run_tls_server.py --port 8443 --regen-cert` để tạo lại cert khớp IP mới. |
| **Chặn `tiktok.com` rồi nhưng Chrome vẫn vào được** | Chrome đang bật Secure DNS (DoH) hoặc còn cache DNS / QUIC HTTP/3 | Vào `chrome://settings/security` tắt *Use secure DNS* → vào `chrome://net-internals/#dns` bấm *Clear host cache* → chạy `ipconfig /flushdns`. (Hoặc demo bằng `nslookup tiktok.com 127.0.0.1` + Edge). |
| **Máy trẻ bị mất mạng sau khi tắt nóng Agent** | Tắt bằng nút `X` hoặc crash khiến card mạng vẫn giữ DNS `127.0.0.1` | Chạy nhanh trong PowerShell (Admin): `Get-NetAdapter \| Where-Object Status -eq Up \| Set-DnsClientServerAddress -ResetServerAddresses` → mạng có lại ngay lập tức! |
| **Không mở được cổng 53 UDP trên Laptop 2** | Chưa mở PowerShell quyền Admin hoặc có dịch vụ khác (ICS/Docker/Hyper-V) chiếm cổng 53 | Kiểm tra `netstat -ano \| findstr :53`. Nếu cần demo gấp giao diện Tray UI độc lập, chạy `.\.venv\Scripts\python.exe -m agent.tray_ui.main_tray --mock --demo-popup block` (hoặc `grace` / `records` / `today` / `hotline`). |
| **Muốn chứng minh toàn bộ 10 kịch bản mạng không phụ thuộc Wi-Fi phòng học** | Mạng phòng bảo vệ quá yếu hoặc chập chờn | Chạy ngay `.\.venv\Scripts\python.exe scripts\run_full_live_verification.py` trên 1 laptop — dựng thật TLS + WSS + UDP DNS + IPC + Tray + Clock Skew -3h + Purge trong 10 giây! |

---

## PHẦN 5: 10 CÂU HỎI VẤN ĐÁP KHÓ NHẤT & CÁCH TRẢ LỜI TRÚNG ĐIỂM

1. **[Hỏi Leader] Vì sao chọn `fail_open_with_education_only` thay vì `fail_closed` khi mất kết nối Server quá 7 ngày?**
   - *Trả lời chuẩn:* Nếu chọn `fail_closed` (khóa cứng toàn bộ máy sau 7 ngày mất mạng), trẻ sẽ không thể học bài offline, làm bài tập Word hoặc truy cập các dịch vụ khẩn cấp NT6 khi đi công tác/mất mạng dài ngày. Chọn `fail_open_with_education_only` vẫn giữ nguyên danh sách chặn an toàn từ Policy cache và mở ưu tiên học tập + NT6, cân bằng giữa an toàn trẻ em và tính khả dụng.
2. **[Hỏi Leader] Kẻ tấn công sửa file `agent_cache.db` hoặc chặn giữa đường (MITM) để sửa Policy tắt chặn web thì sao?**
   - *Trả lời chuẩn:* Có 3 lớp phòng thủ: (1) Kênh truyền TLS 1.2+ kèm **Certificate Pinning SHA-256** chống MITM; (2) Mọi Policy đều được Server serialize thành Canonical JSON và ký **HMAC-SHA256** — Agent chạy `verify_policy_signature()` trước khi nạp, lệch 1 byte là từ chối; (3) Thư mục `C:\ProgramData\OGK` đặt ACL chỉ `SYSTEM` và `Administrators` có quyền ghi, tài khoản trẻ là Standard User không sửa được.
3. **[Hỏi Leader] Làm sao chứng minh không bị lỗi IDOR giữa các gia đình?**
   - *Trả lời chuẩn:* Mọi route nhận `child_id` hoặc `device_id` đều đi qua FastAPI dependency `get_authorized_child()` / `get_authorized_device()`, đối chiếu trực tiếp `child.parent_id == current_user.id` (với `parent`) hoặc `child.id == current_user.linked_child_id` (với `child-view`) ở tầng truy vấn SQLAlchemy. Không bao giờ tin ID từ client gửi lên.
4. **[Hỏi Bạn A] Vì sao chọn DNS Proxy `127.0.0.1:53` thay vì sửa file `hosts`, HTTP Proxy hay WFP?**
   - *Trả lời chuẩn:* (Theo bảng M2) File `hosts` không hỗ trợ wildcard subdomain, không chặn được DoH canary, dễ bị sửa nếu lộ quyền và không tạo được sự kiện/popup NT4. HTTP(S) Proxy đòi hỏi cài Root CA tự ký để giải mã TLS (MITM) — vi phạm nguyên tắc tối thiểu dữ liệu NT2 và có thể lộ mật khẩu/tin nhắn. WFP viết kernel driver C/C++ cần chữ ký EV phức tạp cho quy mô 6 tuần. DNS Proxy cục bộ chặn được cả HTTPS ở tầng phân giải tên miền, hỗ trợ wildcard + SafeSearch CNAME + DoH canary mà không xâm phạm nội dung gói tin HTTPS.
5. **[Hỏi Bạn A] Điểm yếu / giới hạn của DNS Proxy là gì? Trẻ bật VPN hoặc truy cập trực tiếp bằng IP thì sao?**
   - *Trả lời chuẩn:* (Thể hiện tư duy trung thực LO3/M3!) DNS Proxy không chặn được nếu trẻ gõ trực tiếp IP (ví dụ `http://1.2.3.4`), cài VPN bên thứ ba, hoặc bật DoH trong trình duyệt bằng IP hardcode. Biện pháp đối phó tương xứng: kết hợp `AppController` chặn phần mềm VPN theo SHA-256, trả `NXDOMAIN` cho DoH canary (`use-application-dns.net`) + danh sách DoH endpoints, khuyến nghị cấu hình Group Policy `DnsOverHttpsMode=off`, và đảm bảo tài khoản trẻ không có quyền Administrator để đổi DNS card mạng hay cài phần mềm VPN.
6. **[Hỏi Bạn A] Nếu trẻ lùi đồng hồ Windows lại 3 tiếng để có thêm giờ chơi thì hệ thống xử lý thế nào?**
   - *Trả lời chuẩn:* (M6) `TimeTracker` không tính thời lượng bằng `datetime.now()` (wall-clock) mà bằng **`time.monotonic()`** — bộ đếm đơn điệu tăng từ lúc khởi động OS nên chỉnh đồng hồ Windows không làm giảm thời gian đã dùng. Đồng thời mỗi nhịp tim 60 giây, Agent gửi `device_ts` lên Server; nếu `|server_ts - device_ts| > 120 giây`, Server phát hiện ngay, đặt cờ `clock_skew_detected: true` và ghi cảnh báo `CLOCK_SKEW_DETECTED` vào `audit_logs`.
7. **[Hỏi Bạn A] Tại sao phải tách thành 2 tiến trình (Windows Service chạy quyền `LocalSystem` và Tray UI chạy quyền User)?**
   - *Trả lời chuẩn:* Từ Windows Vista trở đi áp dụng **Session 0 Isolation**: Windows Service chạy ở Session 0 không được phép vẽ giao diện (GUI) hay biểu tượng khay hệ thống lên desktop người dùng (Session 1+). Do đó phần cưỡng chế chạy dưới quyền `LocalSystem` ở Session 0 (để mở port 53, ghi `ProgramData`, tự phục hồi qua SCM), còn Tray UI chạy ở phiên User và giao tiếp với Service qua **Local HTTP IPC `127.0.0.1:47891`** bảo vệ bằng token cục bộ `ipc_token.txt`.
8. **[Hỏi Bạn B] Làm sao ngăn sản phẩm bị người xấu biến thành phần mềm theo dõi lén (stalkerware) để rình người lớn?**
   - *Trả lời chuẩn:* Theo **NT1 & F5**: (1) Không hề có chế độ ẩn; (2) Tray UI phải gửi nhịp tim IPC liên tục cho Service — nếu người dùng cố tắt hoặc ẩn biểu tượng khay hệ thống, trong 2 giây `OGKServiceCore` tự phát hiện và **tự tạm dừng cưỡng chế** đồng thời gửi cảnh báo đỏ lên Dashboard; (3) Lược đồ sự kiện NT2 khóa cứng 7 trường, không có mã nguồn chụp màn hình hay keylogger; (4) Mọi quy định và nhật ký sửa đổi đều công khai cho người bị quản lý xem ở `/child-view`.
9. **[Hỏi Bạn B] Khi mất mạng, trẻ dùng máy nhiều giờ rồi có mạng trở lại — làm sao tránh gửi trùng làm nhân đôi thời gian?**
   - *Trả lời chuẩn:* (M5) Mỗi sự kiện khi sinh ra tại Agent được gắn một **`idempotency_key`** duy nhất (UUID) và lưu tạm vào bảng `pending_events` trong SQLite cục bộ. Khi đồng bộ lên `POST /api/v1/events/batch`, Server kiểm tra ràng buộc `UNIQUE(idempotency_key)` — các bản ghi gửi lại do rớt mạng giữa chừng sẽ tự động bị bỏ qua (`skipped_duplicates`), đảm bảo tính bất biến (idempotent).
10. **[Hỏi cả nhóm] Điểm nào trong hệ thống gắn trực tiếp với Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân của trẻ em?**
    - *Trả lời chuẩn:* Có 4 điểm hiện thực thẳng trong code: (1) **Sự đồng ý của cha mẹ/người giám hộ** được ghi nhận bằng quy trình ghép đôi mã 8 ký tự có hạn 10 phút + `audit_logs`; (2) **Nguyên tắc tối thiểu dữ liệu** (NT2) với hàm validate từ chối tuyệt đối URL đầy đủ; (3) **Quyền xóa dữ liệu** bằng nút *"Xóa toàn bộ dữ liệu của con tôi"* xóa sạch đồng thời trên Server và bộ đệm máy trẻ (`PURGE_CACHE`); (4) **Tự động hủy dữ liệu sau 90 ngày** bởi background task `retention.py`.

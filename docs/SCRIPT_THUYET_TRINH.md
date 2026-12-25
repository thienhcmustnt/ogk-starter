# KỊCH BẢN LỜI VĂN THUYẾT TRÌNH & GIỚI THIỆU ĐỒ ÁN + TRANG WEB OGK

> **Phong cách:** Tự nhiên, mạch lạc, đúng thuật ngữ Mạng máy tính & Bảo mật (không rập khuôn), khớp 100% với giao diện Web Console 6 phân hệ, Cổng trẻ em `/child-view` và Windows Agent thực tế.  
> **Thời lượng đọc vừa phải:** ~6–7 phút (có thể chia đều cho 3 thành viên: **Leader — Bạn A — Bạn B**, hoặc 1 người đọc liền mạch).

---

## PHẦN 1: MỞ ĐẦU & GIỚI THIỆU TỔNG QUAN ĐỒ ÁN (~1 phút 15 giây)

> *[Chiếu trang bìa hoặc sơ đồ kiến trúc tổng thể 3 thành phần]*

**Lời nói (Leader):**
> "Em chào thầy/cô. Hôm nay nhóm em xin giới thiệu đồ án môn Mạng máy tính với đề tài **OpenGuard Kids (OGK)** — *Hệ thống hỗ trợ quản lý việc sử dụng máy tính của trẻ em từ 6 đến 11 tuổi trên nền tảng Windows*.
>
> Điểm khác biệt cốt lõi trong thiết kế của nhóm em nằm ở triết lý bắt buộc: **'Công cụ đồng hành, không phải phần mềm theo dõi lén'**. Toàn bộ mã nguồn và cơ sở dữ liệu đều bám sát **6 nguyên tắc minh bạch NT1 đến NT6** và khung pháp lý của **Nghị định 13/2023/NĐ-CP** về bảo vệ dữ liệu cá nhân trẻ em:
> - **Thứ nhất (NT1):** Không có chế độ ẩn mình — biểu tượng khay hệ thống luôn hiện, nếu bị ẩn đi thì Agent tự dừng cưỡng chế để tránh bị lạm dụng thành phần mềm gián điệp.
> - **Thứ hai (NT2):** Tối thiểu hóa dữ liệu — chỉ ghi nhận tên ứng dụng, tên miền cấp hai và thời lượng sử dụng; tuyệt đối không lưu URL đầy đủ, không chụp ảnh màn hình, không đọc tin nhắn hay ghi lại phím gõ.
> - **Thứ ba (NT3 & NT4):** Trẻ có tiếng nói — có thể bấm *Xin thêm giờ* hoặc *Báo trang bị chặn nhầm*, và mỗi lần chặn đều hiện rõ lý do cùng người đặt luật chứ không chặn im lặng.
> - **Thứ tư (NT5 & NT6):** Minh bạch hai chiều — trẻ được xem đúng bộ báo cáo và nhật ký thay đổi luật của phụ huynh; đồng thời khóa cứng danh sách miễn chặn vĩnh viễn cho Tổng đài bảo vệ trẻ em **111**, cứu hộ **113–114–115** và các cổng học tập.
>
> Về kiến trúc mạng, hệ thống gồm 3 thành phần chính:
> 1. **OGK-Server** viết bằng **FastAPI + SQLite chế độ WAL**, giao tiếp hoàn toàn qua kênh mã hóa **HTTPS (TLS 1.2+)** và duy trì **WebSocket thời gian thực** để đẩy lệnh khẩn dưới 5 giây.
> 2. **OGK-Agent** chạy trên máy Windows của trẻ, tách thành 2 tiến trình theo cơ chế Session 0 Isolation: **Windows Service** (chạy DNS Proxy cục bộ cổng `127.0.0.1:53`, kiểm soát ứng dụng theo mã băm **SHA-256**, bộ đếm thời gian chống lùi đồng hồ bằng `time.monotonic()`, và kho đệm SQLite ngoại tuyến) kết nối qua Local IPC với **Tray UI & Màn hình khóa** hiển thị cho trẻ.
> 3. **Hai giao diện Web:** **Web Console dành cho Phụ huynh** (tương thích cả máy tính lẫn điện thoại) và **Cổng minh bạch dành cho Trẻ em (`/child-view`)**."

---

## PHẦN 2: GIỚI THIỆU CHI TIẾT WEB CONSOLE PHỤ HUYNH (~3 phút 15 giây)

### 2.1. Màn hình Đăng nhập & Cơ chế Bảo mật (25 giây)
> *[Mở trình duyệt vào `https://<IP>:8443/`, chỉ màn hình đăng nhập chia đôi rồi bấm đăng nhập Phụ huynh 1]*

**Lời nói (Leader):**
> "Đầu tiên là **Web Console Phụ huynh**. Ở màn hình đăng nhập, hệ thống băm mật khẩu bằng **Argon2id**, khóa tạm 15 phút nếu nhập sai 5 lần liên tiếp và giới hạn tần suất theo IP. Sau khi đăng nhập, phiên làm việc được bảo vệ bằng cookie **`HttpOnly`, `Secure`, `SameSite=Lax`** kết hợp **`X-CSRF-Token`** cho mọi thao tác ghi. Hệ thống phân quyền 3 vai trò (`parent`, `child-view`, `admin`) và kiểm tra quyền sở hữu ở tầng truy vấn SQLAlchemy để chống lỗi **IDOR** — phụ huynh nhà này tuyệt đối không xem hay sửa được dữ liệu của gia đình khác.
>
> Ở thanh điều hướng bên trái, mô hình dữ liệu hỗ trợ **`1 phụ huynh : n trẻ : m thiết bị`**, có nút **`+ Thêm trẻ`** để tạo nhiều hồ sơ con, kèm chỉ báo số thiết bị đang trực tuyến WebSocket và nút **Tự cập nhật mỗi 10 giây**."

---

### 2.2. Phân hệ 1 — Tổng quan & Báo cáo sử dụng (30 giây)
> *[Đứng ở Tab `1. Tổng quan & Báo cáo`, chỉ KPI, thanh hạn mức hôm nay, 2 biểu đồ, Top 10, nút Xuất CSV/PDF và nút Xóa toàn bộ dữ liệu]*

**Lời nói (Leader):**
> "Phân hệ đầu tiên là **Tổng quan & Báo cáo**. Phụ huynh có thể chuyển nhanh góc nhìn **Hôm nay, 7 ngày hoặc 30 ngày** để xem 4 chỉ số tổng quan và **thanh tiến độ Hạn mức hôm nay** — thanh này tự động cộng dồn cả hạn mức ngày lẫn số phút thưởng mà phụ huynh vừa duyệt thêm trong ngày.
>
> Bên dưới là biểu đồ cột thời lượng và số lượt chặn theo ngày, biểu đồ tròn phân bố sự kiện và **Top 10 ứng dụng, Top 10 tên miền**. Như thầy/cô thấy, cột dữ liệu tuân thủ tuyệt đối NT2: chỉ hiển thị tên tệp thực thi như `chrome.exe` hoặc tên miền gốc như `olm.vn`, không hề có đường dẫn URL chi tiết. Phụ huynh cũng có thể **Xuất báo cáo tuần ra CSV hoặc PDF**, và có nút đỏ **'Xóa toàn bộ dữ liệu của con tôi'** để thực thi quyền xóa dữ liệu theo Nghị định 13/2023 — xóa đồng thời cả trên Server và đẩy lệnh `PURGE_CACHE` xóa sạch hàng đợi trên máy trẻ."

---

### 2.3. Phân hệ 2 — Hạn mức, Chính sách ngoại tuyến & Lịch tuần 7×48 (35 giây)
> *[Chuyển sang Tab `2. Hạn mức & Lịch 7×48`, chỉ ô hạn mức + nút chọn nhanh, SafeSearch/DoH, chính sách offline và kéo minh họa 1–2 ô trên lưới 7×48]*

**Lời nói (Bạn B):**
> "Phân hệ thứ hai là **Hạn mức & Lịch tuần 7×48**. Tại đây phụ huynh đặt hạn mức riêng cho ngày thường và cuối tuần (có sẵn các nút chọn nhanh như 3 phút để test, 30, 60, 90, 120 phút), cấu hình **60 giây ân hạn** để trẻ kịp lưu bài trước khi khóa, các mốc cảnh báo **10–5–1 phút**, và thời gian tự ngừng đếm khi trẻ rời máy quá 5 phút.
>
> Ở bên phải là tùy chọn cưỡng chế **SafeSearch** (ép bản ghi CNAME sang `forcesafesearch.google.com`), **chặn DNS-over-HTTPS (DoH)**, và cấu hình **chính sách hết hạn ngoại tuyến** sau 7 ngày mất kết nối — nhóm chọn chế độ giữ chặn mạng xã hội và mở ưu tiên giáo dục (`fail_open_with_education_only`) để vừa an toàn vừa không làm gián đoạn việc học offline của trẻ.
>
> Bên dưới là **ma trận lịch tuần 7×48 ô** với độ phân giải 30 phút. Phụ huynh chỉ cần click hoặc kéo thả để tô màu khung giờ cho phép và khóa máy, hệ thống tự tính tổng số giờ mỗi ngày. Khi bấm Lưu, toàn bộ cấu hình được chuẩn hóa Canonical JSON và ký toàn vẹn **HMAC-SHA256** trước khi đẩy xuống máy trẻ."

---

### 2.4. Phân hệ 3 — Bộ lọc Web & Ứng dụng (NT4 & NT6) (35 giây)
> *[Chuyển sang Tab `3. Bộ lọc Web/App (NT4)`, lướt nhanh 4 tab con và băng rôn NT6 phía dưới]*

**Lời nói (Bạn A):**
> "Phân hệ thứ ba là **Bộ lọc Web & Ứng dụng**, được chia rõ làm 4 mục con:
> 1. **Ngân sách 6 nhóm danh mục:** Giáo dục, Giải trí, Trò chơi, Mạng xã hội, Không phù hợp lứa tuổi và Chưa phân loại — áp dụng chính sách mặc định phù hợp cho trẻ 6–11 tuổi.
> 2. **Kho hơn 220 tên miền phân loại an toàn:** Toàn bộ đều là tên miền học tập, phổ biến và miền mô phỏng chuẩn RFC 2606, tuyệt đối không chứa tên miền nhạy cảm thật; hỗ trợ tìm kiếm và chặn/mở ưu tiên chỉ với một chạm.
> 3. **Luật Tên miền (Chặn & Ưu tiên mở):** Mọi luật chặn đều bắt buộc điền **Lý do (NT4)** để hiển thị minh bạch cho trẻ, hỗ trợ chặn cả tên miền con. Đặc biệt, nếu cố tình thêm tên miền thuộc **danh sách bảo vệ khẩn cấp NT6** như `tongdai111.vn` hay `olm.vn` ở băng rôn màu vàng bên dưới, máy chủ sẽ từ chối ngay.
> 4. **Luật Ứng dụng:** Hỗ trợ gắn kèm **mã băm SHA-256** của file `.exe`, nhờ đó dù trẻ copy `notepad.exe` đổi tên thành `game.exe`, `AppController` vẫn nhận diện và chặn chính xác."

---

### 2.5. Phân hệ 4 — Thiết bị & Lệnh khẩn WebSocket (35 giây)
> *[Chuyển sang Tab `4. Thiết bị & Lệnh khẩn`, bấm thử mở Modal ghép đôi 8 ký tự rồi đóng lại, chỉ thẻ thiết bị + 6 nút lệnh + bảng lịch sử ACK]*

**Lời nói (Leader):**
> "Phân hệ thứ tư là **Thiết bị & Lệnh khẩn**. Khi muốn kết nối máy tính mới của trẻ, phụ huynh bấm **`+ Tạo mã ghép đôi 8 ký tự`** — bảng hướng dẫn 3 bước sẽ sinh mã có hiệu lực 10 phút kèm sẵn dòng lệnh tích hợp **SHA-256 Certificate Pin** để chống tấn công nghe lén MITM; đây đồng thời là điểm ghi nhận sự đồng ý của cha mẹ theo Nghị định 13/2023.
>
> Trên mỗi thẻ thiết bị, phụ huynh theo dõi trực tiếp trạng thái **`WebSocket Online`**, phiên bản Policy đang chạy, số phút đã dùng kèm phút thưởng, và đặc biệt là trạng thái **`Tray UI: Đang hiện (NT1)`** — nếu biểu tượng trên máy trẻ bị tắt, dashboard lập tức hiện cảnh báo đỏ.
>
> Bên phải là bộ **6 nút điều khiển tức thời qua WebSocket dưới 5 giây**: **`Khóa ngay`** (bật màn hình khóa toàn màn hình và khóa mạng DNS ngoài NT6), **`Mở khóa`**, **`+15 phút`**, chế độ **`Tạm dừng lọc 2h`** (khi phụ huynh mượn máy tính của con để làm việc, và có nút **`Hủy mượn 2h`** để bật lại lọc ngay khi trả máy), **`Đồng bộ`** và **`Thu hồi`** (tự động khôi phục lại DNS Wi-Fi gốc Windows cho máy trẻ). Bên dưới là **bảng lịch sử lệnh và phản hồi ACK**, đo trực tiếp độ trễ thực thi thực tế chỉ khoảng vài chục mili-giây."

---

### 2.6. Phân hệ 5 & 6 — Yêu cầu của trẻ, Nhật ký kiểm toán & Giám sát Mạng – Bảo mật (35 giây)
> *[Chuyển sang Tab `5. Yêu cầu & Nhật ký` rồi sang Tab `6. Mạng & Bảo mật`, bấm mở khung Canonical JSON]*

**Lời nói (Leader):**
> "Phân hệ thứ năm gom tập trung **Yêu cầu của trẻ (NT3)**, **Dòng sự kiện tối thiểu (NT2)** và **Nhật ký kiểm toán (NT5)**. Mỗi yêu cầu gửi lên đều hiển thị rõ tên máy tính của trẻ (ví dụ `Máy: DESKTOP-AMD03DV`). Khi phụ huynh bấm **Duyệt**: nếu là yêu cầu *Xin thêm giờ*, hệ thống đẩy ngay lệnh cộng phút qua WebSocket và tự cộng vào đồng hồ; nếu là *Báo trang bị chặn nhầm*, hệ thống tự động gỡ chặn, đưa tên miền vào danh sách ưu tiên mở, tăng phiên bản Policy và đồng bộ ngay xuống máy trẻ trong dưới 2 giây.
>
> Cuối cùng, phân hệ thứ sáu — **Mạng & Bảo mật** — đóng vai trò bảng giám sát kỹ thuật: hiển thị trạng thái **HTTPS TLS 1.2+**, số kết nối WebSocket, bộ đếm phát hiện **chỉnh lùi đồng hồ hệ thống (M6)**, cảnh báo **ẩn Tray UI (NT1)**, **chữ ký toàn vẹn HMAC-SHA256 64 ký tự**, **TLS Cert Pin** và cho phép kiểm tra trực tiếp cấu trúc **Canonical JSON** của chính sách."

---

## PHẦN 3: GIỚI THIỆU CỔNG MINH BẠCH CHO TRẺ (`/child-view`) & TRAY UI WINDOWS (~1 phút 15 giây)

> *[Mở sang trang `/child-view` đăng nhập `child@ogk.local`, chỉ vòng tròn đồng hồ, thẻ Máy tính em đang dùng, lướt 4 tab ngang; sau đó chỉ biểu tượng Tray UI & màn hình khóa trên máy trẻ]*

**Lời nói (Bạn B):**
> "Tiếp theo là **Cổng minh bạch dành cho trẻ em tại `/child-view`** — hiện thực hóa trọn vẹn triết lý đồng hành NT1–NT6. Giao diện được thiết kế sáng, gọn gàng, thân thiện với học sinh tiểu học:
> - Ngay đầu trang bên trái là **vòng tròn đồng hồ thời gian còn lại hôm nay**, tự động cộng dồn cả số phút ba mẹ thưởng thêm, kèm khung giờ cho phép trong ngày.
> - Bên phải là thẻ **'Máy tính em đang dùng'**: khi trẻ mở trang này từ biểu tượng OGK dưới khay hệ thống, trang web tự nhận diện và đánh dấu **`Máy đang ngồi`** (ví dụ `DESKTOP-AMD03DV`), giúp trẻ biết chính xác mình đang xin thêm giờ cho máy nào và ba mẹ cũng thấy rõ tên máy khi duyệt.
> - Phía dưới chia gọn thành **4 tab**:
>   1. **Hôm nay của em:** trẻ xem được đúng ứng dụng, trang web mình hay dùng giống như phụ huynh xem, kèm **đồng hồ nhắc nghỉ mắt theo quy tắc 20-20-20**.
>   2. **Xin thêm giờ & Tin nhắn (NT3):** chọn nhanh mẫu câu gửi ba mẹ và theo dõi trực tiếp lời nhắn phản hồi của ba mẹ.
>   3. **Quy định & Nhật ký (NT4/NT5):** trẻ biết rõ trang nào đang tạm khóa vì lý do gì, và xem được toàn bộ lịch sử mỗi khi ba mẹ thay đổi quy định.
>   4. **Quyền riêng tư & Tổng đài 111:** giải thích bằng ngôn ngữ cấp 1 những gì OGK có ghi và tuyệt đối không ghi, cùng thông tin đường dây nóng bảo vệ trẻ em **111** luôn mở 24/7.
>
> Song song trên chính máy Windows của trẻ là **OGK Tray UI**: biểu tượng luôn hiển thị ở khay hệ thống; mỗi khi truy cập trang web hoặc ứng dụng bị chặn đều bật **cửa sổ giải thích lý do (NT4)**; và khi hết giờ, ngoài khung giờ hay phụ huynh bấm **Khóa ngay**, **Màn hình khóa toàn màn hình** sẽ phủ kín desktop (không thể tắt bằng nút đóng hay `Alt+F4`), tích hợp sẵn ô **Xin thêm 15 phút** và **Tổng đài 111** ngay trên màn hình khóa — và tự động mở lại sau khoảng 1 giây ngay khi ba mẹ bấm duyệt."

---

## PHẦN 4: KẾT LUẬN & CHUYỂN SANG DEMO TRỰC TIẾP (~20 giây)

**Lời nói (Leader):**
> "Tóm lại, OpenGuard Kids kết hợp chặt chẽ giữa các kỹ thuật **Mạng máy tính và An toàn hệ thống** — từ TLS Certificate Pinning, WebSocket real-time, DNS Proxy cổng 53, SafeSearch, đối phó DoH, kiểm soát tiến trình SHA-256, chống lùi đồng hồ bằng `time.monotonic()` — với kiến trúc **minh bạch, nhân văn NT1–NT6** dành cho trẻ em.
>
> Sau đây, nhóm em xin chuyển sang phần **demo chạy trực tiếp trên 2 máy thật trong mạng LAN** để thầy/cô kiểm chứng từng tính năng ạ!"

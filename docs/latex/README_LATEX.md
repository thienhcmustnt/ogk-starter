# Hướng dẫn biên dịch & tùy chỉnh Báo cáo LaTeX (Hệ thống OGK)

Thư mục này chứa mã nguồn LaTeX chuẩn học thuật cho cả hai tài liệu nộp đồ án Mạng máy tính:
1. **`BaoCaoChinh.tex`** → biên dịch ra `docs/BaoCaoChinh.pdf` (Báo cáo chính 20–30 trang, chia chương mô-đun trong `chapters/`).
2. **`BaoCaoKyThuatMang.tex`** → biên dịch ra `docs/BaoCaoKyThuatMang.pdf` (Phụ lục kỹ thuật mạng chuyên sâu **M1–M6** với sơ đồ TikZ và biểu đồ vector PGFPlots dựng từ số liệu đo thật tại `benchmark_results.json`).

---

## 1. Điền thông tin nhóm trước khi nộp

Mở 2 tệp sau và thay các chỗ `[...]` bằng thông tin thật của nhóm:
1. `docs/latex/ogk_report_style.sty` (dòng 175–182): Họ tên Giảng viên hướng dẫn, Họ tên & MSSV của 3 thành viên (tự động áp dụng cho trang bìa của **cả hai** báo cáo).
2. `docs/latex/chapters/ch6_phancong_ketluan.tex` (Bảng 6.1): Họ tên, MSSV và tỷ lệ `%` đóng góp thống nhất của 3 thành viên.

---

## 2. Cách biên dịch thành PDF

### Cách A: Biên dịch trên máy Windows (MiKTeX / TeX Live)
Chạy 1 lệnh duy nhất từ thư mục gốc `ogk-project`:
```powershell
.\docs\latex\build_reports.ps1
```
Script tự động chạy `pdflatex` 2 lượt (để chốt Mục lục, Danh mục hình/bảng và khung bìa TikZ) và sao chép PDF hoàn chỉnh sang `docs/BaoCaoChinh.pdf` và `docs/BaoCaoKyThuatMang.pdf`.

### Cách B: Biên dịch trên Overleaf (khuyên dùng khi 3 người cùng sửa)
1. Nén toàn bộ thư mục `docs/latex/` thành tệp `.zip` và tải lên Overleaf (*New Project → Upload Project*).
2. Trong Overleaf, giữ nguyên trình biên dịch mặc định **`pdfLaTeX`** (mẫu dùng bộ font **TeX Gyre Termes/Heros/Cursor** mã hóa `T5` tiếng Việt chuẩn, không cần cài font ngoài).
3. Chọn *Main document* là `BaoCaoChinh.tex` hoặc `BaoCaoKyThuatMang.tex` rồi bấm **Recompile**.

---

## 3. Tái lập số liệu đo đạc thực nghiệm M4/M5/M6
Toàn bộ số liệu trong M1, F2, M4 (≥ 35–50 mẫu/phép đo), M5 và M6 có thể đo lại bất cứ lúc nào bằng lệnh:
```powershell
.\.venv\Scripts\python.exe scripts\benchmark_m4_m5.py
```
Kết quả JSON thô được xuất tự động vào `docs/latex/benchmark_results.json`.

# Rubric Phản biện Loại bỏ False Positive

> [!IMPORTANT]
> Lấy cảm hứng trực tiếp từ cơ chế independent verification của `cloudflare/security-audit-skill` và `fp-check` của `trailofbits/skills`. Mọi phát hiện trước khi đưa vào báo cáo bắt buộc phải vượt qua 5 câu hỏi phản biện dưới đây.

---

## 1. Năm cổng kiểm chứng bắt buộc

1. **Cổng 1 — Kiểm soát đầu vào (Attacker Control):**
   - Dữ liệu tại `Source` có thực sự do kẻ tấn công (hoặc người dùng đặc quyền thấp) điều khiển được không?
   - Nếu dữ liệu chỉ đến từ hằng số biên dịch, file config do admin quản lý hoàn toàn trong môi trường tin cậy hoặc biến môi trường server không thể bị tác động từ ngoài → **Hạ mức hoặc loại bỏ**.
2. **Cổng 2 — Khả năng chạm tới điểm thực thi (Reachability):**
   - Đường gọi từ Entry Point công khai tới `Sink` có thực sự tồn tại trong runtime không?
   - Nếu đoạn code nằm trong file test (`*.test.js`, `fixtures/`), mã chết (dead code), hoặc công cụ nội bộ chỉ chạy local lúc build → **Không xếp mức Production Critical/High**.
3. **Cổng 3 — Biện pháp chặn trung gian (Existing Mitigations):**
   - Đã kiểm tra toàn bộ middleware, router guard, schema validator, ORM parameterization, CSP, hoặc policy hạ tầng nằm trên đường đi chưa?
   - Nếu một lớp bảo vệ phía trước chặn triệt để payload mà không có đường bypass → **Bác bỏ phát hiện**.
4. **Cổng 4 — Tính khả thi khai thác (Exploitability):**
   - Có thể mô tả mạch lạc từng bước để tái hiện tác động thực tế không?
   - Tránh các cảnh báo mang tính suy đoán thuần túy kiểu "có thể gây rủi ro nếu trong tương lai ai đó sửa hàm X".
5. **Cổng 5 — Phạm vi tác động thực tế (Blast Radius):**
   - Đánh giá đúng tác động thực (rò rỉ dữ liệu 1 bản ghi vs toàn bộ database, chiếm quyền user thường vs chiếm quyền admin/AWS account) để gán mức nghiêm trọng khách quan, không thổi phồng severity.

---

## 2. Phân loại kết quả sau phản biện

- **`Confirmed — High Confidence`:**
  - Vượt qua đủ 5 cổng với bằng chứng rõ ràng từ mã nguồn, không có lớp chặn trung gian và đường tấn công khả thi trực tiếp.
- **`Likely — Medium Confidence`:**
  - Đường `Source → Sink` có thật trong code, nhưng khả năng khai thác phụ thuộc vào cấu hình runtime ngoài mã nguồn (ví dụ: cấu hình nginx, AWS WAF, biến môi trường production).
  - Bắt buộc ghi rõ câu hỏi cần chủ sở hữu hệ thống xác nhận.
- **`Refuted — False Positive`:**
  - Không vượt qua ít nhất 1 trong 5 cổng trên.
  - Ghi ngắn gọn vào phụ lục nội bộ lý do bác bỏ (nếu đang chạy chế độ học tập) và không đưa vào danh sách lỗi cần sửa của báo cáo chính.

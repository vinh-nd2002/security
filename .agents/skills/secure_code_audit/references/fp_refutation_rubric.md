# Rubric phản biện False Positive

> [!IMPORTANT]
> Kế thừa cơ chế independent verification của `cloudflare/security-audit-skill` cùng `fp-check` của `trailofbits/skills`. Mọi phát hiện trước khi đưa vào báo cáo bắt buộc vượt qua 5 cổng phản biện dưới đây.

---

## 1. Năm cổng kiểm chứng bắt buộc

1. **Cổng 1 — Kiểm soát đầu vào (Attacker Control):**
   - Dữ liệu tại `Source` có thực sự do kẻ tấn công (hoặc tài khoản quyền thấp) điều khiển được không?
   - Nếu dữ liệu chỉ đến từ hằng số biên dịch hoặc file cấu hình tin cậy do admin kiểm soát hoàn toàn → **Hạ mức hoặc loại bỏ**.
2. **Cổng 2 — Khả năng chạm tới điểm thực thi (Reachability):**
   - Đường gọi từ Entry Point công khai tới `Sink` có tồn tại thực tế trong runtime không?
   - Nếu đoạn code nằm trong file test (`*.test.js`, `fixtures/`), mã chết hoặc công cụ build local → **Không xếp mức Production Critical/High**.
3. **Cổng 3 — Biện pháp chặn trung gian (Existing Mitigations):**
   - Đã rà soát toàn bộ middleware, router guard, schema validator, ORM parameterization, CSP hoặc policy hạ tầng nằm trên đường đi chưa?
   - Nếu có lớp bảo vệ phía trước chặn triệt để payload không có đường bypass → **Bác bỏ phát hiện**.
4. **Cổng 4 — Tính khả thi khai thác (Exploitability):**
   - Có mô tả được từng bước cụ thể để tái hiện tác động thực tế không?
   - Loại bỏ các cảnh báo suy đoán thuần túy kiểu "có thể lỗi nếu sau này ai đó sửa hàm X".
5. **Cổng 5 — Phạm vi tác động thực tế (Blast Radius):**
   - Đánh giá đúng hậu quả thực (rò rỉ 1 bản ghi đối chiếu toàn bộ database, chiếm quyền user thường đối chiếu chiếm quyền admin/AWS account) để gán mức nghiêm trọng khách quan.

---

## 2. Phân loại kết quả sau phản biện

- **`Confirmed — High Confidence`:**
  - Vượt qua đủ 5 cổng bằng chứng rõ từ mã nguồn, không có lớp chặn trung gian, đường khai thác trực tiếp.
- **`Likely — Medium Confidence`:**
  - Đường `Source → Sink` có thật trong code nhưng khả năng khai thác phụ thuộc cấu hình ngoài mã nguồn (nginx, AWS WAF, biến môi trường production).
  - Bắt buộc ghi rõ câu hỏi cần chủ sở hữu hệ thống xác nhận.
- **`Refuted — False Positive`:**
  - Không vượt qua tối thiểu 1 trong 5 cổng trên.
  - Không đưa vào danh sách lỗi cần sửa của báo cáo chính (chỉ ghi chú ngắn vào phụ lục nếu đang ở chế độ học tập).

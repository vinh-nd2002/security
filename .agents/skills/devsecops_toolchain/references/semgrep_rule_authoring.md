# Hướng dẫn viết và kiểm thử Custom Semgrep Rule

> [!NOTE]
> Tham khảo quy trình `semgrep-rule-creator` của `trailofbits/skills` và tài liệu chính thức [Semgrep Docs](https://semgrep.dev/docs/).

---

## 1. Khi nào cần viết Custom Semgrep Rule

- Sau khi phát hiện 1 lỗ hổng thật trong quá trình code review hoặc incident, cần biến bài học đó thành quy tắc tự động chặn toàn công ty.
- Khi cần ép sử dụng thư viện/middleware nội bộ an toàn (ví dụ bắt buộc mọi route trong `routes/admin/` đều đi qua `requireAdmin`, hoặc bắt buộc gọi `safeFetch` thay vì `fetch` trực tiếp).
- Khi ruleset công khai báo quá nhiều False Positive cần thay thế bằng rule chính xác với kiến trúc riêng của dự án.

---

## 2. Quy trình 4 bước viết Rule chuẩn (TDD cho SAST)

1. **Viết file test trước (`rule-name.test.js` hoặc `.ts`):**
   - Bao gồm ít nhất 2–3 trường hợp lỗi cần bắt (gắn comment `// ruleid: <rule-id>` ngay dòng trên dòng lỗi).
   - Bao gồm ít nhất 2–3 trường hợp an toàn gần giống để kiểm tra chống False Positive (gắn comment `// ok: <rule-id>`).
2. **Chọn đúng chế độ phân tích:**
   - **`mode: search` (mặc định):** Dùng cho mẫu gọi hàm nguy hiểm, cấu hình sai, thiếu middleware (`patterns`, `pattern-either`, `pattern-not`, `pattern-inside`).
   - **`mode: taint`:** Dùng cho lỗ hổng luồng dữ liệu (SQLi, SSRF, XSS, Path Traversal, Command Injection) với đủ 3 khối `pattern-sources`, `pattern-sanitizers` và `pattern-sinks`.
3. **Bắt buộc gắn đủ metadata chuẩn:**
   - `cwe`, `owasp`, `category: security`, `confidence`, `impact`, `likelihood` và trường `message` nêu rõ **tại sao nguy hiểm** cùng **cách sửa cụ thể**.
4. **Chạy kiểm thử tự động trước khi đưa vào CI:**
   - Chạy `semgrep --test --config <rule.yml> <test-file>` (kèm `--metrics=off`) phải đạt 100% pass (bắt đúng tất cả `ruleid:` và không báo nhầm bất kỳ dòng `ok:` nào).
   - Chạy thử trên toàn bộ codebase mẫu để đo tỷ lệ False Positive thực tế trước khi bật chế độ chặn PR.

---

## 3. Lỗi thường gặp khi mới viết Semgrep Rule

- Viết mẫu quá rộng (như bắt mọi lời gọi `fetch(...)`) khiến hàng trăm lời gọi tới hằng số URL an toàn bị báo lỗi giả; luôn loại trừ chuỗi hằng số hoặc dùng `mode: taint`.
- Quên viết nhánh `pattern-sanitizers` cho hàm validate/encode nội bộ của công ty.
- Thông điệp `message` chỉ ghi chung chung "Security issue detected" mà không chỉ rõ hàm thay thế an toàn, làm Dev mất thời gian hỏi lại.

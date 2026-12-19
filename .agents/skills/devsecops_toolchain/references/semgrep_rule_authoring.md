# Hướng dẫn viết Semgrep Rule

> [!NOTE]
> Tham khảo quy trình `semgrep-rule-creator` của `trailofbits/skills` cùng tài liệu chính thức [Semgrep Docs](https://semgrep.dev/docs/).

---

## 1. Khi nào cần viết Custom Semgrep Rule

- Sau khi phát hiện 1 lỗ hổng thật khi code review hoặc incident, biến bài học đó thành quy tắc tự động chặn toàn công ty.
- Khi cần ép sử dụng helper nội bộ an toàn (bắt buộc mọi route trong `routes/admin/` gắn `requireAdmin`, hoặc bắt buộc gọi `safeFetch` thay vì `fetch` trần).
- Khi ruleset công khai báo nhiều False Positive cần thay bằng rule khớp đúng kiến trúc dự án.

---

## 2. Quy trình 4 bước viết Rule chuẩn

1. **Viết file test trước (`rule-name.test.js` hoặc `.ts`):**
   - Ghi tối thiểu 2–3 trường hợp lỗi cần bắt (đặt `// ruleid: <rule-id>` ngay dòng trên dòng lỗi).
   - Ghi tối thiểu 2–3 trường hợp an toàn gần giống để chống False Positive (đặt `// ok: <rule-id>`).
2. **Chọn đúng chế độ phân tích:**
   - **`mode: search` (mặc định):** Dùng cho mẫu gọi hàm nguy hiểm, cấu hình sai, thiếu middleware (`patterns`, `pattern-either`, `pattern-not`, `pattern-inside`).
   - **`mode: taint`:** Dùng cho lỗ hổng luồng dữ liệu (SQLi, SSRF, XSS, Path Traversal, Command Injection) với đủ 3 khối `pattern-sources`, `pattern-sanitizers`, `pattern-sinks`.
3. **Gắn đủ metadata chuẩn:**
   - Điền đủ `cwe`, `owasp`, `category: security`, `confidence`, `impact`, `likelihood` kèm `message` nêu rõ nguyên nhân nguy hiểm cùng cách sửa cụ thể.
4. **Kiểm thử tự động trước khi đưa vào CI:**
   - Chạy `semgrep --test --metrics=off --config <rule.yml> <test-file>` bắt buộc đạt 100% pass.
   - Chạy thử trên codebase mẫu đo tỷ lệ False Positive thực tế trước khi bật chặn PR.

---

## 3. Lỗi thường gặp khi viết Semgrep Rule

- Viết pattern quá rộng (bắt mọi lời gọi `fetch(...)`) khiến hàng trăm lời gọi tới hằng số URL an toàn bị báo lỗi giả; luôn loại trừ hằng số hoặc dùng `mode: taint`.
- Quên khai báo `pattern-sanitizers` cho hàm validate/encode nội bộ của công ty.
- Nội dung `message` quá chung chung không chỉ rõ hàm thay thế an toàn khiến Dev mất thời gian hỏi lại.

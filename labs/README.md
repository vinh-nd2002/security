# Hướng dẫn thực hành Local Docker Sandbox (`labs/`)

> Thư mục này chứa các bài lab thực hành AppSec và DevSecOps chạy hoàn toàn trên máy cục bộ với chi phí **\$0.00**, tuân thủ quy chuẩn Ethical Boundary trong `.agents/AGENTS.md`.

---

## 1. Quy tắc an toàn bắt buộc

- **Chỉ bind vào `127.0.0.1`:**
  - Mọi `docker-compose.yml` trong `labs/` chỉ ánh xạ cổng dạng `127.0.0.1:<port>:<port>` để không mở ứng dụng cố tình chứa lỗ hổng ra mạng LAN hoặc Internet.
- **Không dùng dữ liệu hoặc credential thật:**
  - Chỉ sử dụng dữ liệu test và bí mật giả lập cục bộ.
- **Dọn dẹp sau khi thực hành xong:**
  - Chạy `docker compose down -v --remove-orphans` ngay khi kết thúc phiên học.

---

## 2. Cấu trúc một bài Lab chuẩn

- Mỗi chuyên đề lab nằm trong `labs/<ten_lab>/` được tạo bằng skill `security_lab_sandbox`, gồm:
  - `README.md`: Mô tả bài toán, lệnh chạy, bước khai thác, bước phát hiện bằng scanner và bước vá lỗi.
  - `docker-compose.yml`: Chạy song song `app-vulnerable` và `app-fixed` trên `127.0.0.1`.
  - `app-vulnerable/` và `app-fixed/`: Mã nguồn Node.js ESM tối giản để dễ đối chiếu `diff -u`.
  - `rules/`: Custom Semgrep rule chặn lỗ hổng tương ứng (nếu áp dụng).
  - `scripts/verify.sh`: Tự động kiểm chứng cả 2 chiều (bản lỗi bị khai thác thành công và bản vá chặn hoàn toàn).

---

## 3. Kết nối Burp Suite Community hoặc OWASP ZAP vào `localhost`

- Khi dùng trình duyệt hoặc `curl` đi qua proxy cục bộ (`127.0.0.1:8080`):
  ```bash
  curl -i -x http://127.0.0.1:8080 http://127.0.0.1:3001/api/health
  ```
- Trên Burp Suite, mở **Proxy** → **Intercept** hoặc gửi request sang **Repeater** để sửa header, token, tham số và quan sát trực tiếp phản hồi của `app-vulnerable` so với `app-fixed`.

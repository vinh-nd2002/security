# Hướng dẫn Local Docker Sandbox (`labs/`)

> Thư mục này chứa các bài lab thực hành AppSec chạy hoàn toàn trên máy cục bộ với chi phí **\$0.00**, tuân thủ quy chuẩn đạo đức trong `.agents/AGENTS.md`.

---

## 1. Quy tắc an toàn bắt buộc

- **Chỉ bind vào `127.0.0.1`:**
  - Mọi `docker-compose.yml` trong `labs/` chỉ ánh xạ cổng dạng `127.0.0.1:<port>:<port>` để không mở ứng dụng cố tình chứa lỗ hổng ra mạng LAN hoặc Internet.
- **Không dùng dữ liệu thật:**
  - Chỉ sử dụng dữ liệu test cùng bí mật giả lập cục bộ.
- **Dọn dẹp sau khi học:**
  - Chạy `docker compose down -v --remove-orphans` ngay khi kết thúc phiên thực hành.

---

## 2. Cấu trúc một bài Lab chuẩn

- Mỗi bài lab nằm trong `labs/<ten_lab>/` được tạo bằng skill `security_lab_sandbox`, gồm:
  - `README.md`: Hướng dẫn chạy, khai thác, quét scanner, vá lỗi, dọn dẹp.
  - `docker-compose.yml`: Chạy song song `app-vulnerable` cùng `app-fixed` trên `127.0.0.1`.
  - `app-vulnerable/` cùng `app-fixed/`: Mã nguồn Node.js ESM tối giản để dễ đối chiếu bằng `diff -u`.
  - `rules/`: Custom Semgrep rule chặn lỗ hổng tương ứng (nếu áp dụng).
  - `scripts/verify.sh`: Tự động kiểm chứng cả 2 chiều (bản lỗi bị khai thác, bản vá chặn thành công).

---

## 3. Kết nối HTTP Proxy vào `localhost`

- Khi dùng trình duyệt hoặc `curl` đi qua Burp Suite Community hoặc OWASP ZAP (`127.0.0.1:8080`):
  ```bash
  curl -i -x http://127.0.0.1:8080 http://127.0.0.1:3001/api/health
  ```
- Trên Burp Suite, mở **Proxy** → **Intercept** hoặc gửi request sang **Repeater** để sửa header, token, tham số rồi quan sát phản hồi thực tế của `app-vulnerable` đối chiếu `app-fixed`.

---
name: security_lab_sandbox
description: >-
  Kỹ năng dựng môi trường thực hành AppSec và DevSecOps cô lập trên máy cục bộ trong
  thư mục labs/<ten_lab>/ bằng Docker Compose (chi phí 0 USD). Tạo sẵn cặp ứng dụng
  app-vulnerable đối chiếu app-fixed (mặc định Node.js ESM, hỗ trợ mở rộng Java/Python/Go),
  bind chặt vào 127.0.0.1, kèm automated security test chứng minh bản vá, script xác minh
  khai thác cùng cấu hình chạy thử Semgrep, Trivy, Gitleaks hoặc OWASP ZAP.
---

# Security Lab Sandbox

---

## 1. Quy tắc an toàn bắt buộc

- Tạo môi trường thực hành cho chuỗi **Exploit → Detect → Fix → Prove with Test → Prevent** hoàn toàn trên máy cục bộ với chi phí **\$0.00**.
- **Liên kết với tài liệu học tập trong `output/`:**
  - Mỗi bài học trong `output/week_01_foundations/` → `output/week_07_appsec_role/` đã tích hợp sẵn 2–3 bài tập thực hành mới chạy nhanh tại chỗ (`node:test`, `curl`, phân tích code/cấu hình).
  - Khi một bài thực hành cần nhiều container phối hợp thật (database thật, proxy, dịch vụ phụ thuộc, công cụ quét Semgrep/Trivy/ZAP), tách toàn bộ mã nguồn cùng `docker-compose.yml` sang `labs/<ten_lab>/` theo chuẩn dưới đây rồi gắn liên kết chéo từ mục `Bài tập thực hành` của bài học tương ứng.
- **Quy tắc cô lập tuyệt đối:**
  - Mọi cổng trong `docker-compose.yml` phải bind chặt vào **`127.0.0.1:<port>:<port>`** (tuyệt đối không để `0.0.0.0` hoặc mở cổng ra mạng LAN).
  - Chỉ sử dụng dữ liệu giả lập hoàn toàn (user test, token test, mock internal service), cấm đưa credential thật hoặc dữ liệu công ty vào `labs/`.
  - Container ứng dụng chạy bằng user không phải `root` (trừ bài lab riêng minh họa rủi ro container privilege trong môi trường cô lập có cảnh báo rõ).
  - Không tự ý chạy lệnh tạo hoặc khởi động container khi chưa có sự đồng ý của người dùng theo `.agents/AGENTS.md`.

---

## 2. Cấu trúc thư mục Lab (`labs/<ten_lab>/`)

```text
labs/<ten_lab>/
├── README.md                 # Hướng dẫn chạy, tái hiện exploit, quét scanner, vá lỗi, chạy test, dọn dẹp
├── docker-compose.yml        # Chỉ bind 127.0.0.1, chạy đồng thời app-vulnerable cùng app-fixed
├── app-vulnerable/           # Ứng dụng cố tình chứa lỗ hổng mục tiêu (mặc định Node.js ESM)
│   ├── Dockerfile
│   ├── package.json
│   └── server.mjs
├── app-fixed/                # Phiên bản đã vá lỗi chuẩn theo OWASP ASVS v5.0.0
│   ├── Dockerfile
│   ├── package.json
│   └── server.mjs
├── tests/                    # Automated security tests chứng minh bản vá (node:test / pytest)
│   └── security.test.mjs
├── rules/                    # Custom Semgrep rule chặn lỗ hổng này (nếu áp dụng)
│   └── detect-vuln.yml
└── scripts/
    └── verify.sh             # Tự động test đủ 2 chiều: bản lỗi bị khai thác, bản vá chặn thành công
```

---

## 3. Tiêu chuẩn kỹ thuật cho từng thành phần

- **Ứng dụng `app-vulnerable/` cùng `app-fixed/`:**
  - Mặc định viết bằng **Node.js ESM (`type: "module"`)**, tối giản dependency để build trong vài giây; hỗ trợ **Python**, **Java**, **Go** khi dựng lab minh họa bẫy đa ngôn ngữ (Session 3, 4, 16).
  - Trả JSON rõ ràng (`status`, `message`, `data`) giúp quan sát dễ bằng `curl`, Burp Suite Community hoặc OWASP ZAP.
  - Khác biệt giữa `app-vulnerable/` với `app-fixed/` chỉ tập trung đúng vào lỗ hổng mục tiêu để chạy `diff -u` thấy ngay dòng sửa.
- **Automated Security Tests (`tests/security.test.mjs`):**
  - Theo chuẩn kiểm chứng của Session 4 (`sqli.test.js`, `login-nosql.test.js`): dùng `node:test` (hoặc `pytest` / JUnit / `go test`) kiểm chứng đồng thời chức năng hợp lệ lẫn các payload tấn công bị vô hiệu hóa hoàn toàn trên bản vá.
- **Script kiểm chứng `scripts/verify.sh`:**
  - Kiểm tra đủ 3 kịch bản:
    1. Chức năng hợp lệ chạy đúng trên cả 2 phiên bản.
    2. Payload khai thác thành công trên `app-vulnerable`.
    3. Chính payload đó bị chặn hoàn toàn trên `app-fixed`.
  - Nếu có `rules/detect-vuln.yml`, chạy `semgrep --metrics=off --config rules/detect-vuln.yml` xác nhận bắt đúng dòng lỗi ở `app-vulnerable/` cùng `0 findings` ở `app-fixed/`.
- **Dọn dẹp sạch:**
  - Luôn kết thúc bằng `docker compose down -v --remove-orphans`.

---

## 4. Quy trình thực hiện

1. Đề xuất thiết kế Lab ngắn gọn (lỗ hổng mục tiêu, cổng `127.0.0.1`, các container cần dùng, kịch bản test) chờ người dùng duyệt.
2. Sau khi được duyệt, tạo trọn bộ cấu trúc trong `labs/<ten_lab>/`.
3. Kiểm tra cú pháp (`node --check`, YAML validation), chạy `docker compose up -d --build`, `node --test` cùng `bash scripts/verify.sh` (khi Docker đang chạy) để xác nhận Lab hoạt động 100%, sau đó dừng container sạch sẽ hoặc giữ sẵn theo yêu cầu.
4. Nhắc người dùng cập nhật tiến độ vào `portfolio_tracker.md`.

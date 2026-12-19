---
name: security_lab_sandbox
description: >-
  Kỹ năng dựng môi trường thực hành AppSec và DevSecOps cô lập trên máy cục bộ trong
  thư mục labs/<ten_lab>/ bằng Docker Compose cùng Node.js ESM (chi phí 0 USD). Tạo sẵn
  cặp ứng dụng app-vulnerable đối chiếu app-fixed, bind chặt vào 127.0.0.1, kèm script
  xác minh khai thác, xác minh vá lỗi cùng cấu hình chạy thử Semgrep, Trivy, Gitleaks hoặc OWASP ZAP.
---

# Security Lab Sandbox

---

## 1. Quy tắc an toàn bắt buộc

- Tạo môi trường thực hành cho chuỗi **Exploit → Detect → Fix → Prevent** hoàn toàn trên máy cục bộ với chi phí **\$0.00**.
- **Quy tắc cô lập tuyệt đối:**
  - Mọi cổng trong `docker-compose.yml` phải bind chặt vào **`127.0.0.1:<port>:<port>`** (tuyệt đối không để `0.0.0.0` hoặc mở cổng ra mạng LAN).
  - Chỉ sử dụng dữ liệu giả lập hoàn toàn (user test, token test, mock internal service), cấm đưa credential thật hoặc dữ liệu công ty vào `labs/`.
  - Container ứng dụng chạy bằng user không phải `root` (trừ bài lab riêng minh họa rủi ro container privilege trong môi trường cô lập có cảnh báo rõ).
  - Không tự ý chạy lệnh tạo hoặc khởi động container khi chưa có sự đồng ý của người dùng theo `.agents/AGENTS.md`.

---

## 2. Cấu trúc thư mục Lab (`labs/<ten_lab>/`)

```text
labs/<ten_lab>/
├── README.md                 # Hướng dẫn chạy, tái hiện exploit, quét scanner, vá lỗi, dọn dẹp
├── docker-compose.yml        # Chỉ bind 127.0.0.1, chạy đồng thời app-vulnerable cùng app-fixed
├── app-vulnerable/           # Ứng dụng Node.js ESM cố tình chứa lỗ hổng mục tiêu
│   ├── Dockerfile
│   ├── package.json
│   └── server.mjs
├── app-fixed/                # Phiên bản đã vá lỗi chuẩn theo OWASP ASVS 5.0
│   ├── Dockerfile
│   ├── package.json
│   └── server.mjs
├── rules/                    # Custom Semgrep rule chặn lỗ hổng này (nếu áp dụng)
│   └── detect-vuln.yml
└── scripts/
    └── verify.sh             # Tự động test đủ 2 chiều: bản lỗi bị khai thác, bản vá chặn thành công
```

---

## 3. Tiêu chuẩn kỹ thuật cho từng thành phần

- **Ứng dụng `app-vulnerable/` cùng `app-fixed/`:**
  - Viết bằng **Node.js ESM (`type: "module"`)**, tối giản dependency để build trong vài giây.
  - Trả JSON rõ ràng (`status`, `message`, `data`) giúp quan sát dễ bằng `curl`, `.http`, Burp Suite Community hoặc OWASP ZAP.
  - Khác biệt giữa `app-vulnerable/server.mjs` với `app-fixed/server.mjs` chỉ tập trung đúng vào lỗ hổng mục tiêu để chạy `diff -u` thấy ngay dòng sửa.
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

1. Đề xuất thiết kế Lab ngắn gọn (lỗ hổng mục tiêu, cổng `127.0.0.1`, các container cần dùng, 3 kịch bản test) chờ người dùng duyệt.
2. Sau khi được duyệt, tạo trọn bộ cấu trúc trong `labs/<ten_lab>/`.
3. Kiểm tra cú pháp (`node --check`, YAML validation), chạy `docker compose up -d --build` cùng `bash scripts/verify.sh` (khi Docker đang chạy) để xác nhận Lab hoạt động 100%, sau đó dừng container sạch sẽ hoặc giữ sẵn theo yêu cầu.
4. Nhắc người dùng cập nhật tiến độ vào `portfolio_tracker.md`.

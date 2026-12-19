---
name: security_lab_sandbox
description: >-
  Kỹ năng dựng môi trường thực hành AppSec và DevSecOps cô lập trên máy cục bộ trong
  thư mục labs/<ten_lab>/ bằng Docker Compose và Node.js ESM (chi phí 0 USD). Tạo sẵn
  cặp ứng dụng vulnerable và fixed, bind chặt vào 127.0.0.1, kèm script xác minh khai thác
  (Exploit) và xác minh vá lỗi (Fix) cùng cấu hình chạy thử Semgrep, Trivy, Gitleaks hoặc OWASP ZAP.
---

# Security Lab Sandbox — Quy chuẩn dựng môi trường thực hành cục bộ

---

## 1. Mục đích và quy tắc an toàn bắt buộc

- Tạo môi trường thực hành thực tế cho vòng lặp **Exploit → Detect → Fix → Prevent** hoàn toàn trên máy cục bộ với chi phí **\$0.00**.
- **Quy tắc cô lập tuyệt đối (bắt buộc trên mọi Lab):**
  - Mọi cổng trong `docker-compose.yml` phải bind chặt vào **`127.0.0.1:<port>:<port>`** (tuyệt đối không để `0.0.0.0` hoặc chỉ ghi `<port>:<port>` mở ra mạng LAN).
  - Sử dụng dữ liệu giả lập hoàn toàn (user test, token test, mock internal service), tuyệt đối không đưa credential thật, AWS key thật hoặc dữ liệu công ty vào thư mục `labs/`.
  - Container ứng dụng chạy với user không phải `root` (trừ bài lab riêng minh họa rủi ro container escape/privilege trong môi trường cô lập có cảnh báo rõ).
  - Không thực thi bất kỳ lệnh tạo/chạy container nào khi chưa có sự đồng ý của người dùng theo `.agents/AGENTS.md`.

---

## 2. Cấu trúc chuẩn của một thư mục Lab (`labs/<ten_lab>/`)

```text
labs/<ten_lab>/
├── README.md                 # Hướng dẫn chạy, tái hiện exploit, quét scanner, vá lỗi và dọn dẹp
├── docker-compose.yml        # Chỉ bind 127.0.0.1, chạy đồng thời app-vulnerable và app-fixed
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
    └── verify.sh             # Script tự động test đủ 2 chiều: app-vulnerable bị khai thác và app-fixed chặn thành công
```

---

## 3. Tiêu chuẩn kỹ thuật cho từng thành phần Lab

- **`app-vulnerable/` và `app-fixed/`:**
  - Viết bằng **Node.js ESM (`type: "module"`)**, tối giản dependency để build nhanh trong vài giây.
  - Phản hồi HTTP rõ ràng (JSON có `status`, `message`, `data`) giúp quan sát dễ dàng bằng `curl`, file `.http`, Burp Suite Community hoặc OWASP ZAP.
  - Điểm khác biệt giữa `app-vulnerable/server.mjs` và `app-fixed/server.mjs` phải tập trung đúng vào lỗ hổng đang học để chạy `diff -u` nhìn thấy ngay dòng vá lỗi.
- **`scripts/verify.sh`:**
  - Kiểm tra đủ **3 kịch bản bắt buộc**:
    1. Chức năng hợp lệ hoạt động đúng trên cả bản vulnerable và bản fixed.
    2. Payload khai thác thành công trên `app-vulnerable` (xác nhận lỗi tồn tại thật).
    3. Chính payload khai thác đó bị chặn hoàn toàn trên `app-fixed` (xác nhận bản vá hiệu quả).
  - Nếu có `rules/detect-vuln.yml`, bổ sung bước chạy `semgrep --config rules/detect-vuln.yml` xác nhận phát hiện đúng dòng lỗi trong `app-vulnerable/` và `0 findings` trên `app-fixed/`.
- **Kết nối với Burp Suite hoặc OWASP ZAP:**
  - Ghi rõ trong `README.md` cách trỏ proxy tới `http://127.0.0.1:<port>` để thực hành chặn sửa request thủ công.
- **Dọn dẹp sạch sau khi học:**
  - Luôn hướng dẫn kết thúc bằng `docker compose down -v --remove-orphans`.

---

## 4. Quy trình thực hiện khi được kích hoạt

1. Đề xuất thiết kế Lab ngắn gọn (lỗ hổng mục tiêu, cổng `127.0.0.1`, các container cần dùng, 3 kịch bản test) để người dùng duyệt trước.
2. Sau khi người dùng đồng ý, tạo trọn bộ cấu trúc trong `labs/<ten_lab>/`.
3. Chạy thử kiểm tra cú pháp (`node --check`, YAML validation) và chạy `docker compose up -d --build` + `bash scripts/verify.sh` (nếu Docker đang chạy trên máy) để xác nhận Lab chạy mượt 100%, sau đó dừng container sạch sẽ hoặc để sẵn theo yêu cầu người dùng.
4. Nhắc người dùng cập nhật tiến độ vào `portfolio_tracker.md` sau khi hoàn thành tự thực hành.

# Checklist OWASP Top 10:2025

> [!NOTE]
> Dùng trong Pha 2 của skill `secure_code_audit`. Bao gồm đầy đủ 10 nhóm rủi ro chính thức của OWASP Top 10:2025 kết hợp đối chiếu OWASP API Security Top 10:2023.

---

## 1. Mười nhóm rủi ro OWASP Top 10:2025

- **`A01:2025 – Broken Access Control` (gồm cả SSRF):**
  - Endpoint thao tác theo ID đối tượng (`:id`, `orderId`, `fileId`) có ép điều kiện ownership theo `req.user.id` / `tenantId` ở tầng truy vấn không (`CWE-639` / `API1:2023`).
  - Endpoint quản trị hoặc tác vụ nhạy cảm có kiểm tra Role/Permission ở middleware/hàm không (`API5:2023`).
  - CORS có phản xạ động `Origin` không kiểm tra allowlist đi kèm `credentials: true` không.
  - Mọi HTTP client gọi URL từ input người dùng (webhook, tải ảnh, PDF generator) có chặn dải IP private/loopback/`169.254.169.254` kèm tắt redirect tự động không (`CWE-918` / `API7:2023`).
- **`A02:2025 – Security Misconfiguration`:**
  - Chế độ debug, endpoint nội bộ (`/debug`, `/metrics`, Swagger mở tự do), thiếu security headers (`HSTS`, `CSP`, `X-Content-Type-Options`) hoặc quyền bucket/IAM quá rộng.
- **`A03:2025 – Software Supply Chain Failures`:**
  - Thiếu lockfile, phụ thuộc chứa CVE reachable, script `postinstall` bất thường hoặc tên package nghi ngờ **Slopsquatting**.
- **`A04:2025 – Cryptographic Failures`:**
  - Dùng `MD5`/`SHA-1` băm mật khẩu, dùng `AES-ECB`, tái sử dụng nonce/IV trên `AES-GCM`, dùng `Math.random()` tạo token bảo mật thay vì `crypto.randomBytes`, hoặc hardcode secret/key.
- **`A05:2025 – Injection`:**
  - Nối chuỗi vào SQL, raw ORM query, MongoDB object operator (`$ne`, `$gt`), lệnh shell (`child_process.exec`), template engine (SSTI) hoặc `dangerouslySetInnerHTML` / `innerHTML` chưa encode/sanitize.
- **`A06:2025 – Insecure Design`:**
  - Thiếu khóa chống Race Condition (TOCTOU) khi trừ số dư, áp mã giảm giá, mua hàng giới hạn; thiếu rate limit trên luồng nhạy cảm (`API4:2023`, `API6:2023`).
- **`A07:2025 – Authentication Failures`:**
  - JWT không ghim danh sách `algorithms` cho phép, không kiểm tra `exp`/`iss`/`aud`, không xoay session ID sau đăng nhập, luồng quên mật khẩu yếu hoặc bỏ sót MFA (`API2:2023`).
- **`A08:2025 – Software or Data Integrity Failures`:**
  - Deserialization dữ liệu không tin cậy, tải script/artifact không kiểm tra chữ ký hoặc hash toàn vẹn, nhận webhook không xác minh chữ ký HMAC (`API10:2023`).
- **`A09:2025 – Security Logging and Alerting Failures`:**
  - Không ghi log đăng nhập thất bại, thay đổi quyền, hành động quản trị; hoặc ghi nhầm mật khẩu, JWT, API key, PII vào log.
- **`A10:2025 – Mishandling of Exceptional Conditions`:**
  - Khối `catch` nuốt lỗi rồi cho luồng tiếp tục chạy (**Fail-Open**), rò rỉ stack trace hoặc lỗi SQL ra client, không giải phóng khóa khi exception xảy ra.

---

## 2. Điểm nhấn bổ sung cho API (`API3:2023`)

- **BOPLA / Mass Assignment:**
  - Rà soát mọi chỗ truyền thẳng `req.body` vào hàm `create`/`update` mà không lọc qua schema allowlist (Zod/Joi/DTO).
  - Rà soát serializer response để bảo đảm không trả thừa trường nhạy cảm (`passwordHash`, `resetToken`, `internalNotes`, `role`) ra JSON.

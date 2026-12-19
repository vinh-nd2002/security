# Checklist OWASP Top 10:2025, API Top 10:2023 và ASVS 5.0

> [!NOTE]
> Dùng trong Pha 2 của skill `secure_code_audit`. Chỉ báo cáo lỗi khi xác minh được vị trí cụ thể trong mã nguồn và vượt qua rubric chống False Positive.

---

## 1. Kiểm tra theo OWASP Top 10:2025

- **`A01:2025 – Broken Access Control` (bao gồm SSRF):**
  - Endpoint thao tác theo ID đối tượng (`:id`, `orderId`, `fileId`) có ép điều kiện ownership theo `req.user.id` / `tenantId` ở tầng truy vấn hay không (`CWE-639` / `API1:2023`).
  - Endpoint quản trị hoặc tác vụ nhạy cảm có kiểm tra Role/Permission ở tầng hàm/middleware hay không (`API5:2023`).
  - CORS có phản xạ động `Origin` không kiểm tra allowlist đi kèm `credentials: true` hay không.
  - Mọi HTTP client gọi URL từ input người dùng (webhook, import ảnh, PDF generator) có chặn dải IP private/loopback/`169.254.169.254` và tắt redirect tự động hay không (`CWE-918` / `API7:2023`).
- **`A02:2025 – Security Misconfiguration`:**
  - Chế độ debug, endpoint nội bộ (`/debug`, `/metrics`, Swagger không auth), header bảo mật thiếu (`HSTS`, `CSP`, `X-Content-Type-Options`) hoặc quyền bucket/IAM quá rộng.
- **`A03:2025 – Software Supply Chain Failures`:**
  - Thiếu lockfile, phụ thuộc có CVE reachable, script `postinstall` bất thường hoặc tên gói nghi ngờ **Slopsquatting** (package không tồn tại hoặc mới tạo trùng tên AI hay bịa).
- **`A04:2025 – Cryptographic Failures`:**
  - Dùng `MD5`/`SHA-1` băm mật khẩu, dùng `AES-ECB`, tái sử dụng nonce/IV trên `AES-GCM`, dùng `Math.random()` tạo token bảo mật thay vì `crypto.randomBytes`, hoặc hardcode secret/key.
- **`A05:2025 – Injection`:**
  - Nối chuỗi vào SQL, raw ORM query, MongoDB object operator (`$ne`, `$gt`), lệnh shell (`child_process.exec`), template engine (SSTI) hoặc `dangerouslySetInnerHTML` / `innerHTML` chưa encode/sanitize.
- **`A06:2025 – Insecure Design`:**
  - Thiếu khóa chống Race Condition (TOCTOU) trong trừ số dư, áp mã giảm giá, mua hàng giới hạn số lượng; thiếu rate limit trên luồng nhạy cảm (`API4:2023`, `API6:2023`).
- **`A07:2025 – Authentication Failures`:**
  - JWT không ghim danh sách `algorithms` cho phép, không kiểm tra `exp`/`iss`/`aud`, không xoay session ID sau đăng nhập, luồng quên mật khẩu yếu hoặc bỏ qua kiểm tra MFA.
- **`A08:2025 – Software or Data Integrity Failures`:**
  - Deserialization dữ liệu không tin cậy, tải script/artifact không kiểm tra chữ ký hoặc hash toàn vẹn, cập nhật dữ liệu từ webhook bên ngoài mà không xác minh chữ ký HMAC (`API10:2023`).
- **`A09:2025 – Security Logging and Alerting Failures`:**
  - Không ghi log đăng nhập thất bại, thay đổi quyền, hành động quản trị; hoặc ghi ngược mật khẩu, JWT, API key, thẻ thanh toán vào file log.
- **`A10:2025 – Mishandling of Exceptional Conditions`:**
  - Khối `catch` nuốt lỗi rồi cho luồng tiếp tục chạy (**Fail-Open**), rò rỉ stack trace/SQL error ra client, hoặc không giải phóng khóa/tài nguyên khi exception xảy ra.

---

## 2. Trọng tâm bổ sung từ OWASP API Security Top 10:2023 và ASVS 5.0

- **BOPLA / Mass Assignment (`API3:2023`):**
  - Kiểm tra mọi chỗ nhận `req.body` truyền thẳng vào hàm `create`/`update` mà không qua schema allowlist (Zod/Joi/DTO).
  - Kiểm tra serializer response có trả thừa trường nhạy cảm (`passwordHash`, `resetToken`, `internalNotes`, `role`) ra API hay không.
- **Kiểm chứng chuẩn OWASP ASVS 5.0 (Level 1 cơ bản / Level 2 tiêu chuẩn):**
  - **Input Validation và Encoding:** Validate kiểu, độ dài, định dạng theo allowlist phía server; encode theo đúng ngữ cảnh đầu ra.
  - **Authentication và Session:** Băm mật khẩu chuẩn (`Argon2id`/`bcrypt`), bảo vệ cookie phiên (`HttpOnly`, `Secure`, `SameSite`), thu hồi session khi đổi mật khẩu hoặc đăng xuất.
  - **Access Control:** Áp dụng Deny-by-Default; kiểm tra phân quyền thống nhất tại một điểm tin cậy thay vì rải rác thủ công.
  - **File Handling:** Kiểm tra định dạng bằng magic bytes, đổi tên file ngẫu nhiên, lưu ngoài web root hoặc đẩy thẳng lên S3 qua Presigned URL có giới hạn dung lượng và Content-Type.

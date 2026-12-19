# Checklist OWASP ASVS 5.0

> [!NOTE]
> Tham chiếu chuẩn [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) (phát hành 30/05/2025) dùng trong Pha 2 của `secure_code_audit` cùng mục Checklist bài học AppSec.

---

## 1. Cấp độ kiểm chứng ASVS 5.0

- **Level 1:** Mức nền bắt buộc cho mọi ứng dụng web/API — phòng thủ toàn bộ lỗi phổ biến dễ bị quét tự động hoặc khai thác trực tiếp.
- **Level 2:** Mức tiêu chuẩn cho hầu hết ứng dụng xử lý dữ liệu người dùng, SaaS, B2B, thương mại điện tử.
- **Level 3:** Mức nghiêm ngặt nhất cho hệ thống tài chính, y tế, hạ tầng trọng yếu cần độ đảm bảo cao.

---

## 2. Các nhóm kiểm chứng cốt lõi

- **Input Validation:**
  - Validate kiểu dữ liệu, độ dài, định dạng theo allowlist phía server cho mọi tham số HTTP (path, query, body, header, cookie).
  - Encode đầu ra đúng ngữ cảnh (HTML body, HTML attribute, JS string, URL); dùng bộ lọc HTML uy tín (`DOMPurify`) khi buộc phải hiển thị rich text.
- **Authentication:**
  - Băm mật khẩu bằng thuật toán chậm kháng brute-force (`Argon2id`, `bcrypt`, `scrypt`).
  - Áp dụng giới hạn tốc độ chống credential stuffing, không trả thông báo lỗi lộ sự tồn tại của tài khoản.
- **Session Management:**
  - Sinh session ID ngẫu nhiên đủ entropy từ bộ sinh mật mã (`crypto.randomBytes`), đổi session ID mới sau khi đăng nhập thành công.
  - Gắn đủ cờ `HttpOnly`, `Secure`, `SameSite` cho cookie phiên; thu hồi toàn bộ phiên cũ khi đổi mật khẩu hoặc đăng xuất.
- **Access Control:**
  - Áp dụng nguyên tắc **Deny-by-Default** tập trung tại tầng middleware tin cậy.
  - Ép kiểm tra ownership ở mức bản ghi (object-level) lẫn mức chức năng (function-level) cho mọi endpoint.
- **Cryptography:**
  - Không tự thiết kế thuật toán mật mã; chỉ dùng chuẩn hiện hành (`TLS 1.3`, `AES-256-GCM`, `SHA-256` trở lên, `HMAC`).
  - Tách biệt key khỏi mã nguồn, lưu trong KMS hoặc Secrets Manager có chu kỳ xoay vòng rõ ràng.
- **File Handling:**
  - Kiểm tra loại file bằng magic bytes thay vì chỉ tin phần mở rộng hoặc `Content-Type` header.
  - Đổi tên file ngẫu nhiên, giới hạn dung lượng, lưu ngoài thư mục thực thi web hoặc đẩy thẳng lên S3 qua Presigned URL.

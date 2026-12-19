# Security Champion Pull Request Checklist

> Checklist ngắn gọn dành cho Developer cùng AppSec dùng khi review Pull Request trong 5–10 phút, tập trung vào các lỗi có tác động cao mà scanner tự động hay bỏ sót.

---

## 1. Xác thực (`A07:2025`)

- [ ] Không gọi `jwt.decode()` thay cho `jwt.verify()`; có ghim danh sách `algorithms` cùng kiểm tra `exp`/`iss`/`aud`.
- [ ] Cookie phiên đặt đủ cờ `HttpOnly`, `Secure`, `SameSite`.

## 2. Phân quyền (`A01:2025`)

- [ ] Mọi route mới đều gắn middleware kiểm tra Role/Permission theo nguyên tắc **Deny-by-Default** (chỉ mở ngoại lệ công khai rõ ràng).
- [ ] Mọi truy vấn đọc, sửa, xóa theo ID (`orderId`, `fileId`, `recordId`) đều lọc kèm `user_id` hoặc `tenant_id` lấy từ phiên đã xác thực phía server.

## 3. Đầu vào (`A05:2025`)

- [ ] Mọi `req.body`, `req.query`, `req.params` đều validate theo schema allowlist (Zod/Joi), cấm truyền thẳng `req.body` vào hàm `create`/`update` (chặn Mass Assignment).
- [ ] Toàn bộ câu truy vấn SQL/NoSQL dùng Parameterized Query; không nối chuỗi người dùng vào query hoặc lệnh shell.
- [ ] Mọi HTTP outbound từ URL đầu vào đều kiểm tra allowlist domain/IP, chặn dải IP nội bộ (`127.0.0.0/8`, `10/8`, `169.254.169.254`), kiểm soát redirect (chặn SSRF).

## 4. Bí mật (`A04:2025`)

- [ ] Không có API key, mật khẩu, private key hoặc token hardcode trong code, file config hay git diff.
- [ ] Không có fallback secret dạng `process.env.SECRET || "dev"` hoặc tắt xác minh TLS (`rejectUnauthorized: false`).

## 5. Xử lý lỗi (`A10:2025`)

- [ ] Khối `catch` xử lý theo nguyên tắc **Fail-Closed**, không trả stack trace ra response production, không ghi mật khẩu/token/PII vào log.

## 6. Chuỗi cung ứng (`A03:2025`)

- [ ] Các package mới thêm trong `package.json` đã được xác minh chính chủ (chống **Slopsquatting**) kèm cập nhật lockfile.
- [ ] Nếu PR chỉnh sửa `Dockerfile`, Terraform, CloudFormation, IAM Policy hoặc `.github/workflows/`: không chạy container `root`, không mở Security Group `0.0.0.0/0` vào DB/SSH, không cấp `Action: "*"` trong IAM, không dùng `pull_request_target` thiếu an toàn.

# Security Champion Pull Request Checklist

> Checklist ngắn gọn dành cho Developer và AppSec dùng khi review Pull Request trong 5–10 phút, tập trung vào các lỗi có tác động cao mà scanner tự động hay bỏ sót.

---

## 1. Xác thực và Phân quyền (`A01:2025`, `A07:2025`, `API1/API5:2023`)

- [ ] Mọi route mới đều gắn middleware xác thực và kiểm tra Role/Permission theo nguyên tắc **Deny-by-Default** (chỉ mở ngoại lệ công khai rõ ràng).
- [ ] Mọi truy vấn đọc, sửa, xóa theo ID (`orderId`, `fileId`, `recordId`) đều lọc kèm `user_id` hoặc `tenant_id` trích xuất từ phiên đã xác thực phía server.
- [ ] Không gọi `jwt.decode()` thay cho `jwt.verify()`, có cố định danh sách `algorithms` và kiểm tra `exp`/`iss`/`aud`.

## 2. Đầu vào, Truy vấn và Gọi mạng ngoài (`A01:2025`, `A05:2025`, `API3:2023`)

- [ ] Mọi `req.body`, `req.query`, `req.params` đều được validate theo schema allowlist (Zod/Joi), không truyền thẳng `req.body` vào hàm `create`/`update` (chặn Mass Assignment).
- [ ] Toàn bộ câu truy vấn SQL/NoSQL dùng Parameterized Query hoặc kiểu dữ liệu an toàn, không nối chuỗi người dùng vào query hoặc lệnh shell.
- [ ] Mọi HTTP request do server thực hiện từ URL đầu vào đều kiểm tra allowlist domain/IP, chặn dải IP nội bộ (`127.0.0.0/8`, `10/8`, `169.254.169.254`) và kiểm soát redirect (chặn SSRF).

## 3. Bí mật, Cấu hình mặc định và Xử lý lỗi (`A02:2025`, `A04:2025`, `A09:2025`, `A10:2025`)

- [ ] Không có API key, mật khẩu, private key hoặc token hardcode trong code, file config hay git diff.
- [ ] Không có fallback secret dạng `process.env.SECRET || "dev"` và không tắt xác minh TLS (`rejectUnauthorized: false`).
- [ ] Khối `catch` xử lý lỗi theo nguyên tắc **Fail-Closed**, không trả stack trace ra response production và không ghi mật khẩu/token/PII vào log.

## 4. Dependency, CI/CD và Hạ tầng AWS (`A03:2025`)

- [ ] Các package mới thêm trong `package.json` đã được xác minh tồn tại chính chủ, không phải gói giả mạo AI bịa ra (**Slopsquatting**) và đã cập nhật lockfile.
- [ ] Nếu PR chỉnh sửa `Dockerfile`, Terraform, CloudFormation, IAM Policy hoặc `.github/workflows/`:
  - Không chạy container bằng `root`, không mở Security Group `0.0.0.0/0` vào DB/SSH, không dùng `Action: "*"` trong IAM và không dùng `pull_request_target` không an toàn.

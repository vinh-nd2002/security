# Danh mục Insecure Defaults

> [!NOTE]
> Tham khảo trực tiếp plugin `insecure-defaults` của `trailofbits/skills`: quét có hệ thống các cấu hình mặc định kém an toàn theo kiểu **Fail-Open** trong mã nguồn, cấu hình runtime hoặc IaC.

---

## 1. Các mẫu Fail-Open cần quét trước tiên

- **Fallback bí mật rỗng hoặc chuỗi cố định:**
  - Mẫu nguy hiểm: `const jwtSecret = process.env.JWT_SECRET || "dev-secret-123";`.
  - Hậu quả: Nếu môi trường production quên khai báo biến môi trường `JWT_SECRET`, ứng dụng vẫn khởi chạy bằng chuỗi công khai dễ đoán thay vì dừng khởi động (Fail-Closed).
- **Tắt kiểm tra chứng chỉ TLS:**
  - Mẫu nguy hiểm: `NODE_TLS_REJECT_UNAUTHORIZED = "0"`, `rejectUnauthorized: false` hoặc `verify=False` còn sót từ môi trường test.
- **Khối xử lý lỗi phân quyền trả về cho phép:**
  - Mẫu nguy hiểm: trong hàm `checkPermission()` hoặc middleware auth, nhánh `catch (err)` gọi `next()` hoặc trả `true` thay vì từ chối `403 Forbidden` / `500 Internal Server Error`.
- **Cấu hình Web mặc định quá mở:**
  - CORS đặt `origin: true` (phản xạ mọi domain gửi lên) đi kèm `credentials: true`.
  - Cookie phiên không đặt mặc định `httpOnly: true`, `secure: true`, `sameSite: "lax"`.
  - Express/Fastify không đặt giới hạn kích thước JSON body (`limit`) hoặc giữ nguyên `X-Powered-By`.
- **Cấu hình Cloud mặc định thiếu khóa bảo vệ:**
  - Terraform hoặc CloudFormation tạo S3 bucket thiếu `Block Public Access`, tạo Security Group mở `0.0.0.0/0` vào cổng DB (`3306`, `5432`, `6379`) hoặc cổng quản trị (`22`, `3389`), tạo EC2 không ép `IMDSv2`.
- **Xác minh JWT thiếu ghim thuật toán:**
  - Gọi `jwt.verify(token, key)` không truyền tham số `{ algorithms: ["RS256"] }` hoặc gọi nhầm `jwt.decode()`.

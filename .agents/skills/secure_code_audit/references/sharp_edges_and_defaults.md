# Danh mục Sharp Edges và Insecure Defaults

> [!NOTE]
> Tham khảo trực tiếp hai kỹ thuật kiểm toán đặc trưng của `trailofbits/skills` (`sharp-edges` và `insecure-defaults`): tìm các cấu hình mặc định kém an toàn (fail-open) và các thiết kế API/hàm nội bộ khiến developer rất dễ vô tình tạo ra lỗ hổng bảo mật.

---

## 1. Các mẫu Insecure Defaults (Fail-Open) cần quét trước tiên

- **Fallback secret rỗng hoặc giá trị cố định:**
  - Mẫu nguy hiểm: `const jwtSecret = process.env.JWT_SECRET || "dev-secret-123";`.
  - Hậu quả: Nếu production quên cấu hình biến môi trường `JWT_SECRET`, ứng dụng vẫn khởi chạy bình thường bằng secret công khai ai cũng đoán được thay vì dừng khởi động (Fail-Closed).
- **Tắt kiểm tra chứng chỉ TLS:**
  - Mẫu nguy hiểm: `NODE_TLS_REJECT_UNAUTHORIZED = "0"`, `rejectUnauthorized: false` hoặc `verify=False` còn sót lại từ môi trường test.
- **Khối xử lý lỗi cấp quyền theo kiểu Fail-Open:**
  - Mẫu nguy hiểm: trong hàm `checkPermission()` hoặc middleware xác thực, nhánh `catch (err)` trả `next()` hoặc `return true` thay vì trả `403 Forbidden` / `500 Internal Server Error`.
- **Cấu hình mặc định quá mở ở Web và Cloud:**
  - CORS `origin: "*"` kết hợp hoặc chuyển sang phản xạ động `origin: true` cùng `credentials: true`.
  - Cookie không đặt `httpOnly: true`, `secure: true`, `sameSite: "lax"`.
  - File IaC (Terraform/CloudFormation) không bật mã hóa mặc định, mở Security Group `0.0.0.0/0` vào port DB/SSH, hoặc không bật S3 Block Public Access.
- **Thuật toán và xác minh mặc định yếu:**
  - Gọi `jwt.decode()` (chỉ giải mã Base64 không kiểm tra chữ ký) nhầm thay cho `jwt.verify()`.
  - Cấu hình `xml2js` / XML parser cho phép thực thể ngoài (XXE) hoặc YAML `yaml.load()` không an toàn (trên Python `yaml.load` thay vì `yaml.safe_load`).

---

## 2. Các mẫu Sharp Edges (Thiết kế API dễ dùng sai)

- **Tham số cờ bảo mật đảo ngược hoặc khó nhận biết:**
  - Ví dụ hàm nội bộ `fetchData(url, skipAuth = false)` hoặc `queryUsers(filter, bypassTenantCheck = false)` truyền bằng boolean vị trí khiến người gọi rất dễ truyền nhầm `true`.
  - Khuyến nghị sửa: tách hẳn tên hàm rõ nghĩa (`queryUsersAcrossTenantsForSystemJob`) và yêu cầu đối tượng context có kiểm tra kiểu chặt.
- **Lựa chọn mặc định không an toàn khi thiếu tham số:**
  - Ví dụ middleware phân quyền phải khai báo thủ công trên từng route mới thay vì đặt **Deny-by-Default** toàn cục rồi chỉ mở ngoại lệ rõ ràng (`@PublicRoute`) cho số ít endpoint công khai.
- **Trộn lẫn dữ liệu tin cậy và không tin cậy trong cùng kiểu dữ liệu:**
  - Ví dụ nhận chuỗi thô vừa làm SQL/HTML vừa làm text bình thường thay vì dùng wrapper/branded type rõ ràng (hoặc template tag an toàn) để compiler và reviewer nhận diện ngay ranh giới.
- **So sánh secret bằng toán tử `===` thông thường:**
  - Với webhook signature hoặc API key cố định, luôn bọc sẵn 1 helper dùng `crypto.timingSafeEqual` (so sánh cùng độ dài buffer) để toàn đội Dev dùng thống nhất thay vì tự viết lại.

# Danh mục Sharp Edges

> [!NOTE]
> Tham khảo trực tiếp plugin `sharp-edges` của `trailofbits/skills`: tìm các thiết kế API, hàm nội bộ hoặc hợp đồng dữ liệu khiến developer rất dễ vô tình tạo ra lỗ hổng bảo mật khi gọi.

---

## 1. Các mẫu thiết kế API dễ dùng sai

- **Tham số boolean đảo ngược hoặc gây nhầm lẫn:**
  - Ví dụ hàm nội bộ `fetchData(url, skipAuth = false)` hoặc `queryUsers(filter, bypassTenantCheck = false)` nhận cờ boolean theo vị trí khiến người gọi rất dễ truyền nhầm `true`.
  - Cách sửa chuẩn: tách hẳn thành tên hàm tường minh riêng (`queryUsersAcrossTenantsForSystemJob`) yêu cầu đối tượng context có kiểm tra kiểu chặt.
- **Phân quyền dạng Opt-in thay vì Deny-by-Default:**
  - Thiết kế buộc developer phải nhớ gắn thủ công `requireAuth` hoặc `requireAdmin` lên từng route mới sẽ sớm phát sinh route bị bỏ sót không bảo vệ.
  - Cách sửa chuẩn: bật middleware xác thực mặc định trên toàn bộ router rồi chỉ mở ngoại lệ rõ ràng (`@PublicRoute`) cho số ít endpoint công khai.
- **Trộn dữ liệu thô với dữ liệu đã làm sạch trong cùng kiểu `string`:**
  - Truyền chung một kiểu `string` cho cả SQL/HTML/URL chưa validate lẫn chuỗi an toàn khiến reviewer khó phát hiện lỗi bằng mắt.
  - Cách sửa chuẩn: dùng helper riêng, template tag an toàn hoặc branded type trong TypeScript phân biệt rõ `SafeUrl` / `ValidatedUserId`.
- **Dùng toán tử so sánh `===` cho bí mật hoặc chữ ký:**
  - So sánh webhook signature hoặc API key cố định bằng `===` dễ lộ Timing Attack.
  - Cách sửa chuẩn: bọc sẵn 1 helper chuẩn dùng `crypto.timingSafeEqual` (kiểm tra cùng độ dài buffer trước khi so sánh) cho toàn đội Dev dùng chung.
- **Hàm parser chấp nhận cấu hình mặc định quá rộng:**
  - Các thư viện phân tích XML, YAML, JWT, URL cung cấp hàm tiện ích ngắn bỏ qua bước xác minh chữ ký hoặc thực thể ngoài (như `jwt.decode()` đặt cạnh `jwt.verify()`).
  - Cách sửa chuẩn: viết wrapper nội bộ khóa sẵn tùy chọn an toàn, dùng custom Semgrep rule cấm gọi trực tiếp hàm gốc nguy hiểm.

# Báo cáo Security Review: {Tên Repository hoặc Pull Request}

- **Ngày đánh giá:** YYYY-MM-DD
- **Người thực hiện:** {Tên kỹ sư AppSec / DevSecOps}
- **Phạm vi:** {Commit SHA / Branch / PR # / Đường dẫn service}
- **Chế độ kiểm toán:** Differential PR Review / Full Repository Audit
- **Chuẩn đối chiếu:** OWASP Top 10:2025, OWASP API Top 10:2023, OWASP ASVS 5.0

---

## 1. Tóm tắt kết quả

| Mức độ nghiêm trọng | Số lượng đã xác nhận | Số lỗi đã vá và xác minh | Mục tiêu SLA |
| :--- | :--- | :--- | :--- |
| **Critical (P0)** | 0 | 0 | 24 giờ |
| **High (P1)** | 0 | 0 | 7–14 ngày |
| **Medium (P2)** | 0 | 0 | 30 ngày |
| **Low (P3)** | 0 | 0 | Theo lịch bảo trì |

- **Kết luận phát hành:** `APPROVE` / `APPROVE WITH FOLLOW-UP` / `REQUEST CHANGES (BLOCK RELEASE)`

---

## 2. Bản đồ Entry Points đã rà soát

| Endpoint / Entry Point | Method / Trigger | Yêu cầu xác thực | Ghi chú ranh giới tin cậy |
| :--- | :--- | :--- | :--- |
| `/api/orders/:id` | `GET` | Authenticated User | Nhận `:id` từ path param không tin cậy |
| `/api/webhooks/payment` | `POST` | HMAC Signature | Nhận request trực tiếp từ nhà cung cấp thanh toán |

---

## 3. Chi tiết các phát hiện đã qua bước phản biện False Positive

### [SEC-001] {Tiêu đề ngắn gọn nêu rõ lỗ hổng và thành phần}

- **Mức nghiêm trọng:** `High (P1)` | **Độ tin cậy:** `Confirmed — High Confidence`
- **Chuẩn tham chiếu:** `OWASP A01:2025` / `API1:2023` / `CWE-639`
- **Vị trí mã nguồn:**
  - Source: `src/routes/orders.mjs:14` (`req.params.id`)
  - Sink: `src/repositories/ordersRepo.mjs:28` (`db.query(...)`)
- **Mô tả kỹ thuật và tác động thực tế:**
  - Endpoint đọc trực tiếp `req.params.id` và truy vấn đơn hàng mà không đối chiếu `user_id` của phiên đang đăng nhập.
  - Bất kỳ người dùng đã đăng nhập nào đều có thể duyệt tuần tự mã đơn hàng để đọc thông tin địa chỉ và giá trị đơn hàng của khách hàng khác.
- **Kết quả phản biện False Positive:**
  - Đã kiểm tra middleware `requireAuth` tại `src/middleware/auth.mjs:10`: chỉ xác minh JWT hợp lệ, không kiểm tra quyền sở hữu đối tượng.
- **Cách tái hiện an toàn (chỉ trên `127.0.0.1` hoặc unit test):**
  ```bash
  curl -i http://127.0.0.1:3001/api/orders/1001 -H "Authorization: Bearer $USER_B_TOKEN"
  ```
- **Bản vá đề xuất:**
  ```javascript
  const result = await db.query(
    "SELECT id, user_id, total_amount FROM orders WHERE id = $1 AND user_id = $2",
    [orderId, req.user.id]
  );
  ```
- **Kiểm tra biến thể (Variant Analysis):**
  - Cần kiểm tra tương tự trên `GET /api/invoices/:id` và `DELETE /api/addresses/:id`.

---

## 4. Câu hỏi mở ngoài phạm vi mã nguồn

- {Ví dụ: Xác nhận xem AWS WAF trước API Gateway có đang bật Rate-Based Rule cho endpoint `/api/auth/login` hay không.}

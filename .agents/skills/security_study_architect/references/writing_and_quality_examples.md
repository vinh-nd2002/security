# Ví dụ Đối chiếu Cách Viết Security (Sai vs Chuẩn)

> [!NOTE]
> Tài liệu này đối chiếu trực tiếp cách viết lỗi (sáo rỗng, thiếu cặp Vulnerable vs Secure Code, khai thác nhắm vào domain thật, đề mục ghép `&`, dồn ý bằng dấu `;`) với cách viết chuẩn áp dụng cho bộ 4 file Dual-Mode.

---

## Ví dụ 1 (`01_tong_quan.md`): Trình bày bản chất lỗ hổng trực diện

### Cách viết sai

```markdown
## 1. Bản chất lỗ hổng IDOR & Nỗi đau vận hành của doanh nghiệp
IDOR giống như việc nhân viên khách sạn đưa chìa khóa phòng người khác cho bạn chỉ vì bạn đọc đúng số phòng; đây là điểm mù chết người khiến doanh nghiệp mất dữ liệu, phá sản và dính kiện tụng.
```

- **Lỗi:**
  - Dùng cụm từ sáo rỗng (`Bản chất`, `Nỗi đau vận hành`, `điểm mù chết người`) và ẩn dụ đời thường (`nhân viên khách sạn`).
  - Đề mục ghép `&` và dồn nhiều ý trong một đoạn văn dài dùng dấu `;`.

### Cách viết chuẩn

```markdown
## 1. Giới thiệu

- **Broken Object Level Authorization (BOLA)**, thường gọi là **IDOR** *(Insecure Direct Object Reference)*, thuộc nhóm `A01:2025 – Broken Access Control` trong OWASP Top 10:2025 và `API1:2023` trong OWASP API Security Top 10:2023 (`CWE-639`).
- Lỗ hổng xảy ra khi endpoint nhận mã định danh đối tượng từ client (như `orderId`, `invoiceId`, `userId`) và truy xuất thẳng dữ liệu trong database mà không kiểm tra xem người dùng đang đăng nhập có quyền sở hữu đối tượng đó hay không.
- **Hiểu đơn giản là:** Hệ thống đã kiểm tra bạn là ai (Authentication), nhưng quên kiểm tra xem dữ liệu bạn yêu cầu có thuộc về bạn hay không (Authorization).
```

---

## Ví dụ 2 (`03_phong_thu_va_kien_truc.md`): Đối chiếu Vulnerable Code và Secure Code rõ ràng

### Cách viết sai

```markdown
Hãy nhớ luôn kiểm tra quyền trước khi trả về dữ liệu cho user để tránh IDOR. Ví dụ viết hàm check quyền trong Express...
```

- **Lỗi:**
  - Nói chung chung, không đưa đoạn code lỗi và đoạn code đã vá hoàn chỉnh để developer so sánh trực tiếp.

### Cách viết chuẩn

````markdown
### 1.1 Chặn BOLA trên endpoint xem chi tiết đơn hàng (Node.js ESM)

- **Vulnerable Code (Thiếu kiểm tra ownership):**

  ```javascript
  app.get("/api/orders/:id", requireAuth, async (req, res) => {
    const order = await db.query(
      "SELECT id, user_id, total_amount FROM orders WHERE id = $1",
      [req.params.id]
    );
    if (!order.rows[0]) {
      return res.status(404).json({ error: "Order not found" });
    }
    return res.json(order.rows[0]);
  });
  ```

- **Nguyên nhân lỗi:**
  - Câu truy vấn chỉ lọc theo `id = $1` lấy từ `req.params.id` do client gửi lên.
  - Bất kỳ tài khoản nào đã vượt qua `requireAuth` đều có thể thay đổi `id` để đọc đơn hàng của người dùng khác.
- **Secure Code (Ép điều kiện ownership ngay tại tầng truy vấn):**

  ```javascript
  app.get("/api/orders/:id", requireAuth, async (req, res) => {
    const order = await db.query(
      "SELECT id, user_id, total_amount FROM orders WHERE id = $1 AND user_id = $2",
      [req.params.id, req.user.id]
    );
    if (!order.rows[0]) {
      return res.status(404).json({ error: "Order not found" });
    }
    return res.json(order.rows[0]);
  });
  ```

- **Cơ chế bảo vệ:**
  - Điều kiện `AND user_id = $2` sử dụng `req.user.id` trích xuất từ session hoặc JWT đã xác minh chữ ký phía server, không tin vào tham số client gửi lên.
  - Trả về cùng mã `404` khi đơn hàng không tồn tại hoặc thuộc về người khác để tránh lộ thông tin tồn tại của bản ghi.
````

---

## Ví dụ 3 (`04_thuc_hanh_labs.md`): Tuân thủ Ethical Boundary và Test đủ 2 chiều

### Cách viết sai

```bash
curl https://target-company.example.org/api/orders/1002 -H "Authorization: Bearer ..."
```

- **Lỗi:**
  - Viết ví dụ kiểm thử nhắm vào miền bên ngoài thay vì môi trường sandbox cục bộ `127.0.0.1`.
  - Thiếu bước xác minh chức năng hợp lệ vẫn hoạt động sau khi vá lỗi.

### Cách viết chuẩn

````markdown
- **Test 1: Người dùng hợp lệ đọc đơn hàng của chính mình**
  - **Mục đích:**
    - Xác nhận chủ sở hữu vẫn truy cập bình thường sau khi áp dụng bản vá.
  - **Cách thực hiện:**
    ```bash
    curl -i http://127.0.0.1:3001/api/orders/1001 \
      -H "Authorization: Bearer $USER_A_TOKEN"
    ```
  - **Kết quả mong đợi:**
    - Trả về `200 OK` kèm dữ liệu đơn hàng `1001` thuộc về User A.
- **Test 2: Kịch bản khai thác BOLA từ User B bị chặn**
  - **Mục đích:**
    - Xác nhận User B không thể đọc đơn hàng `1001` của User A.
  - **Cách thực hiện:**
    ```bash
    curl -i http://127.0.0.1:3001/api/orders/1001 \
      -H "Authorization: Bearer $USER_B_TOKEN"
    ```
  - **Kết quả mong đợi:**
    - Trả về `404 Not Found` và không để lộ dữ liệu đơn hàng của User A.
````

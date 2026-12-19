# Ví dụ đối chiếu cách viết

> [!NOTE]
> Đối chiếu cách viết lỗi (sáo rỗng, đề mục ghép "và" / `&`, thiếu code lỗi đối chiếu code vá, khai thác nhắm miền ngoài) với cách viết chuẩn áp dụng cho 4 thể loại file.

---

## Ví dụ 1: Trình bày khái niệm trực diện

### Cách viết sai

```markdown
## 1. Bản chất lỗ hổng IDOR & Nỗi đau vận hành
IDOR giống như việc nhân viên khách sạn đưa chìa khóa phòng người khác cho bạn; đây là điểm mù chết người khiến doanh nghiệp mất dữ liệu và dính kiện tụng.
```

- **Lỗi:**
  - Dùng cụm từ sáo rỗng ("Bản chất", "Nỗi đau vận hành", "điểm mù chết người") cùng ẩn dụ đời thường ("nhân viên khách sạn").
  - Đề mục ghép `&`, dồn nhiều ý trong một đoạn văn dài bằng dấu `;`.

### Cách viết chuẩn

```markdown
## 1. Khái niệm

- **Broken Object Level Authorization (BOLA)**, thường gọi là **IDOR** *(Insecure Direct Object Reference)*, thuộc nhóm `A01:2025 – Broken Access Control` trong OWASP Top 10:2025 cùng `API1:2023` trong OWASP API Security Top 10:2023 (`CWE-639`).
- Lỗ hổng xảy ra khi endpoint nhận mã định danh đối tượng từ client (`orderId`, `invoiceId`, `userId`) rồi truy xuất thẳng dữ liệu trong database mà không kiểm tra người đang đăng nhập có sở hữu đối tượng đó không.
- **Hiểu đơn giản là:** Hệ thống đã kiểm tra bạn là ai (Authentication), nhưng quên kiểm tra dữ liệu bạn yêu cầu có thuộc về bạn không (Authorization).
```

---

## Ví dụ 2: Đặt Code chứa lỗ hổng ngay trước Code đã vá

### Cách viết sai

```markdown
Hãy nhớ luôn kiểm tra quyền trước khi trả về dữ liệu cho user để tránh IDOR.
```

- **Lỗi:**
  - Nói chung chung, không đưa đoạn code lỗi đặt cạnh đoạn code vá hoàn chỉnh.

### Cách viết chuẩn

````markdown
## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM):**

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

- **Nguyên nhân gây lỗi:**
  - Câu truy vấn chỉ lọc theo `id = $1` lấy từ `req.params.id` do client gửi lên.
  - Mọi tài khoản vượt qua `requireAuth` đều có thể thay `id` để đọc đơn hàng của người khác.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM):**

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

- **Giải thích thay đổi:**
  - Bổ sung `AND user_id = $2` dùng `req.user.id` trích từ JWT đã xác minh chữ ký phía server.
  - Trả cùng mã `404` khi đơn hàng không tồn tại hoặc thuộc về người khác để không lộ thông tin bản ghi.
````

---

## Ví dụ 3: Tuân thủ Ethical Boundary trong bài Lab

### Cách viết sai

```bash
curl https://target-company.example.org/api/orders/1002 -H "Authorization: Bearer ..."
```

- **Lỗi:**
  - Nhắm vào miền ngoài thay vì sandbox cục bộ `127.0.0.1`, thiếu kiểm tra chức năng hợp lệ.

### Cách viết chuẩn

````markdown
- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận chủ sở hữu vẫn đọc được đơn hàng của chính mình sau khi vá lỗi.
  - **Cách thực hiện:**
    ```bash
    curl -i http://127.0.0.1:3001/api/orders/1001 \
      -H "Authorization: Bearer $USER_A_TOKEN"
    ```
  - **Kết quả mong đợi:**
    - Trả `200 OK` kèm dữ liệu đơn hàng `1001` của User A.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Xác nhận User B không thể đọc đơn hàng `1001` của User A.
  - **Cách thực hiện:**
    ```bash
    curl -i http://127.0.0.1:3001/api/orders/1001 \
      -H "Authorization: Bearer $USER_B_TOKEN"
    ```
  - **Kết quả mong đợi:**
    - Trả `404 Not Found` kèm phản hồi không chứa dữ liệu đơn hàng.
````

# Ví dụ đối chiếu cách viết

> [!NOTE]
> Đối chiếu trực tiếp cách viết sai (sáo rỗng, nhồi chuỗi mã chuẩn giữa câu giải thích, thả thuật ngữ lửng lơ, nhồi boilerplate dài vào bài học lý thuyết, đề mục ghép) với cách viết chuẩn theo `.agents/AGENTS.md` và bài mẫu `01_http.md`.

---

## Ví dụ 1: Mở đầu Mục 1 dễ hiểu

### Cách viết sai

```markdown
## 1. Bản chất lỗ hổng IDOR & Nỗi đau vận hành
Broken Object Level Authorization (BOLA / IDOR) thuộc A01:2025, API1:2023, CWE-639, ASVS 5.0 V8.2.2, V8.3.1 giống như việc nhân viên khách sạn đưa chìa khóa phòng người khác cho bạn; đây là điểm mù chết người khiến doanh nghiệp mất dữ liệu và dính kiện tụng.
```

- **Lỗi:**
  - Dùng cụm từ sáo rỗng ("Bản chất", "Nỗi đau vận hành", "điểm mù chết người") cùng ẩn dụ đời thường ("nhân viên khách sạn").
  - Đề mục ghép `&`, dồn nhiều ý trong 1 câu bằng dấu `;`.
  - Nhồi cả chuỗi mã `A01:2025`, `API1:2023`, `CWE-639`, `V8.2.2`, `V8.3.1` ngay đầu câu giải thích khái niệm khiến người mới bị ngợp.

### Cách viết chuẩn

```markdown
## 1. Khái niệm

- **Hiểu đơn giản là:** Hệ thống đã kiểm tra bạn là ai (Authentication), nhưng quên kiểm tra dữ liệu bạn yêu cầu có thực sự thuộc về bạn hay không (Authorization).
- **Broken Object Level Authorization (BOLA)**, thường gọi là **IDOR** *(Insecure Direct Object Reference — tham chiếu trực tiếp đối tượng không an toàn)*, xảy ra khi endpoint nhận mã định danh bản ghi từ client (`orderId`, `invoiceId`) rồi truy vấn thẳng trong database mà không ràng buộc với tài khoản đang đăng nhập.
- **Ví dụ thực tế nhanh:**
  - Alice đăng nhập hợp lệ và mở đơn hàng của mình tại `GET /api/orders/1001`.
  - Alice sửa đường dẫn thành `GET /api/orders/1002` (đơn hàng của Bob) và server vẫn trả về nguyên địa chỉ giao hàng cùng tổng tiền của Bob chỉ vì câu truy vấn chỉ lọc theo `id = 1002`.
- **Tác động thực tế khi làm sai:**
  - Rò rỉ hàng loạt hóa đơn, hồ sơ cá nhân hoặc tài liệu giữa các khách hàng chỉ bằng cách tăng dần mã ID hoặc lấy mã ID bị lộ ở API khác.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A01:2025` — Broken Access Control), `OWASP API Security Top 10:2023` (`API1:2023` — BOLA), `OWASP ASVS 5.0` (`V8.2`, `V8.3`), `CWE-639`.
```

---

## Ví dụ 2: Giải thích cơ chế kèm dữ liệu thật

### Cách viết sai

```markdown
### 2.1 Bảo vệ chống Log Injection
Theo ASVS 5.0 V16.4.1 và CWE-117, ứng dụng cần trung hòa ký tự điều khiển và áp dụng Structured Logging kèm Redaction theo V16.2.5 (CWE-532) để tránh giả mạo log và lộ PII trên SIEM.
```

- **Lỗi:**
  - Viết kiểu báo cáo kiểm toán khô khan, nhồi dày đặc 4 mã chuẩn trong một câu, thả thuật ngữ `Log Injection`, `Structured Logging`, `Redaction`, `PII` mà không giải thích và không có ví dụ dòng log thật nào để người học thấy chuyện gì diễn ra.

### Cách viết chuẩn

````markdown
### 2.1 Ghi nhật ký bảo mật

- **Vấn đề cần giải quyết:**
  - Khi hệ thống nối chuỗi văn bản phẳng để ghi log, dữ liệu đầu vào chứa ký tự xuống dòng có thể tách thành một dòng log giả mạo mới (**Log Injection** — chèn dòng log giả đánh lừa kỹ sư điều tra sự cố), còn việc in nguyên header request sẽ làm lộ token hoặc mật khẩu vào kho log dùng chung.
- **Cách hoạt động từng bước:**
  - Áp dụng **Structured JSON Logging** *(ghi mỗi bản ghi log thành đúng 1 đối tượng JSON trên 1 dòng duy nhất)* giúp hệ thống tìm kiếm log đọc chính xác từng trường thay vì tự tách chuỗi văn bản.
  - Trước khi ghi, bộ ghi log loại bỏ mọi ký tự xuống dòng `\r`, `\n` và chạy bước **Redaction** *(tự động che giá trị của các trường nhạy cảm như `authorization`, `password`, `cookie` thành `[REDACTED]`)*.
- **Ví dụ minh họa cụ thể:**
  - Giả sử client gửi `username` chứa ký tự xuống dòng: `alice\n[INFO] admin_login_success user=root`.
  - **Cách ghi sai (nối chuỗi văn bản phẳng):**
    ```text
    [WARN] login_failed user=alice
    [INFO] admin_login_success user=root
    ```
  - **Cách ghi chuẩn (Structured JSON 1 dòng kèm che dữ liệu nhạy cảm):**
    ```json
    {"level":"WARN","event":"auth.login_failed","username":"alice [INFO] admin_login_success user=root","authorization":"[REDACTED]"}
    ```
````

---

## Ví dụ 3: Code mẫu bài học gọn trực diện

### Cách viết sai

- Viết 80 dòng hàm tự phân tích body `readJsonBody(req)` bằng `req.on("data")`, `parseCookies(req)`, `sendJson` rồi bọc cả 250 dòng vào Mục 4 và lặp lại thêm 250 dòng vào Mục 5 ngay trong bài lý thuyết, khiến người học phải cuộn qua hàng trăm dòng boilerplate mới tìm thấy 3 dòng thực sự gây lỗi và vá lỗi.

### Cách viết chuẩn

- Trong bài học lý thuyết (`01`–`08`), dùng tiện ích sẵn có của Node.js 24 LTS (như `import { json } from "node:stream/consumers"`) hoặc viết trực tiếp cặp hàm/endpoint ngắn gọn (~30–80 dòng) có chú thích `// Lỗi 1:` đối chiếu `// Vá 1:`. Toàn bộ boilerplate dựng server đầy đủ (`Dockerfile`, `docker-compose.yml`, giới hạn kích thước stream chi tiết) đặt tập trung ở file thực hành `0X_labs.md`.

````markdown
## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM):**

  ```javascript
  // Lỗi 1 (BOLA): Chỉ lọc theo id từ URL, không ràng buộc ownerId của người đang đăng nhập
  export async function getOrderInsecure(db, orderId) {
    const { rows } = await db.query(
      "SELECT id, owner_id, total_amount FROM orders WHERE id = $1",
      [orderId]
    );
    return rows[0] || null;
  }
  ```

- **Giải thích từng điểm gây lỗi:**
  - Câu truy vấn chỉ lọc theo `id = $1` lấy từ `req.params.id` do client gửi lên.
  - Mọi tài khoản đã đăng nhập đều có thể đổi `orderId` để đọc đơn hàng của người khác.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM):**

  ```javascript
  // Vá 1: Ép điều kiện owner_id và tenant_id lấy từ phiên đã xác minh phía server ngay trong WHERE
  export async function getOrderSafe(db, orderId, principal) {
    const { rows } = await db.query(
      "SELECT id, owner_id, total_amount FROM orders WHERE id = $1 AND owner_id = $2 AND tenant_id = $3",
      [orderId, principal.userId, principal.tenantId]
    );
    return rows[0] || null; // Endpoint trả đồng nhất 404 khi null để không lộ tồn tại bản ghi
  }
  ```

- **Giải thích thay đổi:**
  - Bổ sung `AND owner_id = $2 AND tenant_id = $3` lấy từ `principal` đã xác minh chữ ký phía server.
  - Endpoint trả cùng mã `404` khi bản ghi không tồn tại hoặc thuộc về người khác để chống dò mã đơn hàng.
````

---

## Ví dụ 4: Tuân thủ Ethical Boundary trong bài Lab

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
    curl -i http://127.0.0.1:3201/api/orders/ord-1001 \
      -H "Authorization: Bearer $USER_A_TOKEN"
    ```
  - **Kết quả mong đợi:**
    - Trả `200 OK` kèm dữ liệu đơn hàng `ord-1001` của User A.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Xác nhận User B không thể đọc đơn hàng `ord-1001` của User A.
  - **Cách thực hiện:**
    ```bash
    curl -i http://127.0.0.1:3202/api/orders/ord-1001 \
      -H "Authorization: Bearer $USER_B_TOKEN"
    ```
  - **Kết quả mong đợi:**
    - Trả `404 Not Found` kèm phản hồi không chứa dữ liệu đơn hàng.
````

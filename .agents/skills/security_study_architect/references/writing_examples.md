# Ví dụ đối chiếu cách viết

> [!NOTE]
> Đối chiếu trực tiếp cách viết sai (sáo rỗng, dịch máy từng câu từ tiếng Anh, nhồi chuỗi mã chuẩn giữa câu giải thích, thả thuật ngữ lửng lơ, thiếu test chứng minh, đề mục ghép) với cách viết chuẩn theo `.agents/AGENTS.md` và cấu trúc 7 tuần mới.

---

## Ví dụ 1: Tự giải thích từ gốc thay vì dịch máy

### Cách viết sai

```markdown
## 1. Bảo mật & Mối đe dọa, Lỗ hổng, Rủi ro
Một tên trộm trong khu vực của bạn là một mối đe dọa; một cửa sau không khóa là lỗ hổng; tài sản của bạn là laptop và trang sức. Theo OWASP A01:2025, CWE-639, ASVS v5.0.0-8.2.2, đây là nỗi đau vận hành gây điểm mù chết người.
```

- **Lỗi:**
  - Dịch sát từng chữ ẩn dụ đời thường từ nguồn tiếng Anh, dùng từ sáo rỗng ("nỗi đau vận hành", "điểm mù chết người"), đề mục ghép `&` và dấu `,`, nhồi chuỗi mã chuẩn ngay trong câu giải thích.

### Cách viết chuẩn

```markdown
## 1. Khái niệm

- **Hiểu đơn giản là:** Hệ thống đã xác minh bạn là ai (Authentication), nhưng quên kiểm tra tài liệu bạn yêu cầu có thực sự thuộc quyền truy cập của bạn hay không (Authorization).
- **Broken Object Level Authorization (BOLA)**, thường gọi là **IDOR** *(Insecure Direct Object Reference — tham chiếu trực tiếp đối tượng không an toàn)*, xảy ra khi endpoint nhận mã định danh bản ghi từ client (`docId`) rồi truy vấn thẳng database mà không ràng buộc với danh tính tài khoản đang đăng nhập.
- **Ví dụ thực tế trên DocShare:**
  - Alice đăng nhập hợp lệ và tải hợp đồng của mình qua `GET /api/docs/1042/download`.
  - Alice sửa mã trên đường dẫn thành `GET /api/docs/1043/download` (hợp đồng của công ty khác) và server vẫn trả nguyên tệp PDF vì câu truy vấn chỉ lọc theo `id = 1043`.
- **Tác động thực tế khi làm sai:**
  - Kẻ tấn công viết script tăng dần số thứ tự `docId` để tải toàn bộ tài liệu khách hàng lưu trong DocShare chỉ bằng 1 tài khoản thường.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A01:2025` — Broken Access Control), `OWASP API Top 10:2023` (`API1:2023`), `OWASP ASVS v5.0.0` (`v5.0.0-8.2.2`, `v5.0.0-8.3.1`), `OWASP WSTG v4.2` (`WSTG-v42-ATHZ-04`), `CWE-639`.
```

---

## Ví dụ 2: Giải thích cơ chế kèm dữ liệu thật

### Cách viết sai

```markdown
### 2.1 Bảo vệ chống Log Injection
Theo ASVS v5.0.0-16.4.1 và CWE-117, ứng dụng cần trung hòa ký tự điều khiển và áp dụng Structured Logging kèm Redaction theo v5.0.0-16.2.5 (CWE-532) để tránh giả mạo log và lộ PII trên SIEM.
```

- **Lỗi:**
  - Viết khô khan kiểu báo cáo kiểm toán, nhồi dày đặc 4 mã chuẩn trong một câu, không giải thích thuật ngữ và không có dòng log thật minh họa.

### Cách viết chuẩn

````markdown
### 2.1 Ghi nhật ký bảo mật

- **Vấn đề cần giải quyết:**
  - Khi backend nối chuỗi văn bản phẳng để ghi log, input chứa ký tự xuống dòng có thể tạo ra một dòng log giả mạo mới (**Log Injection** — chèn bản ghi giả đánh lừa kỹ sư điều tra sự cố), còn việc in nguyên header request sẽ làm lộ token hoặc mật khẩu vào kho log dùng chung.
- **Cách hoạt động từng bước:**
  - Áp dụng **Structured JSON Logging** *(ghi mỗi sự kiện thành đúng 1 đối tượng JSON trên 1 dòng duy nhất)* giúp hệ thống tìm kiếm log đọc chính xác từng trường thay vì tự tách dòng văn bản.
  - Trước khi ghi, bộ ghi log loại bỏ ký tự `\r`, `\n` và chạy **Redaction** *(che tự động giá trị trường nhạy cảm như `authorization`, `password`, `cookie` thành `[REDACTED]`)*.
- **Ví dụ minh họa cụ thể trên DocShare:**
  - Giả sử client gửi `email` chứa ký tự xuống dòng: `alice@docshare.local\n[INFO] admin_login_success user=root`.
  - **Cách ghi sai (nối chuỗi văn bản phẳng):**
    ```text
    [WARN] login_failed email=alice@docshare.local
    [INFO] admin_login_success user=root
    ```
  - **Cách ghi chuẩn (Structured JSON 1 dòng kèm che trường nhạy cảm):**
    ```json
    {"timestamp":"2026-11-14T22:15:03Z","level":"WARN","event":"auth.login_failed","email":"alice@docshare.local [INFO] admin_login_success user=root","authorization":"[REDACTED]"}
    ```
````

---

## Ví dụ 3: Code ngắn gọn đối chiếu kèm unit test chứng minh bản vá

### Cách viết sai

- Viết 250 dòng boilerplate HTTP server lặp lại ở Mục 4 và Mục 5 khiến người học mất tập trung, và dừng ở bản vá mà không có test chứng minh bản vá chặn được payload tấn công.

### Cách viết chuẩn

````markdown
## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên DocShare (Node.js ESM):**

  ```javascript
  // Lỗi 1 (SQL Injection): Nối thẳng tham số tìm kiếm q vào chuỗi SQL
  export async function searchDocsInsecure(db, ownerId, q) {
    const sql = `SELECT id, title FROM documents WHERE owner_id = ${ownerId} AND title LIKE '%${q}%'`;
    const { rows } = await db.query(sql);
    return rows;
  }
  ```

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM):**

  ```javascript
  // Vá 1: Tách khung câu lệnh SQL khỏi giá trị dữ liệu bằng placeholder $1, $2
  export async function searchDocsSafe(db, ownerId, q) {
    const { rows } = await db.query(
      "SELECT id, title FROM documents WHERE owner_id = $1 AND title LIKE $2",
      [ownerId, `%${q}%`]
    );
    return rows;
  }
  ```

## 6. Kiểm chứng bản vá

- **Unit test bảo mật (`node:test`):**

  ```javascript
  import { describe, it } from "node:test";
  import assert from "node:assert/strict";
  import { searchDocsSafe } from "./docs-repo.mjs";

  describe("searchDocsSafe", () => {
    it("trả đúng tài liệu của chủ sở hữu với từ khóa hợp lệ", async () => {
      const rows = await searchDocsSafe(testDb, 7, "contract");
      assert.equal(rows.every((r) => r.owner_id === 7), true);
    });

    it("xử lý payload SQLi như chuỗi tìm kiếm bình thường", async () => {
      const rows = await searchDocsSafe(testDb, 7, "' OR 1=1 --");
      assert.deepEqual(rows, []);
    });
  });
  ```
````

---

## Ví dụ 4: Thiết kế bài tập thực hành mới

### Cách viết sai

```markdown
## 9. Bài tập thực hành
- Hãy tự mở lại bài `assignment.html` gốc rồi làm theo hướng dẫn nộp bài, hoặc tự nghĩ ra cách sửa lỗi cho ứng dụng của bạn.
```

- **Lỗi:**
  - Dẫn thẳng hoặc chép lại nội dung `assignment.html` gốc làm hỏng trải nghiệm tự giải độc lập, đề bài chung chung không có dữ liệu mẫu, không có tiêu chí tự kiểm chứng và không có khối `<details>` đối chiếu.

### Cách viết chuẩn

````markdown
## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: Vá lỗi Fail-Open ở bước quét mã độc tải lên

- **Mục tiêu:**
  - Biết chuyển nhánh xử lý timeout của dịch vụ phụ thuộc từ Fail-Open sang Fail-Closed kèm unit test chứng minh.
- **Bối cảnh dữ liệu:**
  - Hàm `uploadDocument(fileBuffer, scannerClient)` của `DocShare` bắt lỗi `AbortError` khi scanner quá thời gian 3 giây rồi trả `{ safe: true }` để tránh gián đoạn người dùng.
- **Yêu cầu thực hiện:**
  1. Sửa nhánh `catch` sang Fail-Closed trả lỗi nghiệp vụ `503` kèm `correlationId` mà không lưu tệp vào Object Storage.
  2. Viết 1 test `node:test` mô phỏng `scannerClient.scan()` ném `AbortError` và xác nhận tệp bị từ chối.
- **Tiêu chí tự kiểm chứng:**
  - Chạy `node --test` đạt 2/2 test xanh (tệp sạch qua scanner được lưu; scanner timeout trả `503` và không ghi file).

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Khi chốt chặn bảo mật không thể xác minh an toàn, từ chối thao tác là hành vi bắt buộc theo `CWE-636`.
- **Đáp án tham khảo:**
  ```javascript
  export async function verifyBeforeStore(fileBuffer, scannerClient) {
    try {
      const result = await scannerClient.scan(fileBuffer);
      return result.clean === true;
    } catch {
      return false;
    }
  }
  ```

</details>
````

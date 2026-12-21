# Lỗ hổng SQL Injection

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Lỗi SQL Injection xảy ra khi backend nối trực tiếp chuỗi đầu vào của người dùng vào câu lệnh SQL, khiến bộ máy cơ sở dữ liệu diễn giải các ký tự điều khiển trong chuỗi nhập đó thành một phần cú pháp truy vấn mới thay vì dữ liệu tìm kiếm thông thường.
- **Bản chất ở tầng phân tích cú pháp (`Query Tree`):**
  - Mọi câu lệnh SQL trước khi thực thi đều đi qua bước **phân tích cú pháp (`SQL Parser`)** để dựng thành một cây cú pháp gồm từ khóa (`SELECT`, `WHERE`, `AND`, `ORDER BY`), tên bảng/cột và các hằng giá trị chuỗi.
  - Khi ứng dụng dùng nối chuỗi văn bản (ví dụ `` `... WHERE title LIKE '%${q}%'` ``), dữ liệu người dùng nhập được ghép **trước khi bộ phân tích cú pháp chạy**, nên dấu nháy đơn `'` sẽ đóng sớm hằng chuỗi ban đầu còn các từ khóa như `OR`, `UNION` hoặc dấu chú thích `--` sẽ viết lại cấu trúc cây truy vấn.
  - Ngược lại, **Parameterized Query** *(truy vấn tham số hóa, còn gọi là **Prepared Statement**)* gửi khung câu SQL chứa các **placeholder** *(chỗ trống giữ vị trí như `WHERE id = $1` trên PostgreSQL hoặc `?` trên MySQL/SQLite)* tới cơ sở dữ liệu biên dịch trước thành cây cú pháp cố định, rồi mới gửi giá trị người dùng nhập qua một kênh riêng biệt nên dữ liệu tuyệt đối không thể biến thành từ khóa SQL.
- **Các thuật ngữ cốt lõi cần nắm ngay:**
  - **SQL Dialect *(biến thể cú pháp SQL)*:**
    - Khác biệt về ký tự chú thích, hàm nối chuỗi, hàm đo trễ và bảng siêu dữ liệu giữa các hệ quản trị cơ sở dữ liệu (PostgreSQL, MySQL, MSSQL, SQLite).
  - **In-Band SQLi *(khai thác cùng kênh)*:**
    - Dạng lỗi mà kết quả hoặc thông báo lỗi từ cơ sở dữ liệu hiển thị trực tiếp trong phản hồi HTTP trả về (**Error-Based** dựa vào lỗi chi tiết, **UNION-Based** ghép thêm hàng kết quả từ bảng khác).
  - **Blind SQLi *(khai thác mù)*:**
    - Dạng lỗi mà ứng dụng không in lỗi cũng không trả dữ liệu truy vấn ra màn hình, nhưng hành vi phản hồi thay đổi theo điều kiện đúng/sai (**Boolean-Based**) hoặc theo thời gian trễ (**Time-Based**).
  - **Out-of-Band SQLi (`OOB` — *khai thác ngoại biên*):**
    - Tình huống máy chủ cơ sở dữ liệu bị kích hoạt phát kết nối DNS hoặc HTTP phụ sang kênh khác khi cả nội dung lẫn độ trễ phản hồi đều không quan sát được.
  - **Second-Order SQLi *(SQL Injection bậc hai)*:**
    - Đầu vào ban đầu được lưu hoàn toàn an toàn qua Parameterized Query, nhưng ở một chức năng khác sau đó, ứng dụng đọc lại giá trị từ cơ sở dữ liệu rồi tin tưởng đó là dữ liệu sạch và nối chuỗi vào câu SQL thứ hai.
  - **Stored Procedure *(thủ tục lưu trữ)*:**
    - Hàm SQL viết sẵn trong cơ sở dữ liệu. Nhiều lập trình viên lầm tưởng Stored Procedure luôn chống được SQL Injection, nhưng nếu bên trong thủ tục lại ghép chuỗi động thì lỗi vẫn xuất hiện nguyên vẹn.
  - **Identifier Allowlist *(danh sách trắng định danh)*:**
    - Bảng ánh xạ tĩnh đặt trên máy chủ dùng cho tên bảng, tên cột `ORDER BY` hoặc hướng sắp xếp (`ASC`/`DESC`) vì cơ chế placeholder chỉ áp dụng cho giá trị dữ liệu chứ không áp dụng được cho định danh cấu trúc SQL.
  - **LIKE Wildcard *(ký tự đại diện trong `LIKE`)*:**
    - Hai ký tự `%` (khớp chuỗi bất kỳ) và `_` (khớp 1 ký tự bất kỳ) trong mệnh đề `LIKE` cần được thoát riêng nếu muốn tìm chính xác nghĩa đen.
- **Ví dụ thực tế trên DocShare:**
  - Endpoint `GET /api/docs/search?q=contract&sort=title` của `DocShare` lọc danh sách tài liệu thuộc chủ sở hữu hiện tại.
  - Khi ghép thẳng `q` vào câu SQL thay vì dùng tham số vị trí PostgreSQL (`param $1, $2`), chuỗi đầu vào mang dấu nháy đơn và mệnh đề điều kiện luôn đúng sẽ vô hiệu hóa ràng buộc `owner_id`, làm lộ toàn bộ tiêu đề tài liệu của mọi doanh nghiệp lưu trên hệ thống.
- **Tác động thực tế khi làm sai:**
  - Vượt qua bước kiểm tra mật khẩu đăng nhập vào tài khoản bất kỳ.
  - Đọc trái phép toàn bộ bảng người dùng, băm mật khẩu, liên kết chia sẻ bí mật và tài liệu nội bộ.
  - Sửa đổi quyền sở hữu, xóa bảng dữ liệu hoặc thực thi lệnh hệ thống nếu tài khoản kết nối cơ sở dữ liệu vi phạm nguyên tắc Least Privilege.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A05:2025` — Injection), `OWASP ASVS v5.0.0` (`v5.0.0-1.2.4` L1, `v5.0.0-2.2.1` L1, `v5.0.0-2.2.2` L1, `v5.0.0-13.2.2` L2, `v5.0.0-16.5.1` L2), `OWASP WSTG v4.2` (`WSTG-v42-INPV-05`), `CWE-89`.

---

## 2. Cơ chế hoạt động

### 2.1 Nền tảng SQL cùng khác biệt bốn Dialect

- Để rà soát mã nguồn và đọc hiểu chính xác cách truy vấn vận hành trên nhiều dự án, kỹ sư AppSec cần nắm chắc 5 thành phần cốt lõi của SQL:
  - **`SELECT` cùng `WHERE`:**
    - Chọn cột trả về và lọc bản ghi theo điều kiện kết hợp `AND` / `OR` (lưu ý quan trọng: trong SQL, toán tử `AND` luôn có độ ưu tiên cao hơn `OR`, nên `A AND B OR C` được hiểu là `(A AND B) OR C`).
  - **Cú pháp chú thích (`Comments`):**
    - Phần câu lệnh đứng sau ký hiệu chú thích bị cơ sở dữ liệu bỏ qua hoàn toàn (ví dụ dấu `-- ` kèm ít nhất 1 khoảng trắng trên MySQL, hoặc `--` trên PostgreSQL/SQLite/MSSQL, cùng `/* ... */`).
  - **Mệnh đề `UNION`:**
    - Nối kết quả của hai câu `SELECT` vào chung một tập trả về với hai điều kiện bắt buộc: hai câu truy vấn phải có **đúng cùng số lượng cột** và **kiểu dữ liệu tương thích** ở từng vị trí cột.
  - **Mệnh đề `ORDER BY` theo vị trí cột:**
    - Cho phép sắp xếp theo chỉ số thứ tự cột (`ORDER BY 1`, `ORDER BY 2`, ...) — khi kiểm thử hợp pháp trong lab, vượt quá số cột thực tế sẽ làm cơ sở dữ liệu báo lỗi, giúp nhận biết câu truy vấn gốc đang trả bao nhiêu cột.
  - **Bảng siêu dữ liệu tự mô tả (`Metadata Tables`):**
    - Mọi hệ quản trị cơ sở dữ liệu đều duy trì các bảng hệ thống liệt kê danh sách bảng và cột hiện có (như `information_schema.tables` hoặc `sqlite_master`).
- **Bảng đối chiếu 4 SQL Dialects phổ biến:**

| Đặc điểm cú pháp | **PostgreSQL** | **MySQL / MariaDB** | **Microsoft SQL Server** | **SQLite** |
| :--- | :--- | :--- | :--- | :--- |
| **Placeholder tham số** | `WHERE id = $1` (chỉ số vị trí) | `?` | `@p1` hoặc `?` | `?` hoặc `:name` |
| **Chú thích cuối dòng** | `--` | `-- ` (cần dấu cách) hoặc `#` | `--` | `--` |
| **Nối hai chuỗi** | `'a' \|\| 'b'` | `CONCAT('a', 'b')` | `'a' + 'b'` | `'a' \|\| 'b'` |
| **Bảng liệt kê danh sách bảng** | `information_schema.tables` | `information_schema.tables` | `information_schema.tables` | `sqlite_master` |
| **Hàm tạo trễ kiểm chứng** | `pg_sleep(5)` | `SLEEP(5)` | `WAITFOR DELAY '0:0:5'` | Không có sẵn (dùng biểu thức nặng) |

### 2.2 Phân loại năm kỹ thuật SQL Injection

- Hiểu rõ cả 5 dạng kỹ thuật giúp lập trình viên không chủ quan rằng *"API không in lỗi ra màn hình thì chắc là an toàn"*:
  - **1. In-Band Error-Based *(trích xuất qua thông báo lỗi)*:**
    - Khi ứng dụng trả nguyên thông báo lỗi từ driver cơ sở dữ liệu ra phản hồi HTTP `500`, đầu vào sai cú pháp hoặc ép kiểu có chủ đích (như `CAST((SELECT version()) AS INT)` trên PostgreSQL) sẽ buộc cơ sở dữ liệu kẹp kết quả truy vấn con ngay vào chuỗi lỗi trả về.
  - **2. In-Band UNION-Based *(trích xuất bằng ghép bảng)*:**
    - Khi ứng dụng hiển thị danh sách kết quả của câu `SELECT` (như màn hình tìm kiếm tài liệu của `DocShare`), việc nối thêm mệnh đề `UNION SELECT` có cùng số cột cho phép đọc thẳng dữ liệu từ bảng khác mà cùng tài khoản kết nối database được quyền đọc.
  - **3. Blind Boolean-Based *(khai thác mù theo phản hồi Đúng/Sai)*:**
    - Ngay cả khi đã tắt hoàn toàn thông báo lỗi và API không in dữ liệu cột, nếu trang trả về hai trạng thái phân biệt (ví dụ HTTP `200` có kết quả đối chiếu HTTP `200` mảng rỗng), điều kiện kiểm tra từng ký tự như `SUBSTRING(email, 1, 1) = 'a'` vẫn cho phép suy ra dữ liệu từng ký tự một.
  - **4. Blind Time-Based *(khai thác mù theo độ trễ thời gian)*:**
    - Ngay cả khi phản hồi HTTP luôn trả về `200 OK` giống hệt nhau ở mọi tình huống, việc chèn điều kiện gọi hàm trễ thời gian (như `CASE WHEN (...) THEN pg_sleep(3) END`) khiến thời gian phản hồi chênh rõ rệt, xác nhận lỗ hổng tồn tại.
  - **5. Out-of-Band *(khai thác ngoại biên)*:**
    - Áp dụng trong trường hợp truy vấn chạy bất đồng bộ ở tiến trình nền không trả phản hồi trực tiếp. Cơ sở dữ liệu bị cấu hình lỏng lẻo (như quyền mạng mở rộng hoặc tiện ích mạng chưa tắt) có thể bị kích hoạt gửi gói DNS tra cứu ra ngoài.

### 2.3 Thay đổi cây cú pháp truy vấn SQL

- **Cơ chế thay đổi cây truy vấn khi đăng nhập trên `DocShare`:**
  - Xét câu lệnh xác thực viết sai bằng nối chuỗi:

```sql
-- Câu SQL gốc dự kiến của lập trình viên
SELECT id, email, role FROM users
WHERE email = '<email_input>' AND password_hash = '<hash_input>';

-- Khi email_input là: alice@docshare.local' --
SELECT id, email, role FROM users
WHERE email = 'alice@docshare.local' -- ' AND password_hash = '<hash_input>';
```

  - Phần `-- ` biến toàn bộ điều kiện kiểm tra `AND password_hash = ...` thành chú thích bị bỏ qua, khiến cơ sở dữ liệu trả về ngay bản ghi của `alice@docshare.local` mà không cần đối chiếu mật khẩu.

```mermaid
flowchart LR
    subgraph UnsafePath["Đường nối chuỗi (String Concatenation)"]
        In1["Input người dùng<br/>(alice@docshare.local' --)"] --> Concat["Nối chuỗi trước khi parse<br/>(Code trộn chung với Data)"]
        Concat --> Parser1["SQL Parser biên dịch lại<br/>(Mệnh đề AND password_hash bị cắt bỏ)"]
    end

    subgraph SafePath["Đường tham số hóa (Parameterized Query)"]
        Template["Khung SQL cố định<br/>(WHERE email = ? AND password_hash = ?)"] --> Parser2["SQL Parser khóa chặt cây cú pháp"]
        In2["Input người dùng<br/>(alice@docshare.local' --)"] --> Bind["Kênh bind giá trị riêng<br/>(Chỉ so khớp chuỗi đúng nghĩa đen)"]
        Parser2 --> Exec["Thực thi an toàn<br/>(Trả về 0 dòng vì không khớp email)"]
        Bind --> Exec
    end

    style UnsafePath fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style SafePath fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style In1 fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Concat fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Parser1 fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Template fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Parser2 fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style In2 fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Bind fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Exec fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.4 Lỗ hổng Second-Order SQL Injection

- **Cơ chế hoạt động hai giai đoạn:**
  - Lỗi này thường lọt qua cả kiểm thử đầu vào thông thường lẫn nhiều công cụ quét nhanh vì nó tách làm hai bước ở hai endpoint khác nhau:
    - **Bước 1 (Lưu an toàn):**
      - Người dùng đổi tên hiển thị trên `DocShare` thành chuỗi chứa dấu nháy đơn `O'Reilly' OR '1'='1`.
      - Endpoint `PATCH /api/me` dùng Parameterized Query nên lưu đúng nguyên văn chuỗi này vào cột `users.display_name` mà không gây lỗi.
    - **Bước 2 (Kích hoạt ở truy vấn thứ hai):**
      - Cuối tháng, tác vụ nền xuất báo cáo kiểm toán đọc giá trị `display_name` từ bảng `users`, tin rằng *"dữ liệu nằm sẵn trong database của mình thì chắc chắn sạch"* rồi nối thẳng vào câu SQL báo cáo bằng nối chuỗi — kích hoạt SQL Injection bậc hai.
  - **Quy tắc bất biến:**
    - Mọi dữ liệu, kể cả dữ liệu đọc ngược từ chính cơ sở dữ liệu, đều phải truyền qua Parameterized Query ở mọi điểm truy vấn.

### 2.5 Bẫy Stored Procedure

- **Vì sao Stored Procedure không tự động miễn nhiễm SQL Injection:**
  - Stored Procedure chỉ an toàn khi các tham số được dùng trực tiếp trong câu SQL tĩnh (ví dụ `SELECT * FROM documents WHERE tag = p_tag`).
  - Nếu bên trong Stored Procedure lập trình viên ghép chuỗi động rồi gọi `EXECUTE 'SELECT ... WHERE tag = ''' || p_tag || ''''` trên PostgreSQL (hoặc `EXEC(@sql)` trên MSSQL), bộ phân tích SQL chạy lại trên chuỗi đã ghép và lỗ hổng SQL Injection tái xuất hiện hoàn toàn.
  - Cách viết đúng khi bắt buộc dùng SQL động trong PL/pgSQL là truyền giá trị qua mệnh đề **`EXECUTE ... USING p_tag`** và bọc tên định danh bằng `format('%I', ...)`.

### 2.6 Kiểm soát mệnh đề ORDER BY động

- **Những vị trí KHÔNG thể dùng placeholder (`param $1`, `?`) và cách xử lý đúng:**
  - Theo chuẩn `OWASP ASVS v5.0.0` (chú thích mục `V1.2`), placeholder chỉ truyền được cho **giá trị dữ liệu** (trong `WHERE`, `VALUES`, `SET`, `LIMIT`), tuyệt đối không dùng được cho **tên bảng, tên cột sau `ORDER BY` hoặc hướng sắp xếp (`ASC`/`DESC`)**.
  - Nếu viết `ORDER BY $1` và truyền `"title"`, cơ sở dữ liệu hiểu `"title"` là một chuỗi văn bản hằng cố định nên không sắp xếp theo cột `title`.
  - Giải pháp an toàn duy nhất cho `ORDER BY` động là ánh xạ đầu vào của người dùng qua một **Static Allowlist Map** *(bảng đối chiếu cố định trên server)*: chỉ cho phép các khóa định nghĩa sẵn như `"title" → "title"`, `"updated" → "updated_at"`, còn mọi giá trị lạ đều từ chối hoặc rơi về giá trị mặc định.

---

## 3. Kịch bản kiểm chứng trên môi trường cục bộ

- **Điều kiện xảy ra trên `http://127.0.0.1:3000`:**
  - Endpoint `GET /api/docs/search?q=...&sort=...` của `DocShare` nối thẳng `q` vào mệnh đề `LIKE` và nối thẳng `sort` vào mệnh đề `ORDER BY`.
- **Trình tự tái hiện minh họa từng bước trên `127.0.0.1:3000`:**
  1. **Kiểm tra yêu cầu hợp lệ làm mốc đối chiếu:**

```bash
curl -sS "http://127.0.0.1:3000/api/docs/search?q=contract&sort=title" \
  -H "Cookie: __Host-docshare_sid=alice-local"
```

  - Máy chủ chạy câu `SELECT id, title FROM documents WHERE owner_id = 7 AND title LIKE '%contract%' ORDER BY title` và chỉ trả đúng các hợp đồng thuộc chủ sở hữu `7`.
  2. **Kiểm tra tách cú pháp bằng chuỗi có dấu nháy đơn trên môi trường cục bộ:**

```bash
curl -sS -G "http://127.0.0.1:3000/api/docs/search" \
  --data-urlencode "q=' OR 1=1 --" \
  --data-urlencode "sort=title" \
  -H "Cookie: __Host-docshare_sid=alice-local"
```

  - Câu truy vấn bị biến dạng thành `WHERE owner_id = 7 AND title LIKE '%' OR 1=1 --%' ORDER BY title`. Do `AND` ưu tiên cao hơn `OR`, mệnh đề `OR 1=1` làm điều kiện đúng với mọi bản ghi và trả về toàn bộ tiêu đề tài liệu của mọi khách hàng.
- **Vì sao lọc ký tự bằng blocklist dễ bị vượt qua:**
  - Nếu lập trình viên chỉ gọi `q.replace("'", "")` hoặc cấm từ khóa `"OR"` viết hoa, kẻ tấn công chỉ cần đổi sang chữ thường `or`, viết xen kẽ `oOrR` (khi chỉ thay thế 1 lần), dùng tham số số nguyên không cần dấu nháy đơn ở `sort` hoặc dùng cú pháp bình luận `/**/` thay dấu cách.

---

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên DocShare (Node.js ESM):**

```javascript
export async function searchDocumentsInsecure(db, ownerId, queryParams) {
  const q = queryParams.q ?? "";
  const sort = queryParams.sort ?? "updated_at";
  const dir = queryParams.dir ?? "DESC";

  // Lỗi 1 (CWE-89): Nối thẳng từ khóa tìm kiếm q vào chuỗi SQL trước khi phân tích cú pháp
  // Lỗi 2 (CWE-89): Nối thẳng định danh cột sort và hướng dir vào ORDER BY không qua allowlist
  const sql = `
    SELECT id, title, updated_at
    FROM documents
    WHERE owner_id = ${ownerId}
      AND title LIKE '%${q}%'
    ORDER BY ${sort} ${dir}
  `;

  const { rows } = await db.query(sql);
  return rows;
}
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (`CWE-89`):**
    - Biến `q` và `ownerId` được nội suy trực tiếp vào template string SQL khiến mọi dấu nháy đơn hay từ khóa SQL trong `q` phá vỡ cấu trúc mệnh đề `WHERE`.
  - **Lỗi 2 (`CWE-89`):**
    - Tham số `sort` và `dir` đi thẳng vào mệnh đề `ORDER BY` không nằm trong dấu nháy nên không cần dấu nháy đơn vẫn chèn được biểu thức SQL tùy ý.

---

## 5. Code đã vá

- **Phiên bản an toàn trên DocShare (Node.js ESM với `pg`):**

```javascript
// Vá 1: Bản đồ allowlist tĩnh cho định danh cột và hướng sắp xếp không thể bind parameter
const SORT_COLUMNS = new Map([
  ["title", "title"],
  ["updated", "updated_at"],
  ["created", "created_at"]
]);

const SORT_DIRECTIONS = new Map([
  ["asc", "ASC"],
  ["desc", "DESC"]
]);

// Vá 2: Thoát ký tự wildcard LIKE (% và _) để người dùng không làm chậm truy vấn bằng chuỗi %%%%
export function escapeLikePattern(raw) {
  return String(raw).replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

export async function searchDocumentsSafe(db, ownerId, queryParams = {}) {
  const rawQuery = typeof queryParams.q === "string" ? queryParams.q.slice(0, 100) : "";
  const sortKey = typeof queryParams.sort === "string" ? queryParams.sort.toLowerCase() : "updated";
  const dirKey = typeof queryParams.dir === "string" ? queryParams.dir.toLowerCase() : "desc";

  const orderColumn = SORT_COLUMNS.get(sortKey);
  const orderDir = SORT_DIRECTIONS.get(dirKey);
  if (!orderColumn || !orderDir) {
    throw new Error("Invalid sort parameter");
  }

  // Vá 3: Parameterized Query tách biệt hoàn toàn khung SQL cố định khỏi giá trị $1, $2
  const sql = `
    SELECT id, title, updated_at
    FROM documents
    WHERE owner_id = $1
      AND title LIKE $2 ESCAPE '\\'
    ORDER BY ${orderColumn} ${orderDir}
  `;

  const { rows } = await db.query(sql, [ownerId, `%${escapeLikePattern(rawQuery)}%`]);
  return rows;
}
```

- **Đối chiếu chuẩn vá Parameterized Query trên 3 ngôn ngữ còn lại:**

```java
// Java (JDBC PreparedStatement) — sử dụng placeholder ? và setString/setLong
String sql = "SELECT id, title FROM documents WHERE owner_id = ? AND title LIKE ? ESCAPE '\\' ORDER BY " + safeColumn;
try (PreparedStatement ps = conn.prepareStatement(sql)) {
    ps.setLong(1, ownerId);
    ps.setString(2, "%" + escapeLike(queryText) + "%");
    try (ResultSet rs = ps.executeQuery()) {
        // Đọc kết quả an toàn
    }
}
```

```python
# Python (psycopg2 / PostgreSQL) — luôn truyền tuple tham số làm đối số thứ hai, tuyệt đối không dùng f-string
sql = f"SELECT id, title FROM documents WHERE owner_id = %s AND title LIKE %s ESCAPE '\\' ORDER BY {safe_column}"
cursor.execute(sql, (owner_id, f"%{escape_like(query_text)}%"))
rows = cursor.fetchall()
```

```go
// Go (database/sql với PostgreSQL driver) — truyền giá trị qua tham số $1, $2
query := fmt.Sprintf("SELECT id, title FROM documents WHERE owner_id = $1 AND title LIKE $2 ESCAPE '\\' ORDER BY %s", safeColumn)
rows, err := db.QueryContext(ctx, query, ownerID, "%"+escapeLike(queryText)+"%")
```

- **Giải thích thay đổi:**
  - **Vá 1 (Allowlist cột sắp xếp):**
    - Mọi giá trị `sort` và `dir` đều đi qua `Map` tĩnh nên chuỗi chèn vào `ORDER BY` luôn là hằng số do lập trình viên định nghĩa sẵn trên server.
  - **Vá 2 (Thoát ký tự wildcard `LIKE`):**
    - Thoát `\`, `%`, `_` kết hợp mệnh đề `ESCAPE '\'` (1 ký tự chuẩn PostgreSQL/SQLite) giữ nguyên ý nghĩa tìm kiếm văn bản thuần và hạn chế lạm dụng ký tự đại diện.
  - **Vá 3 (Tham số hóa giá trị):**
    - Toàn bộ dữ liệu `ownerId` và từ khóa tìm kiếm truyền qua mảng tham số riêng (`param $1, $2`), tách hoàn toàn khỏi bước phân tích cú pháp SQL.

---

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const SORT_COLUMNS = new Map([
  ["title", "title"],
  ["updated", "updated_at"]
]);
const SORT_DIRECTIONS = new Map([
  ["asc", "ASC"],
  ["desc", "DESC"]
]);

function escapeLikePattern(raw) {
  return String(raw).replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

async function searchDocumentsSafe(db, ownerId, queryParams = {}) {
  const rawQuery = typeof queryParams.q === "string" ? queryParams.q.slice(0, 100) : "";
  const sortKey = typeof queryParams.sort === "string" ? queryParams.sort.toLowerCase() : "updated";
  const dirKey = typeof queryParams.dir === "string" ? queryParams.dir.toLowerCase() : "desc";
  const orderColumn = SORT_COLUMNS.get(sortKey);
  const orderDir = SORT_DIRECTIONS.get(dirKey);
  if (!orderColumn || !orderDir) {
    throw new Error("Invalid sort parameter");
  }
  const sql = `SELECT id, title FROM documents WHERE owner_id = $1 AND title LIKE $2 ESCAPE '\\' ORDER BY ${orderColumn} ${orderDir}`;
  const { rows } = await db.query(sql, [ownerId, `%${escapeLikePattern(rawQuery)}%`]);
  return rows;
}

describe("searchDocumentsSafe", () => {
  it("tách biệt hoàn toàn payload SQLi sang mảng tham số và giữ luồng hợp lệ", async () => {
    const calls = [];
    const mockDb = {
      async query(sql, params) {
        calls.push({ sql, params });
        return { rows: [{ id: 1, title: "Q4 Contract" }] };
      }
    };

    const payload = "' OR 1=1 UNION SELECT id, email FROM users --";
    await searchDocumentsSafe(mockDb, 7, { q: payload, sort: "title", dir: "asc" });

    assert.equal(calls.length, 1);
    assert.equal(calls[0].sql.includes("OR 1=1"), false);
    assert.equal(calls[0].sql.includes("UNION SELECT"), false);
    assert.equal(calls[0].sql.endsWith("ORDER BY title ASC"), true);
    assert.deepEqual(calls[0].params, [7, `%${payload}%`]);
  });

  it("từ chối tham số ORDER BY không nằm trong allowlist", async () => {
    const mockDb = { async query() { return { rows: [] }; } };
    await assert.rejects(
      searchDocumentsSafe(mockDb, 7, { q: "tax", sort: "title; DROP TABLE documents--", dir: "asc" }),
      /Invalid sort parameter/
    );
  });

  it("thoát ký tự wildcard LIKE % và _ trước khi bind tham số", async () => {
    let seenParams = null;
    const mockDb = {
      async query(_sql, params) {
        seenParams = params;
        return { rows: [] };
      }
    };
    await searchDocumentsSafe(mockDb, 7, { q: "100%_report" });
    assert.deepEqual(seenParams, [7, "%100\\%\\_report%"]);
  });
});
```

- **Ý nghĩa hồi quy:**
  - Gắn kiểm thử này vào CI bảo đảm không ai vô tình sửa câu `ORDER BY` hoặc nối chuỗi `q` trở lại trong các đợt tối ưu truy vấn về sau.

---

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Dùng Parameterized Query cho 100% giá trị dữ liệu (kể cả dữ liệu đọc từ DB chống Second-Order SQLi), dùng `Map` allowlist tĩnh cho tên cột/bảng và thoát ký tự wildcard `LIKE`.
- **Tầng Edge:**
  - Kiểm tra chặt kiểu dữ liệu và độ dài tham số tại API Gateway kết hợp bộ lọc WAF chặn các mẫu tấn công tự động phổ biến làm lớp cản bổ trợ (không thay thế Parameterized Query).
- **Tầng Hạ tầng:**
  - Kết nối cơ sở dữ liệu bằng tài khoản Least Privilege (`v5.0.0-13.2.2`) chỉ có quyền đọc/ghi đúng bảng nghiệp vụ, không có `DROP`, `SUPERUSER` hay quyền ghi tệp hệ thống, và tắt thông báo lỗi SQL chi tiết ra client (`v5.0.0-16.5.1`).
- **Tầng CI/CD:**
  - Chạy SAST taint rule (Semgrep/CodeQL) phát hiện mọi lời gọi `db.query(...)` nhận template literal hoặc nối chuỗi trên cả 4 ngôn ngữ trước khi hợp nhất Pull Request.

---

## 8. Checklist kiểm tra

- **Tham số hóa toàn diện mọi truy vấn (`v5.0.0-1.2.4` — Level 1, `WSTG-v42-INPV-05`):**
  - Toàn bộ câu SQL trong mã ứng dụng, ORM raw query và Stored Procedure đều truyền dữ liệu qua placeholder thay vì nối chuỗi.
- **Khóa cứng định danh cấu trúc bằng Allowlist (`v5.0.0-2.2.1`, `v5.0.0-2.2.2` — Level 1):**
  - Mọi tham số động chọn tên cột `ORDER BY`, hướng sắp xếp hoặc tên bảng đều ánh xạ qua danh sách tĩnh phía server.
- **Phòng chống Second-Order SQL Injection (`v5.0.0-1.2.4` — Level 1):**
  - Dữ liệu đọc lại từ database trong các job nền, báo cáo hoặc tác vụ đồng bộ vẫn bắt buộc đi qua Parameterized Query.
- **Phân quyền cơ sở dữ liệu tối thiểu (`v5.0.0-13.2.2` — Level 2):**
  - Ứng dụng không kết nối bằng tài khoản `postgres`/`root`/`sa` mà dùng role chuyên biệt giới hạn đúng bảng cần dùng.
- **Chặn rò rỉ lỗi SQL chi tiết (`v5.0.0-16.5.1` — Level 2):**
  - Thông báo lỗi cú pháp từ database chỉ ghi vào kho log nội bộ, không trả về HTTP response để ngăn Error-Based SQLi.

---

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: Vá Second-Order SQLi trên job xuất báo cáo CSV

- **Mục tiêu:**
  - Nhận diện và vá triệt để lỗ hổng SQL Injection bậc hai khi dữ liệu đọc từ database lại bị nối chuỗi vào câu SQL thứ hai trên `DocShare`.
- **Bối cảnh dữ liệu:**
  - Bước đăng ký của `DocShare` đã lưu an toàn trường `department` vào bảng `users` qua tham số hóa (`WHERE id = $1`). Tuy nhiên, tác vụ xuất báo cáo hằng tuần đọc lại `user.department` từ DB rồi chạy đoạn mã sau:

```javascript
export async function exportDepartmentDocsInsecure(db, userId) {
  const { rows: userRows } = await db.query("SELECT department FROM users WHERE id = $1", [userId]);
  const dept = userRows[0]?.department;
  if (!dept) return [];
  // Lỗi Second-Order SQLi: tin rằng dữ liệu lấy từ DB đã sạch
  const sql = `SELECT id, title, updated_at FROM documents WHERE department = '${dept}' ORDER BY updated_at DESC`;
  const { rows } = await db.query(sql);
  return rows;
}
```

- **Yêu cầu thực hiện:**
  1. Giải thích vì sao một người dùng đặt `department` thành `Finance' UNION SELECT id, email, now() FROM users --` lúc cập nhật hồ sơ lại khai thác được hàm trên dù bước cập nhật hồ sơ đã dùng Parameterized Query.
  2. Viết lại hàm `exportDepartmentDocsSafe(db, userId, sortField)` dùng Parameterized Query cho `dept` và bổ sung `Map` allowlist cho `sortField` (`title`, `updated_at`), kèm `node:test` tự chứa chứng minh.
- **Tiêu chí tự kiểm chứng:**
  - Chạy `node --test` đạt 100% test xanh xác nhận giá trị `dept` chứa chuỗi `UNION SELECT` nằm nguyên trong mảng tham số vị trí (`param $1`) thay vì câu SQL.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Bước lưu vào `users.department` chỉ bảo vệ câu `INSERT`/`UPDATE` ban đầu nên lưu nguyên vẹn chuỗi `Finance' UNION SELECT ...` xuống đĩa. Khi hàm xuất báo cáo đọc ngược chuỗi đó lên và nội suy thẳng vào câu SQL thứ hai, bộ phân tích cú pháp SQL thực thi đoạn `UNION SELECT`.
- **Đáp án tham khảo (Node.js ESM + `node:test` tự chứa):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const ALLOWED_EXPORT_SORTS = new Map([
  ["title", "title"],
  ["updated_at", "updated_at"]
]);

export async function exportDepartmentDocsSafe(db, userId, sortField = "updated_at") {
  const safeSort = ALLOWED_EXPORT_SORTS.get(sortField);
  if (!safeSort) throw new Error("Unsupported sort field");

  const { rows: userRows } = await db.query("SELECT department FROM users WHERE id = $1", [userId]);
  const dept = userRows[0]?.department;
  if (typeof dept !== "string" || dept.length === 0) return [];

  const sql = `SELECT id, title, updated_at FROM documents WHERE department = $1 ORDER BY ${safeSort} DESC`;
  const { rows } = await db.query(sql, [dept]);
  return rows;
}

describe("exportDepartmentDocsSafe", () => {
  it("truyền lại dữ liệu đọc từ DB qua placeholder $1 chống Second-Order SQLi", async () => {
    const calls = [];
    const poisonedDept = "Finance' UNION SELECT id, email, now() FROM users --";
    const mockDb = {
      async query(sql, params) {
        calls.push({ sql, params });
        if (sql.includes("FROM users")) return { rows: [{ department: poisonedDept }] };
        return { rows: [] };
      }
    };

    await exportDepartmentDocsSafe(mockDb, 42, "title");
    assert.equal(calls.length, 2);
    assert.equal(calls[1].sql.includes("UNION SELECT"), false);
    assert.deepEqual(calls[1].params, [poisonedDept]);
  });

  it("từ chối cột sắp xếp ngoài allowlist", async () => {
    const mockDb = { async query() { return { rows: [] }; } };
    await assert.rejects(exportDepartmentDocsSafe(mockDb, 42, "1; DROP TABLE documents--"), /Unsupported sort field/);
  });
});
```

</details>

### 9.2 Bài tập 2: Vá truy vấn SQL động đa ngôn ngữ

- **Mục tiêu:**
  - Triệt tiêu lỗi SQL Injection trong Stored Procedure dùng SQL động (`EXECUTE`) và đồng bộ cách viết Parameterized Query chuẩn trên Python cùng Go.
- **Bối cảnh dữ liệu:**
  - Ba đoạn mã lỗi từ các dịch vụ vệ tinh của `DocShare`:

```sql
-- 1. PostgreSQL PL/pgSQL Stored Procedure nối chuỗi động
CREATE OR REPLACE FUNCTION find_docs_by_tag(p_tag TEXT)
RETURNS TABLE(id INT, title TEXT) AS $$
BEGIN
  RETURN QUERY EXECUTE 'SELECT id, title FROM documents WHERE tag = ''' || p_tag || '''';
END;
$$ LANGUAGE plpgsql;
```

```python
# 2. Python psycopg2 dùng f-string nối thẳng tham số
cursor.execute(f"SELECT id, title FROM documents WHERE owner_id = {owner_id} AND status = '{status}'")
```

```go
// 3. Go database/sql dùng fmt.Sprintf nối thẳng chuỗi SQL
q := fmt.Sprintf("SELECT id, title FROM documents WHERE owner_id = %d AND status = '%s'", ownerID, status)
rows, err := db.QueryContext(ctx, q)
```

- **Yêu cầu thực hiện:**
  1. Chỉ ra điểm nối chuỗi gây lỗ hổng trong cả 3 đoạn mã trên.
  2. Viết lại bản vá an toàn cho cả 3 ngôn ngữ/dialect (dùng `EXECUTE ... USING` hoặc câu tĩnh trên PL/pgSQL, dùng tuple `%s` trên `psycopg2`, dùng tham số vị trí `param $1, $2` trên Go `database/sql`).
- **Tiêu chí tự kiểm chứng:**
  - Không còn bất kỳ phép nối chuỗi `||`, `f"..."` hay `fmt.Sprintf` nào chèn giá trị dữ liệu vào chuỗi SQL.

<details>
<summary>Gợi ý lời giải</summary>

- **Đáp án tham khảo:**

```sql
-- 1. PL/pgSQL an toàn: dùng EXECUTE ... USING để bind tham số $1 tách khỏi khung SQL
CREATE OR REPLACE FUNCTION find_docs_by_tag(p_tag TEXT)
RETURNS TABLE(id INT, title TEXT) AS $$
BEGIN
  RETURN QUERY EXECUTE 'SELECT id, title FROM documents WHERE tag = $1' USING p_tag;
END;
$$ LANGUAGE plpgsql;
```

```python
# 2. Python psycopg2 an toàn: truyền tuple tham số riêng ở đối số thứ hai
cursor.execute(
    "SELECT id, title FROM documents WHERE owner_id = %s AND status = %s",
    (owner_id, status),
)
```

```go
// 3. Go database/sql an toàn: bind giá trị bằng placeholder $1, $2
rows, err := db.QueryContext(
    ctx,
    "SELECT id, title FROM documents WHERE owner_id = $1 AND status = $2",
    ownerID,
    status,
)
```

</details>

### 9.3 Bài tập 3: Đối chiếu dấu hiệu nhận diện bốn SQL Dialects

- **Mục tiêu:**
  - Nắm vững sự khác biệt cú pháp giữa PostgreSQL, MySQL, MSSQL và SQLite để phân tích chính xác báo cáo kiểm thử và viết bản vá đúng dialect.
- **Bối cảnh dữ liệu:**
  - Trong một đợt kiểm định hộp xám trên môi trường lab cục bộ, 4 dịch vụ nhỏ khác nhau sử dụng 4 hệ cơ sở dữ liệu khác nhau. Kỹ sư cần xác nhận chính xác bảng kiểm kê siêu dữ liệu, ký tự chú thích và placeholder đúng của từng hệ để viết báo cáo đề xuất bản vá.
- **Yêu cầu thực hiện:**
  1. Hoàn thiện bảng đối chiếu 4 cột gồm: tên bảng liệt kê danh sách bảng trong DB, cú pháp placeholder an toàn trong driver chuẩn, cú pháp nối chuỗi và lưu ý riêng về ký tự chú thích.
  2. Giải thích vì sao một bản vá dùng `?` chạy tốt trên MySQL/SQLite nhưng lại gây lỗi cú pháp nếu chuyển nguyên sang driver PostgreSQL `pg` trên Node.js.
- **Tiêu chí tự kiểm chứng:**
  - Đối chiếu chính xác `sqlite_master` cho SQLite với `information_schema.tables` cho 3 hệ còn lại, và phân biệt đúng placeholder PostgreSQL (`WHERE id = $1`) với `?` của MySQL/SQLite.

<details>
<summary>Gợi ý lời giải</summary>

- **Đáp án tham khảo:**
  - **PostgreSQL:**
    - Bảng siêu dữ liệu là `information_schema.tables`, placeholder vị trí dạng `WHERE a = $1 AND b = $2`, nối chuỗi bằng `||` và chú thích dòng bằng `--`.
  - **MySQL / MariaDB:**
    - Bảng siêu dữ liệu là `information_schema.tables`, placeholder là `?`, nối chuỗi bằng `CONCAT(...)` và chú thích dòng bằng `-- ` (bắt buộc có ít nhất 1 khoảng trắng sau `--`) hoặc `#`.
  - **MSSQL:**
    - Bảng siêu dữ liệu là `information_schema.tables`, placeholder là `@p1` hoặc `?`, nối chuỗi bằng `+` và chú thích dòng bằng `--`.
  - **SQLite:**
    - Bảng siêu dữ liệu là `sqlite_master` (`WHERE type='table'`), placeholder là `?` hoặc `:name`, nối chuỗi bằng `||` và chú thích dòng bằng `--`.
  - **Lý do `?` lỗi trên driver `pg` của PostgreSQL:**
    - Giao thức dây (wire protocol) của PostgreSQL dùng chỉ mục vị trí đánh số (`param $1, $2, ...`) và dấu `?` còn trùng với toán tử kiểm tra khóa JSONB của PostgreSQL, nên driver `pg` không nhận `?` làm placeholder mà yêu cầu chỉ mục vị trí dạng `WHERE a = $1 AND b = $2`.

</details>

### Tài liệu tham khảo

- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [PortSwigger Web Security Academy SQL Injection](https://portswigger.net/web-security/sql-injection)
- [OWASP Top 10:2025 A05 Injection](https://owasp.org/Top10/2025/A05_2025-Injection/)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)

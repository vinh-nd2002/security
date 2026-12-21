# Bảo mật truy vấn ORM cùng NoSQL

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Sử dụng **ORM** *(Object-Relational Mapper)* hay chuyển sang cơ sở dữ liệu **NoSQL** như MongoDB **không tự động miễn nhiễm Injection** nếu lập trình viên gọi các phương thức truy vấn thô ghép chuỗi, cho phép client tự chọn cột lọc hoặc bỏ qua bước kiểm tra kiểu dữ liệu nguyên thủy trước khi đưa đối tượng vào bộ lọc truy vấn.
- **Hai hiểu lầm kỹ thuật phổ biến nhất trên `DocShare`:**
  - *Hiểu lầm 1:* "Đã dùng Sequelize, Hibernate, Django ORM hay GORM thì không bao giờ dính SQL Injection nữa." Thực tế, ngay khi lập trình viên cần viết câu lệnh phức tạp và dùng **ORM Escape Hatch** *(phương thức thoát rào)* để ghép chuỗi, lớp tham số hóa mặc định bị bỏ qua hoàn toàn.
  - *Hiểu lầm 2:* "MongoDB không dùng ngôn ngữ SQL nên không có Injection." Thực tế, vì MongoDB nhận **chính cấu trúc đối tượng JSON/BSON** làm cây cú pháp truy vấn, việc gửi một đối tượng chứa toán tử thay cho chuỗi phẳng đủ để thay đổi hoàn toàn logic truy vấn.
- **Giải thích các thuật ngữ nền tảng khi xuất hiện lần đầu:**
  - **ORM** *(Object-Relational Mapper)*:
    - Lớp thư viện ánh xạ bảng dữ liệu quan hệ sang đối tượng trong ngôn ngữ lập trình và tự động sinh câu lệnh SQL tham số hóa khi gọi đúng API chuẩn.
  - **ORM Escape Hatch** *(lối thoát rào của ORM)*:
    - Các phương thức cho phép viết trực tiếp đoạn SQL hoặc HQL thô (như `sequelize.query`, `Sequelize.literal`, `createQuery`, `.raw`, `.extra`, `db.Raw`, `db.Order`) khi API chuẩn của ORM không đủ linh hoạt.
  - **HQL / JPQL** *(Hibernate Query Language / Jakarta Persistence Query Language)*:
    - Ngôn ngữ truy vấn hướng thực thể của hệ sinh thái Java (`CWE-564`). Dù không viết trực tiếp tên bảng SQL, truy vấn vẫn bị phá vỡ cú pháp nếu nối chuỗi đầu vào người dùng.
  - **Client-Chosen Filter Object** *(bộ lọc cột do client tự chọn)*:
    - Lỗi truyền nguyên `req.query` hay `req.body` vào mệnh đề `where` của ORM, cho phép người dùng tự chỉ định lọc trên cả các cột bí mật nội bộ như `resetToken` hay `passwordHash`.
  - **Document Database** *(cơ sở dữ liệu tài liệu)*:
    - Hệ quản trị cơ sở dữ liệu lưu từng bản ghi dưới dạng tài liệu cấu trúc kiểu JSON/BSON (như MongoDB) thay vì hàng cột cố định.
  - **Query Operator** *(toán tử truy vấn MongoDB)*:
    - Tên khóa bắt đầu bằng ký tự `$` trong bộ lọc MongoDB (như `$ne` — khác giá trị, `$gt` — lớn hơn, `$regex` — khớp biểu thức chính quy, `$exists` — kiểm tra tồn tại trường) đại diện cho điều kiện logic thay vì so khớp chuỗi văn bản thuần.
  - **Extended Query Parser (`qs`)**:
    - Bộ phân tích tham số URL mặc định trong Express 4 cho phép chuỗi query có dấu ngoặc vuông như `?code[$ne]=invalid` tự động chuyển thành đối tượng lồng nhau `{ code: { "$ne": "invalid" } }` trong `req.query`.
  - **Type Confusion** *(nhầm lẫn kiểu dữ liệu)*:
    - Trạng thái hàm xử lý kỳ vọng nhận một chuỗi phẳng (`string`) nhưng lại nhận đối tượng (`object`) do bộ phân tích JSON hoặc `qs` giải mã ra.
  - **Server-Side JavaScript (`$where`)**:
    - Toán tử cũ của MongoDB cho phép chạy mã JavaScript trực tiếp trong tiến trình cơ sở dữ liệu để lọc từng tài liệu.
  - **`sanitizeFilter`** cùng **`trusted()`**:
    - Tính năng tích hợp từ Mongoose 6+ tự động bọc các đối tượng chứa toán tử lạ vào `$eq` để buộc so khớp theo giá trị thuần, đồng thời cho phép lập trình viên đánh dấu rõ bộ lọc hợp lệ do chính server tạo bằng `mongoose.trusted(...)`.
- **Ví dụ thực tế trên `DocShare`:**
  - Tuyến xác thực mã mời chia sẻ của `DocShare` trên MongoDB gọi `invites.findOne({ docId: req.body.docId, code: req.body.code })` mà không kiểm tra `typeof code === "string"`, còn tuyến tìm kiếm PostgreSQL bằng Sequelize lại gọi `Document.findAll({ where: req.query })`.
- **Tác động thực tế khi làm sai:**
  - Vượt qua kiểm tra mã mời hoặc bước xác thực tài khoản, suy đoán từng ký tự mã bí mật qua truy vấn lọc cột hoặc `$regex`, thậm chí chiếm cạn CPU cơ sở dữ liệu qua biểu thức động.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A05:2025` — Injection), `OWASP ASVS v5.0.0` (`v5.0.0-1.2.4` `L1`, `v5.0.0-1.3.2` `L1`, `v5.0.0-2.2.1` `L1`, `v5.0.0-2.2.2` `L1`, `v5.0.0-15.3.5` `L2`), `OWASP WSTG v4.2` (`WSTG-v42-INPV-05`, mục `05.6` NoSQL Injection cùng `05.7` ORM Injection), `CWE-943`, `CWE-564`, `CWE-89`.

## 2. Cơ chế hoạt động

### 2.1 Bốn hệ sinh thái ORM cùng lối thoát rào nguy hiểm

- **Nguyên nhân gốc rễ:**
  - API chuẩn của ORM tách khung truy vấn khỏi giá trị dữ liệu bằng Prepared Statement. Ngay khi lập trình viên dùng phương thức thoát rào có ghép chuỗi, lỗ hổng SQL Injection (`CWE-89`) hoặc Hibernate Injection (`CWE-564`) lập tức quay trở lại.
- **Đối chiếu trực tiếp lối thoát rào lỗi với cách viết chuẩn trên bốn hệ sinh thái:**

| Hệ sinh thái | Lối thoát rào dễ lỗi | Cách viết an toàn chuẩn hóa |
| :--- | :--- | :--- |
| **Node.js (Sequelize)** | `sequelize.query("... '" + kw + "'")`, `Sequelize.literal("... " + col)`, `findAll({ where: req.query })` | Truyền `replacements` / `bind` tách biệt và lọc `where` qua allowlist cột |
| **Java (Hibernate / JPA)** | `em.createQuery("FROM Doc d WHERE d.title = '" + t + "'")` (`CWE-564`) | Tham số đặt tên `:title` + `.setParameter("title", t)` hoặc `CriteriaBuilder` |
| **Python (Django ORM)** | `Doc.objects.raw(f"... '{kw}'")`, `.extra(where=[...])`, `RawSQL(f"...")` | Ưu tiên `.filter(title=kw)` hoặc truyền mảng tham số `raw("... %s", [kw])` |
| **Go (GORM)** | `db.Raw("... " + kw)`, `db.Where("title = '" + kw + "'")`, `db.Order(sortParam)` | Dùng placeholder `?` cho giá trị (`db.Where("title = ?", kw)`) và allowlist cho `Order` |

- **Ví dụ đối chiếu code đa ngôn ngữ (Java Hibernate, Python Django, Go GORM):**

```java
// Lỗi (CWE-564): Ghép chuỗi trực tiếp vào HQL/JPQL
String hql = "FROM Document d WHERE d.ownerId = '" + ownerId + "' AND d.title = '" + title + "'";
List<Document> bad = entityManager.createQuery(hql, Document.class).getResultList();

// Vá: Dùng tham số đặt tên tách dữ liệu khỏi khung JPQL
List<Document> good = entityManager
    .createQuery("FROM Document d WHERE d.ownerId = :ownerId AND d.title = :title", Document.class)
    .setParameter("ownerId", ownerId)
    .setParameter("title", title)
    .getResultList();
```

```python
# Lỗi (CWE-89): Nội suy f-string vào escape hatch .raw() của Django
bad_docs = Document.objects.raw(f"SELECT * FROM documents WHERE title = '{keyword}'")

# Vá: Dùng API ORM chuẩn hoặc tách riêng mảng tham số trong .raw()
good_docs = Document.objects.filter(owner_id=owner_id, title=keyword)
good_raw = Document.objects.raw("SELECT * FROM documents WHERE owner_id = %s AND title = %s", [owner_id, keyword])
```

```go
// Lỗi (CWE-89): Truyền thẳng chuỗi từ người dùng vào db.Order() hoặc db.Where()
db.Where("title = '" + keyword + "'").Order(reqSort).Find(&docs)

// Vá: Tham số hóa giá trị bằng ? và ánh xạ cột sắp xếp qua allowlist cố định
allowedSort := map[string]string{"created": "created_at DESC", "title": "title ASC"}
orderClause, ok := allowedSort[reqSort]
if !ok {
    orderClause = "created_at DESC"
}
db.Where("owner_id = ? AND title = ?", ownerID, keyword).Order(orderClause).Find(&docs)
```

- **Rủi ro tinh vi của `Client-Chosen Filter Object` (không cần tiêm ký tự SQL):**
  - Xét dòng code tưởng như hoàn toàn dùng ORM chuẩn: `await User.findAll({ where: req.query })`.
  - Khi client gửi query `?email=admin@docshare.local&resetToken[startsWith]=a` (trên các ORM hỗ trợ toán tử lồng hoặc khóa trường bất kỳ), câu SQL vẫn tham số hóa hoàn hảo nhưng lại cho phép người dùng tự chọn cột bí mật `resetToken` làm điều kiện lọc để dò từng ký tự mã khôi phục tài khoản thông qua việc quan sát phản hồi có trả kết quả hay không.

### 2.2 Cơ chế Operator Injection trên MongoDB

- **Bản chất khác biệt của NoSQL so với SQL:**
  - Trong MongoDB, truy vấn không phải chuỗi văn bản mà là một **đối tượng BSON/JSON**.
  - Ví dụ truy vấn dự định là tìm bản ghi khớp chuỗi `code`: `{ docId: "doc-1042", code: "INV-9981" }`.
  - Nhưng nếu kiểu dữ liệu của `code` không được xác minh là `string`, một đối tượng chứa toán tử như `{ "$ne": "" }` hoặc `{ "$gt": "" }` gửi vào trường `code` biến câu lệnh thành *"tìm tài liệu `doc-1042` có trường `code` khác rỗng"*, trả về ngay bản ghi hợp lệ dù người gửi không hề biết mã mời.
  - Tương tự, toán tử `{ "$regex": "^INV-9" }` cho phép kiểm tra tiền tố bí mật theo từng ký tự nếu phản hồi API phân biệt trạng thái khớp với không khớp.
- **Hai đường dẫn tạo đối tượng từ HTTP request vào tầng ứng dụng:**
  - **Đường dẫn 1 (`Content-Type: application/json`):**
    - Middleware `express.json()` tự động phân tích thân JSON chứa đối tượng lồng nhau trực tiếp vào `req.body`.
  - **Đường dẫn 2 (Query String cùng sự khác biệt giữa Express 4 với Express 5):**
    - Trong **Express 4**, thiết lập mặc định `query parser` là `extended` (dùng thư viện `qs`), tự động phân tích chuỗi `?code[$ne]=x` thành `{ code: { "$ne": "x" } }`.
    - Từ **Express 5**, thiết lập mặc định đã đổi sang `simple` (dùng `querystring` chuẩn của Node.js), giữ nguyên khóa phẳng `{ "code[$ne]": "x" }`. Tuy nhiên, ứng dụng không bao giờ được phụ thuộc duy nhất vào phiên bản parser mà phải luôn xác minh kiểu tường minh ở tầng dịch vụ (`v5.0.0-15.3.5` `L2`).

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Req["HTTP Request<br/>(JSON Body hoặc Query String)"]
    end
    subgraph AppZone["Trusted App Zone (DocShare API)"]
        Parser["Express Parser<br/>(express.json / qs)"]
        Unsafe["Thiếu kiểm tra kiểu<br/>Truyền thẳng Object vào Filter"]
        Safe["Kiểm soát kiểu nghiêm ngặt<br/>typeof string + sanitizeFilter"]
    end
    subgraph DataZone["Isolated Data Zone"]
        MongoBad["MongoDB Engine<br/>Diễn giải khóa là toán tử logic"]
        MongoGood["MongoDB Engine<br/>So khớp chuỗi nguyên thủy"]
    end
    Req -->|"1. Giải mã"| Parser
    Parser -->|"2a. Object không kiểm kiểu"| Unsafe
    Unsafe -->|"3a. Biến đổi logic lọc"| MongoBad
    Parser -->|"2b. Kiểm tra typeof string"| Safe
    Safe --x|"Từ chối Object bất hợp lệ (400)"| Req
    Safe -->|"3b. Truyền chuỗi hợp lệ"| MongoGood
    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Req fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Parser fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Unsafe fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Safe fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style MongoBad fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style MongoGood fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.3 Thực thi JavaScript phía máy chủ MongoDB

- **Cơ chế rủi ro của `$where` (`v5.0.0-1.3.2` `L1`):**
  - Toán tử `$where` nhận một chuỗi mã JavaScript để đánh giá trên từng tài liệu ngay trong tiến trình cơ sở dữ liệu, ví dụ `db.documents.find({ $where: "this.title == '" + userInput + "'" })`.
  - Việc nối chuỗi vào `$where` đưa lỗ hổng tiêm cú pháp quay trở lại MongoDB, cho phép chèn điều kiện luôn đúng, trích xuất dữ liệu theo ký tự hoặc tạo vòng lặp tốn CPU làm treo cơ sở dữ liệu.
- **Lộ trình loại bỏ chuẩn:**
  - Từ **MongoDB 8.0**, các toán tử thực thi JavaScript phía server (`$where`, `$function`, `$accumulator`) đã bị đánh dấu lỗi thời (**deprecated**).
  - Bắt buộc thay toàn bộ truy vấn `$where` bằng toán tử chuẩn (`$expr`) và tắt hẳn trình thông dịch JavaScript trong tệp cấu hình `mongod.conf` bằng `security.javascriptEnabled: false` (hoặc cờ `--noscripting`).

## 3. Kịch bản khai thác

- **Điều kiện xảy ra trên `DocShare` cục bộ (`http://127.0.0.1:3000`):**
  - Endpoint `POST /api/invites/verify` dùng `express.json()` và truyền trực tiếp `req.body.docId` cùng `req.body.inviteCode` vào `inviteCollection.findOne({ docId, inviteCode })` mà không xác minh kiểu `string`.
- **Diễn biến tái hiện cục bộ bằng HTTP request thô:**

```http
POST /api/invites/verify HTTP/1.1
Host: 127.0.0.1:3000
Content-Type: application/json

{"docId": "doc-1042", "inviteCode": {"$ne": ""}}
```

- **Chuyện gì diễn ra bên trong ứng dụng:**
  1. `express.json()` giải mã trường `inviteCode` thành đối tượng `{ "$ne": "" }` thay vì chuỗi văn bản.
  2. Hàm xử lý không kiểm tra `typeof inviteCode === "string"` nên đẩy thẳng `{ docId: "doc-1042", inviteCode: { "$ne": "" } }` xuống driver MongoDB.
  3. MongoDB hiểu điều kiện là tìm tài liệu `doc-1042` có mã mời khác rỗng, trả về đúng bản ghi mời hợp lệ và cấp quyền xem tài liệu mà không cần biết mã mời thật.
- **Lý do biện pháp phòng thủ ở frontend hoặc lọc chuỗi đơn giản thất bại:**
  - Xác thực kiểu ở trình duyệt dễ dàng bị bỏ qua bằng `curl` hoặc Proxy.
  - Chỉ lọc ký tự `$` bằng regex trên chuỗi sau khi gọi `String(val)` sẽ hỏng logic hoặc bỏ sót trường lồng nhiều cấp nếu không kiểm tra kiểu tường minh và chặn khóa đệ quy phía server.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên `DocShare` (Node.js ESM):**

```javascript
export async function verifyInviteInsecure(inviteCollection, reqBody) {
  const { docId, inviteCode } = reqBody;
  // Lỗi 1 (CWE-943 / v5.0.0-15.3.5): Không kiểm tra typeof === "string" trước khi truy vấn MongoDB
  return inviteCollection.findOne({ docId, inviteCode });
}

export async function searchDocumentsInsecure(sequelize, DocumentModel, reqQuery) {
  // Lỗi 2 (CWE-89): Nối chuỗi đầu vào trực tiếp vào ORM escape hatch
  const rawSql = `SELECT id, title FROM documents WHERE title = '${reqQuery.keyword}'`;
  const [rows] = await sequelize.query(rawSql);
  // Lỗi 3 (Client-Chosen Filter): Truyền nguyên reqQuery vào where làm lộ cột nội bộ
  const filtered = await DocumentModel.findAll({ where: reqQuery });
  return { rows, filtered };
}
```

- **Giải thích từng điểm gây lỗi:**
  - `verifyInviteInsecure` chấp nhận mọi kiểu dữ liệu JSON vào bộ lọc tài liệu, tạo lỗ hổng Type Confusion dẫn tới Operator Injection.
  - `searchDocumentsInsecure` vừa mất tham số hóa ở `sequelize.query` vừa để người dùng tự do chọn cột lọc trong `DocumentModel.findAll`.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM):**

```javascript
const ALLOWED_DOC_FILTERS = new Set(["title", "category", "status"]);
const INVITE_CODE_PATTERN = /^[A-Z0-9-]{8,32}$/;
const DOC_ID_PATTERN = /^[a-z0-9-]{4,64}$/;

export function assertPlainString(value, fieldName, maxLength = 254) {
  // Vá 1 (v5.0.0-15.3.5): Bắt buộc kiểu chuỗi nguyên thủy, từ chối mọi object hoặc array
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength) {
    throw new TypeError(`Invalid string field: ${fieldName}`);
  }
  return value;
}

export function rejectQueryOperators(input) {
  if (input === null || typeof input !== "object") {
    return input;
  }
  // Vá 2: Chặn đệ quy khóa bắt đầu bằng $ hoặc chứa dấu chấm truy cập trường lồng
  for (const key of Object.keys(input)) {
    if (key.startsWith("$") || key.includes(".")) {
      throw new TypeError(`Disallowed query key: ${key}`);
    }
    rejectQueryOperators(input[key]);
  }
  return input;
}

export async function verifyInviteSafe(inviteCollection, reqBody) {
  rejectQueryOperators(reqBody);
  const docId = assertPlainString(reqBody?.docId, "docId", 64);
  const inviteCode = assertPlainString(reqBody?.inviteCode, "inviteCode", 32);
  if (!DOC_ID_PATTERN.test(docId) || !INVITE_CODE_PATTERN.test(inviteCode)) {
    throw new TypeError("Invalid invite parameters");
  }
  // Bật mongoose.set("sanitizeFilter", true) ở bước khởi tạo kết nối làm lớp bảo vệ thứ hai
  return inviteCollection.findOne({ docId, inviteCode });
}

export async function searchDocumentsSafe(sequelize, DocumentModel, ownerId, reqQuery) {
  const keyword = assertPlainString(reqQuery?.keyword, "keyword", 120);
  // Vá 3 (v5.0.0-1.2.4): Tách dữ liệu ra khỏi câu SQL bằng replacements
  const [rows] = await sequelize.query(
    "SELECT id, title FROM documents WHERE owner_id = :ownerId AND title = :keyword",
    { replacements: { ownerId, keyword } },
  );
  // Vá 4 (v5.0.0-2.2.1): Chỉ giữ đúng các cột nằm trong allowlist kết hợp ràng buộc ownerId
  const safeWhere = { ownerId };
  for (const [key, value] of Object.entries(reqQuery ?? {})) {
    if (ALLOWED_DOC_FILTERS.has(key) && typeof value === "string") {
      safeWhere[key] = value;
    }
  }
  const filtered = await DocumentModel.findAll({ where: safeWhere });
  return { rows, filtered };
}
```

- **Giải thích thay đổi:**
  - `assertPlainString` kết hợp regex allowlist và `rejectQueryOperators` chặn hoàn toàn đối tượng toán tử `$ne`/`$gt`/`$regex` ngay ở tầng dịch vụ trước khi chạm tới driver MongoDB.
  - Trên Sequelize, `replacements` khôi phục tham số hóa ở tầng SQL còn `ALLOWED_DOC_FILTERS` ngăn client lọc trên các cột nhạy cảm ngoài danh sách cho phép.

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const ALLOWED_DOC_FILTERS = new Set(["title", "category", "status"]);
const INVITE_CODE_PATTERN = /^[A-Z0-9-]{8,32}$/;
const DOC_ID_PATTERN = /^[a-z0-9-]{4,64}$/;

function assertPlainString(value, fieldName, maxLength = 254) {
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength) {
    throw new TypeError(`Invalid string field: ${fieldName}`);
  }
  return value;
}

function buildSafeInviteQuery(body) {
  const docId = assertPlainString(body?.docId, "docId", 64);
  const inviteCode = assertPlainString(body?.inviteCode, "inviteCode", 32);
  if (!DOC_ID_PATTERN.test(docId) || !INVITE_CODE_PATTERN.test(inviteCode)) {
    throw new TypeError("Invalid invite parameters");
  }
  return { docId, inviteCode };
}

function buildSafeOrmFilter(ownerId, query) {
  const safeWhere = { ownerId };
  for (const [key, value] of Object.entries(query ?? {})) {
    if (ALLOWED_DOC_FILTERS.has(key) && typeof value === "string") {
      safeWhere[key] = value;
    }
  }
  return safeWhere;
}

describe("DocShare ORM and NoSQL query defenses", () => {
  it("chấp nhận chuỗi hợp lệ cho truy vấn kiểm tra mã mời", () => {
    assert.deepEqual(
      buildSafeInviteQuery({ docId: "doc-1042", inviteCode: "INV-9981-ABCD" }),
      { docId: "doc-1042", inviteCode: "INV-9981-ABCD" },
    );
  });

  it("chặn các đối tượng toán tử MongoDB ($ne, $gt, $regex)", () => {
    assert.throws(() => buildSafeInviteQuery({ docId: "doc-1042", inviteCode: { $ne: "" } }), TypeError);
    assert.throws(() => buildSafeInviteQuery({ docId: "doc-1042", inviteCode: { $gt: "" } }), TypeError);
    assert.throws(() => buildSafeInviteQuery({ docId: "doc-1042", inviteCode: { $regex: "^INV" } }), TypeError);
  });

  it("chỉ giữ đúng cột nằm trong allowlist khi dựng điều kiện lọc ORM", () => {
    const where = buildSafeOrmFilter("user-42", {
      title: "policy",
      resetToken: "secret-prefix",
      category: { $ne: "draft" },
    });
    assert.deepEqual(where, { ownerId: "user-42", title: "policy" });
  });
});
```

- **Ý nghĩa hồi quy:**
  - Bảo đảm trong các đợt chỉnh sửa sau không ai gỡ bỏ kiểm tra `typeof === "string"` hoặc mở rộng nhầm `where` sang cột nội bộ.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Ép kiểu tường minh bằng schema validation (`Zod`, `Ajv`, `Joi`) ở service layer, dùng ORM tham số hóa, bật `mongoose.set("sanitizeFilter", true)` (và dùng `mongoose.trusted(...)` cho bộ lọc hợp lệ do server tự dựng) cùng allowlist cột lọc.
- **Tầng Edge:**
  - Xác thực chặt lược đồ JSON tại API Gateway, từ chối các khóa không khai báo trong đặc tả OpenAPI và giới hạn tốc độ gọi endpoint xác thực.
- **Tầng Hạ tầng:**
  - Tắt thực thi JavaScript trên máy chủ MongoDB (`security.javascriptEnabled: false`), bật xác thực SCRAM-SHA-256 và áp dụng quyền đọc ghi tối thiểu cho tài khoản ứng dụng.
- **Tầng CI/CD:**
  - Bật luật SAST (`Semgrep`/`CodeQL`) phát hiện nối chuỗi trong `sequelize.query`, `createQuery`, `.raw`, `db.Order` và cảnh báo mọi lệnh dùng `$where`.

## 8. Checklist kiểm tra

- Đối chiếu theo `OWASP ASVS v5.0.0` (`V1`, `V2`, `V15`), `OWASP WSTG v4.2` (`WSTG-v42-INPV-05`) cùng `OWASP Top 10:2025` (`A05:2025`):
  - Tham số hóa 100% truy vấn SQL, HQL/JPQL và NoSQL, bao gồm mọi lời gọi qua ORM escape hatch (`v5.0.0-1.2.4` `L1`, `CWE-89`, `CWE-564`, `CWE-943`).
  - Không dùng `$where`, `$function` hoặc thực thi mã động với đầu vào người dùng và tắt `security.javascriptEnabled` trên MongoDB (`v5.0.0-1.3.2` `L1`).
  - Xác thực đầu vào theo positive allowlist ở tầng dịch vụ tin cậy phía server cho tên cột lọc và hướng sắp xếp (`v5.0.0-2.2.1` `L1`, `v5.0.0-2.2.2` `L1`).
  - Xác minh rõ kiểu dữ liệu nguyên thủy (`string`, `number`) và dùng so sánh nghiêm ngặt để triệt tiêu Type Confusion trước mọi truy vấn NoSQL (`v5.0.0-15.3.5` `L2`).
  - Bật `sanitizeFilter` trên Mongoose 6+ và không truyền thẳng `req.query` hay `req.body` vào mệnh đề `where` của ORM.

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn cho `DocShare` (độc lập với các file `assignment.html` gốc). Chỉ thực thi mã nguồn và kiểm thử trên máy cục bộ.

### 9.1 Bài tập 1: Bảo vệ hàm verifyInviteSafe trên MongoDB

- **Mục tiêu:**
  - Xây dựng bộ xác thực chống Type Confusion hoàn chỉnh cho endpoint `POST /api/invites/verify` của `DocShare` và kiểm thử trên mô phỏng tập tài liệu MongoDB cục bộ.
- **Bối cảnh dữ liệu:**
  - Endpoint nhận JSON `{ "docId": "...", "inviteCode": "..." }` và truy vấn bộ sưu tập `invites`.
- **Yêu cầu thực hiện:**
  1. Cài đặt hàm `verifyInviteSafe(collection, body)` kết hợp `rejectQueryOperators`, xác minh kiểu `string`, kiểm tra mẫu allowlist cho cả `docId` lẫn `inviteCode`.
  2. Viết bộ `node:test` với một bộ mô phỏng `collection.findOne` có hỗ trợ toán tử `$ne` và `$regex` để chứng minh hàm lỗi bị vượt qua bởi `{"$ne": ""}` còn `verifyInviteSafe` chặn đứng cả `$ne`, `$gt`, `$regex` lẫn khóa chứa dấu chấm.
- **Tiêu chí tự kiểm chứng:**
  - Chạy `node --test` đạt 100% pass cho nhánh hợp lệ và mọi nhánh payload đối tượng.

<details>
<summary>Gợi ý lời giải</summary>

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const DOC_ID_RE = /^[a-z0-9-]{4,64}$/;
const INVITE_RE = /^[A-Z0-9-]{8,32}$/;

function createMockMongoCollection(records) {
  return {
    findOne(filter) {
      return records.find((rec) =>
        Object.entries(filter).every(([field, cond]) => {
          if (cond && typeof cond === "object" && "$ne" in cond) return rec[field] !== cond.$ne;
          if (cond && typeof cond === "object" && "$gt" in cond) return String(rec[field]) > String(cond.$gt);
          if (cond && typeof cond === "object" && "$regex" in cond) return new RegExp(cond.$regex).test(rec[field]);
          return rec[field] === cond;
        }),
      ) ?? null;
    },
  };
}

function rejectOperators(obj) {
  if (obj === null || typeof obj !== "object") return;
  for (const [k, v] of Object.entries(obj)) {
    if (k.startsWith("$") || k.includes(".")) throw new TypeError(`Blocked key: ${k}`);
    rejectOperators(v);
  }
}

function verifyInviteInsecure(col, body) {
  return col.findOne({ docId: body?.docId, inviteCode: body?.inviteCode });
}

function verifyInviteSafe(col, body) {
  rejectOperators(body);
  if (typeof body?.docId !== "string" || !DOC_ID_RE.test(body.docId)) throw new TypeError("Invalid docId");
  if (typeof body?.inviteCode !== "string" || !INVITE_RE.test(body.inviteCode)) throw new TypeError("Invalid inviteCode");
  return col.findOne({ docId: body.docId, inviteCode: body.inviteCode });
}

describe("DocShare MongoDB invite verification defense", () => {
  const col = createMockMongoCollection([{ docId: "doc-1042", inviteCode: "INV-9981-SAFE" }]);

  it("chứng minh hàm chưa kiểm kiểu bị vượt qua bởi toán tử $ne", () => {
    const bypassed = verifyInviteInsecure(col, { docId: "doc-1042", inviteCode: { $ne: "" } });
    assert.equal(bypassed?.docId, "doc-1042");
  });

  it("chấp nhận đúng mã mời hợp lệ và trả null khi sai chuỗi mã mời", () => {
    assert.equal(verifyInviteSafe(col, { docId: "doc-1042", inviteCode: "INV-9981-SAFE" })?.docId, "doc-1042");
    assert.equal(verifyInviteSafe(col, { docId: "doc-1042", inviteCode: "INV-0000-FAIL" }), null);
  });

  it("chặn hoàn toàn các payload toán tử $ne, $gt, $regex và khóa lồng dấu chấm", () => {
    assert.throws(() => verifyInviteSafe(col, { docId: "doc-1042", inviteCode: { $ne: "" } }), TypeError);
    assert.throws(() => verifyInviteSafe(col, { docId: "doc-1042", inviteCode: { $gt: "" } }), TypeError);
    assert.throws(() => verifyInviteSafe(col, { docId: "doc-1042", inviteCode: { $regex: "^INV" } }), TypeError);
    assert.throws(() => verifyInviteSafe(col, { docId: "doc-1042", "inviteCode.raw": "INV-9981-SAFE" }), TypeError);
  });
});
```

</details>

### 9.2 Bài tập 2: Vá bốn lỗ hổng ORM Escape Hatch trên bốn ngôn ngữ

- **Mục tiêu:**
  - Chuyển hóa bốn đoạn truy vấn chứa lỗi trên Sequelize, Hibernate, Django ORM và GORM sang phiên bản tham số hóa kèm allowlist cột an toàn.
- **Bối cảnh dữ liệu:**
  - Bốn microservice của `DocShare` đang có các dòng truy vấn sau:
    1. **Sequelize:** `Document.findAll({ where: req.query })`
    2. **Hibernate:** `em.createQuery("FROM Document d WHERE d.category = '" + cat + "'")`
    3. **Django ORM:** `Document.objects.extra(where=[f"title = '{title}'"])`
    4. **GORM:** `db.Where("owner_id = ?", uid).Order(req.URL.Query().Get("sort")).Find(&docs)`
- **Yêu cầu thực hiện:**
  1. Chỉ ra lỗ hổng cụ thể (`CWE` lá + nguyên nhân) ở từng đoạn mã 1 đến 4.
  2. Viết lại phiên bản đã vá chuẩn cho cả bốn hệ sinh thái.
- **Tiêu chí tự kiểm chứng:**
  - Không còn nối chuỗi vào SQL/HQL, không còn `.extra()`, không còn truyền thẳng `req.query` vào `where` hay chuỗi người dùng vào `Order`.

<details>
<summary>Gợi ý lời giải</summary>

1. **Sequelize (`CWE-943` — Client-Chosen Filter Object):** Cho phép client lọc trên cột nội bộ. Vá bằng allowlist cột kết hợp ràng buộc `ownerId`:

```javascript
const ALLOWED = new Set(["title", "category"]);
const safeWhere = { ownerId: req.user.id };
for (const [k, v] of Object.entries(req.query)) {
  if (ALLOWED.has(k) && typeof v === "string") safeWhere[k] = v;
}
const docs = await Document.findAll({ where: safeWhere });
```

2. **Hibernate (`CWE-564` — HQL Injection):** Ghép trực tiếp biến `cat` vào chuỗi HQL. Vá bằng `.setParameter(...)`:

```java
List<Document> docs = em
    .createQuery("FROM Document d WHERE d.ownerId = :uid AND d.category = :cat", Document.class)
    .setParameter("uid", currentUserId)
    .setParameter("cat", cat)
    .getResultList();
```

3. **Django ORM (`CWE-89` — SQL Injection trong `.extra()`):** `.extra()` đã lỗi thời và nội suy f-string làm vỡ tham số hóa. Vá bằng `.filter()`:

```python
docs = Document.objects.filter(owner_id=request.user.id, title=title)
```

4. **GORM (`CWE-89` — SQL Injection tại `ORDER BY`):** Cột sắp xếp không thể tham số hóa bằng `?` nên cần ánh xạ qua allowlist cố định:

```go
sortMap := map[string]string{
    "newest": "created_at DESC",
    "oldest": "created_at ASC",
    "title":  "title ASC",
}
orderBy, ok := sortMap[req.URL.Query().Get("sort")]
if !ok {
    orderBy = "created_at DESC"
}
db.Where("owner_id = ?", uid).Order(orderBy).Find(&docs)
```

</details>

### Tài liệu tham khảo

- [PortSwigger Web Security Academy: NoSQL injection](https://portswigger.net/web-security/nosql-injection)
- [OWASP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [OWASP Top 10:2025 — A05:2025 Injection](https://owasp.org/Top10/2025/A05_2025-Injection/)
- [OWASP Application Security Verification Standard (ASVS) v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/)

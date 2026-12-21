# Cơ chế gốc rễ của lỗ hổng Injection

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Mọi lỗ hổng **Injection** đều xuất phát từ đúng một sai lầm kiến trúc duy nhất là **trộn lẫn câu lệnh (Code) với dữ liệu người dùng (Data) vào cùng một chuỗi văn bản rồi đưa cho trình thông dịch (Interpreter) đọc lại từ đầu**.
- **Bản chất khiến hàng chục lỗ hổng khác nhau thực chất là cùng một họ:**
  - Dù đích đến là cơ sở dữ liệu quan hệ (**SQL Injection**), cơ sở dữ liệu tài liệu (**NoSQL Injection**), trình shell hệ điều hành (**OS Command Injection**), hệ thống thư mục doanh nghiệp (**LDAP Injection**), công cụ dựng giao diện máy chủ (**SSTI**) hay trình duyệt (**XSS**), cơ chế phá vỡ vẫn giống hệt nhau: ký tự đặc biệt nằm bên trong dữ liệu không tin cậy thoát ra khỏi ngữ cảnh giá trị và bị trình thông dịch hiểu thành toán tử điều khiển mới.
- **Giải thích các thuật ngữ nền tảng khi xuất hiện lần đầu:**
  - **Interpreter** *(trình thông dịch)*:
    - Bất kỳ bộ máy nào nhận một chuỗi đầu vào, phân tích cú pháp (parse) theo văn phạm riêng rồi thực thi hành động tương ứng (như bộ phân tích SQL của PostgreSQL, `/bin/sh`, LDAP directory server, template engine Jinja2/Pug hay bộ phân tích HTTP của reverse proxy).
  - **Control Character** *(ký tự điều khiển)* hoặc **Metacharacter** *(ký tự đặc biệt cú pháp)*:
    - Những ký tự mang ý nghĩa phân tách ranh giới cú pháp trong từng ngôn ngữ đích (ví dụ `'`, `--` trong SQL, `;`, `|`, `$(...)` trong shell, `\r\n` trong HTTP header, `*`, `(` trong LDAP, `{{...}}` trong template engine).
  - **Source** *(nguồn dữ liệu không tin cậy)*:
    - Điểm dữ liệu đi từ bên ngoài ranh giới tin cậy vào mã nguồn ứng dụng (`req.query`, `req.body`, `req.params`, HTTP header, cookie, tệp tải lên hoặc dữ liệu từng đọc từ cơ sở dữ liệu trong kịch bản Second-Order).
  - **Sink** *(điểm thực thi nhạy cảm)*:
    - Hàm hoặc API chuyển dữ liệu sang trình thông dịch (`db.query()`, `child_process.exec()`, `res.setHeader()`, `ldapClient.search()`, `template.render()`).
  - **Taint Flow** *(luồng lan truyền dữ liệu bẩn)*:
    - Chuỗi đường đi của một giá trị từ `Source` qua các hàm biến đổi trung gian cho tới khi chạm vào `Sink`.
  - **Parameterization** *(tham số hóa)*:
    - Kỹ thuật gửi khung lệnh cố định riêng và mảng giá trị dữ liệu riêng qua hai kênh tách biệt của giao thức hoặc API để trình thông dịch không bao giờ phân tích lại phần dữ liệu thành lệnh.
  - **Contextual Output Encoding** *(mã hóa đầu ra theo ngữ cảnh)*:
    - Chuyển đổi các ký tự điều khiển của đúng trình thông dịch đích thành chuỗi thoát an toàn ngay tại bước cuối cùng trước khi đưa dữ liệu vào `Sink`.
  - **Canonicalization** *(chuẩn hóa dữ liệu về dạng gốc duy nhất)*:
    - Giải mã dữ liệu đầu vào đúng một lần về biểu diễn chuẩn trước khi kiểm tra hợp lệ nhằm tránh kỹ thuật mã hóa hai lớp (**Double Encoding**).
- **Ví dụ xuyên suốt trên `DocShare`:**
  - Trên `DocShare`, cùng một trường `username` hoặc `fileName` do người dùng gửi lên đi qua nhiều `Sink` khác nhau: truy vấn PostgreSQL tìm tài liệu, gọi `pdftoppm` dựng ảnh xem trước, ghi header `Content-Disposition` khi tải tệp và tra cứu phòng ban trên máy chủ LDAP nội bộ.
  - Nếu mỗi `Sink` dùng phép nối chuỗi (`+` hoặc template literal), một giá trị đầu vào duy nhất sẽ trở thành lỗ hổng Injection ở từng tầng tương ứng.
- **Tác động thực tế khi làm sai:**
  - Mức độ thiệt hại phụ thuộc vào quyền hạn của trình thông dịch tại `Sink`: đánh cắp hoặc sửa toàn bộ dữ liệu (SQL/NoSQL/LDAP), thực thi mã tùy ý trên máy chủ (**RCE** qua OS Command/SSTI/EL), hoặc tiêm header giả mạo phiên người dùng (CRLF).
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A05:2025` — Injection), `CWE-74` (Improper Neutralization of Special Elements in Output Used by a Downstream Component), `OWASP ASVS v5.0.0` (`V1` — Encoding and Sanitization cùng `V2` — Validation and Business Logic), `OWASP WSTG v4.2` (`INPV` — Input Validation Testing).

## 2. Cơ chế phân tách Code đối chiếu Data

### 2.1 Cách trình thông dịch bị đánh lừa khi ghép chuỗi

- Xét một quy trình hai bước xảy ra bên trong mọi trình thông dịch mỗi khi ứng dụng gọi một `Sink` theo kiểu ghép chuỗi:
  1. **Giai đoạn ứng dụng ghép chuỗi:**
     - Lập trình viên viết khung lệnh và chèn biến người dùng vào giữa. Tại thời điểm này, ranh giới giữa phần cố định của lập trình viên với phần dữ liệu người dùng **biến mất hoàn toàn** — chỉ còn một chuỗi văn bản phẳng duy nhất.
  2. **Giai đoạn trình thông dịch phân tích cú pháp (Parsing):**
     - Trình thông dịch không hề biết đoạn nào do lập trình viên viết và đoạn nào từ khách hàng gửi lên. Nó đọc toàn bộ chuỗi phẳng, gặp ký tự điều khiển nằm trong dữ liệu người dùng và dựng cây cú pháp (**AST** — Abstract Syntax Tree) mới hoàn toàn khác ý định ban đầu.
- Ngược lại, khi dùng **API có cấu trúc (Parameterized / Structured API)**:
  - Khung lệnh được biên dịch thành cây cú pháp cố định **trước** hoặc tách riêng hoàn toàn khỏi mảng giá trị dữ liệu.
  - Dù dữ liệu người dùng chứa hàng loạt dấu nháy đơn, dấu chấm phẩy hay ký tự xuống dòng, trình thông dịch chỉ gắn chúng vào nút lá giá trị (literal node) và không bao giờ thay đổi cấu trúc cây cú pháp.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Source)"]
        Src["Đầu vào từ Client<br/>(req.query / req.body / Header)"]
    end

    subgraph BadPath["Nhánh nối chuỗi (Mất ranh giới Code và Data)"]
        Concat["Ghép chuỗi phẳng<br/>(Code + Data trộn chung)"]
        ParseBad["Interpreter phân tích lại toàn bộ<br/>(Ký tự điều khiển đổi cấu trúc AST)"]
        Exploit["Thực thi lệnh ngoài ý muốn<br/>(A05:2025 Injection)"]
    end

    subgraph GoodPath["Nhánh tách kênh (ASVS v5.0.0 V1)"]
        Canon["1. Canonicalize một lần<br/>+ Validate Allowlist"]
        Param["2. Structured API / Parameterize<br/>(Khung lệnh tách riêng mảng dữ liệu)"]
        ExecSafe["Interpreter chỉ coi đầu vào là giá trị<br/>(Cấu trúc lệnh bất biến)"]
    end

    Src -->|"Nối trực tiếp"| Concat
    Concat --> ParseBad
    ParseBad --> Exploit
    Src -->|"Kiểm soát tầng dịch vụ"| Canon
    Canon --x|"Từ chối sai định dạng"| Src
    Canon -->|"Hợp lệ"| Param
    Param --> ExecSafe

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style BadPath fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style GoodPath fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Src fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Concat fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style ParseBad fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Exploit fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Canon fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Param fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style ExecSafe fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.2 Bản đồ Source tới Sink theo trình thông dịch

| Lớp Injection | Mã `CWE` lá | `Interpreter` đích | Ký tự điều khiển điển hình | `Sink` nguy hiểm | `Sink` an toàn chuẩn |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SQL Injection** | `CWE-89` | PostgreSQL, MySQL, MSSQL, SQLite | `'`, `"`, `--`, `/*`, `;` | `db.query("... " + x)` | Prepared Statement (`WHERE id = $1`, `?`, `:name`) |
| **NoSQL Injection** | `CWE-943` | MongoDB query engine | JSON key bắt đầu bằng `$`, `$where` | `col.findOne(req.body)` | Ép kiểu `string` + `sanitizeFilter` |
| **OS Command Injection** | `CWE-78` | `/bin/sh`, `bash`, `cmd.exe` | `;`, `\|`, `&&`, backtick, `$(...)`, `\n` | `exec("cmd " + x)` | `execFile(bin, ["--", x], { shell: false })` |
| **CRLF / Header Injection** | `CWE-93` / `CWE-113` | HTTP parser của Proxy / Browser | `\r` (`%0d`), `\n` (`%0a`) | Ghép biến chưa lọc vào raw HTTP header | Loại bỏ `\r\n` + dùng API header chuẩn |
| **LDAP Injection** | `CWE-90` | Active Directory / OpenLDAP | `*`, `(`, `)`, `\`, NUL (`\0`) | Filter ghép chuỗi `(uid=${x})` | Escape theo `RFC 4515` (`\2a`, `\28`, `\29`, `\5c`, `\00`) |
| **XPath Injection** | `CWE-643` | Bộ phân tích truy vấn XML | `'`, `"`, `]`, `or`, `and` | `xpath.select("//doc[name='" + x + "']")` | XPath có biến tham số hoặc allowlist |
| **EL Injection** | `CWE-917` | Spring `SpEL`, OGNL, JEXL | `${...}`, `#{...}`, `T(java.lang.Runtime)` | Đưa input vào `SpelExpressionParser.parseExpression` | Tránh biên dịch input thành biểu thức, dùng `SimpleEvaluationContext` nếu bắt buộc |
| **SSTI** | `CWE-1336` | Jinja2, Pug, EJS, Handlebars, Freemarker | `{{...}}`, `{%...%}`, `<%=...%>` | Dựng chuỗi template từ dữ liệu người dùng | Giữ template cố định, chỉ truyền input qua biến ngữ cảnh |

### 2.3 Tháp ưu tiên ba tầng phòng thủ

- Khi xử lý một `Sink` tiếp nhận dữ liệu từ bên ngoài, không phải biện pháp nào cũng có độ tin cậy như nhau. Lập trình viên luôn chọn biện pháp theo thứ tự ưu tiên từ mạnh nhất đến bổ trợ:
  1. **Tầng 1 — Loại bỏ bước thông dịch hoặc dùng API cấu trúc (Bắt buộc ưu tiên hàng đầu):**
     - Tách hoàn toàn dữ liệu khỏi cú pháp bằng Prepared Statement cho SQL, mảng `argv` với `shell: false` cho lệnh hệ điều hành, hoặc dùng thư viện chuẩn trong tiến trình thay vì gọi shell.
     - Đây là lớp duy nhất giải quyết triệt để gốc rễ vì không phụ thuộc vào việc liệt kê hết mọi ký tự nguy hiểm.
  2. **Tầng 2 — Mã hóa đầu ra đúng ngữ cảnh (`Contextual Output Encoding`):**
     - Áp dụng cho các trình thông dịch không có cơ chế tham số hóa nhị phân (như LDAP filter theo `RFC 4515`, ngữ cảnh HTML/Attribute/JavaScript, hoặc ký tự đặc biệt trong tên tệp `Content-Disposition`).
     - Bắt buộc thực hiện **ngay tại bước cuối cùng sát `Sink`** theo `v5.0.0-1.1.2` (`L2`), vì mỗi `Sink` có bộ ký tự điều khiển hoàn toàn khác nhau — encode cho HTML không bảo vệ được LDAP hay SQL.
  3. **Tầng 3 — Xác thực đầu vào theo danh sách cho phép (`Positive Input Validation / Allowlist`):**
     - Thực thi ở tầng dịch vụ tin cậy phía server (`v5.0.0-2.2.2` `L1`) theo `v5.0.0-2.2.1` (`L1`): chỉ chấp nhận đúng kiểu, dải giá trị, độ dài hoặc biểu thức mẫu hợp lệ (như UUID, enum cột sắp xếp) sau khi đã chuẩn hóa duy nhất một lần (`v5.0.0-1.1.1` `L2`).
     - Validation đóng vai trò lớp phòng thủ chiều sâu và đặc biệt bắt buộc cho các thành phần **không thể tham số hóa** như tên bảng, tên cột `ORDER BY` hoặc hướng sắp xếp `ASC`/`DESC`.
     - **Tuyệt đối tránh Blocklist** *(danh sách chặn)* vì mọi trình thông dịch đều có nhiều cú pháp thay thế (mã hóa hex, ký tự xuống dòng, biến môi trường, viết hoa thường) khiến danh sách chặn luôn bị vượt qua.

## 3. Năm dạng Injection bổ sung ngoài SQL cùng Shell

- Ngoài SQL, NoSQL và OS Command được tách thành ba bài chuyên sâu tiếp theo trong Session 4, kỹ sư AppSec bắt buộc nhận diện năm họ Injection hay gặp trong doanh nghiệp dưới đây.

### 3.1 Lỗi CRLF Injection trên HTTP Header

- **Vấn đề cùng cơ chế (`CWE-93` / `CWE-113`):**
  - Giao thức HTTP/1.1 phân tách từng dòng header bằng cặp ký tự **CRLF** (`\r\n`, tức `0x0D 0x0A` hay `%0d%0a` khi URL-encode) và tách phần header khỏi body bằng hai cặp CRLF liên tiếp (`\r\n\r\n`).
  - Nếu `DocShare` đặt tên tệp hoặc đường dẫn chuyển hướng do người dùng gửi lên thẳng vào header `Location` hay `Content-Disposition` trên một reverse proxy hoặc bộ dựng phản hồi thô chưa lọc `\r\n`, chuỗi `report.pdf\r\nSet-Cookie: __Host-sid=attacker-id` sẽ tách thành một dòng `Set-Cookie` hợp lệ mới (**HTTP Response Splitting**).
- **Đối chiếu code lỗi với code vá (Node.js ESM):**

```javascript
// Lỗi: Dựng dòng header thô có chứa dữ liệu không lọc \r\n (dính CWE-93 / CWE-113)
function buildDownloadHeaderInsecure(fileName) {
  return `Content-Disposition: attachment; filename="${fileName}"`;
}

// Vá: Từ chối ký tự điều khiển (bao gồm \r, \n, ") và chỉ cho phép tập ký tự an toàn
const SAFE_FILENAME_RE = /^[A-Za-z0-9._-]{1,120}$/;

function buildDownloadHeaderSafe(fileName) {
  if (typeof fileName !== "string" || !SAFE_FILENAME_RE.test(fileName)) {
    throw new TypeError("Invalid download file name");
  }
  return `Content-Disposition: attachment; filename="${fileName}"`;
}
```

### 3.2 Lỗi LDAP Injection

- **Vấn đề cùng cơ chế (`CWE-90`, `v5.0.0-1.2.6` `L2`, `WSTG-v42-INPV-06`):**
  - Nhiều tổ chức kết nối `DocShare` với Active Directory hoặc OpenLDAP để xác thực nhân viên qua bộ lọc tìm kiếm theo cú pháp tiền tố (`RFC 4515`) như `(&(uid=<user>)(department=legal))`.
  - Khi ghép trực tiếp `username = *)(uid=*))(|(uid=*` vào chuỗi lọc, dấu `)` đóng sớm biểu thức `uid` còn ký tự đại diện `*` khớp mọi bản ghi, làm lộ toàn bộ danh sách tài khoản hoặc vượt qua bước lọc phòng ban.
- **Đối chiếu code lỗi với code vá (Node.js ESM theo `RFC 4515`):**

```javascript
// Lỗi: Ghép trực tiếp username vào bộ lọc LDAP
function buildLdapFilterInsecure(username) {
  return `(&(uid=${username})(department=legal))`;
}

// Vá: Mã hóa 5 ký tự điều khiển bắt buộc theo RFC 4515 và ký tự '/' theo OWASP LDAP Cheat Sheet
function escapeLdapFilter(value) {
  return String(value).replace(/[\\*()/\0]/g, (ch) => {
    const map = { "\\": "\\5c", "*": "\\2a", "(": "\\28", ")": "\\29", "\0": "\\00", "/": "\\2f" };
    return map[ch] ?? ch;
  });
}

function buildLdapFilterSafe(username) {
  if (typeof username !== "string" || !/^[a-zA-Z0-9._-]{1,64}$/.test(username)) {
    throw new TypeError("Invalid LDAP username");
  }
  return `(&(uid=${escapeLdapFilter(username)})(department=legal))`;
}
```

### 3.3 Lỗi XPath Injection

- **Vấn đề cùng cơ chế (`CWE-643`, `v5.0.0-1.2.7` `L2`, `WSTG-v42-INPV-09`):**
  - Khi hệ thống tra cứu metadata tài liệu lưu dạng XML bằng truy vấn `//document[owner='${user}' and id='${docId}']`, chuỗi `user = ' or '1'='1` biến điều kiện lọc thành luôn đúng tương tự SQL Injection, cho phép trích xuất toàn bộ cây XML vì XPath không có khái niệm phân quyền theo bảng.
- **Cách khắc phục:**
  - Dùng thư viện XPath hỗ trợ biến tham số biên dịch sẵn (`XPathVariableResolver` trong Java hoặc `lxml` truyền tham số biến `tree.xpath("//document[owner=$u]", u=user)` trong Python) và tránh nối chuỗi đầu vào vào biểu thức đường dẫn.

### 3.4 Lỗi Expression Language Injection

- **Vấn đề cùng cơ chế (`CWE-917`, `v5.0.0-1.3.2` `L1`):**
  - Các framework như Spring (`SpEL` — Spring Expression Language), Struts (`OGNL`) hay JSF cho phép đánh giá biểu thức động tại runtime.
  - Nếu một dịch vụ Java của `DocShare` truyền thẳng chuỗi quy tắc lọc từ người dùng vào `new SpelExpressionParser().parseExpression(userRule).getValue()` với `StandardEvaluationContext`, kẻ tấn công gửi chuỗi `T(java.lang.Runtime).getRuntime().exec("id")` để đạt RCE ngay lập tức.
- **Đối chiếu code lỗi với code vá (Java / Spring):**

```java
// Lỗi: Biên dịch trực tiếp chuỗi người dùng bằng StandardEvaluationContext (RCE qua CWE-917)
ExpressionParser parser = new SpelExpressionParser();
Object result = parser.parseExpression(userInput).getValue();

// Vá: Không đánh giá chuỗi người dùng làm SpEL; ánh xạ quy tắc qua danh sách cố định
Map<String, Predicate<Document>> allowedRules = Map.of(
    "public-only", doc -> doc.isPublic(),
    "pdf-only", doc -> "application/pdf".equals(doc.getMimeType())
);
Predicate<Document> rule = allowedRules.getOrDefault(ruleKey, doc -> false);
```

### 3.5 Lỗi Server-Side Template Injection

- **Vấn đề cùng cơ chế (`CWE-1336`, `v5.0.0-1.3.7` `L2`, `WSTG-v42-INPV-18`):**
  - **SSTI** xảy ra khi ứng dụng nối dữ liệu người dùng vào **chính chuỗi nguồn template** trước khi gọi `render()`, thay vì truyền dữ liệu vào tham số biến của một tệp template cố định.
  - Ví dụ trên dịch vụ gửi email thông báo của `DocShare` dùng Jinja2 (Python), khi người dùng đặt tên hiển thị là `{{7*7}}` mà server tự dựng chuỗi template, kết quả trả về `49` thay vì chuỗi văn bản nguyên bản `{{7*7}}`. Từ dấu hiệu đó, kẻ tấn công có thể duyệt chuỗi kế thừa đối tượng Python để thực thi lệnh hệ điều hành.
- **Đối chiếu code lỗi với code vá (Python / Jinja2):**

```python
from jinja2 import Environment, FileSystemLoader, Template

# Lỗi: Ghép dữ liệu người dùng vào chuỗi template trước khi biên dịch (CWE-1336)
def render_greeting_insecure(display_name: str) -> str:
    return Template(f"Xin chao {display_name}, tai lieu cua ban da san sang.").render()

# Vá: Tách cố định tệp template (bật autoescape) và chỉ truyền dữ liệu qua biến ngữ cảnh
env = Environment(loader=FileSystemLoader("templates"), autoescape=True)

def render_greeting_safe(display_name: str) -> str:
    return env.get_template("share_ready.html").render(display_name=display_name)
```

## 4. Tư duy phát hiện lỗi Injection của kỹ sư bảo mật

- Khi kiểm toán mã nguồn (White-box) hoặc kiểm thử qua Proxy trên môi trường cục bộ `http://127.0.0.1:3000` (Black-box), kỹ sư bảo mật dựa vào bốn tín hiệu phản ứng cốt lõi để phát hiện ranh giới Code/Data đã bị vỡ:
  1. **Tín hiệu lỗi cú pháp (`Syntax Error`):**
     - Gửi ký tự điều khiển đơn lẻ (`'`, `"`, `\`, `$(`, `{{`) làm phản hồi chuyển từ `200 OK` sang `500 Internal Server Error` hoặc trả về ngoại lệ từ bộ phân tích (SQL syntax error, LDAP filter error, TemplateSyntaxError).
  2. **Tín hiệu thay đổi hành vi logic (`Boolean / Structural Difference`):**
     - Hai đầu vào khác nhau về cú pháp nhưng tương đương logic (như `1` và `2-1`, hoặc điều kiện đúng đối chiếu điều kiện sai) làm thay đổi số bản ghi trả về hay kích thước HTTP response body.
  3. **Tín hiệu đánh giá biểu thức (`Expression Evaluation`):**
     - Chuỗi phép tính toán học như `{{7*7}}` hoặc `${7*7}` biến thành `49` trong phản hồi, chứng tỏ dữ liệu đã đi qua bộ đánh giá biểu thức hoặc template engine.
  4. **Tín hiệu trễ thời gian (`Time-based Differential`):**
     - Khi phản hồi luôn đồng nhất (Blind Injection), gọi hàm trễ trên trình thông dịch đích gây chênh lệch thời gian phản hồi có thể đo lường ổn định trên nhiều lần thử.
- **Quy tắc kiểm toán mã nguồn theo hướng `Source -> Sink`:**
  - Lập danh sách mọi `Sink` nhạy cảm trong kho mã nguồn bằng tìm kiếm tĩnh hoặc `Semgrep`, sau đó lần ngược từng biến truyền vào `Sink` xem nó có bắt nguồn từ đầu vào ngoài ranh giới tin cậy mà chưa đi qua bước tham số hóa hay mã hóa đúng ngữ cảnh hay không.

## 5. Checklist kiểm tra

- Đối chiếu trực tiếp với `OWASP ASVS v5.0.0` (`V1`, `V2`) cùng `OWASP WSTG v4.2` (`INPV`):
  - Chuẩn hóa đầu vào về dạng duy nhất đúng một lần trước bước kiểm tra và xử lý (`v5.0.0-1.1.1` `L2`).
  - Thực hiện output encoding hoặc escaping sát ngay trước `Sink` theo đúng ngữ cảnh trình thông dịch đích (`v5.0.0-1.1.2` `L2`, `v5.0.0-1.2.1` `L1`).
  - Tham số hóa toàn bộ truy vấn cơ sở dữ liệu SQL, HQL, NoSQL và Cypher (`v5.0.0-1.2.4` `L1`, `WSTG-v42-INPV-05`).
  - Bảo vệ mọi lời gọi hệ điều hành bằng mảng tham số không qua shell (`v5.0.0-1.2.5` `L1`, `WSTG-v42-INPV-12`).
  - Mã hóa ký tự đặc biệt hoặc tham số hóa cho truy vấn LDAP (`v5.0.0-1.2.6` `L2`, `WSTG-v42-INPV-06`) và XPath (`v5.0.0-1.2.7` `L2`, `WSTG-v42-INPV-09`).
  - Không truyền dữ liệu người dùng vào `eval()`, bộ đánh giá biểu thức động (`v5.0.0-1.3.2` `L1`) hay chuỗi mã nguồn template (`v5.0.0-1.3.7` `L2`, `WSTG-v42-INPV-18`).
  - Áp dụng positive validation theo allowlist tại tầng dịch vụ tin cậy phía server, không dựa vào kiểm tra phía client (`v5.0.0-2.2.1` `L1`, `v5.0.0-2.2.2` `L1`).

## 6. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn cho `DocShare` (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh và bài kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 6.1 Bài tập 1: Vá đồng thời ba điểm Sink trên dịch vụ chia sẻ tài liệu

- **Mục tiêu:**
  - Áp dụng đúng biện pháp bảo vệ theo ngữ cảnh cho ba trình thông dịch khác nhau (HTTP Header, LDAP Filter, SQL `ORDER BY`) trên cùng một module Node.js ESM của `DocShare`.
- **Bối cảnh dữ liệu:**
  - Module xuất báo cáo cục bộ của `DocShare` có ba hàm đang bị lỗi ghép chuỗi:
    1. Tạo giá trị header `Content-Disposition` từ `fileName` người dùng truyền lên.
    2. Tạo bộ lọc LDAP tra cứu nhân sự `(&(uid=<user>)(status=active))`.
    3. Chọn mệnh đề `ORDER BY` cho truy vấn danh sách tài liệu theo `sortBy` và `sortDir`.
- **Yêu cầu thực hiện:**
  1. Viết lại cả ba hàm theo đúng tầng phòng thủ ưu tiên (allowlist chặt cho tên tệp và cột `ORDER BY`, escape `RFC 4515` cho LDAP).
  2. Viết bộ kiểm thử tự chứa bằng `node:test` chứng minh cả ba hàm đều chấp nhận đầu vào hợp lệ và chặn payload tiêm CRLF (`\r\n`), LDAP (`*)(uid=*))`) cùng SQL `ORDER BY` (`created_at; DROP TABLE documents`).
- **Tiêu chí tự kiểm chứng:**
  - Lệnh `node --test` chạy xanh 100% và không có ký tự điều khiển nào thoát ra ngoài ngữ cảnh dữ liệu.

<details>
<summary>Gợi ý lời giải</summary>

- **Phiên bản Node.js ESM kèm `node:test` tự chứa:**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const SAFE_FILE_RE = /^[A-Za-z0-9._-]{1,100}$/;
const SORT_COLUMNS = new Map([
  ["created", "created_at"],
  ["title", "title"],
  ["size", "file_size_bytes"],
]);
const SORT_DIRS = new Map([
  ["asc", "ASC"],
  ["desc", "DESC"],
]);

function buildContentDisposition(fileName) {
  if (typeof fileName !== "string" || !SAFE_FILE_RE.test(fileName)) {
    throw new TypeError("Invalid file name");
  }
  return `attachment; filename="${fileName}"`;
}

function escapeLdapFilter(value) {
  return String(value).replace(/[\\*()\0]/g, (ch) => {
    const table = { "\\": "\\5c", "*": "\\2a", "(": "\\28", ")": "\\29", "\0": "\\00" };
    return table[ch];
  });
}

function buildLdapUserFilter(uid) {
  if (typeof uid !== "string" || uid.length === 0 || uid.length > 64) {
    throw new TypeError("Invalid uid");
  }
  return `(&(uid=${escapeLdapFilter(uid)})(status=active))`;
}

function buildSafeOrderBy(sortBy, sortDir) {
  if (typeof sortBy !== "string" || typeof sortDir !== "string") {
    throw new TypeError("Invalid sort parameters");
  }
  const column = SORT_COLUMNS.get(sortBy);
  const direction = SORT_DIRS.get(sortDir.toLowerCase());
  if (!column || !direction) {
    throw new TypeError("Invalid sort parameters");
  }
  return `ORDER BY ${column} ${direction}`;
}

describe("DocShare multi-sink injection defenses", () => {
  it("chấp nhận đầu vào hợp lệ cho cả ba sink", () => {
    assert.equal(buildContentDisposition("q4-report.pdf"), 'attachment; filename="q4-report.pdf"');
    assert.equal(buildLdapUserFilter("alice.nguyen"), "(&(uid=alice.nguyen)(status=active))");
    assert.equal(buildSafeOrderBy("created", "desc"), "ORDER BY created_at DESC");
  });

  it("chặn CRLF trên header, chặn tiêm SQL và chặn prototype key trên ORDER BY", () => {
    assert.throws(() => buildContentDisposition("a.pdf\r\nSet-Cookie: sid=1"), TypeError);
    assert.throws(() => buildSafeOrderBy("created_at; DROP TABLE documents", "ASC"), TypeError);
    assert.throws(() => buildSafeOrderBy("constructor", "constructor"), TypeError);
    assert.throws(() => buildSafeOrderBy("toString", "asc"), TypeError);
  });

  it("thoát ký tự điều khiển RFC 4515 trên bộ lọc LDAP", () => {
    const filter = buildLdapUserFilter("*)(uid=*))(|(uid=*");
    assert.equal(filter, "(&(uid=\\2a\\29\\28uid=\\2a\\29\\29\\28|\\28uid=\\2a)(status=active))");
  });
});
```

</details>

### 6.2 Bài tập 2: Viết luật Semgrep phát hiện Sink nối chuỗi trong mã nguồn

- **Mục tiêu:**
  - Chuyển hóa tư duy nhận diện `Source -> Sink` thành quy tắc kiểm tra tĩnh tự động chạy trên CI/CD để chặn hồi quy lỗ hổng Injection.
- **Bối cảnh dữ liệu:**
  - Nhóm phát triển `DocShare` muốn chặn ngay ở bước Pull Request mọi đoạn mã JavaScript truyền template literal có nội suy biến vào `db.query(...)` hoặc `child_process.exec(...)`.
- **Yêu cầu thực hiện:**
  1. Viết một file cấu hình luật `Semgrep` định dạng YAML hợp lệ phát hiện mẫu gọi `db.query(...)` và `exec(...)` có nội suy template literal, gắn metadata `cwe` cùng `owasp` tương ứng.
  2. Viết một đoạn mã kiểm thử nhỏ kèm chú thích `// ruleid:` và `// ok:` để chứng minh luật báo đúng dòng nối chuỗi và không báo giả trên truy vấn tham số hóa (`WHERE owner_id = $1`) hoặc `execFile`.
- **Tiêu chí tự kiểm chứng:**
  - File YAML vượt qua kiểm tra cú pháp chuẩn, metadata ánh xạ đúng `CWE-89` / `CWE-78` và phân biệt rõ mẫu lỗi với mẫu an toàn.

<details>
<summary>Gợi ý lời giải</summary>

- **Cấu hình luật Semgrep (YAML):**

```yaml
rules:
  - id: docshare-js-sql-template-concat
    languages: [javascript, typescript]
    severity: ERROR
    message: "Không nội suy biến trực tiếp vào db.query(). Hãy dùng truy vấn tham số hóa ($1, $2)."
    metadata:
      cwe: "CWE-89: Improper Neutralization of Special Elements used in an SQL Command"
      owasp: "A05:2025 - Injection"
      asvs: "v5.0.0-1.2.4"
    patterns:
      - pattern: $DB.query(`...${$VAR}...`, ...)
      - pattern-not: $DB.query("...", ...)

  - id: docshare-js-shell-exec-template
    languages: [javascript, typescript]
    severity: ERROR
    message: "Không gọi exec() với chuỗi nội suy biến. Hãy chuyển sang execFile() với mảng argv và shell: false."
    metadata:
      cwe: "CWE-78: Improper Neutralization of Special Elements used in an OS Command"
      owasp: "A05:2025 - Injection"
      asvs: "v5.0.0-1.2.5"
    pattern-either:
      - pattern: exec(`...${$VAR}...`, ...)
      - pattern: child_process.exec(`...${$VAR}...`, ...)
```

- **Đoạn mã đối chiếu `ruleid` với `ok`:**

```javascript
import { exec, execFile } from "node:child_process";

export async function sampleCases(db, userId, fileId) {
  // ruleid: docshare-js-sql-template-concat
  await db.query(`SELECT id FROM documents WHERE owner_id = '${userId}'`);

  // ok: docshare-js-sql-template-concat
  await db.query("SELECT id FROM documents WHERE owner_id = $1", [userId]);

  // ruleid: docshare-js-shell-exec-template
  exec(`pdftoppm -png uploads/${fileId}.pdf previews/${fileId}`);

  // ok: docshare-js-shell-exec-template
  execFile("pdftoppm", ["-png", "--", `uploads/${fileId}.pdf`, `previews/${fileId}`], { shell: false });
}
```

</details>

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A05:2025 Injection](https://owasp.org/Top10/2025/A05_2025-Injection/)
- [OWASP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [OWASP LDAP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html)
- [OWASP ASVS v5.0.0 Official Repository](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/)
- [Semgrep Documentation](https://semgrep.dev/docs/)

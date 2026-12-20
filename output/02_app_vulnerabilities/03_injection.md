# Lỗ hổng Injection

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Ứng dụng nối trực tiếp dữ liệu người dùng nhập vào câu truy vấn cơ sở dữ liệu, lệnh hệ điều hành hoặc chuỗi mẫu (template), khiến hệ thống bên dưới hiểu nhầm dữ liệu đó thành mã lệnh để thực thi.
- **Nguyên nhân gốc** của mọi lỗi **Injection** là trộn lẫn dữ liệu không tin cậy *(Untrusted Data)* trực tiếp vào chuỗi chỉ thị thực thi *(Code, Query, Command hoặc Template)* trước khi gửi tới **interpreter** *(trình thông dịch — bộ máy đọc và thực thi câu lệnh như cơ sở dữ liệu SQL/NoSQL, trình shell `/bin/sh` hay template engine)*.
- Khi thiếu cơ chế tách biệt kênh dữ liệu khỏi kênh lệnh như **parameterized query** *(truy vấn tham số hóa — cơ chế gửi khung câu lệnh cố định tách riêng hoàn toàn khỏi giá trị dữ liệu đầu vào)*, các ký tự điều khiển như dấu nháy đơn SQL hay **shell metacharacter** *(ký tự đặc biệt của trình shell như `;`, `&&`, `|`, `$(...)` dùng để tách hoặc nối thêm lệnh hệ điều hành)* sẽ bị trình thông dịch diễn giải thành chỉ thị mới thay vì văn bản thuần.
- **Ví dụ thực tế nhanh:**
  - Giả sử chức năng tìm kiếm sản phẩm ghép thẳng từ khóa `q` vào câu SQL `SELECT id, name, category FROM products WHERE is_public = 1 AND name LIKE '%<q>%'`.
  - Khi người dùng gửi chuỗi `' OR '1'='1' --`, dấu nháy đơn đóng sớm chuỗi `LIKE`, điều kiện `OR '1'='1'` biến toàn bộ mệnh đề `WHERE` thành luôn đúng, còn `--` biến phần đuôi `%'` thành chú thích bị bỏ qua.
  - Kết quả là cơ sở dữ liệu bỏ qua điều kiện `is_public = 1` và trả ra toàn bộ sản phẩm nội bộ chưa công bố.
- **Tác động thực tế khi làm sai:**
  - Đọc trái phép, sửa đổi hoặc xóa toàn bộ dữ liệu trong cơ sở dữ liệu SQL cùng NoSQL (thông tin khách hàng, bảng băm mật khẩu, dữ liệu tài chính).
  - Vượt qua cơ chế kiểm tra đăng nhập mà không cần biết mật khẩu hợp lệ.
  - Thực thi lệnh hệ điều hành từ xa *(Remote Code Execution — RCE)* với quyền của tiến trình ứng dụng, mở đường chiếm quyền kiểm soát máy chủ hoặc đánh cắp biến môi trường cùng khóa truy cập cloud.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A05:2025` — Injection, giảm từ vị trí `#3` ở bản 2021 xuống `#5` ở bản 2025 nhưng vẫn trải rộng trên 37 mã CWE và ghi nhận số lượng CVE cao nhất).
  - `CWE-89` (SQL Injection), `CWE-943` (NoSQL Injection), `CWE-78` (OS Command Injection), `CWE-88` (Argument Injection), `CWE-1336` (Server-Side Template Injection).
  - `OWASP ASVS 5.0` (`V1.1.1`, `V1.1.2`, `V1.2.4`, `V1.2.5`, `V1.3.2`, `V1.3.7` thuộc Chương V1 Encoding and Sanitization cùng `V2.2.1`, `V2.2.2`, `V2.2.3` thuộc Chương V2 Validation and Business Logic).

## 2. Cơ chế hoạt động

- Mọi lỗi Injection đều đi theo luồng dữ liệu `Source → Sanitizer → Sink`:
  - **Source:**
    - Dữ liệu đến từ bên ngoài ranh giới tin cậy như query string, request body JSON, HTTP header, cookie hoặc dữ liệu từng lưu trong database nhưng xuất phát từ người dùng.
  - **Sanitizer / Parameterization:**
    - Bước tách bạch kênh dữ liệu khỏi kênh lệnh (Parameterized Query, mảng tham số `execFile`, hằng số template tĩnh) kết hợp xác thực định dạng theo allowlist.
  - **Sink:**
    - Trình thông dịch đích nhận chỉ thị thực thi như database engine, OS shell `/bin/sh` hoặc server-side template engine.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Client)"]
        Input["Untrusted Input<br/>(Query / JSON / Header)"]
    end

    subgraph AppZone["Trusted App Zone (Node.js Backend)"]
        Unsafe["Nối chuỗi trực tiếp<br/>(String Concatenation)"]
        Safe["Tách kênh Code và Data<br/>(Parameterized / Allowlist / Static Template)"]
    end

    subgraph DataZone["Interpreter / Data Zone"]
        BadSink["Interpreter hiểu nhầm thành Code<br/>(SQLi / NoSQLi / Command / SSTI)"]
        GoodSink["Interpreter chỉ xử lý như Data<br/>(WHERE name = ? / execFile array)"]
    end

    Input -->|"1a. Không tham số hóa"| Unsafe
    Unsafe -->|"2a. Trộn Data vào Code"| BadSink
    Input -->|"1b. Validate kiểu + Allowlist"| Safe
    Safe -->|"2b. Truyền qua kênh tham số"| GoodSink

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Input fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Unsafe fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Safe fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style BadSink fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style GoodSink fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.1 SQL Injection

- **Vấn đề cần giải quyết:**
  - Ứng dụng thường cần tìm kiếm, lọc hoặc sắp xếp dữ liệu động theo từ khóa và cột người dùng chọn.
  - Nếu ghép trực tiếp chuỗi đầu vào vào câu SQL, các ký tự điều khiển như dấu nháy đơn `'`, dấu chú thích `--` hoặc `/* */` sẽ thoát khỏi chuỗi văn bản ban đầu để viết tiếp mệnh đề SQL mới, dẫn tới rò rỉ hoặc thay đổi dữ liệu ngoài phạm vi cho phép.
- **Cách hoạt động từng bước:**
  - **Phân loại 3 nhóm kỹ thuật SQL Injection:**
    - **In-band SQLi *(trích xuất trực tiếp trên cùng kênh HTTP response)*:**
      - **Error-based** dựa vào thông báo lỗi chi tiết từ database để lộ tên bảng, tên cột hoặc phiên bản hệ quản trị.
      - **UNION-based** ghép thêm mệnh đề `UNION SELECT` có cùng số lượng cùng kiểu cột tương thích nhằm nối bản ghi từ bảng nhạy cảm khác (như bảng `users`) vào kết quả trả về.
    - **Blind SQLi *(khai thác mù — ứng dụng không in lỗi cũng không trả dữ liệu truy vấn trực tiếp ra response)*:**
      - **Boolean-based** chèn biểu thức điều kiện đúng/sai rồi quan sát sự thay đổi trạng thái HTTP hoặc nội dung trang để suy đoán từng ký tự.
      - **Time-based** chèn hàm gây trễ có điều kiện (như `pg_sleep`, `SLEEP` hoặc `WAITFOR DELAY`) rồi đo chênh lệch thời gian phản hồi để rút trích dữ liệu.
    - **Second-order SQLi *(khai thác bậc hai)*:**
      - Dữ liệu ban đầu được chèn an toàn vào database qua parameterized query (ví dụ tên người dùng lúc đăng ký tài khoản).
      - Ở chức năng khác (như xuất báo cáo, đổi mật khẩu hoặc job chạy nền), ứng dụng đọc lại giá trị đó từ database rồi tin tưởng là dữ liệu sạch để nối chuỗi vào câu SQL thứ hai, kích hoạt lỗi muộn.
  - **Cơ chế tách kênh cùng giới hạn với mệnh đề `ORDER BY`:**
    - **Parameterized Query** *(còn gọi là Prepared Statement)* gửi khung câu SQL có chỗ trống (dạng `?` trên SQLite/MySQL hoặc `WHERE id = $1` trên PostgreSQL) tới database biên dịch trước, rồi mới truyền giá trị đầu vào ở bước riêng nên dữ liệu không thể biến thành cú pháp lệnh.
    - Cơ chế bind parameter chỉ áp dụng cho **giá trị dữ liệu** (trong `WHERE`, `VALUES`, `LIMIT`), không áp dụng được cho **định danh cấu trúc** như tên bảng, tên cột sau `ORDER BY` hoặc hướng sắp xếp (`ASC`, `DESC`).
    - Nếu viết `ORDER BY ?` rồi bind chuỗi `"name"`, database sẽ hiểu `"name"` là một chuỗi hằng cố định chứ không sắp xếp theo cột `name`.
    - Do đó, tên cột `ORDER BY` không thể xử lý bằng hàm escape chuỗi thông thường mà bắt buộc ánh xạ đầu vào qua bảng **allowlist tĩnh** *(danh sách giá trị hợp lệ cố định định nghĩa sẵn trên server)*, đồng thời thoát các ký tự đại diện **wildcard** (`%`, `_`) trong mệnh đề `LIKE`.
- **Ví dụ minh họa cụ thể:**
  - Xét endpoint `GET /api/products?q=...&sort=...` ghép trực tiếp biến vào chuỗi SQL:
  - **Khi đầu vào bình thường (`q=USB`, `sort=name`):**

    ```sql
    SELECT id, name, category FROM products
    WHERE is_public = 1 AND name LIKE '%USB%' ORDER BY name
    ```

    - Database chỉ trả các sản phẩm công khai (`is_public = 1`) có tên chứa `USB`, sắp xếp theo cột `name`.
  - **Khi đầu vào chứa payload (`q=' OR '1'='1' --`):**

    ```sql
    SELECT id, name, category FROM products
    WHERE is_public = 1 AND name LIKE '%' OR '1'='1' --%' ORDER BY id
    ```

    - Dấu `'` đóng sớm chuỗi `LIKE '%'`, cụm `OR '1'='1'` biến điều kiện lọc thành `(is_public = 1 AND name LIKE '%') OR ('1'='1')` luôn đúng với mọi dòng (do toán tử `AND` ưu tiên cao hơn `OR`), còn `--` chú thích bỏ phần `%' ORDER BY id` phía sau.
    - Toàn bộ sản phẩm nội bộ có `is_public = 0` bị lộ ra response.
  - **Khi dùng Parameterized Query kết hợp allowlist cho `ORDER BY`:**

    ```sql
    -- Khung SQL cố định với tên cột "name" lấy từ Map tĩnh phía server
    SELECT id, name, category FROM products
    WHERE is_public = 1 AND name LIKE ? ESCAPE '\' ORDER BY name ASC
    -- Tham số bind riêng: "%' OR '1'='1' --%"
    ```

    - Database tìm chính xác sản phẩm có tên chứa chuỗi ký tự `' OR '1'='1' --` theo đúng nghĩa đen nên không khớp bản ghi nào và trả về mảng rỗng `[]`.

### 2.2 NoSQL Injection

- **Vấn đề cần giải quyết:**
  - Các cơ sở dữ liệu phi quan hệ dạng tài liệu *(document database)* như MongoDB không dùng cú pháp SQL, nhưng lại hỗ trợ lọc bằng đối tượng JSON chứa các **query operator** *(toán tử truy vấn bắt đầu bằng dấu `$` như `$ne`, `$gt`, `$regex`)*.
  - Nếu backend đưa thẳng dữ liệu JSON từ client vào bộ lọc truy vấn mà không ép kiểu nguyên thủy (`string`), kẻ tấn công có thể chèn đối tượng toán tử để thay đổi logic điều kiện và vượt qua đăng nhập.
- **Cách hoạt động từng bước:**
  - **Query Operator Injection *(chèn toán tử truy vấn)*:**
    - Trình phân tích JSON phía backend (`JSON.parse` hoặc `express.json()`) tự động giữ nguyên kiểu object khi client gửi đối tượng JSON lồng nhau thay cho chuỗi văn bản.
    - Khi đối tượng này đi thẳng vào hàm lọc như `users.findOne({ username: body.username, password: body.password })`, bộ máy cơ sở dữ liệu diễn giải các khóa bắt đầu bằng `$`:
      - `{"$ne": null}` *(not equal — khác rỗng)* khớp mọi bản ghi có trường khác `null`, bỏ qua bước đối chiếu mật khẩu thật.
      - `{"$gt": ""}` *(greater than — lớn hơn chuỗi rỗng)* khớp mọi chuỗi ký tự khác rỗng theo thứ tự từ điển.
      - `{"$regex": "^a"}` *(so khớp biểu thức chính quy)* cho phép dò từng ký tự đầu của mật khẩu hoặc token khôi phục tài khoản qua nhiều request liên tiếp.
  - **Thực thi JavaScript trong truy vấn:**
    - Một số tính năng truy vấn phía máy chủ cơ sở dữ liệu như toán tử `$where` cho phép đánh giá biểu thức JavaScript trực tiếp trên từng **document** *(bản ghi tài liệu JSON trong collection)*.
    - Nếu ghép chuỗi đầu vào vào biểu thức `$where`, dữ liệu người dùng có thể làm thay đổi biểu thức điều kiện hoặc gây tiêu hao CPU kéo dài trên máy chủ database.
- **Ví dụ minh họa cụ thể:**
  - Xét endpoint `POST /api/nosql-login` nhận JSON body mà không kiểm tra kiểu dữ liệu của `password`:
  - **Payload JSON kẻ tấn công gửi lên:**

    ```json
    {
      "username": "admin",
      "password": {
        "$ne": null
      }
    }
    ```

  - **Bộ lọc thực tế đi vào hàm truy vấn:**

    ```javascript
    // Backend kỳ vọng password là chuỗi, nhưng thực tế truyền nguyên đối tượng toán tử
    users.findOne({
      username: "admin",
      password: { $ne: null }
    });
    ```

  - Database tìm bản ghi có `username` bằng `"admin"` và trường `password` không phải `null`.
  - Do tài khoản `admin` có lưu chuỗi mật khẩu nên điều kiện khớp ngay lập tức và trả về bản ghi `admin` mà kẻ tấn công không cần biết mật khẩu.
  - **Cách chặn đúng:**
    - Ép kiểm tra `typeof body.username === "string" && typeof body.password === "string"` trước khi truy vấn (trả `400 Bad Request` khi nhận object), chỉ tra cứu bản ghi theo `username` rồi xác minh mật khẩu bằng hàm băm mật mã trên server.

### 2.3 OS Command Injection

- **Vấn đề cần giải quyết:**
  - Khi backend cần gọi công cụ hệ thống (như tra cứu DNS, xử lý ảnh hoặc chuyển đổi tệp), việc khởi chạy tiến trình qua lớp trình shell trung gian kèm nối chuỗi dữ liệu người dùng cho phép kẻ tấn công chèn thêm lệnh hệ điều hành mới chạy ngay bằng quyền của tiến trình ứng dụng.
- **Cách hoạt động từng bước:**
  - **Gọi tiến trình qua lớp shell trung gian:**
    - Khi Node.js gọi `child_process.exec` hoặc `execSync`, runtime khởi chạy `/bin/sh -c "<command>"` trên Unix (hoặc `cmd.exe /c` trên Windows) để phân tích toàn bộ chuỗi lệnh.
    - Trình shell nhận diện và tách lệnh dựa trên các **shell metacharacter**:
      - `;` tách hai lệnh chạy tuần tự không phụ thuộc kết quả.
      - `&&` cùng `||` nối lệnh có điều kiện theo mã thoát thành công hoặc thất bại của lệnh trước.
      - `|` *(pipe)* chuyển đầu ra chuẩn *(stdout)* của lệnh trước làm đầu vào cho lệnh kế tiếp.
      - `` `...` `` cùng `$(...)` kích hoạt **command substitution** *(thực thi lệnh con bên trong rồi thế kết quả vào dòng lệnh chính)*.
      - Ký tự xuống dòng (`\n`, mã hóa URL `%0a`) phân tách câu lệnh tương đương dấu `;` trên nhiều trình shell.
  - **Argument Injection *(chèn cờ tùy chọn dòng lệnh)*:**
    - Ngay cả khi ứng dụng đã ngừng dùng shell và gọi trực tiếp chương trình qua `execFile` với mảng tham số (`shell: false`), đầu vào bắt đầu bằng dấu `-` hoặc `--` vẫn có thể bị chương trình đích phân tích thành cờ tùy chọn thay vì đối số dữ liệu.
    - Phòng chống toàn diện yêu cầu ưu tiên dùng API gốc của ngôn ngữ (như `node:dns/promises`). Khi buộc phải gọi binary ngoài, kết hợp `execFile` với `shell: false`, truyền mảng tham số tách biệt, chèn dấu kết thúc tùy chọn `--` (theo chuẩn POSIX báo mọi đối số đứng sau là dữ liệu vị trí) cùng regex allowlist cấm ký tự `-` ở đầu chuỗi.
- **Ví dụ minh họa cụ thể:**
  - **Trường hợp 1 — OS Command Injection qua `/bin/sh -c`:**
    - Giả sử backend chạy ``exec(`nslookup ${host}`)`` và client gửi `host=127.0.0.1; id`.
    - Chuỗi lệnh thực tế đi vào trình shell:

      ```bash
      /bin/sh -c "nslookup 127.0.0.1; id"
      ```

    - Trình shell gặp dấu `;` nên tách chuỗi thành 2 lệnh độc lập: chạy `nslookup 127.0.0.1`, sau đó chạy tiếp lệnh `id` và trả thông tin UID/GID của tiến trình server về cho client.
  - **Trường hợp 2 — Argument Injection dù đã tắt shell:**
    - Giả sử backend gọi `execFile("curl", [targetArg], { shell: false })` nhưng không chèn `--` và không chặn dấu `-` đầu chuỗi.
    - Nếu client gửi `--output=/tmp/demo.txt` (hoặc cờ `-o`, `--config=...`), chương trình đích hiểu đó là cờ ghi tệp cấu hình thay vì dữ liệu vị trí.
    - Khi đổi sang `execFile(binaryPath, ["--", targetArg], { shell: false })` kèm allowlist cấm dấu `-` ở đầu chuỗi, chương trình đích luôn xem `targetArg` là dữ liệu thuần.

### 2.4 Server-Side Template Injection

- **Vấn đề cần giải quyết:**
  - Ứng dụng thường dùng **template engine** *(bộ máy kết xuất mẫu phía server như Handlebars, EJS, Pug, Nunjucks)* để tạo email, hóa đơn hoặc trang HTML có chèn thông tin khách hàng.
  - Nếu ứng dụng ghép trực tiếp dữ liệu người dùng vào **chuỗi nguồn template** trước khi biên dịch thay vì truyền qua biến dữ liệu, bộ máy mẫu sẽ đánh giá dữ liệu đó thành mã thực thi ngay trên máy chủ.
- **Cách hoạt động từng bước:**
  - **Sự khác biệt cốt lõi giữa nguồn mẫu với dữ liệu ngữ cảnh:**
    - Cách dùng đúng đặt cấu trúc template ở tệp hoặc hằng số tĩnh cố định phía server, còn dữ liệu người dùng chỉ truyền vào đối tượng **context data** *(dữ liệu ngữ cảnh điền vào chỗ trống)* kèm **auto-escaping** *(tự động mã hóa ký tự HTML đặc biệt như `<`, `>`, `&` thành thực thể an toàn)*.
    - Cách dùng sai cho phép người dùng quyết định chuỗi template hoặc nối chuỗi đầu vào trước bước biên dịch (`compile`, `renderString`, `new Function`), khiến engine đánh giá mọi biểu thức cú pháp mẫu (`{{...}}`, `<%= ... %>`, `${...}`).
  - **Leo thang lên thực thi mã:**
    - Kẻ tấn công thường thử chèn biểu thức tính toán đơn giản như `${7 * 7}` hoặc `{{7*7}}` để xác minh phản hồi có trả ra `49` hay không.
    - Sau khi xác nhận lỗi, kẻ tấn công lần theo **prototype chain** *(chuỗi kế thừa đối tượng cùng thuộc tính `constructor` trong runtime)* nhằm thoát khỏi ngữ cảnh cô lập của template engine, truy cập đối tượng toàn cục (như `process` trong Node.js) và thực thi mã tùy ý trên máy chủ.
- **Ví dụ minh họa cụ thể:**
  - Giả sử client gửi chuỗi `displayName = "${7 * 7} - ${process.version}"`:
  - **Cách biên dịch sai (nối đầu vào trực tiếp vào chuỗi mẫu động):**

    ```javascript
    // Sai: chuỗi mẫu bị ghép thẳng từ input rồi biên dịch thành hàm thực thi
    const renderFn = new Function("return `Xin chao " + displayName + "`;");
    renderFn();
    // Kết quả bị chạy mã trên server: "Xin chao 49 - v24..."
    ```

  - **Cách dùng đúng (template tĩnh cố định trên server, truyền dữ liệu qua context có escape):**

    ```javascript
    // Đúng: cấu trúc mẫu là hằng số tĩnh, input chỉ đi vào biến context đã escape HTML
    const renderWelcome = (name) => `<p>Xin chao ${escapeHtml(name)}</p>`;
    renderWelcome(displayName);
    // Kết quả giữ nguyên văn bản thuần: "<p>Xin chao ${7 * 7} - ${process.version}</p>"
    ```

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Ứng dụng thử nghiệm cục bộ chạy tại `http://127.0.0.1:3213` chứa 4 endpoint thiếu lớp tách bạch dữ liệu khỏi chỉ thị thực thi:
    - `GET /api/products` nối thẳng tham số `q` cùng `sort` vào chuỗi SQL.
    - `POST /api/nosql-login` chấp nhận nguyên đối tượng JSON từ request body vào hàm lọc tài liệu kiểu MongoDB mà không kiểm tra kiểu `string`.
    - `GET /api/diagnostics/dns` gọi `child_process.exec` với chuỗi lệnh ghép trực tiếp tham số `host`.
    - `POST /api/email-preview` biên dịch trực tiếp chuỗi `template` do client gửi lên thành hàm JavaScript bằng `new Function`.
- **Trình tự kiểm chứng minh họa trên môi trường cục bộ (`http://127.0.0.1:3213`):**
  1. **Kiểm chứng SQL Injection (`CWE-89`):**
     - Truy vấn bình thường chỉ trả sản phẩm có cờ `is_public = 1`.
     - Gửi chuỗi chèn mệnh đề `' OR '1'='1' --` (đóng chuỗi `LIKE` rồi chú thích bỏ phần `%'` còn lại) để bỏ qua điều kiện `is_public = 1`, hoặc chèn `UNION SELECT` đọc dữ liệu từ bảng `users` nội bộ:

     ```bash
     # Vượt điều kiện lọc sản phẩm công khai (lộ cả bản ghi is_public = 0)
     curl -G "http://127.0.0.1:3213/api/products" \
       --data-urlencode "q=' OR '1'='1' --"

     # Ghép truy vấn UNION SELECT đọc bảng users nội bộ
     curl -G "http://127.0.0.1:3213/api/products" \
       --data-urlencode "q=' UNION SELECT id, username, role FROM users --"
     ```

  2. **Kiểm chứng NoSQL Injection (`CWE-943`):**
     - Thay vì gửi chuỗi mật khẩu, client gửi đối tượng chứa toán tử `$ne` trong JSON body để khớp bản ghi tài khoản `admin` có mật khẩu khác `null`:

     ```bash
     curl -i -X POST "http://127.0.0.1:3213/api/nosql-login" \
       -H "Content-Type: application/json" \
       -d '{"username":"admin","password":{"$ne":null}}'
     ```

     - Server lỗi trả mã `200 OK` kèm trạng thái đăng nhập thành công với quyền `admin`.
  3. **Kiểm chứng OS Command Injection (`CWE-78`):**
     - Gửi ký tự phân tách lệnh `;` kèm lệnh kiểm tra định danh người dùng `id` trên máy chủ cục bộ:

     ```bash
     curl -G "http://127.0.0.1:3213/api/diagnostics/dns" \
       --data-urlencode "host=127.0.0.1; id"
     ```

     - Do chuỗi lệnh đi qua `/bin/sh -c`, shell thực thi nối tiếp lệnh `id` và trả thông tin UID/GID của tiến trình ứng dụng trong response JSON.
  4. **Kiểm chứng Server-Side Template Injection (`CWE-1336`):**
     - Gửi biểu thức kiểm chứng `${7 * 7}` cùng thuộc tính môi trường runtime `process.version` vào chuỗi mẫu:

     ```bash
     curl -i -X POST "http://127.0.0.1:3213/api/email-preview" \
       -H "Content-Type: application/json" \
       -d '{"template":"Xin chao ${7 * 7} - runtime ${process.version}"}'
     ```

     - Thay vì trả nguyên văn chuỗi nhập vào, server đánh giá biểu thức và phản hồi kết quả `Xin chao 49 - runtime v24...`, xác nhận mã JavaScript đã chạy trực tiếp trên server.
- **Kỹ thuật vượt bộ lọc yếu:**
  - **Vượt blacklist từ khóa hoặc ký tự:**
    - Bộ lọc tự viết cố xóa khoảng trắng, dấu `;` hoặc chuỗi `SELECT` thường dễ bị vượt bằng comment SQL thay khoảng trắng (`UNION/**/SELECT`), viết hoa xen kẽ (`SeLeCt`), ký tự xuống dòng mã hóa URL (`%0a`), cú pháp thay thế lệnh `$(id)` thay cho `; id`, hoặc mã hóa hai lần *(double URL encoding)* khi tầng WAF giải mã một lần còn ứng dụng giải mã thêm lần nữa.
  - **Ngộ nhận dùng ORM là tự động an toàn:**
    - Các thư viện ORM (Sequelize, Prisma, TypeORM) chỉ sinh truy vấn có tham số khi dùng đúng phương thức builder chuẩn.
    - Ứng dụng vẫn dính SQLi ngay lập tức khi lập trình viên nối chuỗi vào hàm truy vấn thô như `sequelize.query("SELECT * FROM users WHERE name = '" + q + "'")`, `prisma.$queryRawUnsafe(...)`, hoặc truyền thẳng tham số người dùng vào tùy chọn `order` / tên cột.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3213`, không cần cài gói ngoài):**

```javascript
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import { exec } from "node:child_process";
import { json } from "node:stream/consumers";

const db = new DatabaseSync(":memory:");
db.exec(`CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, is_public INTEGER);
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT);
  INSERT INTO products VALUES (1,'USB Security Key','hardware',1),(2,'Audit Checklist Book','books',1),(3,'Unreleased Enterprise Prototype','internal',0);
  INSERT INTO users VALUES (101,'admin','superadmin'),(102,'alice','member');`);
const nosqlUsers = [
  { username: "admin", password: "AdminLocalDemoPassword2026!", role: "superadmin" },
  { username: "alice", password: "AliceLocalDemoPassword2026!", role: "member" }
];
const sendJson = (res, status, data) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
};
// Mô phỏng bộ lọc NoSQL đánh giá toán tử $ne / $gt / $regex từ đối tượng JSON
const matchesMongoFilter = (doc, filter) => Object.entries(filter).every(([k, exp]) => {
  const val = doc[k];
  if (exp && typeof exp === "object" && !Array.isArray(exp)) {
    return !("$ne" in exp && val === exp.$ne) && !("$gt" in exp && !(val > exp.$gt))
      && !("$regex" in exp && !new RegExp(exp.$regex).test(String(val)));
  }
  return val === exp;
});

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1:3213");

  // Lỗi 1 (SQLi): Nối thẳng tham số q cùng sort vào chuỗi SQL và lộ lỗi DB
  if (url.pathname === "/api/products" && req.method === "GET") {
    const sql = `SELECT id, name, category FROM products WHERE is_public = 1 AND name LIKE '%${url.searchParams.get("q") || ""}%' ORDER BY ${url.searchParams.get("sort") || "id"}`;
    try { return sendJson(res, 200, { queryExecuted: sql, items: db.prepare(sql).all() }); }
    catch (err) { return sendJson(res, 500, { error: err.message }); }
  }

  // Lỗi 2 (NoSQLi): Truyền thẳng body từ JSON vào bộ lọc mà không ép kiểu string
  if (url.pathname === "/api/nosql-login" && req.method === "POST") {
    const body = await json(req).catch(() => null);
    if (!body || typeof body !== "object" || Array.isArray(body)) return sendJson(res, 400, { error: "Invalid JSON" });
    const matched = nosqlUsers.find((doc) => matchesMongoFilter(doc, { username: body.username, password: body.password }));
    return matched ? sendJson(res, 200, { status: "authenticated", username: matched.username, role: matched.role }) : sendJson(res, 401, { error: "Invalid credentials" });
  }

  // Lỗi 3 (Command Injection): Gọi shell qua exec với chuỗi lệnh ghép trực tiếp host
  if (url.pathname === "/api/diagnostics/dns" && req.method === "GET") {
    const host = url.searchParams.get("host") || "127.0.0.1";
    return exec(`nslookup ${host}`, { timeout: 3000 }, (err, stdout, stderr) =>
      sendJson(res, 200, { command: `nslookup ${host}`, output: stdout || stderr || (err ? err.message : "") })
    );
  }

  // Lỗi 4 (SSTI): Biên dịch trực tiếp chuỗi template từ client bằng new Function
  if (url.pathname === "/api/email-preview" && req.method === "POST") {
    const body = await json(req).catch(() => null);
    if (!body || typeof body !== "object" || Array.isArray(body)) return sendJson(res, 400, { error: "Invalid JSON" });
    try { return sendJson(res, 200, { preview: new Function("user", "return `" + String(body.template || "") + "`;")({ name: "Alice" }) }); }
    catch (err) { return sendJson(res, 400, { error: err.message }); }
  }

  sendJson(res, 404, { error: "Not found" });
});
server.listen(3213, "127.0.0.1", () => console.log("Vulnerable Injection demo on http://127.0.0.1:3213"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (SQL Injection):**
    - Tại `/api/products`, biểu thức nối chuỗi `LIKE '%${...}%' ORDER BY ${...}` đưa thẳng tham số `q` cùng `sort` vào câu SQL và trả luôn `err.message` khi lỗi cú pháp, mở đường cho In-band UNION SQLi, Error-based SQLi cùng SQLi qua `ORDER BY`.
  - **Lỗi 2 (NoSQL Injection):**
    - Tại `/api/nosql-login`, biến `body.username` cùng `body.password` không bị kiểm tra kiểu `string`, nên object toán tử `{"$ne": null}` đi thẳng vào `matchesMongoFilter` và vượt qua bước xác thực.
  - **Lỗi 3 (OS Command Injection):**
    - Tại `/api/diagnostics/dns`, lời gọi ``exec(`nslookup ${host}`)`` khởi chạy trình shell hệ thống để phân tích chuỗi lệnh, khiến mọi shell metacharacter như `;`, `&&`, `|`, `$(...)` trong `host` được thực thi thành lệnh OS mới.
  - **Lỗi 4 (Server-Side Template Injection):**
    - Tại `/api/email-preview`, hàm `new Function` biên dịch trực tiếp chuỗi `body.template` do client gửi lên thành mã JavaScript phía server, cho phép đánh giá biểu thức tùy ý ngay trên runtime.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3213`, không cần cài gói ngoài):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import dns from "node:dns/promises";
import { execFile } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { json } from "node:stream/consumers";

const db = new DatabaseSync(":memory:");
db.exec(`CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, is_public INTEGER);
  INSERT INTO products VALUES (1,'USB Security Key','hardware',1),(2,'Audit Checklist Book','books',1),(3,'Unreleased Enterprise Prototype','internal',0);`);

// Allowlist tĩnh phía server cho SQL ORDER BY, hostname cùng mẫu email cố định
const ALLOWED_SORT_COLUMNS = new Map([["id", "id"], ["name", "name"], ["category", "category"]]);
const HOSTNAME_REGEX = /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
const escapeHtml = (s) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
const escapeLikePattern = (s) => s.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
const EMAIL_TEMPLATES = new Map([
  ["welcome", (name) => `<p>Xin chao ${escapeHtml(name)}, tai khoan cua ban da san sang.</p>`],
  ["receipt", (name) => `<p>Cam on ${escapeHtml(name)}, hoa don cua ban da duoc xac nhan.</p>`]
]);

const hashPassword = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString("hex");
const makeUser = (username, pw, role) => {
  const salt = crypto.randomBytes(16).toString("hex");
  return { username, salt, passwordHash: hashPassword(pw, salt), role };
};
const nosqlUsers = [makeUser("admin", "AdminLocalDemoPassword2026!", "superadmin"), makeUser("alice", "AliceLocalDemoPassword2026!", "member")];
const verifyPassword = (pw, u) => {
  const a = Buffer.from(hashPassword(pw, u.salt), "hex"), b = Buffer.from(u.passwordHash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
const sendJson = (res, s, d) => { res.writeHead(s, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }); res.end(JSON.stringify(d)); };
const parseBody = async (req) => { const b = await json(req).catch(() => null); return b && typeof b === "object" && !Array.isArray(b) ? b : null; };

// Mẫu an toàn khi bắt buộc gọi binary hệ thống: shell: false + mảng tham số + dấu '--'
export const runSafeExternalBinary = (binaryPath, targetArg) => new Promise((resolve, reject) => {
  if (typeof targetArg !== "string" || !HOSTNAME_REGEX.test(targetArg)) return reject(new Error("INVALID_ARGUMENT"));
  execFile(binaryPath, ["--", targetArg], { shell: false, timeout: 3000 }, (err, stdout) => (err ? reject(err) : resolve(stdout)));
});

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1:3213");

  // Vá 1 (SQLi): Parameterized Query + escapeLikePattern + allowlist tĩnh cho ORDER BY
  if (url.pathname === "/api/products" && req.method === "GET") {
    const rawQuery = url.searchParams.get("q") || "";
    const orderColumn = ALLOWED_SORT_COLUMNS.get(url.searchParams.get("sort") || "id");
    if (rawQuery.length > 64 || !orderColumn) return sendJson(res, 400, { error: "Invalid query or sort column" });
    const stmt = db.prepare(`SELECT id, name, category FROM products WHERE is_public = 1 AND name LIKE ? ESCAPE '\\' ORDER BY ${orderColumn} ASC`);
    return sendJson(res, 200, { items: stmt.all(`%${escapeLikePattern(rawQuery)}%`) });
  }

  // Vá 2 (NoSQLi): Ép chặt kiểu string chặn toán tử JSON + đối chiếu mật mã an toàn
  if (url.pathname === "/api/nosql-login" && req.method === "POST") {
    const body = await parseBody(req);
    if (!body || typeof body.username !== "string" || typeof body.password !== "string" || !body.username || body.username.length > 64 || !body.password || body.password.length > 128) {
      return sendJson(res, 400, { error: "Username and password must be valid strings" });
    }
    const user = nosqlUsers.find((doc) => doc.username === body.username);
    if (!user || !verifyPassword(body.password, user)) return sendJson(res, 401, { error: "Invalid credentials" });
    return sendJson(res, 200, { status: "authenticated", username: user.username, role: user.role });
  }

  // Vá 3 (Command Injection): Dùng API gốc node:dns/promises thay vì gọi shell OS
  if (url.pathname === "/api/diagnostics/dns" && req.method === "GET") {
    const host = url.searchParams.get("host") || "";
    if (!HOSTNAME_REGEX.test(host)) return sendJson(res, 400, { error: "Invalid hostname format" });
    try { return sendJson(res, 200, { host, addresses: await dns.lookup(host, { all: true }) }); }
    catch { return sendJson(res, 404, { error: "Hostname resolution failed" }); }
  }

  // Vá 4 (SSTI): Giữ template tĩnh phía server, chỉ điền dữ liệu văn bản đã escape HTML
  if (url.pathname === "/api/email-preview" && req.method === "POST") {
    const body = await parseBody(req);
    if (!body || typeof body.templateId !== "string" || typeof body.displayName !== "string" || !body.displayName || body.displayName.length > 80) {
      return sendJson(res, 400, { error: "Invalid templateId or displayName" });
    }
    const renderTemplate = EMAIL_TEMPLATES.get(body.templateId);
    if (!renderTemplate) return sendJson(res, 400, { error: "Unsupported templateId" });
    return sendJson(res, 200, { preview: renderTemplate(body.displayName) });
  }

  sendJson(res, 404, { error: "Not found" });
});
server.listen(3213, "127.0.0.1", () => console.log("Hardened Injection demo on http://127.0.0.1:3213"));
```

- **Giải thích thay đổi:**
  - **Vá 1 (SQL Injection):**
    - Tham số tìm kiếm `rawQuery` đi qua placeholder `?` của Prepared Statement (`db.prepare(...).all(...)`) kết hợp `escapeLikePattern` cùng `ESCAPE '\\'` để thoát ký tự wildcard `LIKE`.
    - Tên cột `ORDER BY` được ánh xạ qua `ALLOWED_SORT_COLUMNS` (`Map` tĩnh) và từ chối ngay bằng mã `400` nếu không nằm trong danh sách hợp lệ.
  - **Vá 2 (NoSQL Injection):**
    - Kiểm tra chặt `typeof body.username === "string"` cùng `typeof body.password === "string"` và độ dài tối đa, chặn đứng mọi object toán tử như `{"$ne": null}` hay `{"$regex": "..."}`.
    - Chỉ đối chiếu tài khoản bằng chuỗi chính xác rồi xác minh mật khẩu bằng `crypto.scryptSync` kết hợp `crypto.timingSafeEqual`.
  - **Vá 3 (OS Command Injection cùng Argument Injection):**
    - Thay hoàn toàn lệnh shell `exec` bằng API gốc `dns.lookup` từ `node:dns/promises` kết hợp kiểm tra định dạng `HOSTNAME_REGEX` cấm dấu `-` đầu chuỗi.
    - Hàm `runSafeExternalBinary` minh họa mẫu an toàn khi nghiệp vụ bắt buộc gọi binary ngoài bằng `execFile` đặt `shell: false`, tách mảng tham số cùng tiền tố `--`.
  - **Vá 4 (Server-Side Template Injection):**
    - Xóa hoàn toàn hàm biên dịch mã động `new Function`, đặt cố định các mẫu email trong `EMAIL_TEMPLATES` phía server để client chỉ chọn `templateId` hợp lệ và truyền văn bản thuần `displayName` đi qua hàm `escapeHtml`.
  - **Lưu ý vận hành production cùng bài thực hành Docker:**
    - Trên production cần bật thêm giới hạn kích thước body (như `express.json({ limit: "4kb" })` hoặc `client_max_body_size` trên Reverse Proxy) để chặn payload quá cỡ trước khi giải mã JSON.
    - Để triển khai bản server Docker đầy đủ kèm container non-root `USER node` và đối chiếu song song `app-vulnerable` với `app-fixed`, xem **Lab 03** trong [Bài tập thực hành Chương 2](09_labs.md).

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Bắt buộc dùng Parameterized Queries (Prepared Statements) hoặc phương thức ORM an toàn cho mọi thao tác cơ sở dữ liệu.
  - Chỉ lấy tên bảng, tên cột `ORDER BY` hoặc hướng sắp xếp từ tập allowlist tĩnh trên server.
  - Áp dụng schema validation chặt phía server (Zod, Ajv/JSON Schema) để ép đúng kiểu nguyên thủy (`string`, `number`, `boolean`) và từ chối các khóa bắt đầu bằng `$` hoặc cấu trúc object lồng nhau ngoài thiết kế trong truy vấn NoSQL.
  - Ưu tiên tuyệt đối thư viện ngôn ngữ gốc thay cho tiến trình OS. Khi buộc phải chạy chương trình ngoài, gọi `execFile` hoặc `spawn` với `shell: false`, tách mảng đối số cùng tiền tố `--`.
  - Giữ toàn bộ nguồn template cố định trong mã nguồn triển khai, sử dụng template engine có auto-escaping (hoặc logic-less template như Mustache) khi cần cho phép tùy biến nội dung hiển thị.
- **Tầng Edge:**
  - Bật kiểm tra request model bằng JSON Schema tại [Amazon API Gateway](../../../aws/output/api_gateway/01_tong_quan.md) để chặn sớm request sai kiểu dữ liệu hoặc vượt giới hạn kích thước trước khi chạm backend.
  - Kích hoạt [AWS WAF](../../../aws/output/waf/01_tong_quan.md) với nhóm quy tắc `AWSManagedRulesSQLiRuleSet` để lọc lưu lượng quét tự động ở biên mạng.
  - Luôn coi WAF chỉ là lớp cản phụ trợ giảm nhiễu, tuyệt đối không dùng WAF thay thế Parameterized Query ở tầng code vì các bộ lọc dựa trên mẫu chuỗi vẫn có khả năng bị vượt qua bằng kỹ thuật mã hóa hoặc cú pháp đặc thù của từng hệ quản trị cơ sở dữ liệu.
- **Tầng Hạ tầng:**
  - Cấp quyền tài khoản kết nối cơ sở dữ liệu theo nguyên tắc đặc quyền tối thiểu trên [Amazon RDS](../../../aws/output/rds/01_tong_quan.md): chỉ cấp `SELECT`, `INSERT`, `UPDATE` trên đúng bảng thuộc phạm vi dịch vụ, cấm ứng dụng kết nối bằng tài khoản quản trị (`postgres`, `root`, `sa`) hoặc có quyền `DROP`, đọc file hệ thống, chạy extension thực thi lệnh.
  - Đóng gói container ứng dụng trên base image tối giản (như Distroless) không chứa `/bin/sh`, `/bin/bash`, `curl`, `wget` cùng chạy bằng non-root user và `readOnlyRootFilesystem: true` để cô lập tác động ngay cả khi ứng dụng vô tình phát sinh lỗ hổng Command Injection hoặc SSTI.
- **Tầng CI/CD:**
  - Tích hợp công cụ SAST có phân tích luồng dữ liệu *(Taint Analysis)* như Semgrep hoặc CodeQL vào mọi Pull Request để tự động phát hiện dữ liệu đầu vào đi tới sink nguy hiểm (raw query nối chuỗi như `sequelize.query`, `prisma.$queryRawUnsafe`, `child_process.exec`, `eval`, `new Function`).
  - Duy trì bộ unit test và integration test âm tính chạy trên môi trường cục bộ, xác nhận ứng dụng từ chối hoặc xử lý vô hại với các mẫu đầu vào chứa `' OR '1'='1' --`, `{"$ne": null}`, `127.0.0.1; id` và `${7 * 7}` nhằm chặn lỗi tái diễn sau các lần chỉnh sửa mã nguồn.

## 7. Checklist kiểm tra

- **Tham số hóa toàn bộ truy vấn cơ sở dữ liệu (`ASVS 5.0 V1.2.4`):**
  - Mọi câu lệnh SQL, NoSQL, HQL, Cypher (kể cả bên trong stored procedure hoặc hàm raw query của ORM) đều dùng Parameterized Query hoặc API an toàn, không ghép trực tiếp biến đầu vào vào chuỗi truy vấn.
- **Khóa định danh động bằng allowlist tĩnh (`ASVS 5.0 V1.2`, `V2.2.1`):**
  - Các thành phần cấu trúc không thể bind parameter như tên cột `ORDER BY`, hướng sắp xếp hoặc tên bảng đều được ánh xạ qua `Map` hoặc `Set` hằng số phía server thay vì escape chuỗi.
- **Xác thực kiểu dữ liệu cùng schema tại tầng server (`ASVS 5.0 V2.2.1`, `V2.2.2`, `V2.2.3`):**
  - Mọi đầu vào từ query, body JSON, header đều được kiểm tra bằng positive allowlist ở dịch vụ phía server (ép chặt kiểu `string` để chặn toán tử NoSQL `$ne`/`$gt`/`$regex` và kiểm tra tính nhất quán giữa các trường liên quan).
- **Loại bỏ OS shell cùng chặn Argument Injection (`ASVS 5.0 V1.2.5`):**
  - Không gọi `child_process.exec` hay `execSync` với dữ liệu không tin cậy. Ưu tiên API chuẩn của ngôn ngữ hoặc gọi `execFile` với `shell: false`, mảng tham số tách biệt kèm dấu kết thúc tùy chọn `--`.
- **Chặn thực thi mã động cùng SSTI (`ASVS 5.0 V1.3.2`, `V1.3.7`):**
  - Không truyền đầu vào không tin cậy vào `eval`, `new Function` hay bộ biên dịch chuỗi nguồn template. Mọi template phía server đều cố định và chỉ nhận đầu vào qua biến dữ liệu có escape phù hợp ngữ cảnh.
- **Giải mã chuẩn hóa đúng một lần trước khi kiểm tra (`ASVS 5.0 V1.1.1`, `V1.1.2`):**
  - Chỉ giải mã input về dạng chuẩn một lần duy nhất trước bước validation để chống bypass bằng double encoding, đồng thời thực hiện encoding/escaping sát bước chuyển giao cho trình thông dịch cuối.
- **Áp dụng đặc quyền tối thiểu cho database cùng runtime:**
  - Tài khoản database của ứng dụng không có quyền quản trị hệ thống hoặc truy cập bảng ngoài phạm vi, kết hợp tắt trả về thông báo lỗi SQL chi tiết ra response production và loại bỏ shell thừa khỏi container image.

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A05:2025 Injection](https://owasp.org/Top10/2025/A05_2025-Injection/)
- [OWASP ASVS 5.0 — V1 Encoding and Sanitization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [OWASP ASVS 5.0 — V2 Validation and Business Logic](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [CWE-89 — Improper Neutralization of Special Elements used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html)
- [CWE-943 — Improper Neutralization of Special Elements in Data Query Logic](https://cwe.mitre.org/data/definitions/943.html)
- [CWE-78 — Improper Neutralization of Special Elements used in an OS Command](https://cwe.mitre.org/data/definitions/78.html)
- [CWE-88 — Improper Neutralization of Argument Delimiters in a Command](https://cwe.mitre.org/data/definitions/88.html)
- [CWE-1336 — Improper Neutralization of Special Elements Used in a Template Engine](https://cwe.mitre.org/data/definitions/1336.html)
- [PortSwigger Web Security Academy — SQL Injection](https://portswigger.net/web-security/sql-injection)
- [PortSwigger Web Security Academy — NoSQL Injection](https://portswigger.net/web-security/nosql-injection)
- [PortSwigger Web Security Academy — OS Command Injection](https://portswigger.net/web-security/os-command-injection)
- [PortSwigger Web Security Academy — Server-Side Template Injection](https://portswigger.net/web-security/server-side-template-injection)
- [AWS WAF — Use-case specific managed rule groups](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-use-case.html)

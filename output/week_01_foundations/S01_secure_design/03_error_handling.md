# Xử lý lỗi an toàn

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Khi ứng dụng gặp sự cố ngoài dự kiến như sai định dạng đầu vào, mất kết nối database hay quá thời gian phản hồi dịch vụ kiểm tra quyền, hệ thống bắt buộc dừng ở trạng thái từ chối an toàn, hoàn tác mọi thay đổi dở dang và chỉ trả thông điệp chung kèm mã tra cứu cho người dùng.
- Trong quá trình phát triển phần mềm, lập trình viên thường kiểm thử kỹ **Happy Path** *(luồng chạy thuận lợi khi đầu vào đúng chuẩn và mọi dịch vụ phụ thuộc đều sẵn sàng)*. Ngược lại, kẻ tấn công chủ động ép hệ thống rơi vào **Unhappy Path** *(nhánh xử lý bất thường khi thiếu tham số, sai kiểu dữ liệu, phiên hết hạn hoặc dịch vụ kiểm tra bị nghẽn)* vì các khối `catch`, `else` hoặc `default` ít được chạy thử và dễ ẩn chứa sai sót bảo mật.
- Để thiết kế nhánh xử lý ngoại lệ an toàn, cần phân biệt rõ các khái niệm cốt lõi sau:
  - **Fail-Closed** *(thất bại theo hướng đóng)*:
    - Khi chốt kiểm tra bảo mật gặp sự cố hoặc không thể xác minh điều kiện cho phép, ứng dụng lập tức từ chối yêu cầu.
  - **Fail-Open** *(thất bại theo hướng mở)*:
    - Khi chốt kiểm tra bảo mật văng ngoại lệ hoặc hết thời gian chờ, nhánh `catch` lại cho phép yêu cầu đi tiếp như thể đã hợp lệ.
  - **Stack Trace** *(dấu vết ngăn xếp gọi hàm)*:
    - Chuỗi thông tin gỡ lỗi gồm đường dẫn tệp mã nguồn, tên hàm và số dòng dẫn đến thời điểm phát sinh ngoại lệ.
  - **Swallowed Exception** *(ngoại lệ bị nuốt âm thầm)*:
    - Lỗi được bắt trong khối `catch` rồi bỏ qua mà không dừng luồng thực thi, không hoàn tác dữ liệu và không báo lên tầng gọi.
  - **Atomic Transaction** *(giao dịch nguyên tử)* cùng **Rollback** *(hoàn tác)*:
    - Nhóm nhiều bước thay đổi trạng thái thành một khối duy nhất để nếu bất kỳ bước nào hỏng, toàn bộ các bước trước đó đều được quay ngược về trạng thái ban đầu.
  - **Checked Exception** *(ngoại lệ bắt buộc khai báo lúc biên dịch trong Java như `IOException`)*:
    - Khác với Unchecked `RuntimeException`, loại ngoại lệ này ảnh hưởng trực tiếp tới cơ chế tự động hoàn tác giao dịch của một số framework.
  - **Correlation ID** *(mã định danh tương quan)*:
    - Chuỗi định danh ngẫu nhiên gắn cho mỗi request để đội vận hành tra cứu chi tiết lỗi trong kho log nội bộ mà không cần gửi thông tin kỹ thuật ra phía client.
- **Ví dụ thực tế trên DocShare:**
  - Khi người dùng gửi `GET /api/documents/not-a-uuid/download`, PostgreSQL báo lỗi cú pháp UUID và backend trả nguyên câu truy vấn SQL cùng đường dẫn mã nguồn `/srv/docshare/src/routes/documents.mjs` trong phản hồi HTTP `500`.
  - Ở một tình huống khác trên `DocShare`, khi dịch vụ kiểm tra chính sách phân quyền nội bộ (`Policy Service`) quá tải và quá thời gian chờ 2 giây, nhánh `catch` trả `true` khiến tài khoản thường tải được hợp đồng mật thuộc doanh nghiệp khác.
- **Tác động thực tế khi làm sai:**
  - Kẻ tấn công vượt qua bước xác thực hoặc phân quyền bằng cách cố ý làm quá tải dịch vụ kiểm tra hoặc gửi phiên không hợp lệ.
  - Phản hồi lỗi chi tiết cung cấp bản đồ kiến trúc miễn phí (loại database, tên bảng, tên cột, cấu trúc thư mục, phiên bản thư viện) phục vụ các đợt khai thác tiếp theo như SQL Injection.
  - Thao tác nhiều bước bị ngắt giữa chừng để lại trạng thái lệch chuẩn, chẳng hạn liên kết chia sẻ công khai vẫn tải được tài liệu sau khi chủ sở hữu đã chuyển tài liệu về chế độ riêng tư.
  - Ngoại lệ chưa được bắt ở tuyến cuối làm sập tiến trình máy chủ ứng dụng, gây gián đoạn dịch vụ cho người dùng hợp lệ.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A10:2025` — Mishandling of Exceptional Conditions, `A02:2025` — Security Misconfiguration), `OWASP ASVS v5.0.0` (`v5.0.0-13.1.3`, `v5.0.0-13.4.2`, `v5.0.0-15.4.2`, `v5.0.0-16.3.4`, `v5.0.0-16.5.1` đến `v5.0.0-16.5.4`), `OWASP WSTG v4.2` (`WSTG-v42-ERRH-01`, `WSTG-v42-ERRH-02`), `CWE-636`, `CWE-209`, `CWE-390`, `CWE-460`, `CWE-755`.

## 2. Cơ chế hoạt động

### 2.1 Nhánh xử lý Fail-Open

- **Vấn đề cần giải quyết:**
  - Mọi kiểm soát bảo mật đều có khả năng gặp ngoại lệ lúc chạy như `TypeError` do đối tượng `null`, lỗi mạng tới Redis hoặc `AbortError` khi dịch vụ kiểm tra quyền quá hạn chờ.
  - Nếu cấu trúc hàm kiểm tra đặt hành động "cho đi tiếp" làm nhánh mặc định ở cuối hàm, mọi ngoại lệ bị bắt lại sẽ vô tình mở đường đi thẳng vào tài nguyên bảo vệ.
- **Cách hoạt động từng bước:**
  - Với mẫu **Fail-Open**, hàm kiểm tra chạy trong khối `try` và chỉ trả `403` khi xác nhận rõ điều kiện sai. Nếu khối `try` văng ngoại lệ sang `catch`, ứng dụng ghi log rồi vẫn chạy tiếp xuống `next()` hoặc `return true`.
  - Với mẫu **Fail-Closed** theo nguyên tắc *từ chối trừ khi chứng minh được quyền hợp lệ*, nhánh cho phép chỉ tồn tại duy nhất bên trong điều kiện kiểm tra dương tính (`decision.allowed === true`), còn mọi nhánh rẽ khác bao gồm `null`, `false` và `catch` đều kết thúc bằng từ chối (`403`) hoặc dừng phục vụ an toàn (`503 Service Unavailable`).
- **Ví dụ minh họa cụ thể trên DocShare:**
  - Khi `Policy Service` mất kết nối hoặc quá thời gian chờ 2 giây trong lúc kiểm tra quyền tải tài liệu `550e8400-e29b-41d4-a716-446655440099`, cùng một sự cố hạ tầng dẫn tới hai kết cục trái ngược hoàn toàn như sơ đồ dưới đây.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Client["User / Attacker<br/>GET /api/documents/doc-99/download"]
    end
    subgraph AppZone["Trusted App Zone (VPC)"]
        API["DocShare API<br/>(Authz Middleware)"]
        Policy["Policy Service<br/>(Timeout sau 2s)"]
        OpenPath["Nhánh Fail-Open<br/>catch trả true"]
        ClosedPath["Nhánh Fail-Closed<br/>catch trả 503 + correlationId"]
    end
    subgraph DataZone["Isolated Data Zone"]
        Store["Object Storage<br/>(Tệp hợp đồng mật)"]
        Logs["Structured Error Logs<br/>(Ghi đầy đủ nguyên nhân)"]
    end
    Client -->|"1. Gửi request tải tệp"| API
    API -->|"2. Kiểm tra quyền sở hữu"| Policy
    Policy -.->|"3. Ném AbortError (Timeout)"| OpenPath
    Policy -.->|"3. Ném AbortError (Timeout)"| ClosedPath
    OpenPath -->|"4a. Đọc tệp không kiểm soát"| Store
    Store -->|"5a. 200 OK lộ dữ liệu mật"| Client
    ClosedPath --x|"4b. 503 Service Unavailable"| Client
    ClosedPath -.->|"5b. Ghi log lỗi + correlationId"| Logs
    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Policy fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style OpenPath fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style ClosedPath fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Store fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Logs fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.2 Rò rỉ chi tiết ngoại lệ

- **Vấn đề cần giải quyết:**
  - Lập trình viên cần thông tin chi tiết để sửa lỗi nhanh trong môi trường phát triển, nhưng nếu thông tin đó đi thẳng ra HTTP response ở môi trường production thì kẻ tấn công sẽ thu thập được cấu trúc bên trong hệ thống chỉ qua vài request sai kiểu dữ liệu.
- **Ba nguồn phát sinh lỗi rò rỉ thông tin phổ biến:**
  - **Code trả trực tiếp đối tượng lỗi:**
    - Khối `catch` đưa thẳng `err.message`, câu lệnh SQL hoặc `err.stack` vào JSON response.
  - **Chế độ gỡ lỗi của framework còn bật ở production:**
    - Express trả nguyên stack trace mặc định nếu thiếu `NODE_ENV=production`, Flask bật trang gỡ lỗi tương tác khi chạy với `debug=True`, còn Spring Boot để lộ stack trace nếu quên tắt `spring.web.error.include-stacktrace=always` *(hoặc `server.error.include-stacktrace=always` ở bản cũ)*.
  - **Truyền nguyên thông báo từ thư viện tầng dưới:**
    - Driver database hoặc bộ phân tích cú pháp JSON/XML thường đính kèm tên bảng, ràng buộc khóa ngoại hoặc đường dẫn tệp ngay trong `err.message`.
  - **Khác biệt thông điệp trên chức năng nhạy cảm:**
    - Form đăng nhập trả `"Account not found"` đối chiếu `"Invalid password"` cho phép kẻ tấn công dò danh sách tài khoản hợp lệ. Hệ thống cần thống nhất một thông điệp chung như `"Invalid email or password"` cho cả hai trường hợp.
- **Ví dụ minh họa cụ thể trên DocShare:**
  - So sánh hai phản hồi HTTP `500` khi client gửi `GET /api/documents/abc/download` với `docId` không phải UUID hợp lệ.
  - **Phản hồi chứa lỗ hổng (lộ database, câu SQL, đường dẫn mã nguồn):**

    ```http
    HTTP/1.1 500 Internal Server Error
    Content-Type: application/json

    {
      "error": "invalid input syntax for type uuid: \"abc\"",
      "query": "SELECT id, title, tenant_id, storage_key FROM documents WHERE id = $1 AND tenant_id = $2",
      "stack": "error: invalid input syntax for type uuid: \"abc\"\n    at /srv/docshare/node_modules/pg/lib/client.js:545:17\n    at async getDocument (/srv/docshare/src/routes/documents.mjs:24:18)"
    }
    ```

  - **Phản hồi an toàn (thông điệp chung kèm `correlationId`):**

    ```http
    HTTP/1.1 500 Internal Server Error
    Content-Type: application/json
    X-Correlation-Id: 8c4f2a91-3e7b-4d19-9b04-5f12a7e6c301

    {
      "error": "Internal server error. Please contact support with the correlation ID.",
      "correlationId": "8c4f2a91-3e7b-4d19-9b04-5f12a7e6c301"
    }
    ```

  - Đồng thời, trên máy chủ nội bộ, bản ghi log chi tiết lưu trọn nguyên nhân gắn đúng `correlationId` đó để kỹ sư tra cứu tức thì:

    ```json
    {"timestamp":"2026-11-18T09:42:11Z","level":"ERROR","event":"http.unhandled_error","correlationId":"8c4f2a91-3e7b-4d19-9b04-5f12a7e6c301","path":"/api/documents/abc/download","errorName":"DatabaseError","errorCode":"22P02","message":"invalid input syntax for type uuid: \"abc\""}
    ```

### 2.3 Ngoại lệ bị nuốt âm thầm

- **Vấn đề cần giải quyết:**
  - Khi một khối `catch` rỗng hoặc chỉ in cảnh báo rồi bỏ qua lỗi, chương trình tiếp tục thực thi các bước sau dựa trên giả định sai rằng bước trước đã hoàn tất.
  - Trong các thao tác bảo mật như thu hồi token chia sẻ, xóa tệp nhạy cảm hoặc kiểm tra chữ ký, nuốt ngoại lệ tạo ra sai lệch âm thầm giữa trạng thái hiển thị cho người dùng và trạng thái thực tế trong hạ tầng.
- **Cách hoạt động của lỗi:**
  - Trên `DocShare`, khi chủ sở hữu chuyển một tài liệu từ chế độ chia sẻ công khai sang `restricted`, hệ thống cần vừa cập nhật cờ trong PostgreSQL vừa thu hồi toàn bộ `share_token` đang lưu trong Redis.
  - Nếu lệnh gọi Redis thất bại do đứt mạng và bị khối `catch {}` nuốt mất, API vẫn báo `"Document restricted"` (`200 OK`) cho chủ sở hữu trong khi người nắm liên kết chia sẻ cũ vẫn tải được tài liệu bình thường.
  - Dạng tương đương trên các ngôn ngữ không dùng exception là bỏ qua giá trị lỗi trả về, chẳng hạn viết `_ = shareStore.RevokeAll(ctx, docID)` trong Go hoặc không kiểm tra tham số `err` trong callback của Node.js.
- **Hai quy tắc bắt buộc cho mọi khối `catch`:**
  - Chỉ bắt đúng kiểu ngoại lệ dự kiến mà hàm có phương án xử lý rõ ràng thay vì gom toàn bộ lỗi lập trình bằng khối bắt chung.
  - Khi đã bắt ngoại lệ, bắt buộc thực hiện hành động chủ đích gồm thử lại có giới hạn, áp dụng trạng thái Fail-Closed, hoặc ghi log có ngữ cảnh rồi ném lại lên tầng xử lý tập trung.

### 2.4 Giao dịch nửa chừng thiếu Rollback

- **Vấn đề cần giải quyết:**
  - Nhiều nghiệp vụ bảo mật gồm nhiều bước ghi dữ liệu nối tiếp nhau như trừ hạn mức lưu trữ rồi cấp dung lượng mới, hoặc cập nhật quyền sở hữu tài liệu rồi thu hồi quyền truy cập của chủ cũ.
  - Nếu bước giữa gặp sự cố mà không có cơ chế giao dịch nguyên tử kèm hoàn tác, dữ liệu bước đầu đã được ghi vĩnh viễn còn bước ràng buộc hoặc bước thu hồi quyền không bao giờ chạy.
- **Bẫy `@Transactional` trên Java Spring:**
  - Mặc định trong Spring Framework, annotation `@Transactional` chỉ tự động thực hiện `ROLLBACK` khi phương thức ném ra **Unchecked Exception** *(kế thừa `RuntimeException` hoặc `Error`)*.
  - Nếu phương thức khai báo `throws` một **Checked Exception** *(kế thừa trực tiếp `Exception`, chẳng hạn `IOException` hoặc `QuotaSyncException`)* và lỗi đó xảy ra ở bước 2, Spring sẽ **COMMIT** toàn bộ câu lệnh SQL đã chạy ở bước 1 trừ khi lập trình viên ghi rõ `@Transactional(rollbackFor = Exception.class)`.
  - Ngoài ra còn hai bẫy thường gặp khi dùng `@Transactional`:
    - Bắt và nuốt ngoại lệ bằng `try/catch` ngay bên trong phương thức transactional khiến proxy của Spring không nhận biết được lỗi để hoàn tác.
    - Gọi một phương thức `@Transactional` từ một phương thức khác trong cùng chính class đó (`this.updateQuota(...)`) sẽ đi tắt qua đối tượng trực tiếp thay vì qua Spring AOP proxy nên giao dịch không được khởi tạo.
- **Bẫy tách kết nối khi dùng `pg` Pool trên Node.js:**
  - Gọi `pool.query("BEGIN")` rồi gọi tiếp `pool.query("UPDATE ...")` sẽ làm hỏng tính nguyên tử vì mỗi lời gọi trên `pool` có thể mượn một kết nối TCP khác nhau.
  - Mọi câu lệnh trong cùng một giao dịch bắt buộc chạy trên duy nhất một đối tượng `client` lấy từ `await pool.connect()` và luôn gọi `client.release()` trong khối `finally`.
- **Sơ đồ đối chiếu luồng giao dịch khi bước 2 ném Checked Exception:**

```mermaid
sequenceDiagram
    participant Client as DocShare Client
    participant Service as Spring Service
    participant DB as PostgreSQL

    Client->>Service: Yêu cầu chuyển quyền sở hữu thư mục
    Service->>DB: BEGIN TRANSACTION
    Service->>DB: Bước 1 - UPDATE folders SET owner_id = newOwner
    Service--xService: Bước 2 - Đồng bộ ACL ném checked IOException

    alt Thiếu rollbackFor = Exception.class
        Service->>DB: COMMIT (Mặc định của Spring với checked exception)
        DB-->>Service: Lưu vĩnh viễn chủ sở hữu mới dù bước 2 hỏng
        Service-->>Client: 500 Internal Server Error (Dữ liệu lệch trạng thái)
    else Khai báo @Transactional(rollbackFor = Exception.class)
        Service->>DB: ROLLBACK
        DB-->>Service: Hoàn tác nguyên vẹn bước 1 về chủ sở hữu cũ
        Service-->>Client: 500 Internal Server Error kèm correlationId
    end
```

### 2.5 Bộ xử lý lỗi tập trung

- **Vấn đề cần giải quyết:**
  - Viết lặp lại logic định dạng lỗi và che dấu vết trên từng endpoint rất dễ bỏ sót một route hoặc một middleware, đồng thời khiến cấu trúc JSON phản hồi thiếu nhất quán.
  - Nếu một ngoại lệ bất ngờ vượt qua mọi lớp ứng dụng mà không có bộ xử lý tuyến cuối, framework sẽ tự trả lỗi mặc định hoặc làm sập tiến trình Node.js.
- **Cơ chế vận hành 4 bước:**
  - **Bước 1 — Gắn `correlationId` ngay đầu vòng đời request:**
    - Middleware đầu tiên sinh mã ngẫu nhiên bằng `crypto.randomUUID()` và gắn vào `req.correlationId` cùng header phản hồi `X-Correlation-Id`.
  - **Bước 2 — Phân loại lỗi nghiệp vụ với lỗi hệ thống:**
    - Lỗi dự kiến ở tầng đầu vào hoặc phân quyền sử dụng lớp lỗi có kiểm soát (`AppError`) chỉ chứa thông điệp an toàn cho người dùng (`400`, `403`, `404`, `503`), còn mọi ngoại lệ khác mặc định xem là lỗi nội bộ `500`.
  - **Bước 3 — Ghi log chi tiết nội bộ:**
    - Bộ xử lý tập trung ghi đầy đủ tên lỗi, mã lỗi driver, stack trace, `correlationId`, `req.path` và danh tính người dùng vào hệ thống log tập trung mà không ghi mật khẩu hay token.
  - **Bước 4 — Trả phản hồi tối giản cho client:**
    - Gửi mã trạng thái phù hợp cùng thông điệp chung và `correlationId`. Luôn kiểm tra `res.headersSent` trước khi ghi để tránh lỗi gửi trùng header.
- **Lưu ý riêng theo phiên bản runtime:**
  - Trong Express 4, ngoại lệ phát sinh trong hàm `async` không tự chuyển sang error middleware mà phải bắt và gọi `next(err)`. Từ Express 5 trở đi, promise bị từ chối trong route `async` mới tự động chuyển về bộ xử lý lỗi tập trung.
  - Ở mức tiến trình Node.js, cần đăng ký listener cho `unhandledRejection` và `uncaughtException` để ghi log sự cố khẩn cấp rồi dừng tiến trình có kiểm soát cho hệ thống điều phối khởi động lại sạch sẽ.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Ứng dụng `DocShare` chạy thử nghiệm trên sandbox cục bộ `http://127.0.0.1:3000` bật chế độ trả thẳng `err.message`, `sql`, `err.stack` khi database báo lỗi và chứa nhánh `catch` Fail-Open trong bước gọi `Policy Service`.
- **Trình tự khai thác minh họa từng bước:**
  1. **Ép lỗi kiểu dữ liệu để thu thập cấu trúc database và đường dẫn mã nguồn:**
     - Kẻ tấn công đăng nhập bằng tài khoản thường hợp lệ (`alice_sess`), sau đó thay giá trị UUID hợp lệ trên đường dẫn tải tệp bằng chuỗi sai định dạng `invalid-uuid`:

     ```bash
     curl -i "http://127.0.0.1:3000/api/documents/invalid-uuid/download" \
       -H "Cookie: session=alice_sess"
     ```

     - Máy chủ trả mã `500 Internal Server Error` kèm tên bảng `documents`, các cột `tenant_id`, `storage_key` và đường dẫn `/srv/docshare/src/documents.mjs`, giúp kẻ tấn công xác định chính xác hệ quản trị PostgreSQL và điểm tiếp nhận đầu vào.
  2. **Kích hoạt trạng thái timeout ở dịch vụ phân quyền để lợi dụng nhánh Fail-Open:**
     - Trong môi trường kiểm thử cục bộ khi `Policy Service` bị tắt hoặc trễ vượt ngưỡng timeout 2 giây, kẻ tấn công gửi request tải tài liệu thuộc tổ chức khác:

     ```bash
     curl -i "http://127.0.0.1:3000/api/documents/550e8400-e29b-41d4-a716-446655440099/download" \
       -H "Cookie: session=alice_sess"
     ```

     - Lệnh gọi tới `Policy Service` ném `AbortError`, nhánh `catch` nuốt lỗi rồi trả `true`, khiến endpoint tải trực tiếp tệp mật từ Object Storage với mã `200 OK`.
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - Nếu lập trình viên chỉ xóa trường `stack` nhưng vẫn trả nguyên `err.message` từ driver PostgreSQL, kẻ tấn công vẫn đọc được tên ràng buộc bảng, kiểu cột và giá trị trùng lặp trong thông báo lỗi.
  - Nếu khối `catch` chỉ từ chối khi `err.code === "ECONNREFUSED"` còn các lỗi khác rơi xuống nhánh cho phép, các sự cố như `AbortError` do timeout, `ERR_TLS_CERT_ALTNAME_INVALID` hay `TypeError` khi phản hồi JSON rỗng vẫn kích hoạt Fail-Open.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên DocShare (Node.js ESM):**

```javascript
// Phiên bản chứa 3 lỗi xử lý ngoại lệ trên DocShare (Node.js ESM)
export async function canDownloadDocumentInsecure(policyClient, userId, docId) {
  try {
    const decision = await policyClient.evaluate({ userId, docId, action: "download" });
    if (decision.allowed === false) return false;
  } catch (err) {
    // Lỗi 1 (Fail-Open): Dịch vụ kiểm tra quyền timeout hoặc ném lỗi nhưng vẫn rơi xuống return true
    console.error("policy_check_failed", err.message);
  }
  return true;
}

export async function restrictDocumentInsecure(pool, shareStore, docId, ownerId) {
  const sql = "UPDATE documents SET visibility = 'restricted' WHERE id = $1 AND owner_id = $2";
  // Lỗi 2 (Thiếu giao dịch + Swallowed Exception): Ghi DB độc lập rồi nuốt lỗi thu hồi share token
  await pool.query(sql, [docId, ownerId]);
  try {
    await shareStore.revokeAllTokens(docId);
  } catch {
    // Bỏ qua lỗi Redis khiến liên kết chia sẻ cũ vẫn còn hiệu lực
  }
  return { status: "restricted" };
}

export async function handleDownloadInsecure(req, res, deps) {
  const sql = "SELECT id, title, storage_key FROM documents WHERE id = $1";
  try {
    const allowed = await canDownloadDocumentInsecure(deps.policyClient, req.user.id, req.params.docId);
    if (!allowed) return res.status(403).json({ error: "Forbidden" });
    const { rows } = await deps.pool.query(sql, [req.params.docId]);
    if (rows.length === 0) return res.status(404).json({ error: "Document not found" });
    return res.status(200).json({ document: rows[0] });
  } catch (err) {
    // Lỗi 3 (Verbose Error): Trả thẳng thông điệp lỗi driver, câu SQL và stack trace ra client
    return res.status(500).json({ error: err.message, query: sql, stack: err.stack });
  }
}
```

- **Đối chiếu nhanh bẫy `@Transactional` trên Java Spring:**

```java
public class ShareSyncException extends Exception {
    public ShareSyncException(String message) { super(message); }
}

// Lỗi 4 (Half-Done Transaction): @Transactional mặc định KHÔNG rollback với checked ShareSyncException
@Transactional
public void upgradeTeamStorageInsecure(long teamId, int extraGb) throws ShareSyncException {
    quotaRepository.increaseLimit(teamId, extraGb);
    billingGateway.chargePrepaidCredits(teamId, extraGb); // Ném ShareSyncException nhưng bước trên vẫn COMMIT
}
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (`canDownloadDocumentInsecure`):**
    - Lệnh `return true` nằm ngoài khối `try/catch` trở thành đường đi mặc định. Bất kỳ ngoại lệ nào như `AbortError` khi timeout hoặc `TypeError` khi `decision` là `null` đều dẫn tới cấp quyền truy cập trái phép.
  - **Lỗi 2 (`restrictDocumentInsecure`):**
    - Cập nhật bảng `documents` xong mới gọi `shareStore.revokeAllTokens(docId)` và nuốt trọn lỗi bằng `catch {}`, để lại trạng thái nửa chừng nguy hiểm khi kho token gặp sự cố.
  - **Lỗi 3 (`handleDownloadInsecure`):**
    - Trả nguyên `err.message`, `sql` và `err.stack` trong phản hồi `500`, tiết lộ trực tiếp chi tiết nội bộ cho bất kỳ client nào cố ý gửi `docId` sai định dạng.
  - **Lỗi 4 (`upgradeTeamStorageInsecure`):**
    - `ShareSyncException` kế thừa `Exception` nên thuộc nhóm Checked Exception. Spring chỉ hoàn tác mặc định với `RuntimeException` nên bước `increaseLimit` vẫn được lưu vĩnh viễn vào database.

## 5. Code đã vá

- **Phiên bản an toàn cho DocShare (Node.js ESM):**

```javascript
import crypto from "node:crypto";

export class AppError extends Error {
  constructor(statusCode, publicMessage, internalMessage = publicMessage) {
    super(internalMessage);
    this.statusCode = statusCode;
    this.publicMessage = publicMessage;
    this.expose = true;
  }
}

export async function canDownloadDocumentSafe(policyClient, userId, docId) {
  if (!userId || !docId) return false;
  try {
    const decision = await policyClient.evaluate({ userId, docId, action: "download" });
    // Vá 1 (Fail-Closed): Chỉ cho phép khi kết quả khẳng định chính xác allowed === true
    return decision?.allowed === true;
  } catch (err) {
    // Vá 2 (Fail-Closed khi dịch vụ phụ thuộc lỗi): Chặn truy cập và báo lỗi 503 an toàn
    throw new AppError(503, "Authorization service is temporarily unavailable.", `policy_failed: ${err?.message}`);
  }
}

export async function restrictDocumentSafe(pool, shareStore, docId, ownerId) {
  // Vá 3 (Atomic Transaction trên cùng 1 client + Rollback): Không nuốt ngoại lệ thu hồi share token
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const updated = await client.query(
      "UPDATE documents SET visibility = 'restricted' WHERE id = $1 AND owner_id = $2 RETURNING id",
      [docId, ownerId]
    );
    if (updated.rowCount === 0) throw new AppError(404, "Document not found.");
    await client.query("UPDATE share_links SET revoked_at = NOW() WHERE document_id = $1", [docId]);
    await shareStore.revokeAllTokens(docId);
    await client.query("COMMIT");
    return { status: "restricted" };
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally { client.release(); }
}

export function createGlobalErrorHandler(logger) {
  // Vá 4 (Global Error Handler): Bắt buộc đủ 4 tham số (err, req, res, next) để Express 4/5 nhận diện error middleware
  return (err, req, res, next) => {
    if (res.headersSent) return next(err);
    const correlationId = req.correlationId ?? crypto.randomUUID();
    const safe = err instanceof AppError && err.expose === true;
    const statusCode = safe ? err.statusCode : 500;
    const error = safe ? err.publicMessage : "An unexpected error occurred. Reference the correlation ID.";
    logger.error({
      event: safe ? "http.operational_error" : "http.unhandled_error",
      correlationId, path: req.path, userId: req.user?.id ?? null, statusCode,
      errorMessage: err?.message ?? "unknown", stack: err?.stack ?? null,
    });
    res.setHeader("X-Correlation-Id", correlationId);
    return res.status(statusCode).json({ error, correlationId });
  };
}
```

- **Đối chiếu mẫu vá giao dịch nguyên tử trên 3 ngôn ngữ phổ biến:**
  - **Java (Spring Boot — bắt buộc hoàn tác với mọi Checked Exception và đặt bước trừ hạn mức trước):**

    ```java
    @Transactional(rollbackFor = Exception.class)
    public void upgradeTeamStorageSafe(long teamId, int extraGb) throws ShareSyncException {
        billingGateway.chargePrepaidCredits(teamId, extraGb);
        quotaRepository.increaseLimit(teamId, extraGb);
    }
    ```

  - **Python (`psycopg` 3 — khối `with conn.transaction():` tự động `ROLLBACK` khi phát sinh ngoại lệ):**

    ```python
    def restrict_document_safe(conn, share_store, doc_id: str, owner_id: str) -> dict:
        with conn.transaction():
            cur = conn.execute("UPDATE documents SET visibility = 'restricted' WHERE id = %s AND owner_id = %s", (doc_id, owner_id))
            if cur.rowcount == 0:
                raise LookupError("document_not_found")
            conn.execute("UPDATE share_links SET revoked_at = NOW() WHERE document_id = %s", (doc_id,))
            share_store.revoke_all_tokens(doc_id)
        return {"status": "restricted"}
    ```

  - **Go (`database/sql` — dùng `defer tx.Rollback()` ngay sau `BeginTx` và kiểm tra mọi giá trị `err`):**

    ```go
    func RestrictDocumentSafe(ctx context.Context, db *sql.DB, shareStore ShareStore, docID, ownerID string) error {
        tx, err := db.BeginTx(ctx, nil)
        if err != nil { return err }
        defer tx.Rollback() // An toàn sau Commit vì driver trả sql.ErrTxDone không ảnh hưởng giao dịch đã commit
        res, err := tx.ExecContext(ctx, "UPDATE documents SET visibility = 'restricted' WHERE id = $1 AND owner_id = $2", docID, ownerID)
        if err != nil { return err }
        if affected, err := res.RowsAffected(); err != nil || affected == 0 { return ErrDocumentNotFound }
        if err := shareStore.RevokeAllTokens(ctx, docID); err != nil { return err }
        return tx.Commit()
    }
    ```

- **Giải thích thay đổi:**
  - **Chuyển sang Fail-Closed:**
    - `canDownloadDocumentSafe` chỉ trả `true` khi `decision?.allowed === true`. Mọi lỗi kết nối hoặc timeout đều ném `AppError(503)` nên kẻ tấn công không bao giờ vượt qua chốt phân quyền khi hệ thống gặp sự cố.
  - **Bảo đảm giao dịch nguyên tử:**
    - `restrictDocumentSafe` mượn đúng một kết nối database qua `pool.connect()`, bọc toàn bộ bước cập nhật trạng thái lẫn thu hồi token trong `BEGIN`/`COMMIT`, gọi `ROLLBACK` khi có bất kỳ ngoại lệ nào và luôn giải phóng kết nối trong `finally`.
  - **Cô lập thông tin nội bộ:**
    - `createGlobalErrorHandler` chỉ hiển thị `publicMessage` từ `AppError` có chủ đích, còn mọi lỗi bất ngờ đều bị gom về mã `500` với thông điệp chung kèm `correlationId` khớp hoàn toàn với bản ghi log máy chủ.

## 6. Kiểm chứng bản vá

- **Unit test bảo mật (`node:test` — tự chứa, chạy trực tiếp bằng `node --test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

class AppError extends Error {
  constructor(statusCode, publicMessage) { super(publicMessage); this.statusCode = statusCode; this.publicMessage = publicMessage; this.expose = true; }
}
async function canDownloadSafe(policyClient, userId, docId) {
  try { return (await policyClient.evaluate({ userId, docId }))?.allowed === true; }
  catch { throw new AppError(503, "Authorization service is temporarily unavailable."); }
}
async function restrictSafe(pool, shareStore, docId, ownerId) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("UPDATE documents SET visibility = 'restricted' WHERE id = $1 AND owner_id = $2", [docId, ownerId]);
    await shareStore.revokeAllTokens(docId);
    await client.query("COMMIT");
  } catch (err) { await client.query("ROLLBACK"); throw err; }
  finally { client.release(); }
}
function createGlobalErrorHandler(logger) {
  return (err, req, res, next) => {
    if (res.headersSent) return next(err);
    const correlationId = req.correlationId ?? crypto.randomUUID();
    const safe = err instanceof AppError && err.expose === true;
    logger.error({ correlationId, path: req.path, message: err?.message, stack: err?.stack });
    res.setHeader("X-Correlation-Id", correlationId);
    return res.status(safe ? err.statusCode : 500).json({ error: safe ? err.publicMessage : "An unexpected error occurred.", correlationId });
  };
}
const mockRes = () => ({ headersSent: false, statusCode: 200, headers: {}, body: null, setHeader(k, v) { this.headers[k] = v; }, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } });

describe("DocShare Error Handling Unhappy Path", () => {
  it("cho phép luồng hợp lệ và Fail-Closed trả 503 khi dịch vụ phân quyền timeout", async () => {
    assert.equal(await canDownloadSafe({ evaluate: async () => ({ allowed: true }) }, "u-1", "doc-1"), true);
    const logs = [];
    const onError = createGlobalErrorHandler({ error: (l) => logs.push(l) });
    assert.equal(onError.length, 4);
    const res = mockRes();
    const timeoutClient = { evaluate: async () => { throw Object.assign(new Error("timeout"), { name: "AbortError" }); } };
    await canDownloadSafe(timeoutClient, "u-2", "doc-99").catch((e) => onError(e, { path: "/api/documents/doc-99" }, res, () => {}));
    assert.deepEqual([res.statusCode, logs[0].correlationId], [503, res.body.correlationId]);
  });

  it("che tên bảng DB và stack trace ở lỗi 500 đồng thời ROLLBACK khi thu hồi token hỏng", async () => {
    const logs = [];
    const res = mockRes();
    createGlobalErrorHandler({ error: (l) => logs.push(l) })(new Error('invalid uuid on table "documents"'), { path: "/api/documents/abc" }, res, () => {});
    assert.equal(res.statusCode, 500);
    assert.equal(/documents|stack/i.test(JSON.stringify(res.body)), false);
    assert.equal(logs[0].correlationId, res.body.correlationId);

    const sqlLog = [];
    let released = false;
    const pool = { connect: async () => ({ query: async (q) => sqlLog.push(q), release: () => { released = true; } }) };
    await assert.rejects(() => restrictSafe(pool, { revokeAllTokens: async () => { throw new Error("redis_down"); } }, "d-1", "u-1"), /redis_down/);
    assert.deepEqual([sqlLog.includes("BEGIN"), sqlLog.includes("ROLLBACK"), sqlLog.includes("COMMIT"), released], [true, true, false, true]);
  });
});
```

- **Ý nghĩa hồi quy:**
  - Phần lớn lỗi Fail-Open hoặc rò rỉ stack trace xuất hiện trở lại sau các đợt chỉnh sửa logic nhỏ, chẳng hạn khi một kỹ sư thêm nhánh `try/catch` tạm thời để chống sập dịch vụ lúc sự cố.
  - Gắn bộ kiểm thử unhappy path vào pipeline CI giúp tự động khóa cứng hành vi Fail-Closed, hoàn tác giao dịch và che chi tiết lỗi trước khi mã nguồn được hợp nhất vào nhánh chính.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Thiết kế mọi hàm kiểm tra quyền theo cấu trúc từ chối mặc định, chỉ trả kết quả cho phép trên một nhánh dương tính tường minh duy nhất.
  - Phân tách rõ ngoại lệ nghiệp vụ có thông điệp an toàn (`AppError`) với ngoại lệ hệ thống, đăng ký duy nhất một Global Error Handler ở cuối chuỗi middleware kèm `correlationId`.
  - Mọi chuỗi thao tác ghi nhiều bước phải chạy trong một giao dịch nguyên tử có `ROLLBACK` tường minh và giải phóng tài nguyên trong `finally`.
- **Tầng Edge:**
  - Cấu hình Reverse Proxy như Nginx (`proxy_intercept_errors on`) hoặc API Gateway thay thế mọi phản hồi lỗi thô `500`/`502`/`503` từ dịch vụ nội bộ bằng cấu trúc JSON chuẩn chung trước khi trả ra Internet.
  - Thiết lập thời gian chờ kết nối (`connect_timeout`, `read_timeout`) cùng cơ chế Circuit Breaker để sự cố chậm phản hồi từ dịch vụ phụ thuộc không làm treo toàn bộ luồng xử lý.
- **Tầng Hạ tầng:**
  - Cố định biến cấu hình production trong IaC và container image: đặt `NODE_ENV=production` cho Node.js, tắt `FLASK_DEBUG`, giữ nguyên `spring.web.error.include-stacktrace=never` trên Spring Boot.
  - Đẩy toàn bộ log lỗi chi tiết chứa stack trace về hệ thống lưu trữ tập trung có phân quyền chặt, tách biệt khỏi máy chủ phục vụ người dùng cuối.
  - Cấu hình liveness probe trên Kubernetes hoặc trình quản lý tiến trình để khởi động lại sạch sẽ các worker bị rơi vào trạng thái lỗi không thể phục hồi.
- **Tầng CI/CD:**
  - Chạy bộ test unhappy path tự động trên mọi Pull Request để xác minh hành vi Fail-Closed và hoàn tác giao dịch.
  - Bổ sung custom rule Semgrep quét sớm khối `catch` rỗng và các lệnh trả trực tiếp `err.stack` ra HTTP response trước khi merge:

```yaml
rules:
  - id: docshare-no-empty-catch
    languages: [javascript, typescript]
    severity: ERROR
    message: Khối catch rỗng có thể nuốt ngoại lệ bảo mật (CWE-390).
    pattern: "try { ... } catch (...) {}"
  - id: docshare-no-stack-in-response
    languages: [javascript, typescript]
    severity: ERROR
    message: Không trả err.stack ra HTTP response (CWE-209).
    pattern-either:
      - pattern: '$RES.send($ERR.stack)'
      - pattern: '$RES.json({..., stack: $ERR.stack, ...})'
```

## 8. Checklist kiểm tra

- **Che chi tiết lỗi hệ thống (`OWASP ASVS v5.0.0-16.5.1` — Level 2, `WSTG-v42-ERRH-01`, `WSTG-v42-ERRH-02`):**
  - Xác nhận mọi phản hồi lỗi bất ngờ hoặc lỗi nhạy cảm chỉ trả thông điệp chung kèm `correlationId`, tuyệt đối không chứa stack trace, câu lệnh SQL, đường dẫn tệp nội bộ, khóa bí mật hay token.
- **Tắt chế độ gỡ lỗi ở production (`OWASP ASVS v5.0.0-13.4.2` — Level 2, `WSTG-v42-ERRH-02`):**
  - Kiểm tra biến môi trường cùng cấu hình framework bảo đảm `NODE_ENV=production`, tắt interactive debugger và không bật cờ xuất stack trace ở mọi thành phần triển khai.
- **Bảo đảm nhánh Fail-Closed (`OWASP ASVS v5.0.0-16.5.3` — Level 2):**
  - Rà soát mọi hàm xác thực, phân quyền, kiểm tra đầu vào và giao dịch để bảo đảm ngoại lệ bất ngờ luôn kết thúc bằng từ chối thao tác, không tồn tại nhánh Fail-Open.
- **Vận hành an toàn khi dịch vụ ngoài gián đoạn (`OWASP ASVS v5.0.0-16.5.2` — Level 2, `v5.0.0-13.1.3` — Level 3):**
  - Xác nhận mọi lời gọi ra database, Redis hoặc API phụ thuộc đều có timeout tường minh, chính sách giải phóng kết nối, giới hạn retry hợp lý và không bỏ qua chốt bảo mật khi dịch vụ ngoài lỗi.
- **Tính nguyên tử khi thay đổi trạng thái (`OWASP ASVS v5.0.0-15.4.2` — Level 3):**
  - Kiểm tra các luồng cập nhật nhiều bước bảo đảm kiểm tra điều kiện và cập nhật trạng thái thực hiện nguyên tử trong một giao dịch có hoàn tác đầy đủ khi hỏng giữa chừng (bao gồm `rollbackFor = Exception.class` với Spring).
- **Bộ xử lý lỗi tuyến cuối (`OWASP ASVS v5.0.0-16.5.4` — Level 3):**
  - Xác nhận ứng dụng định nghĩa bộ xử lý lỗi tập trung bắt mọi ngoại lệ chưa được xử lý để giữ ổn định tiến trình và không làm mất dữ liệu nhật ký sự cố.
- **Ghi nhận sự cố kiểm soát bảo mật (`OWASP ASVS v5.0.0-16.3.4` — Level 2):**
  - Kiểm tra log máy chủ có ghi nhận đầy đủ ngoại lệ bất ngờ cùng các lần thất bại của cơ chế bảo mật, gắn cùng `correlationId` với phản hồi trả cho client.

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: Vá nhánh Fail-Open trên bộ quét mã độc tệp tải lên

- **Mục tiêu:**
  - Thực hành chuyển đổi luồng quét mã độc khi tải tệp lên `DocShare` từ Fail-Open sang Fail-Closed kèm unit test `node:test` chứng minh tệp chưa quét xong sẽ không bao giờ bị ghi vào Object Storage.
- **Bối cảnh dữ liệu:**
  - Chức năng tải tệp của `DocShare` gọi dịch vụ quét mã độc nội bộ với thời gian chờ 3 giây qua đoạn code sau:

  ```javascript
  export async function uploadFileInsecure({ fileName, buffer, scannerClient, storageClient }) {
    let isClean = true;
    try {
      isClean = (await scannerClient.scan(buffer)).clean;
    } catch (err) {
      if (err.name === "AbortError") isClean = true;
    }
    if (!isClean) return { statusCode: 422, body: { error: "Malware detected." } };
    const objectKey = await storageClient.putObject(fileName, buffer);
    return { statusCode: 201, body: { objectKey } };
  }
  ```

- **Yêu cầu thực hiện:**
  1. Viết lại hàm `uploadFileSafe` áp dụng Fail-Closed: khởi tạo trạng thái từ chối mặc định, chỉ lưu tệp khi `scanResult?.clean === true`, còn khi `scannerClient.scan` ném `AbortError` hoặc bất kỳ lỗi mạng nào thì không gọi `storageClient.putObject` mà trả mã `503` kèm `correlationId` và ghi log lỗi.
  2. Viết bộ kiểm thử `node:test` kiểm tra 3 trường hợp: tệp sạch được lưu (`201`), tệp nhiễm mã độc bị chặn (`422`), và scanner ném `AbortError` trả `503` đồng thời `putObject` không bị gọi lần nào.
- **Tiêu chí tự kiểm chứng:**
  - Lưu code và test vào một tệp `.mjs` cục bộ rồi chạy `node --test`, xác nhận vượt qua đủ 3 kịch bản kiểm thử (`201`, `422`, `503`) và `storageClient.putObject` không bị gọi khi scanner timeout.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Lỗi gốc nằm ở hai chỗ: đặt `let isClean = true` làm giá trị khởi tạo mặc định và gán `isClean = true` trong nhánh `catch` khi gặp `AbortError`.
  - Bản vá đảo ngược logic thành từ chối mặc định, tách trường hợp phát hiện mã độc (`422`) với trường hợp dịch vụ quét gặp sự cố (`503`) kèm `correlationId` đồng bộ với log.
- **Đáp án tham khảo:**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

export async function uploadFileSafe({ fileName, buffer, scannerClient, storageClient, logger }) {
  const correlationId = crypto.randomUUID();
  let scanResult;
  try {
    scanResult = await scannerClient.scan(buffer);
  } catch (err) {
    logger.error({ event: "upload.scan_failed", correlationId, errorName: err?.name, message: err?.message });
    return { statusCode: 503, body: { error: "File security verification is unavailable.", correlationId } };
  }
  if (scanResult?.clean !== true) {
    return { statusCode: 422, body: { error: "Uploaded file rejected by security policy.", correlationId } };
  }
  return { statusCode: 201, body: { objectKey: await storageClient.putObject(fileName, buffer), correlationId } };
}

describe("uploadFileSafe", () => {
  it("lưu tệp sạch 201, chặn mã độc 422 và Fail-Closed 503 khi scanner timeout", async () => {
    let putCalls = 0;
    const logs = [];
    const storageClient = { putObject: async () => { putCalls += 1; return "obj-1"; } };
    const logger = { error: (entry) => logs.push(entry) };
    const ok = await uploadFileSafe({ fileName: "a.pdf", buffer: Buffer.from("ok"), scannerClient: { scan: async () => ({ clean: true }) }, storageClient, logger });
    const bad = await uploadFileSafe({ fileName: "b.bin", buffer: Buffer.from("bad"), scannerClient: { scan: async () => ({ clean: false }) }, storageClient, logger });
    const fail = await uploadFileSafe({ fileName: "c.pdf", buffer: Buffer.from("x"), scannerClient: { scan: async () => { throw Object.assign(new Error("timeout"), { name: "AbortError" }); } }, storageClient, logger });
    assert.deepEqual([ok.statusCode, bad.statusCode, fail.statusCode, putCalls], [201, 422, 503, 1]);
    assert.equal(logs[0].correlationId, fail.body.correlationId);
  });
});
```

</details>

### 9.2 Bài tập 2: Vá lỗi Rollback nửa chừng trên Java Spring

- **Mục tiêu:**
  - Nhận diện và khắc phục lỗi giao dịch chỉ hoàn thành một nửa trên cả hai hệ sinh thái Java Spring Boot (bẫy Checked Exception với `@Transactional`) lẫn Go (quên `defer tx.Rollback()` và nuốt lỗi bằng toán tử `_`).
- **Bối cảnh dữ liệu:**
  - **Tình huống A (Java Spring Boot):**
    - Tính năng chuyển quyền sở hữu thư mục trên `DocShare` cập nhật chủ sở hữu trong bảng `folders` rồi ghi tệp nhật ký kiểm toán sang hệ thống lưu trữ đồng bộ có thể ném `IOException`:

    ```java
    @Service
    public class FolderOwnershipService {
        @Transactional
        public void transferOwnership(long folderId, long fromUserId, long toUserId) throws IOException {
            folderRepository.updateOwner(folderId, fromUserId, toUserId);
            aclRepository.revokePreviousOwnerAdmin(folderId, fromUserId);
            auditArchiveWriter.appendOwnershipChange(folderId, fromUserId, toUserId); // Có thể ném checked IOException
        }
    }
    ```

  - **Tình huống B (Go):**
    - Hàm cấp hạn mức liên kết chia sẻ mở giao dịch SQL nhưng quên đặt `defer tx.Rollback()` và bỏ qua lỗi ghi bảng lịch sử cấp phát:

    ```go
    func GrantShareQuotaInsecure(ctx context.Context, db *sql.DB, teamID string, amount int) error {
        tx, err := db.BeginTx(ctx, nil)
        if err != nil { return err }
        if _, err = tx.ExecContext(ctx, "UPDATE team_quotas SET share_limit = share_limit + $1 WHERE team_id = $2", amount, teamID); err != nil {
            return err
        }
        _, _ = tx.ExecContext(ctx, "INSERT INTO quota_audit(team_id, delta) VALUES ($1, $2)", teamID, amount)
        return tx.Commit()
    }
    ```

- **Yêu cầu thực hiện:**
  1. Giải thích chính xác điều gì xảy ra với dữ liệu trong bảng `folders` và `acl` ở Tình huống A khi `appendOwnershipChange` ném `IOException`, sau đó sửa đoạn Java bảo đảm toàn bộ thay đổi được hoàn tác sạch.
  2. Chỉ ra 2 lỗi xử lý ngoại lệ trong đoạn Go ở Tình huống B (rò rỉ giao dịch mở chưa rollback khi câu `UPDATE` lỗi và nuốt lỗi ở câu `INSERT`) rồi viết lại hàm `GrantShareQuotaSafe` đúng chuẩn `database/sql`.
- **Tiêu chí tự kiểm chứng:**
  - Đoạn Java khai báo rõ `rollbackFor = Exception.class`, không tự nuốt `IOException` bằng `try/catch` rỗng.
  - Đoạn Go gọi `defer tx.Rollback()` ngay sau `BeginTx`, kiểm tra lỗi trả về ở cả `UPDATE`, `INSERT` lẫn `tx.Commit()`.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Trong Tình huống A, `IOException` là Checked Exception nên mặc định Spring vẫn `COMMIT` hai câu lệnh cập nhật `folderRepository` và `aclRepository` dù bước ghi kiểm toán thất bại.
  - Trong Tình huống B, nếu câu `UPDATE` lỗi rồi trả thẳng `err` mà thiếu `defer tx.Rollback()`, giao dịch bị giữ mở gây khóa dòng dữ liệu. Đồng thời `_ = tx.ExecContext(...)` nuốt lỗi ghi `quota_audit` khiến hệ thống vẫn gọi `tx.Commit()`.
- **Đáp án tham khảo (Java Spring Boot):**

```java
@Service
public class FolderOwnershipService {
    @Transactional(rollbackFor = Exception.class)
    public void transferOwnership(long folderId, long fromUserId, long toUserId) throws IOException {
        if (folderRepository.updateOwner(folderId, fromUserId, toUserId) == 0) {
            throw new IllegalStateException("Folder ownership precondition failed");
        }
        aclRepository.revokePreviousOwnerAdmin(folderId, fromUserId);
        auditArchiveWriter.appendOwnershipChange(folderId, fromUserId, toUserId);
    }
}
```

- **Đáp án tham khảo (Go):**

```go
func GrantShareQuotaSafe(ctx context.Context, db *sql.DB, teamID string, amount int) error {
    tx, err := db.BeginTx(ctx, nil)
    if err != nil { return err }
    defer tx.Rollback()
    res, err := tx.ExecContext(ctx, "UPDATE team_quotas SET share_limit = share_limit + $1 WHERE team_id = $2", amount, teamID)
    if err != nil { return err }
    if rows, err := res.RowsAffected(); err != nil || rows == 0 { return ErrTeamNotFound }
    if _, err := tx.ExecContext(ctx, "INSERT INTO quota_audit(team_id, delta) VALUES ($1, $2)", teamID, amount); err != nil {
        return err
    }
    return tx.Commit()
}
```

</details>

### 9.3 Bài tập 3: Xây dựng Global Error Handler phân tách lỗi nghiệp vụ

- **Mục tiêu:**
  - Thiết kế bộ xử lý lỗi tập trung cho API `DocShare` có khả năng phân biệt rạch ròi lỗi nghiệp vụ an toàn (`4xx`) với lỗi hệ thống (`5xx`), đồng bộ `correlationId` giữa HTTP response và bản ghi log Structured JSON.
- **Bối cảnh dữ liệu:**
  - API `DocShare` hiện có ba loại lỗi phát sinh từ các route:
    - Lỗi kiểm tra đầu vào chủ đích như `AppError(400, "Invalid folder name.")` hoặc `AppError(403, "Access denied.")`.
    - Lỗi driver PostgreSQL mã `22P02` với thông điệp `"invalid input syntax for type uuid: \"bad\""` kèm `err.stack`.
    - Lỗi lập trình bất ngờ `TypeError: Cannot read properties of undefined (reading 'tenantId')`.
- **Yêu cầu thực hiện:**
  1. Xây dựng lớp `AppError` và middleware `createErrorMiddleware(logger)` theo chữ ký chuẩn Express `(err, req, res, next)` có kiểm tra `res.headersSent`, tái sử dụng `req.correlationId` hoặc sinh mới bằng `crypto.randomUUID()`, gắn header `X-Correlation-Id` và ghi log JSON chứa đầy đủ thông tin nội bộ mà không làm lộ trường nhạy cảm sang phía client.
  2. Viết bộ test `node:test` chứng minh:
     - `AppError(403, "Access denied.")` trả đúng status `403` cùng thông điệp an toàn và `correlationId`.
     - Lỗi PostgreSQL `22P02` cùng `TypeError` đều trả status `500` với thông điệp chung, response không chứa `22P02`, `uuid`, `tenantId` hay `stack`, còn log máy chủ ghi đúng mã `correlationId` và `stack`.
- **Tiêu chí tự kiểm chứng:**
  - Chạy `node --test` cục bộ xác nhận vượt qua đủ các kịch bản: nhóm lỗi nghiệp vụ `403`, lỗi PostgreSQL `22P02` cùng `TypeError` trả `500` ẩn chi tiết, và trường hợp `res.headersSent === true` chuyển tiếp sang `next(err)`.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Chỉ tin tưởng `publicMessage` khi ngoại lệ là thể hiện chính xác của `AppError` có cờ `expose === true`, tránh bị ảnh hưởng bởi thuộc tính `status` từ thư viện ngoài.
  - Khi `res.headersSent` đã là `true`, chuyển thẳng lỗi sang `next(err)` thay vì ghi lại response.
- **Đáp án tham khảo:**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

export class AppError extends Error {
  constructor(statusCode, publicMessage) { super(publicMessage); this.statusCode = statusCode; this.publicMessage = publicMessage; this.expose = true; }
}

export function createErrorMiddleware(logger) {
  return (err, req, res, next) => {
    if (res.headersSent) return next(err);
    const correlationId = req.correlationId ?? crypto.randomUUID();
    const safe = err instanceof AppError && err.expose === true;
    const statusCode = safe ? err.statusCode : 500;
    logger.error(JSON.stringify({
      timestamp: new Date().toISOString(), level: statusCode >= 500 ? "ERROR" : "WARN",
      correlationId, path: req.path, statusCode, errorCode: err?.code ?? null, message: err?.message, stack: err?.stack ?? null,
    }));
    res.setHeader("X-Correlation-Id", correlationId);
    return res.status(statusCode).json({ error: safe ? err.publicMessage : "Internal server error. Share the correlation ID.", correlationId });
  };
}

const makeRes = (headersSent = false) => ({ headersSent, statusCode: 200, headers: {}, body: null, setHeader(k, v) { this.headers[k] = v; }, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } });

describe("createErrorMiddleware", () => {
  it("phân tách 403 an toàn, che lỗi PostgreSQL 22P02 lẫn TypeError 500 và tôn trọng headersSent", () => {
    const logs = [];
    const mw = createErrorMiddleware({ error: (line) => logs.push(JSON.parse(line)) });
    const r403 = makeRes();
    mw(new AppError(403, "Access denied."), { path: "/api/folders/9", correlationId: "cid-403" }, r403, () => {});
    assert.deepEqual([r403.statusCode, r403.body.error, logs[0].level], [403, "Access denied.", "WARN"]);
    const rPg = makeRes();
    mw(Object.assign(new Error('invalid uuid: "bad"'), { code: "22P02" }), { path: "/api/documents/bad" }, rPg, () => {});
    const rType = makeRes();
    mw(new TypeError("Cannot read properties of undefined (reading 'tenantId')"), { path: "/api/documents/1" }, rType, () => {});
    assert.deepEqual([rPg.statusCode, rType.statusCode], [500, 500]);
    assert.equal(/22P02|uuid|tenantId|stack/.test(JSON.stringify([rPg.body, rType.body])), false);
    assert.deepEqual([logs[1].correlationId, logs[2].correlationId], [rPg.body.correlationId, rType.body.correlationId]);
    let forwarded = null;
    mw(new Error("stream_cut"), { path: "/api/stream" }, makeRes(true), (e) => { forwarded = e; });
    assert.equal(forwarded?.message, "stream_cut");
  });
});
```

</details>

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A10 Mishandling of Exceptional Conditions](https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/)
- [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
- [OWASP Web Security Testing Guide v4.2 — Testing for Error Handling](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [MITRE CWE-636 — Not Failing Securely (Failing Open)](https://cwe.mitre.org/data/definitions/636.html)
- [MITRE CWE-209 — Generation of Error Message Containing Sensitive Information](https://cwe.mitre.org/data/definitions/209.html)

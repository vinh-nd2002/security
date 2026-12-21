# Tuần 1: Foundations

---

## 1. Mục tiêu tuần

- Tuần 1 xây dựng nền móng kỹ thuật cốt lõi cho toàn bộ lộ trình bảo mật ứng dụng, giúp người học hiểu rõ cách thiết kế hệ thống an toàn ngay từ bản vẽ, kiểm soát luồng dữ liệu Web, lựa chọn cơ chế mật mã đúng chuẩn và chặn đứng nhóm lỗ hổng chèn mã vào câu lệnh thực thi.
- **Bốn trụ cột năng lực trong tuần:**
  - **Thiết kế bảo mật (`S01`):**
    - Nắm vững bộ ba CIA (Confidentiality, Integrity, Availability) mở rộng cùng Authenticity và Non-repudiation, phân biệt chính xác tài sản, mối đe dọa, lỗ hổng và rủi ro.
    - Vận dụng đủ 10 nguyên tắc thiết kế bảo mật, danh mục `OWASP Top 10:2025` (`A01:2025`–`A10:2025`), kỹ thuật Error Handling theo cơ chế **Fail-Closed** *(từ chối thao tác mặc định khi chốt chặn bảo mật gặp lỗi hoặc không xác minh được tính an toàn)*, **Structured JSON Logging** *(ghi mỗi sự kiện bảo mật thành đúng 1 đối tượng JSON trên 1 dòng để dễ phân tích và chống chèn dòng giả)* cùng quy trình Design Review 5 bước.
  - **Nền tảng Web chuẩn OWASP (`S02`):**
    - Hiểu sâu cấu trúc HTTP/HTTPS (`RFC 9110`–`RFC 9114`), cơ chế bảo vệ Cookie và phiên đăng nhập, các HTTP Security Headers cốt lõi và cách chặn bắt phân tích request thực tế bằng Burp Suite Community cùng OWASP ZAP.
    - Thành thạo cách kết nối hệ sinh thái chuẩn gồm `OWASP Top 10:2025`, `OWASP ASVS v5.0.0`, `OWASP WSTG v4.2`, `OWASP Proactive Controls 2024` và `OWASP Cheat Sheet Series` để chuyển một phát hiện kỹ thuật thành yêu cầu sửa lỗi kiểm chứng được.
  - **Mật mã ứng dụng (`S03`):**
    - Phân biệt dứt khoát Encoding, Encryption và Hashing, biết chọn thuật toán mật mã hiện đại (`AES-256-GCM`, `ChaCha20-Poly1305`, `Argon2id`, `Ed25519`, `ECDHE`) và nhận diện 10 nhóm lỗi Crypto Misuse thường gặp trong mã nguồn.
    - Nắm vững nguyên lý **CSPRNG** *(Cryptographically Secure Pseudorandom Number Generator — bộ sinh số ngẫu nhiên an toàn mật mã không thể dự đoán giá trị kế tiếp)*, quản trị vòng đời khóa theo `NIST SP 800-57 Part 1 Rev. 5`, TLS 1.3 (`RFC 8446`) và hạ tầng chứng chỉ PKI.
  - **Lỗ hổng Injection (`S04`):**
    - Nắm bản chất lỗ hổng khi dữ liệu không tin cậy bị trộn lẫn vào câu lệnh thực thi, truy vết thành thạo đường đi dữ liệu từ **Source** *(điểm tiếp nhận đầu vào không tin cậy)* tới **Sink** *(điểm thực thi câu lệnh hoặc truy vấn nhạy cảm)*.
    - Biết nhận diện và vá triệt để SQL Injection, các cửa thoát không an toàn của ORM, NoSQL Operator Injection, OS Command Injection cùng Argument Injection trên đa ngôn ngữ gồm Node.js, Java, Python và Go.
- **Hệ thống mẫu xuyên suốt `DocShare`:**
  - Toàn bộ 7 tuần sử dụng chung ứng dụng mẫu `DocShare` — nền tảng cho phép người dùng doanh nghiệp đăng nhập, tải lên tài liệu, chia sẻ theo quyền truy cập, tải xuống tệp và quản trị tài khoản — nhằm gắn kết mọi khái niệm lý thuyết vào cùng một kiến trúc cụ thể.
  - **Login cùng API tải lên, chia sẻ, tải xuống (`DocShare API`):**
    - Tiếp nhận HTTP request từ người dùng, thực hiện xác thực, kiểm tra quyền sở hữu tài liệu, xác thực dữ liệu đầu vào và điều phối nghiệp vụ chính.
  - **Admin Panel:**
    - Giao diện quản trị nội bộ dùng để duyệt tài khoản, điều chỉnh chính sách bảo mật và theo dõi nhật ký hoạt động của hệ thống.
  - **PostgreSQL Database:**
    - Lưu trữ thông tin tài khoản, bản băm mật khẩu, siêu dữ liệu tài liệu và phân quyền chia sẻ với tài khoản cơ sở dữ liệu tối thiểu quyền.
  - **Object Storage:**
    - Lưu trữ trực tiếp nội dung tệp nhị phân của người dùng (PDF, hình ảnh, văn bản) dưới định danh ngẫu nhiên UUID, tách biệt hoàn toàn khỏi thư mục thực thi của máy chủ web.
  - **Thumbnail Worker:**
    - Tiến trình nền chạy cô lập chuyên đọc tệp người dùng vừa tải lên để sinh ảnh xem trước bằng các tiến trình xử lý ảnh hoặc tài liệu.
- **Phương pháp học gắn lý thuyết với thực hành:**
  - Mỗi bài học trong 4 session đều đi từ giải thích bản chất bằng ngôn ngữ dễ hiểu, minh họa bằng gói tin hoặc dữ liệu thật trên `DocShare`, đối chiếu trực tiếp đoạn code gây lỗi với bản vá chuẩn và đính kèm unit test bảo mật tự chạy được (`node:test`) để kiểm chứng 2 chiều.
  - Cuối mỗi bài học có mục **Bài tập thực hành** gồm 2–3 bài Assignment hoặc Mini-Lab được thiết kế mới hoàn toàn để củng cố kiến thức, độc lập hoàn toàn với các file `assignment.html` gốc nhằm giữ nguyên không gian tự giải cho bộ bài tập gốc của chương trình học.
  - Phần gợi ý cùng đáp án tham khảo của từng bài tập mới đều được thu gọn trong thẻ `<details>` để người học chủ động tự phân tích, tự viết bản vá hoặc tự kiểm thử trên môi trường cục bộ `127.0.0.1` trước khi mở đối chiếu.

## 2. Bản đồ kiến thức

- Bốn session của Tuần 1 không đứng rời rạc mà xếp thành một mạch phòng thủ liên tục bám theo hành trình của một yêu cầu người dùng đi qua 4 vùng phân tách của `DocShare`, xoay quanh các **Trust Boundary** *(ranh giới tin cậy — điểm giao nhau nơi dữ liệu đi từ vùng có mức tin cậy thấp sang vùng có mức tin cậy cao hơn, bắt buộc phải kiểm tra và xác thực tại chính điểm chuyển giao)*.
- **Vùng 1 — Untrusted Zone (Internet):**
  - Mọi yêu cầu đi ra từ trình duyệt người dùng hay kịch bản của kẻ tấn công đều thuộc vùng không tin cậy.
  - `S02` cung cấp kỹ năng đọc hiểu từng thành phần của gói HTTP request, hiểu cơ chế cookie trên trình duyệt và dùng công cụ proxy (`Burp Suite`, `OWASP ZAP`) để quan sát toàn bộ lưu lượng đi ra từ client.
- **Vùng 2 — Trust Boundary 1 (Edge):**
  - Tại biên mạng tiếp nhận lưu lượng từ Internet, `S03` thiết lập kênh truyền mã hóa bằng TLS 1.3 cùng chuỗi chứng chỉ PKI để chống nghe lén và giả mạo máy chủ.
  - Đồng thời `S02` bổ sung hàng rào HTTP Security Headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `frame-ancestors`) để ép trình duyệt thi hành các quy tắc bảo vệ ngay trên phía người dùng.
- **Vùng 3 — Trust Boundary 2 (Private App):**
  - Khi request vượt qua biên mạng vào `DocShare API`, `Admin Panel` và `Thumbnail Worker`, cả 4 session cùng phối hợp bảo vệ tầng ứng dụng.
  - `S01` định hình tư duy phòng thủ đa lớp, cơ chế từ chối mặc định Fail-Closed khi phát sinh ngoại lệ, ghi nhận sự kiện an toàn vào nhật ký và rà soát lỗ hổng ngay từ tài liệu thiết kế.
  - `S03` bảo vệ mật khẩu bằng hàm băm chậm chuyên dụng, tạo phiên bằng CSPRNG và ngăn chặn các sai sót khi gọi thư viện mật mã.
  - `S04` kiểm soát chặt đầu vào trước khi gọi tiến trình hệ điều hành trong `Thumbnail Worker` bằng mảng tham số `argv` tách khỏi trình thông dịch shell.
- **Vùng 4 — Trust Boundary 3 (Isolated Data):**
  - Tại tầng lưu trữ tách biệt gồm `PostgreSQL Database`, `Object Storage` và `KMS / Vault`, `S04` chặn đứng nguy cơ truy vấn trái phép bằng **Parameterized Query** *(truy vấn tham số hóa — gửi khung câu lệnh tách biệt khỏi giá trị dữ liệu để bộ máy cơ sở dữ liệu không bao giờ biên dịch nhầm đầu vào thành lệnh thực thi)* cùng kiểm soát ORM và NoSQL.
  - `S03` hoàn thiện lớp bảo vệ dữ liệu lưu trữ bằng **AEAD** *(Authenticated Encryption with Associated Data — mã hóa có xác thực bảo đảm đồng thời cả tính bí mật lẫn tính toàn vẹn của bản mã)*, **Envelope Encryption** *(mã hóa phong bì — dùng khóa dữ liệu DEK để mã hóa tệp rồi dùng khóa chủ KEK trong KMS mã hóa lại chính DEK đó)* và quy trình xoay vòng khóa tách rời mã nguồn.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Client["Browser / Attacker<br/>(Untrusted Input)"]
        Proxy["S02: Proxy Tools<br/>(Burp / ZAP Inspect)"]
    end

    subgraph Edge["Trust Boundary 1: Edge"]
        TLS["S03: TLS 1.3 + PKI<br/>(Encrypted Channel)"]
        Headers["S02: HTTP + Security Headers<br/>(Cookie / CSP / HSTS)"]
    end

    subgraph AppZone["Trust Boundary 2: Private App"]
        Design["S01: Secure Design<br/>(Fail-Closed + Logging)"]
        API["DocShare API + Admin Panel<br/>(S03 Password + S04 Input Check)"]
        Worker["Thumbnail Worker<br/>(S04 Safe argv Execution)"]
    end

    subgraph DataZone["Trust Boundary 3: Isolated Data"]
        DB["PostgreSQL Database<br/>(S04 Parameterized Query)"]
        Store["Object Storage<br/>(UUID Files + S03 AEAD)"]
        Vault["KMS / Vault<br/>(S03 Key Lifecycle)"]
    end

    Client -->|"1. HTTPS Request"| TLS
    Client -.->|"S02: Quan sát gói tin"| Proxy
    TLS -->|"2. Xác thực kênh truyền"| Headers
    Headers -->|"3. Áp dụng Header + Cookie"| Design
    Design -->|"4. Kiểm soát lỗi và log"| API
    API -->|"5. Truy vấn tham số hóa"| DB
    API -->|"6. Lưu tệp định danh UUID"| Store
    API -.->|"7. Lấy khóa mã hóa"| Vault
    API -->|"8. Đẩy tác vụ tạo ảnh"| Worker
    Worker -->|"9. Đọc tệp sinh preview"| Store

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Proxy fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    style TLS fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Headers fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Design fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Worker fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Store fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Vault fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

## 3. Liên hệ kiến thức sẵn có

- **Kết nối kinh nghiệm Backend Developer:**
  - Các tác vụ quen thuộc như viết khối `try/catch`, cấu hình transaction cơ sở dữ liệu và ghi log ứng dụng liên kết trực tiếp sang `S01` (`03_error_handling.md`, `04_security_logging.md`) để nhận diện lỗi Fail-Open, bỏ sót rollback hoặc làm lộ dữ liệu nhạy cảm vào kho log.
  - Thói quen viết truy vấn qua ORM (Sequelize, Hibernate, Django ORM, GORM), truy vấn MongoDB hay gọi tiện ích hệ điều hành qua `child_process` và `subprocess` là điểm khởi đầu để hiểu sâu `S04`, đặc biệt là các ngoại lệ khi thư viện vẫn cho phép chèn lệnh động.
  - Những thao tác thường làm như băm mật khẩu, sinh chuỗi token ngẫu nhiên, ký xác thực webhook bằng HMAC hoặc nạp bí mật từ tệp cấu hình nối trực tiếp sang `S03` nhằm loại bỏ các thói quen cũ không an toàn như dùng `Math.random()` hay lưu khóa cố định trong mã nguồn.
- **Kết nối kinh nghiệm Frontend Developer:**
  - Trải nghiệm sử dụng Browser DevTools để xem tab Network, quản lý Cookie, gửi form `multipart/form-data` và gọi API qua `fetch` giúp tiếp cận nhanh `S02` (`01_http_cookies.md`, `02_security_headers.md`).
  - Nắm rõ cách trình duyệt xử lý thuộc tính `HttpOnly`, `Secure`, `SameSite` cùng các chính sách `CSP` và `frame-ancestors` giúp đội giao diện phối hợp chính xác với backend mà không vô tình tắt cơ chế bảo vệ để chạy tạm tính năng.
- **Liên kết chéo sang tài liệu AWS gốc:**
  - Tuần 1 không lặp lại kiến thức cơ bản về cấu hình từng dịch vụ đám mây đã biên soạn tại kho tài liệu AWS song song mà chỉ dẫn thẳng để đối chiếu cách hạ tầng hiện thực hóa các nguyên lý bảo mật.
  - [AWS KMS](../../../aws/output/kms/01_tong_quan.md):
    - Đối chiếu trực tiếp với bài `03_keys_secrets.md` của `S03` về quản lý vòng đời khóa mật mã, phân tách quyền sử dụng khóa và mô hình Envelope Encryption.
  - [AWS Secrets Manager](../../../aws/output/secrets_manager/01_tong_quan.md):
    - Đối chiếu trực tiếp với bài `03_keys_secrets.md` của `S03` về lưu trữ thông tin đăng nhập cơ sở dữ liệu, khóa API và xoay vòng bí mật tự động thay cho biến môi trường tĩnh.
  - [AWS Certificate Manager](../../../aws/output/acm/01_tong_quan.md):
    - Đối chiếu trực tiếp với bài `04_tls_pki.md` của `S03` về cấp phát, xác minh quyền sở hữu tên miền và gia hạn tự động chứng chỉ TLS cho tầng Edge.
  - [AWS WAF](../../../aws/output/waf/01_tong_quan.md):
    - Đối chiếu trực tiếp với lớp phòng thủ tại Edge trong `S02` và `S04`, bổ trợ ngăn chặn mẫu payload độc hại từ Internet trước khi chạm tới mã nguồn ứng dụng.
  - [AWS CloudTrail](../../../aws/output/cloudtrail/01_tong_quan.md):
    - Đối chiếu trực tiếp với bài `04_security_logging.md` của `S01` về mô hình ghi nhận nhật ký kiểm toán tập trung, toàn vẹn và không thể tự ý xóa sửa khi điều tra sự cố.
  - [AWS IAM](../../../aws/output/iam/01_tong_quan.md):
    - Đối chiếu trực tiếp với bài `01_security_principles.md` của `S01` về cách áp dụng nguyên tắc quyền tối thiểu (Least Privilege) và phân tách trách nhiệm ở cấp hạ tầng.

## 4. Thứ tự học

- Thực hiện lần lượt 18 bài học dưới đây để đi đúng mạch từ tư duy thiết kế an toàn, giải phẫu giao thức Web, xây dựng nền tảng mật mã cho tới phòng chống lỗ hổng Injection thực chiến.

1. `S01_secure_design/01_security_principles.md`:
   - Học bộ ba CIA mở rộng, ngôn ngữ mô tả mối đe dọa và rủi ro, 10 nguyên tắc thiết kế bảo mật cốt lõi, khung `CISA Secure by Design` cùng bức tranh tổng thể của hệ thống mẫu `DocShare`.
   - Cần học đầu tiên vì mọi quyết định kỹ thuật, phân tích ranh giới tin cậy và đánh giá bản vá trong toàn bộ 7 tuần đều quy chiếu về 10 nguyên tắc nền tảng này.
2. `S01_secure_design/02_owasp_top10_2025.md`:
   - Học vai trò nâng cao nhận thức của `OWASP Top 10:2025`, cách phân biệt nhóm rủi ro (Category) với mã điểm yếu (CWE) và mã lỗ hổng cụ thể (CVE), phân tích thay đổi từ bản 2021 sang bản 2025 cùng trọn bộ `A01:2025`–`A10:2025`.
   - Học ngay sau bài nguyên tắc thiết kế để có bản đồ phân loại rủi ro chuẩn hóa trước khi đi sâu vào từng cơ chế cụ thể như xử lý ngoại lệ hay ghi nhật ký.
3. `S01_secure_design/03_error_handling.md`:
   - Học nhóm `A10:2025` với 4 dạng lỗi phổ biến gồm Fail-Open, lộ stack trace, nuốt ngoại lệ và giao dịch dang dở thiếu rollback (gồm cả bẫy `@Transactional` trên Spring), cách xây dựng Global Error Handler kèm `correlationId` và kiểm thử nhánh thất bại.
   - Đặt trước bài ghi nhật ký vì ứng dụng phải xử lý và phân loại ngoại lệ an toàn trước khi quyết định những thông tin nào được phép đẩy xuống hệ thống log.
4. `S01_secure_design/04_security_logging.md`:
   - Học nhóm `A09:2025`, danh mục sự kiện cần ghi theo `OWASP Logging Vocabulary`, dữ liệu bị cấm ghi vào log, kỹ thuật Structured JSON Logging chống Log Injection, bảo vệ kho log tập trung và cách phát hiện tấn công Brute Force, Credential Stuffing, Password Spraying.
   - Nối tiếp bài xử lý lỗi để hoàn thiện khả năng quan sát và điều tra sự cố cho `DocShare` trước khi thực hành đánh giá tổng thể một bản thiết kế mới.
5. `S01_secure_design/05_design_review.md`:
   - Học quy trình Design Review 5 bước (tài sản, điểm đầu vào, ranh giới tin cậy, đối chiếu 10 nguyên tắc cùng `OWASP Top 10:2025`, xây dựng Abuse Cases), cách phát hiện hạng mục bị bỏ sót trong tài liệu và cách viết Issue Card 5 phần trên các đặc tả tính năng mới của `DocShare`.
   - Đặt ở cuối `S01` để tổng hợp toàn bộ kiến thức từ 4 bài trước vào một quy trình thực chiến áp dụng được ngay khi review tài liệu thiết kế của đội phát triển.
6. `S02_web_basics/01_http_cookies.md`:
   - Học giải phẫu URL, cấu trúc HTTP Request/Response, phương thức Safe và Idempotent, rò rỉ thông tin qua Status Code, thân gói `multipart`, sự khác biệt HTTP/1.1 đến HTTP/3 kèm Request Smuggling, các thuộc tính bảo vệ Cookie (`HttpOnly`, `Secure`, `SameSite`, `__Host-`, `__Secure-`), so sánh Session với Token và thao tác cơ bản bằng `curl` cùng DevTools.
   - Mở đầu `S02` vì mọi cơ chế bảo vệ trình duyệt, công cụ proxy và lỗi web ở các tuần sau đều thao tác trực tiếp trên gói tin HTTP và trạng thái Cookie.
7. `S02_web_basics/02_security_headers.md`:
   - Học cơ chế hoạt động cùng cách triển khai thực tế của `HSTS`, `CSP` (bắt đầu bằng chế độ `Report-Only`), `X-Content-Type-Options: nosniff`, `frame-ancestors`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, ẩn header nhận diện máy chủ và tắt `X-XSS-Protection` trên Express `helmet`, `nginx`, Spring Security.
   - Cần học ngay sau cấu trúc HTTP vì toàn bộ Security Headers là các trường phản hồi do máy chủ gửi về trình duyệt để thiết lập chính sách bảo vệ cho phiên làm việc.
8. `S02_web_basics/03_proxy_tools.md`:
   - Học nguyên lý intercepting proxy, nguyên tắc phạm vi và ủy quyền (Rule Zero), cách dùng Burp Suite Community (Intercept, HTTP History, Mapping APIs, Scope, Repeater, Intruder 4 chế độ, Decoder, Comparer), OWASP ZAP (Passive, Spider, Active và giới hạn với cookie tạo bằng JavaScript) cùng 3 câu hỏi thẩm định cảnh báo từ scanner.
   - Học sau khi nắm vững HTTP và Headers để có khả năng đọc hiểu chính xác từng gói tin chặn bắt được, đồng thời chuẩn bị công cụ quan sát phục vụ các bài tấn công cục bộ từ `S04` trở đi.
9. `S02_web_basics/04_owasp_standards.md`:
   - Học cách phối hợp hệ sinh thái chuẩn OWASP gồm `OWASP Top 10:2025`, `OWASP ASVS v5.0.0` (17 chương `V1`–`V17`, phân mức `Level 1`/`2`/`3`), `OWASP WSTG v4.2` (12 nhóm kiểm thử), `OWASP Cheat Sheet Series`, `OWASP Proactive Controls 2024` (`C1`–`C10`) và lộ trình tra cứu 6 bước từ phát hiện tới bản vá.
   - Khép lại `S02` nhằm trang bị phương pháp tra cứu chuẩn chính thống một cách hệ thống trước khi bước vào các mảng chuyên sâu có nhiều yêu cầu kiểm chứng chặt chẽ ở `S03` và `S04`.
10. `S03_cryptography/01_crypto_primitives.md`:
    - Học cách phân biệt Encoding, Encryption, Hashing, nắm vững mã hóa đối xứng (`AES-256-GCM`, `ChaCha20-Poly1305`, lỗi rò mẫu `AES-ECB`, giới hạn nonce của GCM, AAD), mật mã bất đối xứng (`RSA-3072`, `ECDSA`, `Ed25519`, `ECDHE`), hàm băm (`SHA-256`, `SHA-3`, bẫy length-extension), HMAC kèm so sánh hằng thời gian `timingSafeEqual`, chữ ký số và thư viện `libsodium`.
    - Phải học đầu tiên trong `S03` vì toàn bộ các bài sau về mật khẩu, quản lý khóa, TLS và phân tích lỗi mật mã đều được ghép từ những khối nguyên thủy này.
11. `S03_cryptography/02_passwords_randomness.md`:
    - Học lý do cấm mã hóa mật khẩu, tốc độ dò mật khẩu bằng GPU trên hàm băm nhanh, sự khác biệt giữa Salt với Pepper, tham số khuyến nghị cho `Argon2id`, `scrypt`, `bcrypt`, phân biệt PRNG với CSPRNG trên nhiều ngôn ngữ và cách tính độ ngẫu nhiên (entropy tối thiểu 128 bit cho token).
    - Nối trực tiếp bài khối nguyên thủy mật mã để giải quyết bài toán cốt lõi đầu tiên của mọi ứng dụng web là lưu mật khẩu và sinh mã phiên an toàn cho `DocShare`.
12. `S03_cryptography/03_keys_secrets.md`:
    - Học vòng đời khóa theo `NIST SP 800-57 Part 1 Rev. 5`, nguyên tắc một khóa một mục đích, chu kỳ sử dụng khóa (cryptoperiod), phân biệt KMS, HSM và Vault, cơ chế Envelope Encryption, rủi ro của biến môi trường cùng Kubernetes Secrets và nguyên lý Secret Scanning.
    - Học sau khi hiểu cách dùng thuật toán vì một thuật toán mật mã mạnh vẫn hoàn toàn mất tác dụng nếu khóa bảo vệ bị rò rỉ hoặc không có quy trình xoay vòng.
13. `S03_cryptography/04_tls_pki.md`:
    - Học quy trình bắt tay TLS 1.3 1-RTT (`RFC 8446`), bộ mật mã (cipher suites), Forward Secrecy, trao đổi khóa lai hậu lượng tử `X25519MLKEM768` (`RFC 10024`), chuỗi tin cậy PKI, giao thức ACME, cơ chế thu hồi chứng chỉ (CRL, OCSP, OCSP Stapling), cấu hình theo `TLSRef`, các cuộc tấn công TLS lịch sử và cách kiểm tra bằng `openssl` cùng `testssl.sh`.
    - Đặt sau bài khóa và thuật toán nguyên thủy vì TLS 1.3 chính là sự kết hợp thực tế giữa trao đổi khóa bất đối xứng, mã hóa đối xứng AEAD, chữ ký số và hạ tầng chứng chỉ PKI.
14. `S03_cryptography/05_crypto_misuse.md`:
    - Học trọn bộ 10 nhóm lỗi lạm dụng mật mã thường gặp trong mã nguồn kèm mã CWE tương ứng, phân tích tấn công CBC bit-flipping, Padding Oracle, rò rỉ keystream khi tái sử dụng nonce hoặc dùng IV cố định và áp dụng checklist review mật mã 5 câu hỏi trên nhiều ngôn ngữ.
    - Đặt ở cuối `S03` để kiểm tra lại toàn bộ kiến thức đã học từ góc nhìn rà soát mã nguồn thực tế, chuyển từ hiểu thuật toán sang phát hiện sai sót cài đặt.
15. `S04_injection/01_injection_basics.md`:
    - Học cơ chế gốc của nhóm `A05:2025` khi dữ liệu không tin cậy thoát khỏi ngữ cảnh dữ liệu để trở thành lệnh thực thi, phương pháp truy vết Source tới Sink, thứ tự ưu tiên khắc phục (API tham số hóa, mã hóa theo ngữ cảnh, danh sách cho phép), 4 dấu hiệu nhận diện và tổng quan các họ LDAP, XPath, CRLF, EL, SSTI.
    - Mở đầu `S04` để người học nắm chắc mô hình tổng quát của mọi lỗ hổng Injection thay vì học thuộc máy móc từng chuỗi payload đơn lẻ.
16. `S04_injection/02_sql_injection.md`:
    - Học đặc thù cú pháp trên 4 hệ quản trị (MySQL, PostgreSQL, MSSQL, SQLite), các kỹ thuật khai thác In-band (Error, UNION), Blind (Boolean, Time), Out-of-band, vượt qua đăng nhập, Second-order SQLi, bẫy Stored Procedure chạy SQL động và cách vá bằng Parameterized Query kết hợp allowlist định danh trên Node.js, Java, Python, Go.
    - Học đầu tiên trong nhóm lỗ hổng Injection cụ thể vì SQL là trình thông dịch phổ biến nhất trong ứng dụng web và thể hiện rõ nhất ranh giới giữa khung lệnh với dữ liệu.
17. `S04_injection/03_orm_nosql_injection.md`:
    - Học các cửa thoát không an toàn của ORM (`sequelize.query`, `literal`, Hibernate HQL/JPQL, Django `.raw`/`.extra`, GORM `Raw`), rủi ro khi nhận đối tượng lọc trực tiếp từ client, kỹ thuật MongoDB Operator Injection (`$ne`, `$gt`, `$regex`, `$where`), bẫy phân tích tham số Express `qs` thành object và cách phòng thủ bằng `sanitizeFilter` cùng schema validation.
    - Tiếp nối trực tiếp bài SQL Injection để phá bỏ ngộ nhận rằng cứ dùng ORM hoặc cơ sở dữ liệu NoSQL là tự động miễn nhiễm với lỗ hổng Injection.
18. `S04_injection/04_command_injection.md`:
    - Học lý do shell là một trình thông dịch lệnh đầy đủ, các toán tử nối lệnh shell, sự khác biệt giữa thực thi qua shell với truyền mảng tham số `argv`, lỗ hổng Argument Injection (`--`), nguyên nhân blocklist thất bại, lưu ý tệp `.bat`/`.cmd` trên Windows với Node.js `execFile` và cách gọi tiến trình an toàn trên Node.js, Python, Java, Go.
    - Khép lại `S04` và Tuần 1 bằng mức rủi ro cao nhất khi dữ liệu đầu vào chạm tới hệ điều hành (như `Thumbnail Worker` của `DocShare`), nối tiếp tự nhiên sang các lỗ hổng tầng ứng dụng web ở Tuần 2.

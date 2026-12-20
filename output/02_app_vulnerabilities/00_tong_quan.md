# Chương 2: Lỗ hổng ứng dụng

---

## 1. Mục tiêu chương

- Nhận diện đúng nguyên nhân gốc (Root Cause) của 8 nhóm lỗ hổng Web cùng API trọng yếu thay vì chỉ ghi nhớ danh sách payload rời rạc.
- Thành thạo kỹ năng truy vết luồng dữ liệu không tin cậy `Source → Sanitizer → Sink` trực tiếp trên mã nguồn Node.js ESM để tìm điểm phát sinh lỗ hổng.
- Thực hành khai thác có kiểm soát trên cụm ứng dụng cục bộ tại `127.0.0.1` (chi phí **\$0.00**) nhằm đối chiếu hành vi giữa bản chứa lỗ hổng với bản đã vá.
- Viết mã nguồn vá triệt để kèm lớp phòng thủ ở tầng Code, Edge, Hạ tầng cùng CI/CD đối chiếu trực tiếp với chuẩn kiểm định bảo mật hiện hành.
- **Chuẩn chính thức làm trụ cột của chương:**
  - **OWASP Top 10:2025:**
    - Khung phân loại 10 nhóm rủi ro ứng dụng web mới nhất chuyển trọng tâm sang nguyên nhân gốc, gồm đầy đủ các nhóm hiện hành cùng các thay đổi trọng yếu của bản 2025:
      - `A01:2025` (Broken Access Control):
        - Tiếp tục giữ hạng 1 đồng thời hợp nhất SSRF (`CWE-918`), CSRF (`CWE-352`), Path Traversal (`CWE-22`) cùng BOLA/IDOR (`CWE-639`).
      - `A02:2025` (Security Misconfiguration):
        - Tăng lên hạng 2, bao quát cấu hình thiếu an toàn ở máy chủ, framework, cloud cùng cấu hình XML parser cho phép thực thể ngoài gây XXE (`CWE-611`).
      - `A03:2025` (Software Supply Chain Failures):
        - Nhóm chuyên sâu về chuỗi cung ứng phần mềm cùng thư viện bên thứ ba (được triển khai chi tiết tại Chương 4).
      - `A04:2025` (Cryptographic Failures):
        - Nhóm lỗi mật mã học cùng bảo vệ dữ liệu trên đường truyền (đã xây nền tảng cốt lõi tại Chương 1).
      - `A05:2025` (Injection):
        - Bao gồm XSS, SQL Injection, NoSQL Injection, OS Command Injection cùng Server-Side Template Injection (SSTI).
      - `A06:2025` (Insecure Design):
        - Tập trung vào thiếu hụt kiểm soát từ khâu thiết kế kiến trúc cùng luồng nghiệp vụ, bao gồm Unrestricted File Upload (`CWE-434`).
      - `A07:2025` (Authentication Failures):
        - Bao gồm sai sót xác thực danh tính, quản lý phiên, brute-force, credential stuffing cùng cấu hình sai OAuth/JWT.
      - `A08:2025` (Software or Data Integrity Failures):
        - Tập trung vào vi phạm ranh giới tin cậy của mã nguồn hay dữ liệu, bao gồm Insecure Deserialization (`CWE-502`).
      - `A09:2025` (Security Logging and Alerting Failures):
        - Mở rộng nhấn mạnh cơ chế cảnh báo sớm (Alerting) song song với ghi nhận nhật ký bảo mật so với bản 2021.
      - `A10:2025` (Mishandling of Exceptional Conditions):
        - Nhóm mới của bản 2025, tập trung vào xử lý ngoại lệ không an toàn như Fail-Open (`CWE-636`) cùng lộ thông tin nội bộ qua thông báo lỗi (`CWE-209`).
  - **OWASP API Security Top 10:2023:**
    - Bộ chuẩn chính thức hiện hành dành cho rủi ro đặc thù của API, trong đó Chương 2 xử lý trực tiếp từ `API1:2023` đến `API9:2023`:
      - `API1:2023` (Broken Object Level Authorization — BOLA) cùng `API5:2023` (Broken Function Level Authorization — BFLA).
      - `API2:2023` (Broken Authentication) cùng `API7:2023` (Server-Side Request Forgery — SSRF).
      - `API3:2023` (Broken Object Property Level Authorization — BOPLA), `API4:2023` (Unrestricted Resource Consumption) cùng `API6:2023` (Unrestricted Access to Sensitive Business Flows).
      - `API8:2023` (Security Misconfiguration) cùng `API9:2023` (Improper Inventory Management), đồng thời áp dụng nguyên tắc kiểm chứng phản hồi từ API bên thứ ba của `API10:2023` (Unsafe Consumption of APIs).
  - **OWASP ASVS 5.0:**
    - Bộ tiêu chuẩn kiểm định ứng dụng theo cấu trúc 17 chương, làm checklist đối chiếu trực tiếp khi review Pull Request xuyên suốt Chương 2:
      - `V1` (Encoding and Sanitization), `V2` (Validation and Business Logic), `V3` (Web Frontend Security), `V4` (API and Web Service), `V5` (File Handling).
      - `V6` (Authentication), `V7` (Session Management), `V8` (Authorization), `V9` (Self-contained Tokens), `V10` (OAuth and OIDC).
      - `V12` (Secure Communication), `V13` (Configuration), `V15` (Secure Coding and Architecture) cùng `V16` (Security Logging and Error Handling).
- **Tư duy truy vết `Source → Sanitizer → Sink`:**
  - `Source`:
    - Điểm ứng dụng tiếp nhận dữ liệu không tin cậy từ bên ngoài trust boundary như `req.params`, `req.query`, `req.body`, HTTP headers, cookie, tệp tải lên, `window.location` hoặc dữ liệu trả về từ dịch vụ bên thứ ba.
  - `Sanitizer / Validator`:
    - Lớp kiểm soát nằm giữa `Source` với `Sink` thực hiện xác minh danh tính, kiểm tra quyền sở hữu (ownership), chuẩn hóa đường dẫn, kiểm tra kiểu dữ liệu theo allowlist, tham số hóa truy vấn hoặc mã hóa đầu ra theo đúng ngữ cảnh.
  - `Sink`:
    - Điểm thực thi nhạy cảm nơi dữ liệu có thể thay đổi hành vi hệ thống như câu truy vấn SQL/NoSQL, OS shell, template engine, DOM trình duyệt, lời gọi outbound HTTP (`fetch`), hệ thống tệp tin (file system) hoặc bộ giải tuần tự (deserializer).
  - Mọi bài học trong Chương 2 đều bám theo trục truy vết này để xác định chính xác vị trí dữ liệu không tin cậy bỏ qua kiểm soát rồi chạm tới `Sink`.

## 2. Bản đồ kiến thức

- Tám bài lý thuyết của Chương 2 bám sát bề mặt tấn công dọc theo luồng xử lý của một request từ phía Client đi sâu vào các `Sink` tầng Backend rồi kết thúc tại lớp cấu hình cùng giám sát:
  - Tầng Client / Trình duyệt (`Untrusted Zone`) là nơi phát sinh các lỗ hổng thực thi mã phía người dùng, giả mạo yêu cầu liên trang, nhúng khung ẩn cùng làm bẩn nguyên mẫu đối tượng JavaScript (`04_client_side_attacks.md`).
  - Tầng Edge / Auth (`Trust Boundary 1`) kiểm soát danh tính đăng nhập, vòng đời phiên, xác minh chữ ký JWT, luồng OAuth cùng chống tấn công dò mật khẩu tự động (`05_authentication_flaws.md`).
  - Tầng Business Logic / API (`Trust Boundary 2`) quyết định quyền truy cập tới từng đối tượng hay chức năng (`01_access_control.md`) đồng thời kiểm soát gán thuộc tính đối tượng, hạn mức tài nguyên, luồng nghiệp vụ nhạy cảm cùng điều kiện tranh chấp (`06_api_logic_flaws.md`).
  - Tầng Backend Sinks (`Trust Boundary 3`) tập trung vào 3 nhóm đích thực thi trọng yếu gồm trình thông dịch DB/OS Shell/Template (`03_injection.md`), kênh kết nối outbound HTTP ra mạng nội bộ hoặc AWS IMDS (`02_ssrf.md`) cùng thao tác tải tệp, đọc ghi file system, XML parser với Deserialization (`07_file_flaws.md`).
  - Tầng Observability / Error Handling bao quát cấu hình an toàn, quản lý danh mục API đang chạy, ghi log bảo mật có cảnh báo cùng cơ chế xử lý ngoại lệ Fail-Closed (`08_misconfiguration.md`).

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Client)"]
        Client["Browser / Attacker<br/>(04: XSS, CSRF, Prototype Pollution)"]
    end

    subgraph Edge["Trust Boundary 1: Edge / Auth"]
        Auth["WAF / Auth Layer<br/>(05: Auth, Session, JWT, OAuth)"]
    end

    subgraph AppZone["Trust Boundary 2: Business Logic / API"]
        Authz["Access Control Layer<br/>(01: BOLA, BFLA, RBAC/ABAC)"]
        Logic["API Logic Engine<br/>(06: BOPLA, Rate Limit, TOCTOU)"]
    end

    subgraph SinkZone["Trust Boundary 3: Backend Sinks"]
        ExecSink["DB / OS Shell / Template<br/>(03: SQLi, NoSQLi, CMDi, SSTI)"]
        NetSink["Outbound HTTP / IMDS<br/>(02: SSRF, DNS Rebinding)"]
        FileSink["File System / S3 / Parser<br/>(07: Upload, Traversal, XXE, Deser)"]
    end

    subgraph ObsZone["Observability / Error Handling"]
        Obs["Config / Logs / Error Handler<br/>(08: A02, A09, A10 Fail-Closed, API9)"]
    end

    Client -->|"1. Untrusted Source"| Auth
    Auth --x|"Chặn Auth lỗi / Brute-force"| Client
    Auth -->|"2. Đã xác thực"| Authz
    Authz --x|"403 / 404 thiếu quyền"| Client
    Authz -->|"3. Hợp lệ quyền"| Logic
    Logic -->|"4a. Query / Exec"| ExecSink
    Logic -->|"4b. Outbound Fetch"| NetSink
    Logic -->|"4c. Read / Write / Parse"| FileSink
    Auth -.->|"Log xác thực"| Obs
    Logic -.->|"Log lỗi / Fail-Closed"| Obs
    FileSink -.->|"Log thao tác tệp"| Obs

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style SinkZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style ObsZone fill:#F3E5F5,stroke:#6A1B9A,stroke-width:2px,color:#4A148C
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Auth fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Authz fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Logic fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style ExecSink fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style NetSink fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style FileSink fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Obs fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    linkStyle default stroke:#1565C0,stroke-width:2px
```

## 3. Liên hệ kiến thức sẵn có

- **Với Backend Developer:**
  - Các đoạn mã viết hàng ngày trong Express hoặc Fastify như đọc `req.params.id` để truy vấn bản ghi, nối chuỗi vào câu lệnh SQL, truyền trực tiếp `req.body` vào hàm `update()`, gọi `fetch(userUrl)` cho tính năng webhook hay trả `err.stack` trong khối `catch` là nguyên nhân phổ biến nhất tạo ra lỗ hổng ứng dụng.
  - Chương 2 cung cấp mẫu đối chiếu trực tiếp giữa mã lỗi với mã vá hoàn chỉnh bằng Node.js ESM để áp dụng ngay vào quy trình viết code cùng review Pull Request.
- **Với Frontend Developer:**
  - Các thao tác quen thuộc như dựng chuỗi HTML động bằng `innerHTML` hay `dangerouslySetInnerHTML`, hợp nhất object cấu hình từ dữ liệu người dùng hoặc gọi endpoint thay đổi trạng thái dựa vào cookie mặc định nằm trực tiếp trên bề mặt tấn công của XSS, Prototype Pollution cùng CSRF.
  - Chương 2 làm rõ cách trình duyệt thực thi kịch bản khai thác đồng thời chỉ ra giới hạn bảo vệ của framework hiện đại để phối hợp vá đúng cả tầng Frontend lẫn Backend.
- **Nối tiếp 4 bài nền tảng Chương 1:**
  - [01_http.md](../01_web_foundation/01_http.md):
    - Kiến thức về HTTP request/response, redirect cùng Security Headers làm cơ sở để phân tích kỹ thuật thao túng đường dẫn trong SSRF (`02_ssrf.md`) cùng lỗi cấu hình server (`08_misconfiguration.md`).
  - [02_authentication.md](../01_web_foundation/02_authentication.md):
    - Kiến thức về Cookie flags, Session, JWT cùng OAuth 2.0/OIDC nối trực tiếp tới các lỗi vượt qua xác thực (`05_authentication_flaws.md`) cùng phân biệt giữa xác thực với phân quyền truy cập đối tượng (`01_access_control.md`).
  - [03_browser_security.md](../01_web_foundation/03_browser_security.md):
    - Kiến thức về Same-Origin Policy, CORS cùng Content Security Policy làm nền tảng để đánh giá điều kiện khai thác lẫn cách vá XSS, CSRF với Clickjacking (`04_client_side_attacks.md`).
  - [04_cryptography.md](../01_web_foundation/04_cryptography.md):
    - Kiến thức về hàm băm mật khẩu, chữ ký JWT cùng so sánh hằng thời gian `crypto.timingSafeEqual` hỗ trợ trực tiếp khi khắc phục lỗi xác thực (`05_authentication_flaws.md`) cùng kiểm tra toàn vẹn dữ liệu tuần tự hóa (`07_file_flaws.md`).
- **Liên kết chéo sang tài liệu AWS gốc:**
  - Các dịch vụ AWS tham gia lớp phòng thủ hạ tầng cùng giám sát đã có tài liệu nền tảng tại kho AWS, nên Chương 2 chỉ liên kết chéo để tập trung vào lỗ hổng tầng ứng dụng cùng cấu hình chặn đường khai thác cụ thể:
    - [Amazon EC2](../../../aws/output/ec2/01_tong_quan.md):
      - Tham chiếu cơ chế Instance Metadata Service cùng thiết lập bắt buộc **IMDSv2** (`HttpTokens = required`) nhằm chặn đánh cắp IAM role credentials qua SSRF khi học bài `02_ssrf.md`.
    - [AWS WAF](../../../aws/output/waf/01_tong_quan.md):
      - Tham chiếu Rate-based rules cùng gói luật Account Takeover Prevention (ATP) để giảm thiểu Brute-force cùng Credential Stuffing ở tầng Edge khi học bài `05_authentication_flaws.md`.
    - [Amazon S3](../../../aws/output/s3/01_tong_quan.md):
      - Tham chiếu mô hình cấp Presigned URL cùng bucket lưu trữ cô lập không cấp quyền thực thi trực tiếp cho tệp người dùng tải lên khi học bài `07_file_flaws.md`.
    - [Amazon CloudWatch](../../../aws/output/cloudwatch/01_tong_quan.md):
      - Tham chiếu ghi structured logs, cấu hình Data Protection Policy che thông tin nhạy cảm cùng thiết lập Metric Filters kết hợp Alarms khi học bài `08_misconfiguration.md`.

## 4. Thứ tự học

1. `01_access_control.md`:
   - Học nguyên nhân, kịch bản khai thác cùng cách vá BOLA/IDOR (`A01:2025`, `API1:2023`, `CWE-639`), BFLA (`API5:2023`), leo thang quyền ngang/dọc, ràng buộc ownership ngay tại tầng truy vấn cùng mô hình RBAC/ABAC.
   - Cần học đầu tiên vì `A01:2025` giữ vị trí rủi ro cao nhất trong OWASP Top 10:2025, đồng thời nối liền từ nền tảng xác thực ở `02_authentication.md` sang bước kiểm soát phân quyền phía server.
2. `02_ssrf.md`:
   - Học Classic SSRF, Blind SSRF (`A01:2025`, `API7:2023`, `CWE-918`), kỹ thuật DNS Rebinding, phương pháp phân giải DNS trước khi kết nối để chặn dải IP nội bộ, tắt auto-redirect cùng cấu hình AWS EC2 **IMDSv2**.
   - Phụ thuộc vào `01_access_control.md` cùng `01_http.md` vì SSRF thuộc cùng nhóm `A01:2025` do vi phạm ranh giới truy cập mạng từ máy chủ ứng dụng.
3. `03_injection.md`:
   - Học cơ chế cùng cách khắc phục nhóm `A05:2025` gồm SQL Injection, NoSQL Injection, OS Command Injection cùng Server-Side Template Injection (SSTI) bằng Parameterized Queries, ép kiểu dữ liệu chặt cùng `execFile` với `shell: false`.
   - Phụ thuộc vào tư duy `Source → Sanitizer → Sink` đã mở đầu ở hai bài trước để nhận diện điểm nối chuỗi dữ liệu không tin cậy vào trình thông dịch.
4. `04_client_side_attacks.md`:
   - Học Reflected/Stored/DOM XSS (`A05:2025`), CSRF (`A01:2025`, `CWE-352`), Clickjacking cùng Prototype Pollution đặc thù trong JavaScript/Node.js.
   - Phụ thuộc vào `03_browser_security.md` của Chương 1 cùng `03_injection.md` vì XSS là tấn công injection vào ngữ cảnh trình duyệt, còn CSRF cùng Clickjacking lợi dụng cơ chế gửi cookie hay nhúng khung của trình duyệt.
5. `05_authentication_flaws.md`:
   - Học khai thác cùng vá lỗi nhóm `A07:2025` với `API2:2023` gồm JWT algorithm confusion, Brute-force, Credential Stuffing, Session Hijacking, OAuth misconfiguration kết hợp phòng thủ tầng Edge bằng AWS WAF.
   - Phụ thuộc vào `02_authentication.md` cùng `04_cryptography.md` của Chương 1 để phân tích điểm yếu trong thuật toán ký JWT, vòng đời phiên cùng tham số OAuth.
6. `06_api_logic_flaws.md`:
   - Học Mass Assignment / BOPLA (`API3:2023`), Unrestricted Resource Consumption (`API4:2023`), Business Flow Abuse (`API6:2023`, `A06:2025`) cùng Race Condition (TOCTOU) trong các luồng giao dịch song song.
   - Phụ thuộc vào `01_access_control.md` cùng `05_authentication_flaws.md` vì nhóm lỗ hổng logic API thường bị khai thác ngay sau khi kẻ tấn công sở hữu một phiên đăng nhập hợp lệ.
7. `07_file_flaws.md`:
   - Học kiểm soát tệp tin cùng bộ phân tích cú pháp gồm Unrestricted File Upload (`A06:2025`, `CWE-434`), Path Traversal (`A01:2025`, `CWE-22`), XXE (`A02:2025`, `CWE-611`), Insecure Deserialization (`A08:2025`, `CWE-502`) cùng mô hình lưu trữ tách biệt trên Amazon S3 qua Presigned URL.
   - Phụ thuộc vào `01_access_control.md` cùng `03_injection.md` vì chuỗi khai thác thường kết hợp vượt ranh giới đường dẫn, nạp định dạng độc hại với thực thi mã trên server.
8. `08_misconfiguration.md`:
   - Học phát hiện cùng xử lý nhóm cấu hình sai `A02:2025` (`API8:2023`), thiếu ghi log kết hợp cảnh báo `A09:2025`, xử lý ngoại lệ Fail-Open hay rò rỉ stack trace `A10:2025` (`CWE-636`, `CWE-209`) cùng quản lý danh mục API `API9:2023` gắn với Amazon CloudWatch.
   - Phụ thuộc vào toàn bộ các bài `01_access_control.md` đến `07_file_flaws.md` để xác định đúng sự kiện bảo mật cần ghi log, ngưỡng cảnh báo cần theo dõi cùng cơ chế Fail-Closed tại từng lớp xử lý.
9. `09_labs.md`:
   - Thực hành chuỗi bài Lab Docker cục bộ chạy cặp ứng dụng Node.js ESM `app-vulnerable` đối chiếu `app-fixed` trên `127.0.0.1` (chi phí **\$0.00**) cho BOLA, SSRF, Injection, XSS cùng Mass Assignment, kết hợp luyện tập bổ sung trên PortSwigger Web Security Academy.
   - Phụ thuộc vào toàn bộ 8 bài lý thuyết trước đó (`01_access_control.md` đến `08_misconfiguration.md`) để tự truy vết luồng `Source → Sanitizer → Sink`, chạy kiểm chứng khai thác rồi xác nhận bản vá triệt tiêu đúng lỗ hổng.

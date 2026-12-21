# Bản đồ tiêu chuẩn OWASP

---

## 1. Bối cảnh áp dụng

- **Hiểu đơn giản là:** Sáu tiêu chuẩn mở của `OWASP` cùng `MITRE` không trùng lặp nhau mà ghép thành một dây chuyền trọn vẹn giúp đội ngũ trả lời đủ năm câu hỏi từ nhận diện rủi ro, đặt tiêu chí thiết kế, viết code vá, kiểm thử chứng minh cho tới phân loại điểm yếu gốc rễ.
- Trong một dự án phần mềm thực tế như `DocShare`, mỗi vai trò tiếp cận cùng một lỗi bảo mật theo một góc nhìn khác nhau:
  - **Developer** cần biết chính xác cần viết đoạn code nào và cấu hình header gì để vá dứt điểm.
  - **QA Engineer** cùng **Pentester** cần quy trình kiểm thử lặp lại được để chứng minh lỗi đã tồn tại hay đã được khắc phục.
  - **Security Architect** cùng **Engineering Manager** cần danh mục yêu cầu đo lường được để đặt tiêu chuẩn đầu vào cho từng sprint và ưu tiên ngân sách xử lý rủi ro.
- **Vấn đề khi chỉ đọc duy nhất `OWASP Top 10`:**
  - `OWASP Top 10:2025` chỉ đóng vai trò tài liệu nâng cao nhận thức về 10 nhóm rủi ro phổ biến nhất trên diện rộng.
  - Tài liệu này không liệt kê đầy đủ yêu cầu kỹ thuật để kiểm toán toàn hệ thống, không hướng dẫn từng bước kiểm thử thực địa và cũng không đưa ra đoạn mã nguồn cụ thể cho từng framework.
- **Hệ sinh thái sáu chuẩn mở của `OWASP` cùng `MITRE`:**
  - Sáu tài liệu chính thống gồm **`OWASP Top 10:2025`**, **`OWASP ASVS v5.0.0`** *(Application Security Verification Standard)*, **`OWASP WSTG v4.2`** *(Web Security Testing Guide)*, **`OWASP Cheat Sheet Series`**, **`OWASP Top 10 Proactive Controls 2024`** và **`MITRE CWE`** *(Common Weakness Enumeration)* bổ trợ lẫn nhau dọc toàn bộ vòng đời phát triển phần mềm **SDLC** *(Software Development Life Cycle — quy trình từ phân tích yêu cầu, thiết kế, lập trình, kiểm thử tới vận hành)*.
- **Giải thích các thuật ngữ nền tảng khi xuất hiện lần đầu:**
  - **Awareness Document** *(tài liệu nâng cao nhận thức)*:
    - Tài liệu tổng hợp xu hướng rủi ro ở mức khái quát để lãnh đạo và đội ngũ kỹ thuật thống nhất thứ tự ưu tiên, không phải checklist nghiệm thu kỹ thuật.
  - **Verification Standard** *(tiêu chuẩn kiểm chứng)*:
    - Bộ yêu cầu kỹ thuật cụ thể, có mã định danh duy nhất và có thể trả lời dứt khoát Đạt hoặc Không đạt trong thiết kế cùng kiểm toán.
  - **Testing Methodology** *(phương pháp luận kiểm thử)*:
    - Bộ hướng dẫn từng bước cách chuẩn bị đầu vào, gửi request, quan sát phản hồi và kết luận một lỗi có thật hay không.
  - **Weakness** *(điểm yếu phần mềm)*:
    - Mẫu lỗi thiết kế hoặc lỗi lập trình tổng quát mang mã `CWE` (ví dụ thiếu cơ chế chống nhúng iframe là `CWE-1021`), khác với **CVE** *(Common Vulnerabilities and Exposures — lỗ hổng cụ thể đã công bố trên một phiên bản sản phẩm cụ thể)*.
  - **Compliance Mapping** *(ánh xạ chuẩn bảo mật)*:
    - Thao tác nối một phát hiện kỹ thuật với đồng thời mã `CWE`, nhóm `OWASP Top 10:2025`, mã kiểm soát `ASVS v5.0.0`, quy trình `WSTG v4.2` cùng hướng dẫn vá từ `Cheat Sheet Series`.

## 2. Sáu tiêu chuẩn cốt lõi

### 2.1 Bảng phân định vai trò sáu tiêu chuẩn

| Tiêu chuẩn | Phiên bản chuẩn | Câu hỏi cốt lõi trả lời | Đối tượng dùng chính | Giai đoạn SDLC | Cách đọc mã tham chiếu |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **OWASP Top 10** | `2025` | 10 nhóm rủi ro phổ biến nhất đang xảy ra ở đâu | Manager, Architect, toàn đội | Kế hoạch, Đào tạo | `A01:2025` đến `A10:2025` |
| **OWASP ASVS** | `v5.0.0` | Hệ thống bắt buộc phải đạt yêu cầu kỹ thuật nào | Architect, AppSec, Developer | Thiết kế, Code Review | `v5.0.0-X.Y.Z` (kèm `L1`/`L2`/`L3`) |
| **OWASP WSTG** | `v4.2` | Kiểm thử bằng bước nào để chứng minh lỗ hổng | Pentester, QA Security | Kiểm thử, Re-test | `WSTG-v42-CAT-NN` |
| **OWASP Cheat Sheet Series** | Cập nhật liên tục | Viết code vá và cấu hình chính xác như thế nào | Developer, DevSecOps | Lập trình, Vá lỗi | Tên bài hướng dẫn theo chủ đề |
| **OWASP Proactive Controls** | `2024` | 10 cơ chế phòng thủ nào developer cần cài sẵn từ đầu | Developer, Tech Lead | Thiết kế, Lập trình | `C1` đến `C10` |
| **MITRE CWE** | Cập nhật liên tục | Điểm yếu gốc rễ này thuộc lớp kỹ thuật chính xác nào | SAST, AppSec, Triage | Mọi giai đoạn | `CWE-<id>` (chọn mã lá cụ thể nhất) |

### 2.2 Sơ đồ liên kết theo vòng đời phát triển phần mềm

```mermaid
flowchart LR
    subgraph Plan["1. Lập kế hoạch"]
        T10["OWASP Top 10:2025<br/>(Nhận diện 10 nhóm rủi ro)"]
        PC["Proactive Controls 2024<br/>(10 cơ chế phòng thủ C1-C10)"]
    end

    subgraph Build["2. Thiết kế và Lập trình"]
        ASVS["OWASP ASVS v5.0.0<br/>(17 chương V1-V17, L1-L3)"]
        CS["OWASP Cheat Sheets<br/>(Mẫu code và cấu hình vá)"]
    end

    subgraph Verify["3. Kiểm thử và Báo cáo"]
        WSTG["OWASP WSTG v4.2<br/>(12 nhóm quy trình kiểm thử)"]
        CWE["MITRE CWE<br/>(Phân loại điểm yếu gốc rễ)"]
    end

    T10 -->|"Định hướng ưu tiên"| ASVS
    PC -->|"Chuyển hóa thành thiết kế"| ASVS
    ASVS -->|"Yêu cầu kỹ thuật cụ thể"| CS
    CS -->|"Cài đặt vào DocShare"| WSTG
    WSTG -->|"Phát hiện lỗ hổng thật"| CWE
    CWE -->|"Phản hồi lại nhóm rủi ro"| T10
    CWE -->|"Chỉ đúng yêu cầu vi phạm"| ASVS

    style Plan fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Build fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Verify fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style T10 fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style PC fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style ASVS fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style CS fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style WSTG fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style CWE fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

## 3. Tiêu chuẩn OWASP ASVS v5.0.0

### 3.1 Ba mức độ kiểm chứng L1 L2 L3

- `OWASP ASVS v5.0.0` tổ chức yêu cầu theo ba mức độ kế thừa cộng dồn (đạt `L2` bắt buộc phải đạt toàn bộ `L1` trước đó):
  - **Level 1 (`L1` — Baseline cơ bản):**
    - Tập trung vào các lỗ hổng dễ bị khai thác tự động và có thể kiểm chứng nhanh từ bên ngoài hoặc qua rà soát cơ bản (như tham số hóa truy vấn SQL `v5.0.0-1.2.4`, chống OS Command Injection `v5.0.0-1.2.5`, thuộc tính `Secure` trên cookie `v5.0.0-3.3.1`, tái sinh session ID khi đăng nhập `v5.0.0-7.2.4`).
    - Đây là mức tối thiểu bắt buộc đối với mọi ứng dụng web có kết nối mạng.
  - **Level 2 (`L2` — Tiêu chuẩn mặc định cho ứng dụng sản xuất):**
    - Bao phủ hầu hết ứng dụng xử lý dữ liệu người dùng, thông tin kinh doanh nhạy cảm hoặc giao dịch tài chính như **`DocShare`**.
    - Bổ sung kiểm soát phòng thủ chiều sâu cần kiểm tra cả mã nguồn lẫn cấu hình (như `CSP frame-ancestors` `v5.0.0-3.4.6`, `X-Content-Type-Options: nosniff` `v5.0.0-3.4.4`, `SameSite` `v5.0.0-3.3.2`, `HttpOnly` `v5.0.0-3.3.4`, lưu mật khẩu bằng KDF chậm `v5.0.0-11.4.2`, quản lý secret bằng Vault/KMS `v5.0.0-13.3.1`).
  - **Level 3 (`L3` — Hệ thống trọng yếu độ tin cậy cao):**
    - Áp dụng cho ngân hàng lõi, y tế, hạ tầng quốc gia hoặc hệ thống có yêu cầu bảo đảm cao nhất.
    - Đòi hỏi cơ chế nghiêm ngặt như so sánh hằng số thời gian cho mọi thao tác mật mã `v5.0.0-11.2.4`, quản trị khóa bằng phần cứng `HSM` `v5.0.0-13.3.3`, `OCSP Stapling` `v5.0.0-12.1.4`, `Encrypted Client Hello` `v5.0.0-12.1.5` và cách ly sandboxing quanh chức năng nguy hiểm `v5.0.0-15.2.5`.

### 3.2 Toàn bộ mười bảy chương ASVS v5.0.0

- Một sai lầm phổ biến nhất của kỹ sư đọc tài liệu cũ là tra nhầm số chương của `ASVS v4.0.3` (14 chương) cho `ASVS v5.0.0` (17 chương đã tái cấu trúc toàn diện). Bảng dưới đây liệt kê đủ 17 chương chính thức từ tag `v5.0.0`:

| Chương | Tên chương chính thức (`ASVS v5.0.0`) | Phạm vi kiểm soát tiêu biểu trên `DocShare` |
| :--- | :--- | :--- |
| **V1** | Encoding and Sanitization | Chuẩn hóa đầu vào một lần, output encoding theo ngữ cảnh, tham số hóa SQL/NoSQL/OS Command/LDAP/XPath, chống SSTI và SSRF |
| **V2** | Validation and Business Logic | Positive validation theo allowlist ở trusted service layer, chống bỏ bước nghiệp vụ, chống race condition và anti-automation |
| **V3** | Web Frontend Security | Cookie (`Secure`, `SameSite`, `HttpOnly`, `__Host-`), HSTS, CORS, CSP, `nosniff`, `Referrer-Policy`, `frame-ancestors`, COOP |
| **V4** | API and Web Service | Kiểm soát schema REST/GraphQL, kích thước payload, xác thực Content-Type và bảo mật WebSocket |
| **V5** | File Handling | Kiểm tra kích thước, đuôi tệp, nội dung thực tế, đổi tên tệp lưu trữ sang UUID và phục vụ tải về an toàn cho kho tệp `DocShare` |
| **V6** | Authentication | Chính sách mật khẩu theo NIST, MFA chống phishing, chống brute-force và quy trình khôi phục tài khoản an toàn |
| **V7** | Session Management | Sinh session token bằng CSPRNG tối thiểu 128 bit, xoay token sau đăng nhập, timeout và thu hồi phiên khi logout |
| **V8** | Authorization | Kiểm soát phân quyền mức chức năng, mức đối tượng (chống IDOR/BOLA), mức trường dữ liệu và cô lập đa khách hàng (multi-tenant) |
| **V9** | Self-contained Tokens | Xác minh chữ ký, thuật toán, hạn dùng (`exp`), `iss`/`aud` và tránh nhồi bí mật vào JWT |
| **V10** | OAuth and OIDC | Bắt buộc PKCE, kiểm tra `state`/`nonce`, cố định `redirect_uri` chính xác và bảo vệ refresh token |
| **V11** | Cryptography | Chính sách vòng đời khóa, crypto agility, mức an toàn tối thiểu 128 bit, AEAD (`AES-256-GCM`), KDF mật khẩu, CSPRNG |
| **V12** | Secure Communication | TLS 1.2/1.3, cipher suite AEAD kèm Forward Secrecy, HSTS, xác minh chứng chỉ phía TLS client và mTLS nội bộ |
| **V13** | Configuration | Allowlist kết nối đi ra, quản lý secret tập trung (Vault/KMS), tắt debug/directory listing và loại bỏ `.git` khi triển khai |
| **V14** | Data Protection | Phân loại dữ liệu nhạy cảm, tối thiểu hóa lưu trữ, xóa bộ nhớ đệm phía trình duyệt và bảo vệ bản sao lưu |
| **V15** | Secure Coding and Architecture | SBOM, vá thư viện đúng hạn, không tự động follow redirect, ép kiểu tường minh chống Type Confusion, chống Prototype Pollution |
| **V16** | Security Logging and Error Handling | Nhật ký có cấu trúc không chứa bí mật, chống Log Injection, thông báo lỗi tổng quát cho client và cơ chế Fail-Closed |
| **V17** | WebRTC | Xác thực tín hiệu, mã hóa kênh media và hạn chế rò rỉ địa chỉ IP nội bộ qua ICE/TURN |

### 3.3 Bẫy dịch chuyển mã chương giữa v4.0.3 với v5.0.0

- Khi review báo cáo pentest hoặc công cụ kiểm tra tự động còn trích dẫn `ASVS v4.0.3`, cần đối chiếu lại vị trí mới trong `ASVS v5.0.0` để tránh ghi sai chuẩn vào phiếu giao việc:

| Chủ đề kỹ thuật | Vị trí cũ trong `ASVS v4.0.3` | Vị trí mới chính thức trong `ASVS v5.0.0` |
| :--- | :--- | :--- |
| Input Validation cùng Injection | `V5` (Validation, Sanitization and Encoding) | Tách đôi thành **`V1`** (Encoding and Sanitization) và **`V2`** (Validation and Business Logic) |
| Session Management | `V3` (Session Management) | Dời sang **`V7`** (Session Management), riêng cookie nằm ở **`V3.3`** |
| Security Headers cùng Frontend | `V14.4` (HTTP Security Headers) | Tập trung tại **`V3.4`** (Browser Security Mechanism Headers) |
| Authorization | `V4` (Access Control) | Dời sang **`V8`** (Authorization) |
| Cryptography | `V6` (Stored Cryptography) | Dời sang **`V11`** (Cryptography) |
| TLS cùng Communications | `V9` (Communication) | Dời sang **`V12`** (Secure Communication) |
| Error Handling cùng Logging | `V7` (Error Handling and Logging) | Dời sang **`V16`** (Security Logging and Error Handling) |

## 4. Phương pháp luận OWASP WSTG v4.2

- Nếu `ASVS` nói hệ thống **phải đạt gì**, thì `WSTG v4.2` hướng dẫn chi tiết **cách kiểm chứng điều đó có đạt thật hay không**.
- Cấu trúc mã chuẩn luôn có dạng **`WSTG-v42-<CAT>-<NN>`** (ghi rõ `v42` để phân biệt giữa các phiên bản).
- Toàn bộ `WSTG v4.2` chia thành **12 nhóm kiểm thử** chính thức từ mục `4.1` đến `4.12`:

| Mục | Mã nhóm | Tên nhóm chính thức (`WSTG v4.2`) | Mã kiểm thử thực chiến hay dùng nhất trên `DocShare` |
| :--- | :--- | :--- | :--- |
| `4.1` | `INFO` | Information Gathering | `WSTG-v42-INFO-02` (Fingerprint Web Server), `WSTG-v42-INFO-05` (Review Webpage Content for Information Leakage) |
| `4.2` | `CONF` | Configuration and Deployment Management Testing | `WSTG-v42-CONF-06` (HTTP Methods), `WSTG-v42-CONF-07` (HSTS), `WSTG-v42-CONF-11` (Cloud Storage) |
| `4.3` | `IDNT` | Identity Management Testing | `WSTG-v42-IDNT-04` (Account Enumeration and Guessable User Account) |
| `4.4` | `ATHN` | Authentication Testing | `WSTG-v42-ATHN-03` (Weak Lock Out Mechanism), `WSTG-v42-ATHN-04` (Bypassing Authentication Schema) |
| `4.5` | `ATHZ` | Authorization Testing | `WSTG-v42-ATHZ-02` (Bypassing Authorization Schema), `WSTG-v42-ATHZ-04` (Testing for IDOR) |
| `4.6` | `SESS` | Session Management Testing | `WSTG-v42-SESS-02` (Cookies Attributes), `WSTG-v42-SESS-03` (Session Fixation), `WSTG-v42-SESS-05` (CSRF) |
| `4.7` | `INPV` | Input Validation Testing | `WSTG-v42-INPV-01` (Reflected XSS), `WSTG-v42-INPV-05` (SQL/NoSQL/ORM Injection), `WSTG-v42-INPV-12` (Command Injection), `WSTG-v42-INPV-18` (SSTI), `WSTG-v42-INPV-19` (SSRF) |
| `4.8` | `ERRH` | Testing for Error Handling | `WSTG-v42-ERRH-01` (Improper Error Handling — đã gộp nội dung kiểm thử Stack Traces từ `ERRH-02` cũ) |
| `4.9` | `CRYP` | Testing for Weak Cryptography | `WSTG-v42-CRYP-01` (Weak TLS), `WSTG-v42-CRYP-02` (Padding Oracle), `WSTG-v42-CRYP-03` (Unencrypted Channels), `WSTG-v42-CRYP-04` (Weak Encryption) |
| `4.10` | `BUSL` | Business Logic Testing | `WSTG-v42-BUSL-05` (Number of Times a Function Can Be Used Limits), `WSTG-v42-BUSL-08` (Upload of Unexpected File Types) |
| `4.11` | `CLNT` | Client-side Testing | `WSTG-v42-CLNT-01` (DOM XSS), `WSTG-v42-CLNT-07` (CORS), `WSTG-v42-CLNT-09` (Clickjacking) |
| `4.12` | `APIT` | API Testing | `WSTG-v42-APIT-01` (Testing GraphQL) |

## 5. Mười biện pháp phòng thủ chủ động 2024

- Trong khi `OWASP Top 10` liệt kê điều cần tránh (góc nhìn lỗ hổng), **`OWASP Top 10 Proactive Controls 2024`** viết riêng cho lập trình viên dưới dạng **10 kỹ thuật xây dựng ngay từ dòng code đầu tiên** (phiên bản 2024 đã sắp xếp lại hoàn toàn thứ tự so với bản 2018):

| Mã | Tên chính thức (`Proactive Controls 2024`) | Áp dụng trực tiếp trên `DocShare` |
| :--- | :--- | :--- |
| **`C1`** | Implement Access Control | Kiểm tra quyền sở hữu tài liệu trên server tại mọi endpoint (Deny by Default) |
| **`C2`** | Use Cryptography to Protect Data | Dùng `AES-256-GCM`, `Argon2id`/`scrypt`, `TLS 1.3` và nạp khóa từ KMS/Vault |
| **`C3`** | Validate all Input & Handle Exceptions | Positive validation theo schema ở service layer kết hợp Global Error Handler Fail-Closed |
| **`C4`** | Address Security from the Start | Thực hiện Design Review 5 bước và Threat Modeling trước khi viết code tính năng mới |
| **`C5`** | Secure By Default Configurations | Tắt chế độ debug, không dùng fallback secret và dùng allowlist outbound |
| **`C6`** | Keep your Components Secure | Duy trì SBOM, chạy SCA (Trivy/npm audit) và cập nhật thư viện định kỳ |
| **`C7`** | Secure Digital Identities | Áp dụng MFA, xoay session token khi đăng nhập và bảo vệ luồng đặt lại mật khẩu |
| **`C8`** | Leverage Browser Security Features | Cấu hình đủ `CSP`, `HSTS`, `X-Content-Type-Options: nosniff`, cookie `HttpOnly`/`Secure`/`SameSite` |
| **`C9`** | Implement Security Logging and Monitoring | Ghi log JSON cấu trúc kèm `correlationId`, che bí mật và tạo cảnh báo bất thường |
| **`C10`** | Stop Server Side Request Forgery | Chặn chuyển hướng mặc định, lọc giao thức/miền theo allowlist và chặn dải IP nội bộ |

- **Cách kết hợp với `OWASP Cheat Sheet Series`:**
  - `Proactive Controls` chỉ ra danh mục 10 trụ cột cần có, còn mỗi bài trong `OWASP Cheat Sheet Series` (như `Session Management`, `HTTP Headers`, `SQL Injection Prevention`, `Password Storage`, `Secrets Management`) đi sâu từng dòng code và từng tham số cấu hình cụ thể.
  - Trang `IndexASVS` của Cheat Sheet Series lập sẵn bảng nối trực tiếp từ mã yêu cầu `ASVS` sang đúng bài Cheat Sheet cần đọc.

## 6. Ví dụ ánh xạ đầy đủ một lỗ hổng trên DocShare

- **Tình huống thực tế:**
  - Khi kiểm tra trang duyệt xóa tài liệu `https://docshare.local/documents/1042/settings` trên Proxy, kỹ sư AppSec thu được HTTP response thô thiếu hoàn toàn chỉ thị chống nhúng `<iframe>`:

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Set-Cookie: __Host-sid=9f8a7c...; Path=/; Secure; HttpOnly; SameSite=Lax
Content-Security-Policy: default-src 'self'; script-src 'self'
```

- **Quy trình ánh xạ 6 bước chuẩn AppSec từ dấu hiệu thô đến phiếu vá lỗi:**
  1. **Xác định hành vi lỗi cùng nguyên nhân gốc (`MITRE CWE`):**
     - Phản hồi có `Content-Security-Policy` nhưng thiếu chỉ thị `frame-ancestors` và cũng không có `X-Frame-Options`, cho phép trang ngoài nhúng `DocShare` vào `<iframe>` trong suốt để đánh lừa người dùng bấm nút xóa tài liệu (**Clickjacking** — lừa thao tác giao diện).
     - Chọn mã CWE lá cụ thể nhất là **`CWE-1021`** *(Improper Restriction of Rendered UI Layers or Frames)* thay vì ghi chung chung `CWE-693` *(Protection Mechanism Failure)*.
  2. **Gắn nhóm nhận thức (`OWASP Top 10:2025`):**
     - Thiếu cấu hình bảo vệ ở tầng HTTP response header thuộc nhóm **`A02:2025` — Security Misconfiguration**.
  3. **Gắn yêu cầu kỹ thuật phải đạt (`OWASP ASVS v5.0.0`):**
     - Tra chương `V3` (Web Frontend Security), mục `V3.4` thu được mã chính xác **`v5.0.0-3.4.6` (`L2`)**: bắt buộc mọi phản hồi HTTP thiết lập chỉ thị `frame-ancestors` trong `Content-Security-Policy` để mặc định không cho nhúng và chỉ cho phép miền cụ thể khi cần thiết (lưu ý `X-Frame-Options` chỉ giữ làm lớp tương thích cũ, không thay thế được `frame-ancestors`).
  4. **Gắn quy trình tái hiện cùng kiểm chứng lại (`OWASP WSTG v4.2`):**
     - Chọn mã **`WSTG-v42-CLNT-09`** *(Testing for Clickjacking)* để QA tạo tệp HTML nhúng cục bộ xác nhận trình duyệt chặn hiển thị khung `<iframe>` sau khi vá.
  5. **Gắn biện pháp chủ động cùng hướng dẫn cài đặt (`Proactive Controls 2024` + `Cheat Sheet`):**
     - Đối chiếu **`C8`** *(Leverage Browser Security Features)* và mở **`OWASP Clickjacking Defense Cheat Sheet`** để thêm `frame-ancestors 'none'` vào chính sách CSP trên middleware `helmet` hoặc cấu hình Nginx.
  6. **Viết tiêu chí nghiệm thu ngắn gọn trên Jira cho developer:**
     - Cập nhật header trả về `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` trên mọi route trả HTML và bổ sung unit test xác nhận sự hiện diện của chỉ thị `frame-ancestors 'none'`.

## 7. Checklist kiểm tra

- Ghi rõ phiên bản tiêu chuẩn trong mọi phiếu lỗi, báo cáo kiểm toán và tài liệu thiết kế (`A0X:2025`, `v5.0.0-X.Y.Z`, `WSTG-v42-CAT-NN`).
- Luôn kiểm tra bảng ánh xạ chương của `ASVS v5.0.0` thay vì dùng theo trí nhớ từ `v4.0.3`.
- Luôn chọn mã `CWE` lá cụ thể nhất (ví dụ `CWE-89`, `CWE-78`, `CWE-1021`, `CWE-639`) thay vì mã cha quá rộng như `CWE-20` hay `CWE-693`.
- Xác định rõ mức mục tiêu `ASVS` của sản phẩm (`L1`, `L2` hoặc `L3`) trước khi bắt đầu đánh giá để không đặt yêu cầu quá cao hoặc bỏ sót yêu cầu cơ bản.
- Kết hợp tối thiểu 3 nguồn trong một phiếu vá lỗi chuẩn: mã `CWE` giải thích bản chất lỗi, mã `ASVS v5.0.0` xác định tiêu chí nghiệm thu và bài `Cheat Sheet` hướng dẫn cách sửa.

## 8. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn cho `DocShare` (độc lập với bài tập 3 lỗ hổng mẫu trong `assignment.html` gốc).

### 8.1 Bài tập 1: Ánh xạ ba lỗ hổng kiến trúc trên DocShare

- **Mục tiêu:**
  - Thành thạo thao tác nối một phát hiện kỹ thuật với đủ năm hệ quy chiếu chuẩn (`CWE`, `OWASP Top 10:2025`, `ASVS v5.0.0`, `WSTG v4.2`, `Proactive Controls 2024` kèm `Cheat Sheet`).
- **Bối cảnh dữ liệu:**
  - Trong đợt kiểm thử nội bộ `DocShare` (mục tiêu đạt `ASVS L2`), đội ngũ phát hiện ba lỗi độc lập sau:
    1. **Lỗi A (`BOLA` / `IDOR` tải hợp đồng người khác):**
       - Endpoint `GET /api/v1/documents/9081` chỉ kiểm tra người dùng đã đăng nhập, không đối chiếu `owner_id` hay `tenant_id`, cho phép tài khoản của công ty B tải hợp đồng của công ty A bằng cách đổi số định danh trên URL.
    2. **Lỗi B (Thiếu `X-Content-Type-Options: nosniff` trên tệp tải lên):**
       - Endpoint tải tệp đính kèm `GET /files/avatar-note.txt` trả `Content-Type: text/plain` nhưng thiếu header `X-Content-Type-Options: nosniff`, cho phép trình duyệt tự đoán kiểu MIME khi nội dung chứa thẻ HTML/script.
    3. **Lỗi C (`SSRF` trên tính năng nhập tài liệu từ URL):**
       - Tính năng `POST /api/v1/imports/url` gọi `fetch(req.body.sourceUrl)` trực tiếp không kiểm tra allowlist đích đến và vẫn bật tự động đi theo HTTP redirect, cho phép ép server gửi yêu cầu tới dịch vụ siêu dữ liệu nội bộ.
- **Yêu cầu thực hiện:**
  1. Lập bảng ánh xạ đầy đủ năm cột chuẩn cho cả ba lỗi `A`, `B`, `C`, ghi rõ mã `CWE` lá cụ thể nhất và mã `ASVS v5.0.0` kèm mức `L1`/`L2`/`L3`.
  2. Viết một câu tiêu chí nghiệm thu ngắn gọn cho từng lỗi để đội QA có thể kiểm chứng lại.
- **Tiêu chí tự kiểm chứng:**
  - Toàn bộ mã `ASVS` đều thuộc phiên bản `v5.0.0` chính xác, không trộn mã chương của `v4.0.3` và không dùng `CWE` cha quá rộng.

<details>
<summary>Gợi ý lời giải</summary>

- **Bảng ánh xạ đầy đủ chuẩn hóa cho ba phát hiện:**

| Phát hiện | `MITRE CWE` lá | `OWASP Top 10:2025` | `OWASP ASVS v5.0.0` | `OWASP WSTG v4.2` | `Proactive Controls 2024` cùng `Cheat Sheet` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Lỗi A** (`IDOR`/`BOLA` xuyên tenant) | `CWE-639` *(Authorization Bypass Through User-Controlled Key)* | `A01:2025` — Broken Access Control | `v5.0.0-8.2.2` (`L1`, kiểm soát quyền mức đối tượng) cùng `v5.0.0-8.4.1` (`L2`, cô lập cross-tenant) | `WSTG-v42-ATHZ-04` *(Testing for IDOR)* | `C1` *(Implement Access Control)* — `Authorization Cheat Sheet` |
| **Lỗi B** (Thiếu `nosniff`) | `CWE-436` *(Interpretation Conflict — trình duyệt tự diễn giải MIME khác với `Content-Type` máy chủ khai báo)* | `A02:2025` — Security Misconfiguration | `v5.0.0-3.4.4` (`L2`, bắt buộc `X-Content-Type-Options: nosniff` trên mọi phản hồi) | `WSTG-v42-CONF-02` *(Application Platform Configuration)* | `C8` *(Leverage Browser Security Features)* — `HTTP Headers Cheat Sheet` |
| **Lỗi C** (`SSRF` kèm follow redirect) | `CWE-918` *(Server-Side Request Forgery)* | `A01:2025` — Broken Access Control *(SSRF được gộp vào A01 trong bản 2025)* | `v5.0.0-1.3.6` (`L2`, allowlist giao thức/miền/cổng chống SSRF), `v5.0.0-13.2.4` (`L2`, outbound allowlist) và `v5.0.0-15.3.2` (`L2`, không tự follow redirect) | `WSTG-v42-INPV-19` *(Testing for SSRF)* | `C10` *(Stop Server Side Request Forgery)* — `Server-Side Request Forgery Prevention Cheat Sheet` |

- **Tiêu chí nghiệm thu gợi ý cho QA:**
  - **Lỗi A:**
    - Gọi `GET /api/v1/documents/<id_cua_tenant_A>` bằng token của tenant B phải trả `403 Forbidden` hoặc `404 Not Found` và không trả dữ liệu tệp.
  - **Lỗi B:**
    - Mọi phản hồi từ `/files/*` bắt buộc chứa header `X-Content-Type-Options: nosniff` và `Content-Disposition: attachment` cho tệp tải về.
  - **Lỗi C:**
    - Gửi URL trỏ vào `127.0.0.1`, `169.254.169.254` hoặc URL trả `302` chuyển hướng về mạng nội bộ đều bị từ chối với mã `400` ở tầng ứng dụng.

</details>

### 8.2 Bài tập 2: Hiệu chỉnh báo cáo kiểm toán trích dẫn sai chuẩn

- **Mục tiêu:**
  - Phát hiện các lỗi trích dẫn chuẩn lỗi thời, nhầm phiên bản `ASVS v4.0.3` sang `v5.0.0` hoặc gán sai `CWE`/`WSTG` trong báo cáo thực tế.
- **Bối cảnh dữ liệu:**
  - Một báo cáo kiểm thử gửi sang nhóm `DocShare` chứa bốn dòng trích dẫn sau đây có sai sót:
    1. *"Lỗi không đổi session ID sau khi đăng nhập vi phạm `OWASP ASVS v5.0.0-3.2.1`."*
    2. *"Lỗi máy chủ vẫn bật giao thức `TLS 1.0` thuộc quy trình kiểm thử `WSTG-INPV-01`."*
    3. *"Lỗi xem hóa đơn người khác bằng cách đổi `invoiceId` được phân loại là `CWE-89`."*
    4. *"Đã thêm header `X-Frame-Options: SAMEORIGIN`, do đó đạt hoàn toàn `ASVS v5.0.0-3.4.6`."*
- **Yêu cầu thực hiện:**
  1. Chỉ ra chính xác điểm sai trong từng câu (1 đến 4).
  2. Viết lại từng câu với mã chuẩn chính xác nhất theo `ASVS v5.0.0`, `WSTG v4.2` cùng `MITRE CWE`.
- **Tiêu chí tự kiểm chứng:**
  - Giải thích rõ sự thay đổi cấu trúc chương giữa `ASVS v4.0.3` và `v5.0.0`, phân biệt đúng `CRYP` với `INPV`, `CWE-639` với `CWE-89` và lý do `X-Frame-Options` không đủ đạt `v5.0.0-3.4.6`.

<details>
<summary>Gợi ý lời giải</summary>

1. **Câu 1 sai phiên bản chương ASVS:**
   - `V3.2.1` là mã **Session Fixation của `ASVS v4.0.3`**. Trong `ASVS v5.0.0`, `3.2.1` thuộc chương *Web Frontend Security* (chống hiểu nhầm ngữ cảnh nội dung).
   - **Bản hiệu chỉnh:**
     - Lỗi không đổi session ID sau khi đăng nhập vi phạm **`v5.0.0-7.2.4` (`L1`)** trong chương `V7` (Session Management) và tương ứng **`CWE-384`** *(Session Fixation)*.
2. **Câu 2 sai nhóm quy trình WSTG và thiếu phiên bản:**
   - `INPV-01` là kiểm thử *Reflected XSS*, không liên quan tới cấu hình giao thức TLS yếu.
   - **Bản hiệu chỉnh:**
     - Lỗi máy chủ còn bật `TLS 1.0` thuộc **`WSTG-v42-CRYP-01`** *(Testing for Weak Transport Layer Security)*, vi phạm **`v5.0.0-12.1.1` (`L1`)** và ánh xạ tới **`CWE-327`** *(Use of a Broken or Risky Cryptographic Algorithm)*.
3. **Câu 3 nhầm lẫn mã CWE Injection với Authorization:**
   - `CWE-89` là *SQL Injection*, trong khi đổi `invoiceId` để đọc tài nguyên người khác là lỗi phân quyền mức đối tượng (`IDOR`/`BOLA`).
   - **Bản hiệu chỉnh:**
     - Phân loại chính xác là **`CWE-639`** *(Authorization Bypass Through User-Controlled Key)*, thuộc **`A01:2025`** và vi phạm **`v5.0.0-8.2.2` (`L1`)**.
4. **Câu 4 hiểu sai yêu cầu về `X-Frame-Options` trong `v5.0.0-3.4.6`:**
   - Bản gốc `ASVS v5.0.0-3.4.6` (`L2`) nêu rõ `X-Frame-Options` đã lỗi thời và không được dựa vào nó để đạt tiêu chuẩn.
   - **Bản hiệu chỉnh:**
     - Bắt buộc cấu hình chỉ thị **`Content-Security-Policy: frame-ancestors 'none'`** (hoặc danh sách miền cho phép cụ thể) trên mọi HTTP response để đạt **`v5.0.0-3.4.6` (`L2`)**, còn `X-Frame-Options` chỉ đóng vai trò phụ trợ cho trình duyệt cũ.

</details>

### Tài liệu tham khảo

- [OWASP Top 10:2025](https://owasp.org/Top10/2025/)
- [OWASP Application Security Verification Standard (ASVS)](https://asvs.owasp.org/)
- [OWASP ASVS v5.0.0 Official Repository](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/)
- [OWASP Cheat Sheet Series Index by ASVS](https://cheatsheetseries.owasp.org/IndexASVS.html)
- [OWASP Top 10 Proactive Controls 2024](https://top10proactive.owasp.org/)

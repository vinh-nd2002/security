# Chương 1: Nền tảng Web

---

## 1. Mục tiêu chương

- Khi bạn gõ một địa chỉ web trên trình duyệt rồi bấm nút đăng nhập, một request không đi thẳng vào database mà đi lần lượt qua đúng 4 lớp:
  1. **Trình duyệt (Browser):**
     - Đóng gói dữ liệu thành HTTP request, tự quyết định có gửi kèm Cookie phiên hay không và chạy các quy tắc cô lập phía client như **Same-Origin Policy** cùng **CSP** *(Content Security Policy — danh sách nguồn script cùng tài nguyên được phép chạy trên trang)*.
  2. **Reverse Proxy / Edge:**
     - Máy chủ đứng ngay sát Internet (như Nginx, Cloudflare, AWS ALB) tiếp nhận kết nối trước tiên, giải mã lớp bảo vệ **TLS** *(giao thức mã hóa đường truyền tạo nên HTTPS)*, gắn Security Headers cùng kiểm tra quy tắc chia sẻ tài nguyên **CORS** *(quy định tên miền nào được phép gọi API đọc dữ liệu)* trước khi chuyển request vào trong.
  3. **Backend App:**
     - Nhận request đã qua lớp Edge, kiểm tra danh tính người gọi (Cookie/Session, JWT hoặc OAuth 2.0/OIDC), xử lý nghiệp vụ rồi gọi các hàm mật mã để băm mật khẩu hoặc mã hóa dữ liệu nhạy cảm.
  4. **Database cùng hệ thống quản lý khóa (KMS / Secrets Store):**
     - Vùng dữ liệu cô lập chỉ lưu mật khẩu đã băm cùng dữ liệu đã mã hóa, còn khóa bí mật nằm riêng trong kho khóa thay vì viết cứng trong mã nguồn.
- **Lý do cần nắm chắc 4 lớp này trước khi sang Chương 2:**
  - Nếu chưa hiểu rõ cách HTTP tách gói tin, cách trình duyệt quyết định gửi Cookie, cách xác minh chữ ký JWT hay cách hàm băm mật khẩu vận hành, người học dễ rơi vào trạng thái thuộc lòng payload khai thác ở Chương 2 nhưng không hiểu gốc rễ lỗ hổng phát sinh từ đâu và phải sửa ở lớp nào.
  - Học trọn Chương 1 giúp bạn nhận diện chính xác từng **Trust Boundary** *(ranh giới tin cậy — vị trí mà dữ liệu đi từ vùng không đáng tin sang vùng tin cậy hơn và bắt buộc phải được kiểm tra lại)*.
- **Kết quả thực tế đạt được sau chương:**
  - Đọc hiểu trọn vẹn hành trình của một HTTPS request từ trình duyệt cho tới database.
  - Tự thiết lập đúng cấu hình bảo mật nền tảng cho HTTP, TLS 1.3, Cookie, Session, JWT, OAuth 2.0/OIDC, CORS, CSP cùng các hàm mật mã ứng dụng.
  - Sử dụng `curl` cùng Burp Suite Community trên ứng dụng Node.js cục bộ tại `127.0.0.1` (chi phí **\$0.00**) để kiểm chứng thực tế HTTP headers, Cookie flags, chữ ký JWT cùng hành vi CORS.
- **Bộ chuẩn tham chiếu xuyên suốt chương:**
  - **OWASP Top 10:2025:**
    - Giúp nhận diện nhóm rủi ro nền tảng phòng ngừa trực tiếp trong chương gồm `A02:2025` (Security Misconfiguration), `A04:2025` (Cryptographic Failures) cùng `A07:2025` (Authentication Failures).
  - **OWASP ASVS 5.0:**
    - Cung cấp checklist kiểm định cụ thể cho từng Pull Request thuộc frontend (`V3`), API (`V4`), xác thực (`V6`), phiên đăng nhập (`V7`), token (`V9`), OAuth/OIDC (`V10`), mật mã (`V11`), kênh truyền bảo mật (`V12`) cùng bảo vệ dữ liệu (`V14`).
  - **Đặc tả giao thức chính thức (`RFC 9110–9114`, `RFC 8446`, `RFC 10024`, `RFC 9700`):**
    - Quy định hành vi chuẩn của HTTP/1.1, HTTP/2, HTTP/3, mã hóa kênh truyền TLS 1.3 kèm khóa lai hậu lượng tử cùng mô hình OAuth 2.0 an toàn bắt buộc dùng PKCE.
  - **NIST SP 800-63-4:**
    - Hướng dẫn thiết kế xác thực hiện đại, ưu tiên Passkeys (FIDO2/WebAuthn) cùng mật khẩu đủ dài thay cho ép đổi mật khẩu định kỳ hình thức.

## 2. Bản đồ kiến thức

- Bốn bài lý thuyết trong Chương 1 ánh xạ trực tiếp vào 4 vùng tin cậy trên hành trình của một HTTPS request từ bước 1 tới bước 7:
  - **Vùng 1 (`Untrusted Zone` — Internet cùng trình duyệt):**
    - Mọi dữ liệu từ trình duyệt gửi lên đều là đầu vào không tin cậy, đồng thời trình duyệt thực thi cơ chế cô lập như Same-Origin Policy cùng CSP để tự bảo vệ người dùng (`03_browser_security.md`).
  - **Vùng 2 (`Trust Boundary 1` — Reverse Proxy / Edge):**
    - Chấm dứt kết nối TLS 1.3, gắn Security Headers và lọc chính sách CORS trước khi đưa lưu lượng vào mạng ứng dụng (`01_http.md`, `03_browser_security.md`).
  - **Vùng 3 (`Trust Boundary 2` — Backend App):**
    - Auth Middleware xác minh Cookie, Session, JWT hoặc OAuth 2.0/OIDC rồi mới chuyển cho logic nghiệp vụ gọi module mật mã (`02_authentication.md`, `04_cryptography.md`).
  - **Vùng 4 (`Isolated Data Zone` — Database cùng KMS):**
    - Lưu mật khẩu đã băm bằng `Argon2id`, dữ liệu mã hóa bằng `AES-256-GCM` và lấy khóa từ kho quản lý khóa tập trung (`04_cryptography.md`).

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Browser["Browser<br/>(SOP, CSP, Cookie Jar)"]
    end

    subgraph Edge["Trust Boundary 1: Reverse Proxy / Edge"]
        Proxy["Reverse Proxy / Edge<br/>(TLS 1.3, Security Headers, CORS)"]
    end

    subgraph AppZone["Trust Boundary 2: Backend App"]
        Auth["Auth Middleware<br/>(Session, JWT, OAuth 2.0 / OIDC)"]
        API["Backend Service<br/>(Business Logic)"]
        Crypto["Crypto Module<br/>(Argon2id, AES-256-GCM, HMAC)"]
    end

    subgraph DataZone["Isolated Data Zone"]
        DB["Database<br/>(Hashed Passwords, Ciphertext)"]
        KMS["KMS / Secrets Store<br/>(Master Keys, Signing Keys)"]
    end

    Browser -->|"1. HTTPS Request"| Proxy
    Proxy --x|"Chặn TLS yếu / CORS sai"| Browser
    Proxy -->|"2. Request hợp lệ"| Auth
    Auth --x|"401 Unauthorized"| Proxy
    Auth -->|"3. Danh tính đã xác minh"| API
    API <-->|"4. Băm / Mã hóa / Ký"| Crypto
    API -->|"5. Đọc / Ghi dữ liệu"| DB
    Crypto -.->|"6. Lấy khóa DEK / Secret"| KMS
    Proxy -->|"7. HTTPS Response + Headers"| Browser

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Browser fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Proxy fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Auth fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Crypto fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style KMS fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

## 3. Liên hệ kiến thức sẵn có

- **Với Backend Developer:**
  - Các tác vụ quen thuộc hằng ngày như viết middleware Express/Fastify, cấu hình Reverse Proxy, đặt cờ Cookie đăng nhập, kiểm tra chữ ký JWT hay gọi thư viện `node:crypto` đều nằm trong chương này.
  - Chương 1 giải thích rõ nguyên nhân kỹ thuật phía sau những cấu hình sai rất hay gặp trong dự án thật như bật `cors({ origin: true, credentials: true })`, quên ghim danh sách `algorithms` khi xác minh JWT hoặc dùng `SHA-256` trần để lưu mật khẩu.
- **Với Frontend Developer:**
  - Những thông báo quen thuộc trên DevTools như `CORS blocked`, Cookie không tự gửi kèm request khác miền do cờ `SameSite`, rủi ro lưu token trong `localStorage` hay cách viết `Content-Security-Policy` bỏ `'unsafe-inline'` được giải thích đúng theo cơ chế vận hành của trình duyệt.
- **Liên kết chéo sang tài liệu AWS gốc:**
  - Các dịch vụ quản lý danh tính, khóa mật mã cùng secret đã có tài liệu chi tiết trong kho AWS, vì vậy Chương 1 tập trung vào nguyên lý giao thức cùng cách viết mã an toàn ở ứng dụng thay vì lặp lại hướng dẫn vận hành dịch vụ:
    - [Amazon Cognito](../../../aws/output/cognito/01_tong_quan.md):
      - Tham chiếu mô hình User Pools, vòng đời cấp phát JWT cùng máy chủ ủy quyền OAuth 2.0/OIDC khi học bài `02_authentication.md`.
    - [AWS KMS](../../../aws/output/kms/01_tong_quan.md):
      - Tham chiếu cụm phần cứng HSM chuẩn FIPS 140-3 Security Level 3 cùng cơ chế Envelope Encryption cấp phát Data Key khi học bài `04_cryptography.md`.
    - [AWS Secrets Manager](../../../aws/output/secrets_manager/01_tong_quan.md):
      - Tham chiếu mô hình lưu trữ secret tập trung, nạp động qua TLS cùng xoay vòng định kỳ thay cho ghi cứng chuỗi bí mật trong mã nguồn khi học bài `04_cryptography.md`.

## 4. Thứ tự học

1. `01_http.md`:
   - Học cấu trúc gói HTTP request/response, sự khác nhau giữa HTTP/1.1, HTTP/2, HTTP/3, cách TLS 1.3 mã hóa kênh truyền cùng tác dụng cụ thể của bộ Security Headers (`HSTS`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options`, `Cache-Control`).
   - Cần học đầu tiên vì mọi cơ chế Cookie, JWT, CORS cùng CSP ở các bài sau đều truyền tải bên trong HTTP headers trên đường truyền HTTPS.
2. `02_authentication.md`:
   - Học thiết lập Cookie an toàn (`HttpOnly`, `Secure`, `SameSite`, prefix `__Host-`), quản lý Session, xác minh JWT đúng chuẩn, luồng OAuth 2.0 Authorization Code kèm PKCE, OIDC cùng MFA/Passkeys.
   - Phụ thuộc vào `01_http.md` vì Cookie phiên, `Authorization` header cùng bước redirect của OAuth 2.0 hoạt động trực tiếp trên HTTP request/response qua HTTPS.
3. `03_browser_security.md`:
   - Học mô hình Same-Origin Policy (SOP), cơ chế CORS kèm preflight `OPTIONS`, Content Security Policy (CSP) dùng `nonce` hoặc `strict-dynamic` cùng các cơ chế cô lập hiện đại (`COOP`, `COEP`, `CORP`, `Fetch Metadata`).
   - Phụ thuộc vào `01_http.md` cùng `02_authentication.md` vì SOP cùng CORS quyết định trực tiếp việc trình duyệt có gửi kèm Cookie/`Authorization` header hay cho phép script đọc phản hồi từ tên miền khác.
4. `04_cryptography.md`:
   - Học chọn đúng hàm băm mật khẩu (`Argon2id`, `bcrypt`, `scrypt`), mã hóa đối xứng có xác thực (`AES-256-GCM`), chữ ký số (`RSA`, `ECDSA`, `Ed25519`), mã xác thực thông điệp (`HMAC` so sánh bằng `crypto.timingSafeEqual`) cùng Envelope Encryption.
   - Phụ thuộc vào `01_http.md` cùng `02_authentication.md` vì lớp mã hóa TLS 1.3, chữ ký JWT cùng cơ chế sinh token ngẫu nhiên đều xây trên các nguyên thủy mật mã này.
5. `05_labs.md`:
   - Thực hành trực tiếp trên ứng dụng Node.js ESM chạy cục bộ tại `127.0.0.1` (chi phí **\$0.00**) bằng `curl` cùng Burp Suite Community để tự tay quan sát sự khác biệt về HTTP headers, Cookie, JWT cùng CORS giữa bản cấu hình lỗi với bản đã vá.
   - Phụ thuộc vào toàn bộ 4 bài lý thuyết trước đó (`01_http.md` đến `04_cryptography.md`) để đọc hiểu chính xác từng header, payload token cùng mã trạng thái phản hồi khi kiểm thử.

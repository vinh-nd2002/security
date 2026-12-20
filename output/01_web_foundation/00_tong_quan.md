# Chương 1: Nền tảng Web

---

## 1. Mục tiêu chương

- Đọc hiểu toàn bộ hành trình của một HTTPS request từ trình duyệt qua tầng Reverse Proxy, Backend App cho tới Database cùng hệ thống quản lý khóa.
- Thiết lập đúng cấu hình bảo mật nền tảng cho HTTP, TLS 1.3, Cookie, Session, JWT, OAuth 2.0, OIDC, CORS, CSP cùng các hàm mật mã tầng ứng dụng.
- Xác định rõ từng trust boundary trong kiến trúc web hiện đại để phòng tránh lỗi thiết kế gốc trước khi sang Chương 2 về lỗ hổng ứng dụng.
- Sử dụng `curl` cùng Burp Suite Community trên ứng dụng Node.js cục bộ tại `127.0.0.1` (chi phí **\$0.00**) để kiểm chứng thực tế HTTP headers, Cookie flags, chữ ký JWT cùng hành vi CORS.
- **Chuẩn chính thức làm trụ cột của chương:**
  - **OWASP Top 10:2025:**
    - Khung phân loại 10 nhóm rủi ro ứng dụng web mới nhất, trong đó Chương 1 xây nền tảng phòng ngừa trực tiếp cho `A02:2025` (Security Misconfiguration), `A04:2025` (Cryptographic Failures) cùng `A07:2025` (Authentication Failures).
  - **OWASP ASVS 5.0:**
    - Tiêu chuẩn kiểm định bảo mật ứng dụng theo cấu trúc 17 chương, làm checklist đối chiếu trực tiếp cho `V3` (Web Frontend Security), `V4` (API and Web Service), `V6` (Authentication), `V7` (Session Management), `V9` (Self-contained Tokens), `V10` (OAuth and OIDC), `V11` (Cryptography) cùng `V12` (Secure Communication).
  - **RFC 9110–9114:**
    - Bộ đặc tả chính thức quy định ngữ nghĩa HTTP (`RFC 9110`), cơ chế caching (`RFC 9111`), HTTP/1.1 (`RFC 9112`), HTTP/2 (`RFC 9113`) cùng HTTP/3 qua QUIC (`RFC 9114`).
  - **TLS 1.3 (`RFC 8446`, `RFC 10024`):**
    - Đặc tả giao thức mã hóa kênh truyền **TLS 1.3** (`RFC 8446`) kết hợp chuẩn trao đổi khóa lai hậu lượng tử (Post-Quantum Traditional Hybrid Key Agreement như `X25519MLKEM768`) trong `RFC 10024`.
  - **RFC 9700:**
    - Tài liệu OAuth 2.0 Security Best Current Practice (BCP 240) loại bỏ Implicit Flow cùng Resource Owner Password Credentials, bắt buộc dùng Authorization Code kèm PKCE.
  - **NIST SP 800-63-4:**
    - Bộ hướng dẫn định danh số phiên bản 4 tập trung quản trị rủi ro xác thực, ưu tiên Passkeys (FIDO2/WebAuthn) cùng độ dài mật khẩu thay cho yêu cầu đổi mật khẩu định kỳ hình thức.

## 2. Bản đồ kiến thức

- Bốn trụ cột lý thuyết của Chương 1 gắn trực tiếp với từng ranh giới bảo mật mà một HTTPS request đi qua từ đầu tới cuối:
  - Trình duyệt nằm trong `Untrusted Zone`, gửi request qua mạng công cộng đồng thời thực thi cơ chế cô lập phía client như Same-Origin Policy cùng CSP (`03_browser_security.md`).
  - Tầng Reverse Proxy / Edge đóng vai trò `Trust Boundary 1`, chấm dứt kết nối TLS 1.3, áp đặt Security Headers cùng kiểm tra chính sách CORS trước khi định tuyến lưu lượng vào ứng dụng (`01_http.md`, `03_browser_security.md`).
  - Tầng Backend App đóng vai trò `Trust Boundary 2`, xác minh Cookie, Session, JWT hoặc OAuth 2.0/OIDC tại Auth Middleware, xử lý logic nghiệp vụ rồi gọi module mật mã ứng dụng (`02_authentication.md`, `04_cryptography.md`).
  - Tầng Database cùng KMS nằm trong `Isolated Data Zone`, lưu mật khẩu đã băm bằng `Argon2id`, dữ liệu mã hóa bằng `AES-256-GCM` cùng khóa chủ bảo vệ tập trung (`04_cryptography.md`).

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
  - Toàn bộ thao tác hàng ngày như viết middleware Express/Fastify, cấu hình Reverse Proxy, đặt cờ Cookie phiên, kiểm tra chữ ký JWT hay gọi thư viện `node:crypto` đều nằm trong phạm vi chương này.
  - Chương 1 làm rõ nguyên nhân kỹ thuật đằng sau các lỗi cấu hình quen thuộc như bật `cors({ origin: true, credentials: true })`, quên ghim danh sách `algorithms` khi xác minh JWT hoặc dùng `SHA-256` trần để lưu mật khẩu.
- **Với Frontend Developer:**
  - Những hiện tượng gặp thường xuyên trên trình duyệt như thông báo `CORS blocked`, cookie không được gửi kèm request cross-site do thuộc tính `SameSite`, rủi ro lưu access token trong `localStorage` hay cấu hình `Content-Security-Policy` bỏ `'unsafe-inline'` được giải thích đúng theo hành vi chuẩn của trình duyệt.
- **Liên kết chéo sang tài liệu AWS gốc:**
  - Các dịch vụ quản lý danh tính, khóa mật mã cùng secret đã có tài liệu chuyên sâu tại kho AWS, nên Chương 1 tập trung vào cơ chế giao thức lõi cùng cách gọi an toàn từ mã nguồn ứng dụng thay vì lặp lại hướng dẫn vận hành dịch vụ:
    - [Amazon Cognito](../../../aws/output/cognito/01_tong_quan.md):
      - Tham chiếu mô hình User Pools, vòng đời cấp phát bộ JWT cùng máy chủ ủy quyền OAuth 2.0/OIDC khi học bài `02_authentication.md`.
    - [AWS KMS](../../../aws/output/kms/01_tong_quan.md):
      - Tham chiếu cụm phần cứng HSM chuẩn FIPS 140-3 Security Level 3 cùng cơ chế Envelope Encryption cấp phát Data Key khi học bài `04_cryptography.md`.
    - [AWS Secrets Manager](../../../aws/output/secrets_manager/01_tong_quan.md):
      - Tham chiếu mô hình lưu trữ tập trung, nạp secret động qua TLS cùng xoay vòng định kỳ thay cho ghi cứng chuỗi bí mật trong mã nguồn khi học bài `04_cryptography.md`.

## 4. Thứ tự học

1. `01_http.md`:
   - Học ngữ nghĩa HTTP/1.1, HTTP/2, HTTP/3 (`RFC 9110–9114`), cơ chế mã hóa kênh truyền TLS 1.3 (`RFC 8446`, `RFC 10024`) cùng bộ Security Headers nền tảng (`HSTS`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`).
   - Cần học đầu tiên vì mọi cơ chế Cookie, JWT, CORS cùng CSP ở các bài sau đều truyền tải qua HTTP headers trên kênh kết nối HTTPS.
2. `02_authentication.md`:
   - Học thiết lập Cookie an toàn (`HttpOnly`, `Secure`, `SameSite`, prefix `__Host-`), quản lý Session, xác minh JWT đúng chuẩn, luồng OAuth 2.0 Authorization Code kèm PKCE (`RFC 9700`), OIDC cùng MFA/Passkeys (`NIST SP 800-63-4`).
   - Phụ thuộc vào `01_http.md` vì Cookie phiên, `Authorization` header cùng bước redirect của OAuth 2.0 vận hành trực tiếp trên HTTP request/response qua HTTPS.
3. `03_browser_security.md`:
   - Học mô hình Same-Origin Policy (SOP), cơ chế CORS cùng preflight `OPTIONS`, Content Security Policy (CSP) dùng `nonce` hoặc `strict-dynamic` cùng các cơ chế cô lập phía trình duyệt (`COOP`, `COEP`, `CORP`, `Fetch Metadata`).
   - Phụ thuộc vào `01_http.md` cùng `02_authentication.md` vì SOP cùng CORS kiểm soát trực tiếp việc trình duyệt có cho phép gửi kèm credential (Cookie, `Authorization` header) hay đọc phản hồi giữa các origin khác nhau.
4. `04_cryptography.md`:
   - Học chọn đúng hàm băm mật khẩu (`Argon2id`, `bcrypt`, `scrypt`), mã hóa đối xứng xác thực (`AES-256-GCM`), chữ ký số (`RSA`, `ECDSA`, `Ed25519`), mã xác thực thông điệp (`HMAC` so sánh bằng `crypto.timingSafeEqual`) cùng Envelope Encryption.
   - Phụ thuộc vào `01_http.md` cùng `02_authentication.md` vì kênh truyền TLS 1.3, chữ ký JWT cùng cơ chế bảo vệ token phiên đều dựa trên các nguyên thủy mật mã này.
5. `05_labs.md`:
   - Thực hành trực tiếp trên ứng dụng Node.js ESM chạy cục bộ tại `127.0.0.1` (chi phí **\$0.00**) bằng `curl` cùng Burp Suite Community để đối chiếu hành vi của HTTP headers, Cookie, JWT cùng CORS giữa bản cấu hình lỗi với bản đã vá.
   - Phụ thuộc vào toàn bộ 4 bài lý thuyết trước đó (`01_http.md` đến `04_cryptography.md`) để đọc hiểu đúng từng header, payload token cùng mã trạng thái phản hồi khi kiểm thử.

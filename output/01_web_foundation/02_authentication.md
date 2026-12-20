# Cơ chế xác thực

---

## 1. Khái niệm

- **Xác thực (Authentication)** là quá trình xác minh danh tính thực sự của người dùng hoặc dịch vụ gửi request, sau đó duy trì trạng thái tin cậy xuyên suốt phiên làm việc thông qua Cookie, Session hoặc Token.
- Sai sót ở tầng xác thực thuộc nhóm `A07:2025 – Authentication Failures` trong **OWASP Top 10:2025**, đối chiếu trực tiếp tới các yêu cầu `V3.3.1`, `V3.3.2`, `V3.3.3`, `V3.3.4`, `V6.2`, `V7.2`, `V7.3`, `V7.4`, `V9.1.1`–`V9.1.3`, `V9.2.1`–`V9.2.3`, `V10.1`–`V10.5` của **OWASP ASVS 5.0** cùng các mã `CWE-287` (xác thực không đúng cách), `CWE-347` (xác minh chữ ký mật mã lỗi), `CWE-384` (Session Fixation) và `CWE-614` (cookie nhạy cảm thiếu cờ `Secure`).
- **Chuẩn kỹ thuật mới nhất làm trụ cột:**
  - **NIST SP 800-63-4 (chính thức ngày 31/07/2025):**
    - Quy định mật khẩu đơn yếu tố (SFA) tối thiểu 15 ký tự, kết hợp MFA tối thiểu 8 ký tự, hệ thống phải cho phép độ dài ít nhất 64 ký tự cùng thao tác copy-paste từ trình quản lý mật khẩu.
    - Cấm ép quy tắc pha trộn loại ký tự (composition rules), cấm ép đổi mật khẩu định kỳ khi không có dấu hiệu rò rỉ, bắt buộc đối chiếu mật khẩu với danh sách đã lộ (breach blocklist) và công nhận chính thức **synced passkeys**.
  - **RFC 6265bis (`draft-ietf-httpbis-rfc6265bis-22`):**
    - Chuẩn hóa hành vi cookie hiện đại gồm thuộc tính `SameSite`, tiền tố bảo vệ `__Host-`, `__Secure-` cùng thuộc tính `Partitioned` (CHIPS).
  - **RFC 7519** cùng **RFC 8725:**
    - Đặc tả cấu trúc **JSON Web Token (JWT)** cùng các thực hành bảo mật bắt buộc để tránh lỗ hổng xác minh thuật toán.
  - **RFC 9700 (tháng 01/2025 — OAuth 2.0 Security BCP 240):**
    - Loại bỏ hoàn toàn Implicit Grant cùng Resource Owner Password Credentials (ROPC), bắt buộc **PKCE (`RFC 7636`)** phương thức `S256` cho mọi loại client, so khớp chính xác `redirect_uri`, cấm bearer token trên query string và khuyến nghị cơ chế ràng buộc token bằng **DPoP (`RFC 9449`)** hoặc **mTLS (`RFC 8705`)**.
    - Lưu ý rằng **OAuth 2.1** (`draft-ietf-oauth-v2-1`) hiện vẫn đang ở trạng thái **IETF Internet-Draft**, nên hệ thống sản xuất tham chiếu chuẩn chính thức đã ban hành là `RFC 9700`.
- **Hiểu đơn giản là:** Xác thực giúp server trả lời chắc chắn request này thuộc về tài khoản nào, còn cơ chế Session/Token giữ câu trả lời đó an toàn trên mọi request kế tiếp vì bản thân HTTP không lưu trạng thái.
- **Tác động thực tế:**
  - Kẻ tấn công chiếm đoạt hoàn toàn tài khoản (account takeover) thông qua đánh cắp cookie phiên, gắn cố định session trước đăng nhập hoặc giả mạo chữ ký JWT để mạo danh quyền quản trị.
  - Lộ mã ủy quyền OAuth hoặc token người dùng khiến toàn bộ API bảo vệ phía sau bị truy cập trái phép.

## 2. Cơ chế hoạt động

### 2.1 Cookie bảo mật

- Cookie là mẩu dữ liệu nhỏ do server gửi qua header `Set-Cookie` để trình duyệt lưu trữ rồi tự động đính kèm vào header `Cookie` cho các request phù hợp sau đó (`RFC 6265bis`).
- **Các thuộc tính bắt buộc bảo vệ cookie phiên (`ASVS 5.0 V3.3.1`, `V3.3.2`, `V3.3.3`, `V3.3.4`):**
  - `HttpOnly`:
    - Ngăn JavaScript trên trang đọc hoặc ghi đè cookie qua `document.cookie`, hạn chế đánh cắp phiên trực tiếp nếu ứng dụng phát sinh lỗ hổng XSS (`V3.3.4`).
  - `Secure`:
    - Bắt buộc trình duyệt chỉ gửi cookie qua kết nối HTTPS, loại bỏ nguy cơ bị nghe lén qua HTTP văn bản thuần (`CWE-614`, `V3.3.1`).
  - `SameSite`:
    - Kiểm soát việc trình duyệt có đính kèm cookie trong các request xuất phát từ trang web khác (cross-site) hay không (`V3.3.2`).
    - `Strict`:
      - Không bao giờ gửi cookie trong ngữ cảnh cross-site, bảo vệ tối đa chống CSRF nhưng người dùng bấm liên kết từ email hay trang ngoài sẽ phải đăng nhập lại.
    - `Lax`:
      - Giá trị cân bằng chuẩn cho cookie phiên web, vẫn gửi cookie ở điều hướng top-level bằng `GET` an toàn nhưng chặn gửi trong form `POST` hoặc yêu cầu fetch cross-site.
    - `None`:
      - Cho phép gửi cả trong ngữ cảnh cross-site (ví dụ luồng SSO đa tên miền), bắt buộc phải đi kèm thuộc tính `Secure`.
  - `Domain` cùng `Path`:
    - Không thiết lập thuộc tính `Domain` để trình duyệt áp dụng chế độ **host-only cookie**, chỉ gửi cookie về đúng hostname phát hành nhằm tránh một subdomain kém an toàn đọc hoặc ghi đè phiên của tên miền chính.
    - Đặt `Path=/` thống nhất cho toàn ứng dụng thay vì dựa vào `Path` như cơ chế phân quyền bảo mật.
- **Tiền tố bảo vệ tên cookie cùng `Partitioned`:**
  - `__Host-` (`ASVS 5.0 V3.3.3`):
    - Trình duyệt chỉ chấp nhận thiết lập cookie mang tên bắt đầu bằng `__Host-` khi có đủ `Secure`, `Path=/`, không chứa thuộc tính `Domain` và được trả về từ origin HTTPS.
    - `ASVS 5.0 V3.3.3` yêu cầu bắt buộc sử dụng tiền tố `__Host-` cho mọi cookie nhạy cảm trừ khi kiến trúc thật sự phải chia sẻ cookie giữa nhiều host, qua đó khóa chặt cookie vào một host duy nhất và ngăn subdomain bị chiếm quyền ghi đè phiên lên tên miền cha.
  - `__Secure-`:
    - Trình duyệt bắt buộc cookie phải có thuộc tính `Secure` và được thiết lập qua HTTPS (`V3.3.1`), dùng khi bắt buộc cần chia sẻ phạm vi `Domain` hoặc `Path` khác `/`.
  - `Partitioned` (CHIPS — Cookies Having Independent Partitioned State):
    - Phân tách ngăn chứa cookie theo từng top-level site khi ứng dụng cần nhúng widget bên thứ ba, ngăn theo dõi chéo trang giữa các site khác nhau.

### 2.2 Session quản lý trạng thái

- Trong mô hình **stateful session**, cookie chỉ chứa một chuỗi định danh vô nghĩa (**opaque Session ID**), còn toàn bộ thông tin tài khoản, quyền hạn cùng mốc thời gian được lưu trên kho dữ liệu phía server (Redis, PostgreSQL).
- **Yêu cầu cốt lõi của vòng đời session (`ASVS 5.0 V7.2`, `V7.3`, `V7.4`):**
  - **Độ ngẫu nhiên mật mã (Entropy):**
    - Sinh Session ID bằng bộ sinh số ngẫu nhiên an toàn mật mã (CSPRNG) như `crypto.randomBytes(32)` (256 bit entropy, vượt mức tối thiểu 128 bit của ASVS 5.0), không đưa `userId`, email hay timestamp vào Session ID.
  - **Tái sinh Session ID (Session Regeneration):**
    - Ngay khi người dùng đăng nhập thành công, đổi mật khẩu hoặc nâng cấp quyền, server bắt buộc sinh một Session ID hoàn toàn mới đồng thời xóa bỏ Session ID cũ để triệt tiêu **Session Fixation** (`CWE-384`).
  - **Kiểm soát hết hạn (`V7.3`):**
    - **Idle timeout (`V7.3.1`):**
      - Hủy phiên nếu không phát sinh request mới sau một khoảng nghỉ (ví dụ 15–30 phút).
    - **Absolute timeout (`V7.3.2`):**
      - Hủy phiên bắt buộc sau tổng thời gian sống tối đa (ví dụ 8–24 giờ) bất kể người dùng còn tương tác liên tục.
  - **Thu hồi phiên tức thì (`V7.4.1`):**
    - Khi người dùng bấm đăng xuất, đổi mật khẩu hoặc quản trị viên khóa tài khoản, server xóa ngay bản ghi phiên khỏi store phía server, không chỉ xóa cookie phía trình duyệt.

### 2.3 JSON Web Token

- **JWT (`RFC 7519`)** là định dạng token tự chứa (self-contained) gồm ba phần ngăn cách bởi dấu chấm: `Header.Payload.Signature`.
- **Cấu trúc cùng hiểu lầm phổ biến:**
  - `Header` (khai báo `alg`, `typ`, `kid`) cùng `Payload` (chứa các claims về người dùng) chỉ được mã hóa định dạng **Base64URL**, hoàn toàn không có tính năng che giấu dữ liệu.
  - Bất kỳ ai cầm chuỗi JWT đều giải mã đọc được toàn bộ nội dung payload, do đó không bao giờ đặt mật khẩu, secret key hay dữ liệu nhạy cảm không cần thiết vào JWT.
  - Phần `Signature` bảo vệ tính toàn vẹn của `Header.Payload` trước hành vi chỉnh sửa.
- **Đối chiếu thuật toán ký số:**
  - `HS256` (HMAC-SHA256 đối xứng):
    - Dùng chung một chuỗi bí mật cho cả thao tác ký lẫn xác minh, chỉ phù hợp hệ thống nhỏ khép kín vì mọi microservice cần verify đều nắm khóa tạo token giả.
  - `RS256` / `ES256` / `EdDSA` (chữ ký bất đối xứng):
    - Authorization Server giữ kín private key để ký token, các Resource Server chỉ cần tải public key để xác minh, tách bạch hoàn toàn trách nhiệm phát hành với kiểm tra.
- **Quy tắc xác minh bắt buộc (`RFC 8725`, `ASVS 5.0 V9.1.1`–`V9.1.3`, `V9.2.1`–`V9.2.3`):**
  - Xác minh chữ ký hoặc MAC trước khi tin bất kỳ claim nào (`V9.1.1`), ghim cứng danh sách thuật toán chấp nhận phía server (ví dụ chỉ cho phép `RS256`), từ chối `alg: "none"` (`V9.1.2`) và chỉ nạp khóa tin cậy gắn cố định theo issuer, cấm tự tải khóa từ header `jku`/`x5u` (`V9.1.3`).
  - Kiểm tra đầy đủ bộ registered claims gồm thời gian hiệu lực `nbf`/`exp` (`V9.2.1`), phân tách đúng loại token (`V9.2.2`), đối chiếu `aud` đúng dịch vụ đích (`V9.2.3`) cùng `iss`, `sub`, `jti`.
- **Xử lý bài toán thu hồi token stateless:**
  - Do JWT không tra cứu database trên mỗi request, không thể thu hồi trực tiếp một Access Token còn hạn mà không thêm trạng thái kiểm tra.
  - Kiến trúc chuẩn giữ **Access Token** sống ngắn (5–15 phút) đi kèm **Refresh Token** lưu trạng thái ở server có bật **Refresh Token Rotation** (mỗi lần làm mới cấp cặp token mới, hủy refresh token cũ và thu hồi toàn bộ chuỗi nếu phát hiện tái sử dụng token đã dùng).

### 2.4 Giao thức OAuth 2.0

- **OAuth 2.0** là giao thức **ủy quyền (Authorization)** cho phép ứng dụng bên thứ ba hoặc frontend truy cập tài nguyên thay mặt người dùng theo phạm vi `scope` giới hạn mà không cần biết mật khẩu gốc.
- **Các quy định bắt buộc theo `RFC 9700` (OAuth 2.0 Security BCP 240) cùng `ASVS 5.0 V10.1`, `V10.2.1`, `V10.4.1`:**
  - **Chỉ dùng Authorization Code Flow kèm PKCE (`RFC 7636`, `ASVS 5.0 V10.2.1`):**
    - Trước khi chuyển hướng tới Authorization Server, client sinh chuỗi bí mật ngẫu nhiên `code_verifier` rồi tính `code_challenge = BASE64URL(SHA256(code_verifier))` gửi kèm tham số `code_challenge_method=S256`.
    - Khi đổi mã `code` lấy token ở bước backend/token endpoint, client phải trình ra đúng `code_verifier` ban đầu, khiến kẻ đánh cắp được `code` trên đường chuyển hướng cũng không thể đổi thành token.
    - Bắt buộc PKCE phương thức `S256` cho cả public client (SPA, Mobile) lẫn confidential client, loại bỏ hoàn toàn Implicit Grant cùng ROPC.
  - **Khóa chặt `redirect_uri` cùng `state` (`ASVS 5.0 V10.2.1`, `V10.4.1`):**
    - Authorization Server bắt buộc so khớp chính xác tuyệt đối từng ký tự (exact string comparison) với danh sách `redirect_uri` đã đăng ký, cấm wildcard hay khớp tiền tố.
    - Client sinh `state` ngẫu nhiên gắn vào phiên trình duyệt trước khi chuyển hướng rồi đối chiếu lại tại callback để chặn CSRF (login CSRF / account linking CSRF).
  - **Bảo vệ truyền tải token:**
    - Cấm truyền Access Token trên URL query string vì dễ lưu lại trong access log, proxy log, lịch sử trình duyệt cùng header `Referer`.
    - Với hệ thống yêu cầu chống tái sử dụng token bị đánh cắp, áp dụng sender-constrained tokens bằng **DPoP (`RFC 9449`)** (ràng buộc token với khóa bất đối xứng phía client qua chứng minh chữ ký trên từng request) hoặc **mTLS (`RFC 8705`)**.

```mermaid
sequenceDiagram
    participant User as Browser / User
    participant Client as Client App
    participant AS as Authorization Server
    participant API as Resource API

    User->>Client: 1. Yêu cầu đăng nhập
    Note over Client: Sinh state ngẫu nhiên cùng cặp PKCE (code_verifier, code_challenge S256)
    Client-->>User: 2. Redirect tới /authorize (client_id, redirect_uri, state, code_challenge, S256)
    User->>AS: 3. Xác thực tài khoản cùng chấp thuận quyền
    AS-->>User: 4. Redirect về đúng redirect_uri (code, state)
    User->>Client: 5. Gửi lại code cùng state
    Note over Client: Đối chiếu state khớp phiên trình duyệt hiện tại
    Client->>AS: 6. POST /oauth/token (code, code_verifier, redirect_uri)
    Note over AS: Kiểm tra SHA256(code_verifier) khớp code_challenge
    AS-->>Client: 7. Trả Access Token (+ Refresh Token / ID Token)
    Client->>API: 8. Gọi API kèm Authorization Bearer (hoặc DPoP)
    API-->>Client: 9. Trả dữ liệu tài nguyên hợp lệ
```

### 2.5 Lớp định danh OpenID Connect

- **OpenID Connect (OIDC)** là tầng xác thực danh tính đặt phía trên OAuth 2.0 thông qua phạm vi `openid`, cung cấp thông tin người dùng đã đăng nhập một cách chuẩn hóa.
- **Phân biệt dứt khoát hai loại token (`ASVS 5.0 V9.2.2`, `V10.3`, `V10.5`):**
  - **ID Token:**
    - Luôn ở định dạng JWT chứa thông tin xác thực người dùng (`sub`, `iss`, `aud` bằng `client_id`, `auth_time`, `nonce`), dành riêng cho **Client App** kiểm tra ai vừa đăng nhập.
    - Tuyệt đối không dùng ID Token gửi vào `Authorization: Bearer` để gọi Resource API (`V10.3`).
  - **Access Token:**
    - Dành cho **Resource API** kiểm tra quyền truy cập tài nguyên (`aud` là định danh API, `scope` là quyền được ủy thác), có thể ở dạng opaque token hoặc JWT.
- **Bảo vệ toàn vẹn luồng OIDC (`V10.5.1`):**
  - **Tham số `nonce`:**
    - Client sinh chuỗi ngẫu nhiên `nonce` cho mỗi lần đăng nhập và gắn vào phiên, Authorization Server đưa nguyên giá trị đó vào claim `nonce` bên trong ID Token để Client kiểm tra khớp nhằm ngăn phát lại ID Token cũ.
  - **Xác minh khóa công khai qua `jwks_uri`:**
    - Client tải tập khóa công khai từ đường dẫn `jwks_uri` khai báo trong tài liệu cấu hình cố định của Identity Provider (`/.well-known/openid-configuration`), tra khóa theo `kid`, tuyệt đối không tự tải khóa từ URL nằm trong header `jku` hoặc `x5u` do chính token mang tới (`V9.1.3`).

### 2.6 Xác thực đa yếu tố

- Mật khẩu đơn lẻ dù dài vẫn dễ bị lộ qua trang giả mạo hoặc tái sử dụng mật khẩu, nên hệ thống cần bổ sung **Multi-Factor Authentication (MFA)**.
- **So sánh mức chống tấn công của các phương thức MFA (`NIST SP 800-63-4`):**
  - **SMS OTP:**
    - Dễ bị đánh chặn qua tấn công hoán đổi SIM (SIM swapping), chuyển tiếp tin nhắn hoặc bị nạn nhân nhập trực tiếp vào trang phishing.
  - **TOTP (ứng dụng Authenticator 6 chữ số):**
    - Loại bỏ rủi ro mạng viễn thông, nhưng vẫn bị đánh lừa bởi reverse-proxy phishing thời gian thực (Adversary-in-the-Middle) khi kẻ tấn công chuyển tiếp tức thì mã OTP vừa nhập lên máy chủ thật.
  - **Phishing-Resistant MFA (FIDO2 / WebAuthn / Passkeys):**
    - Dựa trên mật mã khóa công khai nơi khóa bí mật nằm an toàn trong thiết bị hoặc trình quản lý mật khẩu hỗ trợ **synced passkeys**.
    - Trình duyệt tự gắn chặt thử thách ký số với **origin** cùng **Relying Party ID (`rpId`)** của trang web thật, nên khi người dùng mở nhầm tên miền giả mạo giống hệt giao diện gốc, thiết bị xác thực từ chối ký phản hồi.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Ứng dụng thử nghiệm cục bộ tại `http://127.0.0.1:3101` cấp cookie phiên thiếu cờ `HttpOnly`, `Secure`, `SameSite`.
  - Endpoint đăng nhập tái sử dụng lại giá trị `sid` do client gửi sẵn trong header `Cookie` thay vì cấp mới.
  - Hàm xác minh JWT tin vào trường `header.alg` từ token hoặc chấp nhận `alg: "none"`, không kiểm tra `iss`, `aud`, `exp`.
  - Máy chủ OAuth bỏ qua PKCE và kiểm tra `redirect_uri` bằng hàm so khớp tiền tố lỏng.
- **Trình tự minh họa trên môi trường cục bộ (`127.0.0.1:3101`):**
  1. **Kiểm tra cookie yếu cùng Session Fixation (`CWE-614`, `CWE-384`):**
     - Client gửi request đăng nhập tới `http://127.0.0.1:3101/api/login` kèm một `sid` định sẵn trong header `Cookie`:

     ```bash
     curl -i -X POST http://127.0.0.1:3101/api/login \
       -H "Content-Type: application/json" \
       -H "Cookie: sid=demo-fixed-session-id" \
       -d '{"username":"alice","password":"CorrectHorseBatteryStaple2026"}'
     ```

     - Server lỗi giữ nguyên `sid=demo-fixed-session-id`, gắn tài khoản `alice` vào đúng mã phiên đó rồi trả `Set-Cookie: sid=demo-fixed-session-id; Path=/` thiếu toàn bộ `HttpOnly`, `Secure`, `SameSite`.
     - Kết quả là bất kỳ script nào chạy trên trang đều đọc được `sid` qua `document.cookie`, đồng thời bên đã biết `demo-fixed-session-id` trước đó lập tức kế thừa phiên đăng nhập hợp lệ.
  2. **Bỏ qua xác minh chữ ký JWT qua `alg: "none"` cùng Algorithm Confusion (`CWE-347`):**
     - Khi hàm xác minh đọc `header.alg` trực tiếp từ token, chuỗi JWT giả tạo mang header `{"alg":"none","typ":"JWT"}` cùng payload `{"sub":"admin","role":"admin"}` (phần chữ ký bỏ trống) gửi tới `http://127.0.0.1:3101/api/me` được server lỗi chấp nhận mà không hề xác minh chữ ký mật mã.
     - Ở biến thể **Algorithm Confusion (`RS256` → `HS256`)**, nếu thư viện nhận khóa công khai RSA làm tham số khóa chung mà không ghim `algorithms: ["RS256"]`, token đổi header sang `HS256` rồi tính mã HMAC bằng chính nội dung public key sẽ qua mặt bước xác minh.
  3. **Chiếm đoạt OAuth Authorization Code khi thiếu PKCE:**
     - Nếu luồng OAuth không bắt buộc `code_challenge` (`PKCE`) đồng thời chỉ kiểm tra `redirect_uri` lỏng lẻo, mã `code` xuất hiện trên URL chuyển hướng bị rò rỉ sang một điểm cuối chuyển tiếp mở (open redirect) vẫn có thể gửi tới `/oauth/token` để đổi trực tiếp thành Access Token vì server không yêu cầu chứng minh `code_verifier`.
- **Kỹ thuật vượt bộ lọc yếu:**
  - **Dùng `jwt.decode()` thay vì `jwt.verify()`:**
    - Hàm `decode()` chỉ giải mã `Base64URL` thành JSON để xem cấu trúc, hoàn toàn bỏ qua bước kiểm tra chữ ký mật mã cùng thời hạn `exp`.
  - **Kiểm tra `redirect_uri` bằng `startsWith()` hoặc regex không neo chặt:**
    - Chuỗi `https://app.example.com.attacker.example.org/callback` vẫn khớp điều kiện `uri.startsWith("https://app.example.com")`, tạo khe hở đánh cắp mã ủy quyền OAuth.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = 3101;
const HOST = "127.0.0.1";
const WEAK_JWT_SECRET = "demo-hmac-secret";
const sessions = new Map();

function parseCookies(cookieHeader = "") {
  const cookies = {};
  for (const part of cookieHeader.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key) {
      cookies[key] = rest.join("=");
    }
  }
  return cookies;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
    });
    req.on("end", () => resolve(raw));
    req.on("error", reject);
  });
}

// Lỗi 3: Tin trực tiếp trường alg trong header JWT, chấp nhận alg: "none", không kiểm tra iss/aud/exp
function verifyJwtInsecure(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  const header = JSON.parse(Buffer.from(encodedHeader, "base64url").toString("utf8"));
  const payload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));

  if (header.alg === "none") {
    return payload;
  }

  if (header.alg === "HS256") {
    const expected = crypto
      .createHmac("sha256", WEAK_JWT_SECRET)
      .update(`${encodedHeader}.${encodedPayload}`)
      .digest("base64url");
    if (encodedSignature === expected) {
      return payload;
    }
  }

  return null;
}

const server = http.createServer(async (req, res) => {
  if (req.url === "/api/login" && req.method === "POST") {
    const raw = await readBody(req);
    const { username, password } = JSON.parse(raw || "{}");
    if (username !== "alice" || password !== "CorrectHorseBatteryStaple2026") {
      res.writeHead(401, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Invalid credentials" }));
      return;
    }

    // Lỗi 1: Tái sử dụng sid do client gửi sẵn (Session Fixation)
    const cookies = parseCookies(req.headers.cookie);
    const sid = cookies.sid || crypto.randomBytes(8).toString("hex");
    sessions.set(sid, { username, role: "member" });

    // Lỗi 2: Thiếu HttpOnly, Secure, SameSite và không có tiền tố __Host-
    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Set-Cookie": `sid=${sid}; Path=/`
    });
    res.end(JSON.stringify({ status: "logged_in", sid }));
    return;
  }

  if (req.url === "/api/me" && req.method === "GET") {
    const authHeader = req.headers.authorization || "";
    if (authHeader.startsWith("Bearer ")) {
      const claims = verifyJwtInsecure(authHeader.slice(7).trim());
      if (claims) {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ authType: "jwt", user: claims }));
        return;
      }
    }

    const cookies = parseCookies(req.headers.cookie);
    const session = cookies.sid ? sessions.get(cookies.sid) : null;
    if (session) {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ authType: "session", user: session }));
      return;
    }

    res.writeHead(401, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ error: "Unauthorized" }));
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, HOST, () => {
  console.log(`Vulnerable Auth demo listening on http://${HOST}:${PORT}`);
});
```

- **Nguyên nhân gây lỗi:**
  - Dòng `const sid = cookies.sid || crypto.randomBytes(8).toString("hex")` vừa tin `sid` từ phía client gây Session Fixation (`CWE-384`), vừa chỉ tạo 64 bit entropy (dưới chuẩn tối thiểu 128 bit).
  - Header `Set-Cookie: sid=${sid}; Path=/` bỏ trống toàn bộ cờ bảo vệ `HttpOnly`, `Secure`, `SameSite` cùng tiền tố `__Host-`, đồng thời trả thẳng `sid` trong response body.
  - Hàm `verifyJwtInsecure` phân nhánh theo `header.alg` của dữ liệu không tin cậy, chấp nhận `alg: "none"`, so sánh chữ ký bằng `===` thay vì hằng thời gian và không kiểm tra `iss`, `aud`, `exp`, `nbf`.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = 3101;
const HOST = "127.0.0.1";
const SESSION_IDLE_MS = 30 * 60 * 1000;
const SESSION_ABSOLUTE_MS = 8 * 60 * 60 * 1000;
const EXPECTED_ISSUER = "https://auth.example.com";
const EXPECTED_AUDIENCE = "api://orders-service";
const ALLOWED_REDIRECT_URIS = new Set(["https://app.example.com/oauth/callback"]);

// Demo tự sinh cặp khóa RSA-3072 đạt ngưỡng 128-bit (ASVS 5.0 V11.2.3); production nạp khóa từ KMS/JWKS tin cậy
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 3072
});

const sessions = new Map();

function parseCookies(cookieHeader = "") {
  const cookies = {};
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const key = part.slice(0, idx).trim();
      const value = part.slice(idx + 1).trim();
      cookies[key] = value;
    }
  }
  return cookies;
}

function readJsonBody(req, maxBytes = 4096) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) {
        return;
      }
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        req.resume();
        reject(new Error("PAYLOAD_TOO_LARGE"));
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) {
        return;
      }
      settled = true;
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        const parsed = text ? JSON.parse(text) : {};
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(new Error("INVALID_JSON"));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });

    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders
  });
  res.end(JSON.stringify(payload));
}

function signJwtRS256(claims) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT", kid: "demo-rsa-2026" };
  const payload = {
    iss: EXPECTED_ISSUER,
    aud: EXPECTED_AUDIENCE,
    iat: now,
    nbf: now,
    exp: now + 900,
    jti: crypto.randomUUID(),
    ...claims
  };
  const encodedHeader = Buffer.from(JSON.stringify(header)).toString("base64url");
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = crypto
    .sign("RSA-SHA256", Buffer.from(signingInput), privateKey)
    .toString("base64url");
  return `${signingInput}.${signature}`;
}

// Ghim cứng thuật toán RS256 phía server cùng xác minh đầy đủ chữ ký và claims
function verifyJwtRS256(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  if (!encodedHeader || !encodedPayload || !encodedSignature) {
    return null;
  }
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(encodedHeader, "base64url").toString("utf8"));
    payload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
  } catch {
    return null;
  }

  if (
    !header ||
    typeof header !== "object" ||
    Array.isArray(header) ||
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    return null;
  }

  if (header.alg !== "RS256" || header.typ !== "JWT") {
    return null;
  }

  const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`);
  const signatureBuf = Buffer.from(encodedSignature, "base64url");
  const isValidSig = crypto.verify("RSA-SHA256", signingInput, publicKey, signatureBuf);
  if (!isValidSig) {
    return null;
  }

  const now = Math.floor(Date.now() / 1000);
  if (payload.iss !== EXPECTED_ISSUER || payload.aud !== EXPECTED_AUDIENCE) {
    return null;
  }
  if (typeof payload.exp !== "number" || now >= payload.exp) {
    return null;
  }
  if (typeof payload.nbf !== "number" || now < payload.nbf) {
    return null;
  }
  return payload;
}

// Helper tạo cặp PKCE (S256) cùng state tuân thủ RFC 7636 và RFC 9700
function createOAuthPkceParams(redirectUri) {
  if (!ALLOWED_REDIRECT_URIS.has(redirectUri)) {
    throw new Error("UNREGISTERED_REDIRECT_URI");
  }
  const state = crypto.randomBytes(32).toString("base64url");
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier)
    .digest("base64url");

  return {
    state,
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
    redirectUri
  };
}

function getValidSession(sid) {
  if (!sid || !sessions.has(sid)) {
    return null;
  }
  const record = sessions.get(sid);
  const now = Date.now();
  const idleExpired = now - record.lastActivityAt > SESSION_IDLE_MS;
  const absoluteExpired = now - record.createdAt > SESSION_ABSOLUTE_MS;
  if (idleExpired || absoluteExpired) {
    sessions.delete(sid);
    return null;
  }
  record.lastActivityAt = now;
  return record;
}

const server = http.createServer(async (req, res) => {
  if (req.url === "/api/login" && req.method === "POST") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      if (err.message === "PAYLOAD_TOO_LARGE") {
        sendJson(res, 413, { error: "Payload too large" }, { Connection: "close" });
        return;
      }
      sendJson(res, 400, { error: "Invalid request body" });
      return;
    }

    // Mẫu tối giản tập trung vào Cookie/Session/JWT; production bắt buộc băm mật khẩu bằng Argon2id cùng timingSafeEqual (xem 04_cryptography.md)
    if (body.username !== "alice" || body.password !== "CorrectHorseBatteryStaple2026") {
      sendJson(res, 401, { error: "Invalid credentials" });
      return;
    }

    // Xóa mọi sid cũ client gửi lên rồi cấp sid mới 256-bit (chống Session Fixation)
    const cookies = parseCookies(req.headers.cookie);
    if (cookies["__Host-sid"]) {
      sessions.delete(cookies["__Host-sid"]);
    }

    const newSid = crypto.randomBytes(32).toString("hex");
    const now = Date.now();
    sessions.set(newSid, {
      sub: "u-alice-1001",
      role: "member",
      createdAt: now,
      lastActivityAt: now
    });

    const accessToken = signJwtRS256({ sub: "u-alice-1001", role: "member" });
    sendJson(
      res,
      200,
      { status: "logged_in", accessToken },
      {
        "Set-Cookie": `__Host-sid=${newSid}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1800`
      }
    );
    return;
  }

  if (req.url === "/api/logout" && req.method === "POST") {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies["__Host-sid"]) {
      sessions.delete(cookies["__Host-sid"]);
    }
    sendJson(
      res,
      200,
      { status: "logged_out" },
      {
        "Set-Cookie": "__Host-sid=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
      }
    );
    return;
  }

  if (req.url === "/api/me" && req.method === "GET") {
    const authHeader = req.headers.authorization || "";
    if (authHeader.startsWith("Bearer ")) {
      const claims = verifyJwtRS256(authHeader.slice(7).trim());
      if (claims) {
        sendJson(res, 200, { authType: "jwt", sub: claims.sub, role: claims.role });
        return;
      }
      sendJson(res, 401, { error: "Invalid or expired token" });
      return;
    }

    const cookies = parseCookies(req.headers.cookie);
    const session = getValidSession(cookies["__Host-sid"]);
    if (session) {
      sendJson(res, 200, { authType: "session", sub: session.sub, role: session.role });
      return;
    }

    sendJson(res, 401, { error: "Unauthorized" });
    return;
  }

  if (req.url === "/api/oauth/init" && req.method === "GET") {
    const pkce = createOAuthPkceParams("https://app.example.com/oauth/callback");
    sendJson(res, 200, {
      state: pkce.state,
      codeChallenge: pkce.codeChallenge,
      codeChallengeMethod: pkce.codeChallengeMethod,
      redirectUri: pkce.redirectUri
    });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, HOST, () => {
  console.log(`Hardened Auth demo listening on http://${HOST}:${PORT}`);
});
```

- **Giải thích thay đổi:**
  - Endpoint `/api/login` xóa ngay `cookies["__Host-sid"]` cũ (nếu có), sinh mới `newSid` dài 256 bit bằng `crypto.randomBytes(32)` và trả cookie `__Host-sid` mang đủ `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1800` (lưu ý cookie có cờ `Secure` cùng tiền tố `__Host-` yêu cầu môi trường HTTPS trong thực tế sản xuất).
  - Hàm `getValidSession` kiểm tra đồng thời cả **idle timeout** (30 phút) lẫn **absolute timeout** (8 giờ) và endpoint `/api/logout` hủy hẳn bản ghi phiên trên server.
  - Hàm `verifyJwtRS256` khóa chặt `header.alg === "RS256"`, gọi trực tiếp `crypto.verify("RSA-SHA256", ...)` bằng khóa công khai tin cậy rồi kiểm tra đủ `iss`, `aud`, `exp`, `nbf`, loại bỏ hoàn toàn lỗi `alg: "none"` cùng RS256-to-HS256 confusion.
  - Hàm `createOAuthPkceParams` minh họa việc khóa chính xác `redirect_uri` theo `Set`, sinh `state` ngẫu nhiên 256 bit cùng cặp PKCE `S256` tuân thủ `RFC 7636` và `RFC 9700`, không bao giờ trả `codeVerifier` ra phản hồi công khai.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Thiết lập chính sách mật khẩu tuân thủ `NIST SP 800-63-4`: tối thiểu 15 ký tự khi dùng đơn yếu tố (hoặc 8 ký tự kèm MFA), chấp nhận tối thiểu 64 ký tự, cho phép copy-paste, lọc qua danh sách mật khẩu bị lộ, bỏ ép đổi định kỳ.
  - Luôn tái sinh Session ID tại điểm đăng nhập hoặc thay đổi mức quyền, ghim cứng thuật toán xác minh JWT, tách bạch `ID Token` với `Access Token`.
- **Tầng Edge:**
  - Áp dụng **Backend-for-Frontend (BFF) pattern** cho ứng dụng SPA theo khuyến nghị của `RFC 9700`: lưu OAuth Access Token cùng Refresh Token ở tầng BFF phía server, chỉ cấp cookie `__Host-` (`HttpOnly`, `Secure`, `SameSite=Lax`) cho trình duyệt để token không tồn tại trong `localStorage` hay `sessionStorage`.
  - Áp đặt Rate Limiting, giới hạn số lần thử sai theo tài khoản kết hợp IP cùng bộ lọc chống credential stuffing tại API Gateway/WAF cho các endpoint `/login`, `/oauth/token`, `/password-reset`.
- **Tầng Hạ tầng:**
  - Tận dụng dịch vụ quản lý danh tính chuyên dụng như [Amazon Cognito](../../../aws/output/cognito/01_tong_quan.md) (User Pools chuẩn OAuth 2.0/OIDC hỗ trợ xoay vòng Refresh Token, phân phối `jwks_uri`, tích hợp MFA/Passkeys) thay vì tự triển khai toàn bộ Authorization Server thủ công.
  - Lưu trữ khóa ký JWT private key trong HSM hoặc KMS, thiết lập quy trình luân chuyển cặp khóa theo `kid` định kỳ không gây gián đoạn phiên hợp lệ.
- **Tầng CI/CD:**
  - Viết custom Semgrep rule chặn sử dụng `jwt.decode()` trong luồng kiểm tra quyền, chặn gọi hàm xác minh JWT không truyền tùy chọn `algorithms`, đồng thời cảnh báo mọi lệnh thiết lập cookie phiên thiếu `httpOnly` hoặc `secure`.
  - Chạy bộ unit test âm tính tự động trên mỗi Pull Request: xác nhận server từ chối JWT mang `alg: "none"`, từ chối token đổi sang `HS256`, từ chối token hết hạn `exp`, và xác nhận Session ID thay đổi sau khi đăng nhập.

## 7. Checklist kiểm tra

- **Cấu hình Cookie phiên chuẩn (`ASVS 5.0 V3.3.1`, `V3.3.2`, `V3.3.3`, `V3.3.4`):**
  - Mọi cookie phiên đều có `HttpOnly` (`V3.3.4`), `Secure` (`V3.3.1`), `SameSite=Lax` hoặc `Strict` (`V3.3.2`) cùng tiền tố `__Host-` (`V3.3.3`, chỉ chuyển sang `__Secure-` khi bắt buộc chia sẻ đa host).
- **Chính sách mật khẩu hiện đại (`ASVS 5.0 V6.2`, `NIST SP 800-63-4`):**
  - Đáp ứng ngưỡng tối thiểu 15 ký tự cho SFA (8 ký tự kèm MFA), hỗ trợ tối thiểu 64 ký tự, cho phép dán mật khẩu, kiểm tra blocklist mật khẩu lộ và không áp đặt quy tắc composition hay đổi mật khẩu theo chu kỳ.
- **Khởi tạo cùng tái sinh Session an toàn (`ASVS 5.0 V7.2`):**
  - Sinh opaque Session ID bằng CSPRNG tối thiểu 128 bit entropy (khuyến nghị 256 bit) và luôn tạo Session ID mới sau đăng nhập hoặc nâng quyền.
- **Vòng đời cùng hủy phiên phía server (`ASVS 5.0 V7.3.1`, `V7.3.2`, `V7.4.1`):**
  - Áp dụng cả idle timeout (`V7.3.1`) lẫn absolute timeout (`V7.3.2`) và xóa hoàn toàn bản ghi phiên trên server khi đăng xuất hoặc đổi mật khẩu (`V7.4.1`).
- **Xác minh chữ ký JWT chặt chẽ (`ASVS 5.0 V9.1.1`–`V9.1.3`, `RFC 8725`):**
  - Xác minh chữ ký/MAC (`V9.1.1`), ghim cứng danh sách thuật toán cho phép phía server (`RS256`, `ES256`, `EdDSA`) cùng từ chối `alg: "none"` (`V9.1.2`), chỉ dùng khóa tin cậy gắn theo issuer và cấm tải khóa từ `jku`/`x5u` (`V9.1.3`).
- **Kiểm tra đầy đủ JWT claims (`ASVS 5.0 V9.2.1`–`V9.2.3`):**
  - Xác thực thời điểm hiệu lực `nbf` đến `exp` (`V9.2.1`), tách đúng loại token (`V9.2.2`), kiểm tra khớp `aud` cùng `iss` (`V9.2.3`) và dùng Access Token ngắn hạn kèm Refresh Token Rotation.
- **Tuân thủ chuẩn OAuth 2.0 hiện hành (`ASVS 5.0 V10.1`, `V10.2.1`, `V10.4.1`, `RFC 9700`):**
  - Chỉ dùng Authorization Code + PKCE (`S256`) kèm `state` (`V10.2.1`), so khớp chính xác `redirect_uri` (`V10.4.1`), loại bỏ Implicit/ROPC và cấm truyền bearer token trong URL query string.
- **Tách bạch OIDC cùng MFA chống Phishing (`ASVS 5.0 V9.2.2`, `V10.3`, `V10.5.1`, `NIST SP 800-63-4`):**
  - Resource Server từ chối `ID Token` (`V10.3`), OIDC Client kiểm tra `nonce` cùng xác minh chữ ký qua `jwks_uri` tin cậy (`V10.5.1`) và triển khai Passkeys/WebAuthn cho các tài khoản đặc quyền.

### Tài liệu tham khảo

- [NIST SP 800-63-4 — Digital Identity Guidelines](https://csrc.nist.gov/pubs/sp/800/63/4/final)
- [NIST SP 800-63B-4 — Authentication and Authenticator Management](https://csrc.nist.gov/pubs/sp/800/63/b/4/final)
- [RFC 7519 — JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 8725 — JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 7636 — Proof Key for Code Exchange (PKCE)](https://www.rfc-editor.org/rfc/rfc7636)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700)
- [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449)
- [RFC 8705 — OAuth 2.0 Mutual-TLS Client Authentication](https://www.rfc-editor.org/rfc/rfc8705)
- [IETF Draft — Cookies: HTTP State Management Mechanism (RFC 6265bis)](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/)
- [IETF Draft — The OAuth 2.1 Authorization Framework](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [CWE-287 — Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-347 — Improper Verification of Cryptographic Signature](https://cwe.mitre.org/data/definitions/347.html)
- [CWE-384 — Session Fixation](https://cwe.mitre.org/data/definitions/384.html)
- [CWE-614 — Sensitive Cookie in HTTPS Session Without Secure Attribute](https://cwe.mitre.org/data/definitions/614.html)

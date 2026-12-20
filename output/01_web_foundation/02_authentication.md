# Cơ chế xác thực

---

## 1. Khái niệm

- **Hiểu đơn giản là:** **Authentication** *(xác thực)* trả lời câu hỏi "bạn là ai", còn **Authorization** *(phân quyền)* trả lời câu hỏi "sau khi biết bạn là ai rồi thì bạn được phép làm gì".
- Giao thức HTTP có tính **stateless** *(không lưu trạng thái phiên giữa các request)*: mỗi request gửi tới server hoàn toàn độc lập và server không tự nhớ người dùng đã đăng nhập ở request trước.
- Để duy trì trạng thái đăng nhập mà không bắt người dùng nhập lại mật khẩu trên mọi thao tác, ứng dụng phát hành một **Cookie phiên** (gắn với **Session** trên server) hoặc **Token** (như **JWT**) ngay sau khi xác thực thành công.
- **Ví dụ thực tế nhanh:**
  - Bạn nhập mật khẩu hoặc quét Passkey một lần tại `POST /api/login`, server kiểm tra hợp lệ rồi cấp cookie `__Host-sid` hoặc chuỗi JWT.
  - Ở mọi request kế tiếp như xem giỏ hàng, cập nhật địa chỉ hay thanh toán, trình duyệt tự gửi kèm mã định danh đó để backend nhận diện đúng tài khoản đang thao tác.
- **Chính sách mật khẩu hiện đại theo `NIST SP 800-63-4` (ban hành chính thức ngày 31/07/2025):**
  - Ép người dùng đặt mật khẩu ngắn nhưng nhiều ký tự đặc biệt thường phản tác dụng, vì con người chọn khuôn mẫu quen thuộc mà công cụ dò mật khẩu đoán rất nhanh.
  - Ví dụ `P@ssw0rd1!` chỉ dài 10 ký tự và tuân theo quy luật thay thế phổ biến (`a` thành `@`, `o` thành `0`), trong khi cụm mật khẩu dài (**passphrase**) như `hom-nay-troi-mua-to-o-tokyo` dài 27 ký tự vừa dễ nhớ vừa có không gian tổ hợp lớn hơn hàng tỷ lần.
  - **Các quy định cốt lõi:**
    - Yêu cầu tối thiểu **15 ký tự** cho **SFA** *(Single-Factor Authentication — xác thực đơn yếu tố chỉ dùng mật khẩu)* hoặc tối thiểu **8 ký tự** khi kết hợp **MFA** *(Multi-Factor Authentication — xác thực đa yếu tố)*.
    - Hỗ trợ mật khẩu dài tối thiểu **64 ký tự** cùng thao tác dán (**copy-paste**) từ trình quản lý mật khẩu.
    - Bỏ **composition rules** *(quy tắc bắt buộc trộn chữ hoa, chữ thường, số, ký tự đặc biệt)* và cấm ép đổi mật khẩu định kỳ khi không có dấu hiệu rò rỉ.
    - Bắt buộc lọc mật khẩu mới qua **breach blocklist** *(danh sách mật khẩu đã bị lộ trên Internet)* và chính thức hỗ trợ **synced passkeys** *(Passkey đồng bộ mã hóa giữa nhiều thiết bị của cùng người dùng)*.
- **Tác động thực tế khi làm sai:**
  - Kẻ tấn công chiếm đoạt trọn tài khoản (**account takeover**) thông qua đánh cắp cookie phiên, gài trước Session ID hoặc giả mạo chữ ký JWT để leo lên quyền quản trị.
  - Lộ mã ủy quyền OAuth hoặc nhầm lẫn giữa loại token khiến kẻ tấn công truy cập trái phép vào toàn bộ API dữ liệu phía sau.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A07:2025` — Authentication Failures), `OWASP ASVS 5.0` (`V3.3`, `V6.2`, `V7.2`–`V7.4`, `V9.1`–`V9.2`, `V10.1`–`V10.5`), `NIST SP 800-63-4` (31/07/2025), `RFC 6265bis`, `RFC 7519`, `RFC 8725`, `RFC 7636`, `RFC 9700`, `RFC 9449`, `RFC 8705`, `CWE-287`, `CWE-347`, `CWE-384`, `CWE-614`.
  - Lưu ý trạng thái chuẩn: `OAuth 2.1` hiện vẫn ở giai đoạn **IETF Internet-Draft**, nên các hệ thống production đối chiếu trực tiếp theo chuẩn chính thức `RFC 9700`.

## 2. Cơ chế hoạt động

### 2.1 Cookie bảo mật

- **Vấn đề cần giải quyết:**
  - Trình duyệt cần một ngăn lưu mã phiên và tự động gửi lại cho đúng máy chủ phát hành ở những request kế tiếp, đồng thời ngăn mã JavaScript độc hại trên trang, mạng Wi-Fi không mã hóa hay trang web lạ khác đọc trộm hoặc lợi dụng cookie đó.
- **Cách hoạt động từng bước:**
  - Khi đăng nhập thành công, server gửi header `Set-Cookie` chứa mã phiên đi kèm các thuộc tính kiểm soát bảo mật của trình duyệt (`HttpOnly`, `Secure`, `SameSite`, `Path`, `Max-Age`) cùng tiền tố tên cookie (`__Host-` hoặc `__Secure-`).
  - **Các cơ chế bảo vệ bắt buộc trên cookie phiên:**
    - `HttpOnly`:
      - Ẩn hoàn toàn cookie khỏi JavaScript (`document.cookie`), ngăn mã XSS chạy trên trang đọc trộm mã phiên gửi ra ngoài.
    - `Secure`:
      - Bắt buộc trình duyệt chỉ gửi cookie qua kết nối HTTPS đã mã hóa TLS, tránh rò rỉ dạng chữ thường nếu người dùng truy cập nhầm liên kết `http://`.
    - `SameSite` *(kiểm soát việc gửi cookie trong ngữ cảnh cross-site từ trang khác)*:
      - Với tình huống người dùng mở email ở `https://mail.example.org` rồi bấm liên kết `GET` tới `https://shop.example.com/orders`, `SameSite=Lax` vẫn gửi cookie để mở thẳng trang đơn hàng, còn `SameSite=Strict` chặn gửi nên bắt đăng nhập lại.
      - Với tình huống trang độc hại `https://promo.example.org` tự nộp ngầm form `POST` sang `https://shop.example.com/api/transfer`, cả `SameSite=Lax` lẫn `SameSite=Strict` đều không gửi cookie, chặn đứng giả mạo yêu cầu (CSRF).
      - Chỉ dùng `SameSite=None` khi kiến trúc thật sự cần chia sẻ cross-site (như **SSO** *(Single Sign-On — đăng nhập một lần cho nhiều hệ thống)*) và bắt buộc đi kèm `Secure`.
    - **Host-Only Cookie (bỏ thuộc tính `Domain`) cùng tiền tố `__Host-`:**
      - Nếu đặt `Domain=.example.com`, cookie phiên bị gửi sang cả subdomain cũ như `blog.example.com` dễ bị chiếm quyền đọc trộm hoặc ghi đè phiên của ứng dụng chính.
      - Tiền tố `__Host-` buộc trình duyệt chỉ lưu cookie khi đủ 4 điều kiện: có cờ `Secure`, có `Path=/`, không khai báo `Domain`, và được thiết lập qua HTTPS.
      - Chỉ dùng tiền tố `__Secure-` (chỉ yêu cầu `Secure` qua HTTPS) khi bắt buộc chia sẻ cookie giữa nhiều host, và cân nhắc thuộc tính `Partitioned` *(CHIPS — tách riêng kho lưu cookie theo từng trang web cấp cao nhất)* cho widget bên thứ ba nhúng qua `<iframe>`.
- **Ví dụ minh họa cụ thể:**
  - Dòng header `Set-Cookie` thô do server `https://app.example.com` trả về ngay sau khi đăng nhập thành công:

```http
Set-Cookie: __Host-sid=a9f3c2e17b84d09f6a5e1c3b7d9e2f4a; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1800
```

  - **Chú thích từng thành phần trong dòng `Set-Cookie` trên:**
    - `__Host-sid=a9f3c2e17b84d09f6a5e1c3b7d9e2f4a`:
      - Khóa cứng cookie phiên vào đúng một host duy nhất `app.example.com`, ngăn subdomain khác ghi đè.
    - `HttpOnly`:
      - Chặn mọi lệnh JavaScript đọc giá trị cookie qua `document.cookie`.
    - `Secure`:
      - Chỉ truyền cookie qua kênh HTTPS đã mã hóa TLS.
    - `SameSite=Lax`:
      - Chặn gửi cookie trong form `POST` từ trang web lạ nhưng vẫn giữ trải nghiệm khi bấm liên kết `GET` từ email.
    - `Path=/`:
      - Gửi cookie thống nhất cho toàn bộ đường dẫn trên `app.example.com`.
    - `Max-Age=1800`:
      - Đặt tuổi thọ cookie tối đa là 1800 giây (30 phút) trên trình duyệt.
  - Ở request tiếp theo tới cùng host, trình duyệt tự động gắn lại cookie đó:

```http
GET /api/me HTTP/1.1
Host: app.example.com
Cookie: __Host-sid=a9f3c2e17b84d09f6a5e1c3b7d9e2f4a
```

### 2.2 Session quản lý trạng thái

- **Vấn đề cần giải quyết:**
  - Nếu lưu thẳng quyền hạn (như `role=admin`) vào cookie ở trình duyệt, người dùng có thể tự sửa đổi giá trị, đồng thời khi bấm đăng xuất server không thể hủy ngay hiệu lực của phiên đang tồn tại.
- **Cách hoạt động từng bước:**
  - Trong mô hình **stateful session**, server lưu toàn bộ trạng thái đăng nhập trong kho tập trung phía backend (như Redis hoặc PostgreSQL) và chỉ trao cho trình duyệt một **opaque Session ID** *(chuỗi định danh ngẫu nhiên vô nghĩa không mang bất kỳ thông tin người dùng nào bên trong)*.
  - **Sinh mã với entropy cao bằng CSPRNG:**
    - **Entropy** *(độ ngẫu nhiên mật mã quyết định mức độ khó đoán của chuỗi)* phải đạt tối thiểu 128 bit (khuyến nghị 256 bit).
    - Server phải sinh Session ID bằng **CSPRNG** *(Cryptographically Secure Pseudo-Random Number Generator — bộ sinh số ngẫu nhiên an toàn mật mã)* như `crypto.randomBytes(32)`, tuyệt đối không suy từ `userId`, email hay thời gian hiện tại.
  - **Chống Session Fixation *(tấn công cố định mã phiên trước khi nạn nhân đăng nhập)*:**
    - Nếu server giữ nguyên `sid` do trình duyệt gửi sẵn trước lúc đăng nhập, kẻ tấn công có thể gài trước `sid=FIXED123` vào máy nạn nhân, chờ nạn nhân đăng nhập thành công rồi dùng chính `sid=FIXED123` đó truy cập thẳng vào tài khoản nạn nhân.
    - Để chặn triệt để, server phải xóa bản ghi phiên cũ và cấp mới hoàn toàn một Session ID 256-bit ngay tại thời điểm đăng nhập, đổi mật khẩu hoặc nâng quyền.
  - **Kiểm soát hết hạn cùng thu hồi tức thì:**
    - Áp dụng đồng thời **idle timeout** *(hết hạn sau khoảng thời gian không thao tác, ví dụ 15–30 phút tính theo `lastActivityAt`)* cùng **absolute timeout** *(hết hạn tuyệt đối sau 8–24 giờ tính từ `createdAt` bất kể có hoạt động hay không)*.
    - Khi người dùng đăng xuất hoặc bị khóa tài khoản, server phải xóa ngay khóa phiên trong Redis/DB chứ không chỉ xóa cookie ở trình duyệt.
- **Ví dụ minh họa cụ thể:**
  - **Phía trình duyệt** chỉ giữ một chuỗi định danh vô nghĩa trong header `Cookie`:

```http
Cookie: __Host-sid=7f9a4c1e8b2d0a5f3e6c9b1d4a7e2f8c5b0d3a6e9c2f5a8b1d4e7c0a3f6b9e2d
```

  - **Phía server (Redis)** ánh xạ key `session:7f9a4c1e...` sang đối tượng JSON chứa thông tin tài khoản cùng hai mốc thời gian kiểm tra hết hạn:

```json
{
  "sub": "u-alice-1001",
  "role": "member",
  "createdAt": 1770000000000,
  "lastActivityAt": 1770000600000
}
```

### 2.3 JSON Web Token

- **Vấn đề cần giải quyết:**
  - Ở hệ thống phân tán gồm nhiều microservice, việc mọi API con đều phải gọi ngược về Redis kiểm tra Session ID trên mỗi request tạo điểm nghẽn kết nối.
  - **JWT** *(JSON Web Token)* giải quyết bằng cách đóng gói thông tin người dùng kèm chữ ký mật mã thành token tự chứa để mỗi API xác minh trực tiếp theo mô hình **stateless** *(không cần tra cứu kho phiên trên server ở từng request)*.
- **Cách hoạt động từng bước:**
  - Một chuỗi JWT gồm 3 phần `Header.Payload.Signature` được mã hóa bằng **Base64URL** *(kiểu chuyển đổi dữ liệu sang chuỗi ký tự an toàn cho URL, hoàn toàn không phải mã hóa bí mật)* và nối với nhau bằng hai dấu chấm (`.`).
  - **Chọn thuật toán ký số phù hợp kiến trúc:**
    - **Đối xứng (`HS256` — HMAC-SHA256):**
      - Hệ thống dùng chung một chuỗi bí mật cho cả ký lẫn xác minh, chỉ phù hợp kiến trúc khép kín vì chỉ cần 1 dịch vụ lộ secret là kẻ tấn công giả mạo được token cho toàn bộ hệ thống.
    - **Bất đối xứng (`RS256` / `ES256` / `EdDSA`):**
      - Chỉ Auth Server giữ kín **Private Key** để ký, còn mọi Resource API chỉ cần **Public Key** để kiểm tra chữ ký nên dù lộ Public Key cũng không thể tự ký token giả.
  - **Kiểm tra chữ ký trước rồi đối chiếu đầy đủ claims:**
    - Server bắt buộc xác minh chữ ký bằng thuật toán ghim cứng phía server trước khi tin bất kỳ dữ liệu nào trong Payload.
    - Kiểm tra `iss` *(Issuer — máy chủ phát hành)*, `exp` *(Expiration Time — hết hạn)*, `nbf` *(Not Before — thời điểm bắt đầu hiệu lực)*, `sub` *(Subject — định danh tài khoản)*, `jti` *(JWT ID — mã duy nhất chống phát lại)* cùng `aud` *(Audience — dịch vụ đích)*.
    - Nếu dịch vụ `api://billing` quên kiểm tra `aud`, kẻ tấn công có thể lấy token chỉ cấp cho `api://profile` mang sang gọi API thanh toán.
  - **Khắc phục nhược điểm khó thu hồi của token stateless:**
    - Giữ **Access Token** sống thật ngắn (5–15 phút).
    - Cấp kèm **Refresh Token** lưu trạng thái trên server có bật **Refresh Token Rotation** *(xoay vòng Refresh Token: mỗi lần đổi Access Token mới, server cấp một Refresh Token mới và lập tức hủy bản cũ, còn nếu bản cũ bị gửi lại lần nữa thì hủy toàn bộ chuỗi phiên vì token đã bị đánh cắp)*.
- **Ví dụ minh họa cụ thể:**
  - Chuỗi JWT mẫu gồm 3 phần (phần chữ ký rút gọn minh họa để nằm gọn trên 1 dòng):

```text
eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0yMDI2In0.eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1LWFsaWNlLTEwMDEiLCJhdWQiOiJhcGk6Ly9vcmRlcnMiLCJyb2xlIjoibWVtYmVyIiwiaWF0IjoxNzcwMDAwMDAwLCJleHAiOjE3NzAwMDA5MDB9.tuTSxXqAKmHNqm74sVUYumpytKvbmRDkheS5asqbE50
```

  - Giải mã trực tiếp Phần 1 (**Header**) bằng `Base64URL` ra JSON thật:

```json
{
  "alg": "RS256",
  "typ": "JWT",
  "kid": "key-2026"
}
```

  - Giải mã trực tiếp Phần 2 (**Payload**) bằng `Base64URL` ra JSON thật:

```json
{
  "iss": "https://auth.example.com",
  "sub": "u-alice-1001",
  "aud": "api://orders",
  "role": "member",
  "iat": 1770000000,
  "exp": 1770000900
}
```

  - Bất kỳ ai cầm chuỗi JWT trên đều giải mã `Base64URL` ra nguyên văn JSON mà không cần khóa, nên tuyệt đối không đặt mật khẩu hay bí mật vào JWT.
  - Phần 3 (**Signature**) chỉ bảo vệ tính toàn vẹn: nếu ai đó sửa `"role": "member"` thành `"role": "admin"` mà không có Private Key để ký lại thì chữ ký sẽ sai lệch và server từ chối ngay.

### 2.4 Giao thức OAuth 2.0

- **Vấn đề cần giải quyết:**
  - Bạn muốn một ứng dụng đặt lịch (Client App) chỉ đọc danh sách lịch họp trên tài khoản công ty mà không bao giờ phải giao mật khẩu gốc tài khoản cho ứng dụng đó.
  - **OAuth 2.0** là giao thức **ủy quyền** cho phép Authorization Server cấp cho ứng dụng một token giới hạn phạm vi quyền (`scope`, ví dụ `calendar:read`).
- **Cách hoạt động từng bước:**
  - Luồng chuẩn duy nhất cho ứng dụng hướng người dùng hiện nay là **Authorization Code kèm PKCE *(Proof Key for Code Exchange)* (`S256`)** theo chuẩn `RFC 9700`:

```mermaid
sequenceDiagram
    participant User as Browser / User
    participant Client as Client App
    participant AS as Authorization Server
    participant API as Resource API

    User->>Client: 1. Bấm nút đăng nhập
    Note over Client: Sinh state ngẫu nhiên cùng cặp PKCE (code_verifier, code_challenge S256)
    Client-->>User: 2. Redirect tới /authorize (client_id, redirect_uri, state, code_challenge, S256)
    User->>AS: 3. Đăng nhập cùng đồng ý cấp quyền
    AS-->>User: 4. Redirect về đúng redirect_uri (code, state)
    User->>Client: 5. Gửi lại code cùng state
    Note over Client: Đối chiếu state khớp phiên trình duyệt hiện tại
    Client->>AS: 6. POST /oauth/token (code, code_verifier, redirect_uri)
    Note over AS: Tính SHA256(code_verifier) khớp code_challenge
    AS-->>Client: 7. Trả Access Token (+ Refresh Token / ID Token)
    Client->>API: 8. Gọi API kèm Authorization Bearer (hoặc DPoP)
    API-->>Client: 9. Trả dữ liệu tài nguyên hợp lệ
```

  - **Các quy tắc bảo mật bắt buộc theo `RFC 9700`:**
    - Loại bỏ hoàn toàn **Implicit Flow** (trả thẳng Access Token lên URL fragment dễ rò rỉ) cùng **ROPC** (đòi người dùng gõ mật khẩu gốc vào Client App).
    - Bắt buộc **PKCE `S256`** cho mọi loại ứng dụng (SPA, Mobile lẫn Web Backend), so khớp chính xác từng ký tự `redirect_uri` (cấm wildcard hoặc khớp tiền tố) và kiểm tra `state` chống **Login CSRF** *(ép nạn nhân đăng nhập nhầm vào tài khoản của kẻ tấn công)*.
    - Cấm truyền Access Token trên URL query string (`?access_token=...`) vì dễ lộ vào access log, lịch sử trình duyệt cùng header `Referer`.
    - Với hệ thống nhạy cảm cần chống tái sử dụng token bị đánh cắp, áp dụng **sender-constrained tokens** *(token ràng buộc chặt vào khóa mật mã hoặc chứng chỉ của đúng client sở hữu, khiến token bị lộ vẫn vô hiệu khi gọi từ máy khác)* thông qua **DPoP** (`RFC 9449`) hoặc **mTLS** (`RFC 8705`).
- **Ví dụ minh họa cụ thể:**
  - Trước khi chuyển hướng ở Bước 2, Client sinh chuỗi ngẫu nhiên `code_verifier` giữ kín trong phiên rồi tính `code_challenge = Base64URL(SHA-256(code_verifier))`:
    - `code_verifier`: `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`
    - `code_challenge`: `E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM`
  - Request `/authorize` thô do trình duyệt gửi lên Authorization Server ở Bước 2:

```http
GET /authorize?response_type=code&client_id=web-portal&redirect_uri=https%3A%2F%2Fapp.example.com%2Foauth%2Fcallback&scope=calendar%3Aread&state=st_9f3a2c8e1b&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1
Host: auth.example.com
```

  - **Vì sao kẻ tấn công cướp được `code` trên URL chuyển hướng vẫn thất bại:**
    - Khi kẻ tấn công mang `code` vừa đọc trộm gửi lên `POST /oauth/token`, Authorization Server buộc nộp kèm `code_verifier` gốc để đối chiếu `Base64URL(SHA-256(code_verifier))` với `code_challenge` đã nhận ở Bước 2.
    - Vì `SHA-256` là hàm băm một chiều, kẻ tấn công không thể tính ngược ra `code_verifier` từ `code_challenge` công khai trên URL, nên mã `code` bị đánh cắp hoàn toàn vô dụng.

### 2.5 Lớp định danh OpenID Connect

- **Vấn đề cần giải quyết:**
  - OAuth 2.0 chỉ cấp quyền cho ứng dụng gọi API thay người dùng mà không quy định cách truyền đạt danh tính người đăng nhập.
  - **OpenID Connect (OIDC)** bổ sung lớp xác thực danh tính ngay phía trên OAuth 2.0 khi Client yêu cầu phạm vi `scope=openid`.
- **Cách hoạt động từng bước:**
  - Identity Provider phát hành hai token mang mục đích tách biệt: **ID Token** dành riêng cho Client App biết ai vừa đăng nhập, còn **Access Token** dành cho Resource API kiểm tra quyền thao tác dữ liệu.
  - OIDC Client bắt buộc đối chiếu claim `nonce` trong ID Token với chuỗi ngẫu nhiên đã gửi lúc khởi tạo phiên nhằm ngăn phát lại ID Token cũ.
  - Client chỉ nạp khóa công khai xác minh chữ ký từ đường dẫn `jwks_uri` khai báo trong tài liệu cấu hình cố định của Identity Provider (`/.well-known/openid-configuration`), tuyệt đối cấm tải khóa từ header `jku` hay `x5u` do chính token mang theo.
- **Ví dụ minh họa cụ thể:**
  - Đối chiếu trực tiếp hai loại token qua bảng phân biệt cùng dữ liệu JSON thật:

| Tiêu chí | ID Token | Access Token |
| :--- | :--- | :--- |
| **Đối tượng nhận** | Client App (Web/Mobile) | Resource API (`orders-service`) |
| **Giá trị `aud`** | `client_id` của ứng dụng (`web-portal-client`) | Định danh API đích (`api://orders-service`) |
| **Trường đặc trưng** | `email`, `auth_time`, `nonce` | `scope` (`orders:read orders:write`) |
| **Sai lầm nghiêm cấm** | Gửi ID Token vào `Authorization: Bearer` gọi API | Dùng Access Token làm bằng chứng danh tính đăng nhập |

  - **ID Token (JSON Payload thật):**

```json
{
  "iss": "https://auth.example.com",
  "sub": "u-alice-1001",
  "aud": "web-portal-client",
  "email": "alice@example.com",
  "auth_time": 1770000000,
  "nonce": "n-8a7c4e21f9b0",
  "exp": 1770000900
}
```

  - **Access Token (JSON Payload thật):**

```json
{
  "iss": "https://auth.example.com",
  "sub": "u-alice-1001",
  "aud": "api://orders-service",
  "scope": "orders:read orders:write",
  "exp": 1770000900
}
```

### 2.6 Xác thực đa yếu tố

- **Vấn đề cần giải quyết:**
  - Mật khẩu dù dài 25 ký tự vẫn bị lộ ngay lập tức nếu người dùng gõ nhầm vào một trang đăng nhập giả mạo có giao diện giống hệt trang thật.
- **Cách hoạt động từng bước:**
  - Xác thực đa yếu tố yêu cầu người dùng chứng minh thêm yếu tố độc lập với mật khẩu, trong đó mức độ chống giả mạo chia thành 3 nhóm rõ rệt:
    - **SMS OTP:**
      - Mã 6 số gửi qua tin nhắn điện thoại dễ bị chiếm đoạt qua tấn công hoán đổi SIM (SIM swapping) hoặc bị nạn nhân tự nhập vào trang giả.
    - **TOTP *(ứng dụng Authenticator sinh mã 6 chữ số)*:**
      - Cơ chế này loại bỏ rủi ro từ nhà mạng viễn thông nhưng vẫn bị vượt qua bởi tấn công **Adversary-in-the-Middle (AiTM)** *(kẻ tấn công dựng máy chủ reverse-proxy phishing đứng giữa chuyển tiếp dữ liệu đăng nhập theo thời gian thực)*.
    - **FIDO2 / WebAuthn / Passkeys *(MFA chống phishing)*:**
      - Cơ chế này xác thực bằng cặp khóa bất đối xứng trên thiết bị hoặc **synced passkeys**, trong đó trình duyệt tự gắn chặt chữ ký vào tên miền thực đang mở trên thanh địa chỉ (`origin`) và **rpId** *(Relying Party ID — định danh tên miền hợp lệ của dịch vụ mà Passkey được gắn chặt vào)*.
- **Ví dụ minh họa cụ thể:**
  - Giả sử kẻ tấn công dựng trang reverse-proxy phishing tại `https://login-example.org` sao chép 100% giao diện trang thật `https://app.example.com`:
    - **Trường hợp tài khoản dùng TOTP 6 số:**
      - Nạn nhân gõ mật khẩu cùng mã TOTP `482910` vào `https://login-example.org`.
      - Máy chủ reverse proxy chuyển tiếp ngay mật khẩu cùng mã `482910` sang `https://app.example.com` trong chưa đầy 1 giây, nhận về cookie phiên `__Host-sid` hợp lệ và chiếm quyền tài khoản.
    - **Trường hợp tài khoản dùng Passkeys / WebAuthn:**
      - Khi trang giả yêu cầu xác thực Passkey, trình duyệt đối chiếu tên miền đang mở (`login-example.org`) với `rpId` đã đăng ký của Passkey (`app.example.com`).
      - Do khác biệt `origin` cùng `rpId`, trình duyệt và thiết bị từ chối tạo chữ ký số nên trang phishing hoàn toàn không có dữ liệu hợp lệ để chuyển tiếp sang trang thật.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Sandbox cục bộ tại `http://127.0.0.1:3101` không tái sinh `sid` sau khi đăng nhập và bỏ quên cờ `HttpOnly`, `Secure`, `SameSite`.
  - Hàm xác minh JWT tin vào trường `alg` nằm ngay trong header của token chưa được xác thực và cho phép `alg: "none"`.
- **Trình tự khai thác minh họa từng bước (trên sandbox cục bộ `127.0.0.1:3101`):**
  1. **Session Fixation cùng đánh cắp cookie thiếu `HttpOnly`:**
     - **Bước 1:**
       - Client gửi request đăng nhập kèm sẵn một `sid` định trước trong header `Cookie`:

       ```bash
       curl -i -X POST http://127.0.0.1:3101/api/login \
         -H "Content-Type: application/json" \
         -H "Cookie: sid=demo-fixed-session-id" \
         -d '{"username":"alice","password":"CorrectHorseBatteryStaple2026"}'
       ```

     - **Bước 2:**
       - Server lỗi không cấp `sid` mới mà gắn thẳng tài khoản `alice` vào đúng mã `demo-fixed-session-id`, đồng thời trả `Set-Cookie: sid=demo-fixed-session-id; Path=/` thiếu toàn bộ `HttpOnly`, `Secure`, `SameSite`.
     - **Bước 3:**
       - Kẻ tấn công cầm sẵn `demo-fixed-session-id` gọi `GET http://127.0.0.1:3101/api/me` là vào thẳng phiên của `alice`, đồng thời mọi đoạn script lạ chạy trên trang đều đọc được cookie này qua `document.cookie`.
  2. **Giả mạo chữ ký JWT bằng `alg: "none"` cùng biến thể `RS256` sang `HS256`:**
     - **Bước 1:**
       - Kẻ tấn công tự dựng Header cùng Payload giả mạo quyền `admin`:

       ```json
       {
         "alg": "none",
         "typ": "JWT"
       }
       ```

       ```json
       {
         "sub": "admin",
         "role": "admin"
       }
       ```

     - **Bước 2:**
       - Mã hóa hai khối JSON trên bằng `Base64URL`, để trống phần chữ ký sau dấu chấm thứ hai rồi gửi tới sandbox `127.0.0.1:3101/api/me`:

       ```bash
       curl -i http://127.0.0.1:3101/api/me \
         -H "Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9."
       ```

     - **Bước 3:**
       - Do hàm `verifyJwtInsecure` đọc trực tiếp `header.alg` và thấy `"none"` là trả ngay payload không kiểm tra chữ ký, server cấp luôn quyền `admin` cho request giả mạo.
     - **Biến thể Algorithm Confusion (`RS256` sang `HS256`):**
       - Một số hàm xác minh cũ nhận chung 1 tham số `key` cho cả kiểm tra RSA (dùng Public Key vốn công khai) lẫn kiểm tra HMAC (dùng khóa bí mật).
       - Nếu server quên ghim `algorithms: ["RS256"]`, kẻ tấn công tải Public Key công khai của server về, đổi header JWT thành `"alg": "HS256"`, rồi lấy chính nội dung Public Key đó làm chuỗi bí mật để tính chữ ký HMAC.
       - Server đọc thấy `"alg": "HS256"` liền dùng đúng Public Key đó tính lại HMAC, thấy khớp nên chấp nhận token giả.
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - **Dùng `jwt.decode()` thay cho `jwt.verify()`:**
    - Hàm `decode()` chỉ giải mã `Base64URL` sang JSON để xem nội dung, hoàn toàn bỏ qua bước kiểm tra chữ ký mật mã cùng thời hạn `exp`.
  - **Kiểm tra `redirect_uri` bằng `startsWith()`:**
    - Nếu code chỉ kiểm tra `redirectUri.startsWith("https://app.example.com")`, kẻ tấn công truyền `https://app.example.com.attacker.example.org/callback`.
    - Chuỗi vẫn khớp tiền tố nên vượt qua điều kiện kiểm tra, nhưng Authorization Server lại chuyển hướng mã `code` OAuth sang miền kiểm soát bởi kẻ tấn công.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import { json } from "node:stream/consumers";

const WEAK_SECRET = "demo-hmac-secret";
const sessions = new Map();
const getCookie = (req, name) =>
  Object.fromEntries((req.headers.cookie || "").split(";").map((c) => c.trim().split("=")))[name];

// Lỗi 3: Tin trường alg trong header JWT, cho phép alg: "none", không kiểm tra iss/aud/exp
function verifyJwtInsecure(token) {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1]) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    if (header?.alg === "none") return payload;
    if (header?.alg === "HS256") {
      const expected = crypto.createHmac("sha256", WEAK_SECRET).update(`${parts[0]}.${parts[1]}`).digest("base64url");
      if (parts[2] === expected) return payload;
    }
  } catch { return null; }
  return null;
}

const send = (res, code, data, extra = {}) => {
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", ...extra });
  res.end(JSON.stringify(data));
};

http.createServer(async (req, res) => {
  if (req.url === "/api/login" && req.method === "POST") {
    const body = await json(req).catch(() => ({}));
    if (body?.username !== "alice" || body?.password !== "CorrectHorseBatteryStaple2026") {
      return send(res, 401, { error: "Invalid credentials" });
    }
    // Lỗi 1: Tái sử dụng sid client gửi sẵn (Session Fixation) và entropy yếu 64-bit
    const sid = getCookie(req, "sid") || crypto.randomBytes(8).toString("hex");
    sessions.set(sid, { username: "alice", role: "member" });
    // Lỗi 2: Thiếu HttpOnly, Secure, SameSite, tiền tố __Host- và trả lộ sid ra JSON
    return send(res, 200, { status: "logged_in", sid }, { "Set-Cookie": `sid=${sid}; Path=/` });
  }
  if (req.url === "/api/me" && req.method === "GET") {
    const auth = req.headers.authorization || "";
    const claims = auth.startsWith("Bearer ") ? verifyJwtInsecure(auth.slice(7).trim()) : null;
    if (claims) return send(res, 200, { authType: "jwt", user: claims });
    const session = sessions.get(getCookie(req, "sid"));
    return session ? send(res, 200, { authType: "session", user: session }) : send(res, 401, { error: "Unauthorized" });
  }
  return send(res, 404, { error: "Not found" });
}).listen(3101, "127.0.0.1", () => console.log("Vulnerable Auth demo on http://127.0.0.1:3101"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (Session Fixation cùng entropy thấp):**
    - Dòng `const sid = getCookie(req, "sid") || crypto.randomBytes(8).toString("hex")` giữ lại `sid` do client gửi sẵn và chỉ sinh 64 bit entropy khi tạo mới.
  - **Lỗi 2 (Cookie thiếu toàn bộ cờ bảo mật):**
    - `Set-Cookie: sid=${sid}; Path=/` thiếu `HttpOnly`, `Secure`, `SameSite`, tiền tố `__Host-` và trả lộ trực tiếp `sid` trong response body.
  - **Lỗi 3 (Xác minh JWT yếu):**
    - `verifyJwtInsecure` phân nhánh theo `header.alg` không tin cậy, chấp nhận `alg: "none"`, so sánh chữ ký HMAC bằng `===` và bỏ qua toàn bộ kiểm tra `iss`, `aud`, `exp`, `nbf`.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import { json } from "node:stream/consumers";

const CFG = { idleMs: 30 * 60 * 1000, absMs: 8 * 60 * 60 * 1000, iss: "https://auth.example.com", aud: "api://orders-service" };
const REDIRECT_URIS = new Set(["https://app.example.com/oauth/callback"]);
// Demo sinh khóa RSA-3072 (đạt mức 128-bit); production nạp khóa từ KMS/JWKS tin cậy
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
const sessions = new Map();
const isObj = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const getCookie = (req, name) =>
  (req.headers.cookie || "").split(";").map((c) => c.trim()).find((c) => c.startsWith(`${name}=`))?.slice(name.length + 1) ?? null;
const sendJson = (res, status, data, extra = {}) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra });
  res.end(JSON.stringify(data));
};

function signJwtRS256(claims) {
  const now = Math.floor(Date.now() / 1000);
  const h = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "demo-rsa-2026" })).toString("base64url");
  const p = Buffer.from(JSON.stringify({ iss: CFG.iss, aud: CFG.aud, iat: now, nbf: now, exp: now + 900, jti: crypto.randomUUID(), ...claims })).toString("base64url");
  return `${h}.${p}.${crypto.sign("RSA-SHA256", Buffer.from(`${h}.${p}`), privateKey).toString("base64url")}`;
}

// Vá 3: Ghim cứng RS256 phía server, kiểm tra plain object, chữ ký RSA cùng đủ claims iss/aud/exp/nbf
function verifyJwtRS256(token) {
  const [h, p, s, extra] = token.split(".");
  if (!h || !p || !s || extra !== undefined) return null;
  try {
    const header = JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
    if (!isObj(header) || !isObj(payload) || header.alg !== "RS256" || header.typ !== "JWT") return null;
    const ok = crypto.verify("RSA-SHA256", Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, "base64url"));
    const now = Math.floor(Date.now() / 1000);
    if (!ok || payload.iss !== CFG.iss || payload.aud !== CFG.aud) return null;
    return typeof payload.exp === "number" && now < payload.exp && typeof payload.nbf === "number" && now >= payload.nbf ? payload : null;
  } catch { return null; }
}

// Vá 4: So khớp chính xác redirect_uri, sinh state 256-bit cùng cặp PKCE S256
function createOAuthPkceParams(redirectUri) {
  if (!REDIRECT_URIS.has(redirectUri)) throw new Error("UNREGISTERED_REDIRECT_URI");
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  return { state: crypto.randomBytes(32).toString("base64url"), codeVerifier, codeChallenge: crypto.createHash("sha256").update(codeVerifier).digest("base64url"), codeChallengeMethod: "S256", redirectUri };
}

http.createServer(async (req, res) => {
  const { pathname } = new URL(req.url || "/", "http://127.0.0.1:3101");
  if (pathname === "/api/login" && req.method === "POST") {
    const body = await json(req).catch(() => null);
    if (!isObj(body)) return sendJson(res, 400, { error: "Invalid request body" });
    // Demo tối giản; production băm mật khẩu Argon2id kèm timingSafeEqual (xem 04_cryptography.md)
    if (body.username !== "alice" || body.password !== "CorrectHorseBatteryStaple2026") return sendJson(res, 401, { error: "Invalid credentials" });
    // Vá 1: Xóa sid cũ từ client rồi tái sinh mới 256-bit kèm mốc idle/absolute timeout
    sessions.delete(getCookie(req, "__Host-sid"));
    const newSid = crypto.randomBytes(32).toString("hex");
    const now = Date.now();
    sessions.set(newSid, { sub: "u-alice-1001", role: "member", createdAt: now, lastActivityAt: now });
    // Vá 2: Đặt đủ __Host-, HttpOnly, Secure, SameSite=Lax, Path=/, Max-Age và không lộ sid ra JSON
    return sendJson(res, 200, { status: "logged_in", accessToken: signJwtRS256({ sub: "u-alice-1001", role: "member" }) }, {
      "Set-Cookie": `__Host-sid=${newSid}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1800`
    });
  }
  if (pathname === "/api/logout" && req.method === "POST") {
    sessions.delete(getCookie(req, "__Host-sid"));
    return sendJson(res, 200, { status: "logged_out" }, { "Set-Cookie": "__Host-sid=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" });
  }
  if (pathname === "/api/me" && req.method === "GET") {
    const auth = req.headers.authorization || "";
    if (auth.startsWith("Bearer ")) {
      const c = verifyJwtRS256(auth.slice(7).trim());
      return c ? sendJson(res, 200, { authType: "jwt", sub: c.sub, role: c.role }) : sendJson(res, 401, { error: "Invalid or expired token" });
    }
    const sid = getCookie(req, "__Host-sid"), rec = sessions.get(sid), now = Date.now();
    if (!rec || now - rec.lastActivityAt > CFG.idleMs || now - rec.createdAt > CFG.absMs) { sessions.delete(sid); return sendJson(res, 401, { error: "Unauthorized" }); }
    rec.lastActivityAt = now;
    return sendJson(res, 200, { authType: "session", sub: rec.sub, role: rec.role });
  }
  if (pathname === "/api/oauth/init" && req.method === "GET") {
    const { codeVerifier: _, ...pub } = createOAuthPkceParams("https://app.example.com/oauth/callback");
    return sendJson(res, 200, pub);
  }
  return sendJson(res, 404, { error: "Not found" });
}).listen(3101, "127.0.0.1", () => console.log("Hardened Auth demo on http://127.0.0.1:3101"));
```

- **Giải thích thay đổi:**
  - **Chặn Session Fixation cùng kiểm soát vòng đời phiên (Vá 1):**
    - Endpoint `/api/login` xóa `sid` cũ gửi từ client rồi cấp mới `newSid` dài 256 bit bằng `crypto.randomBytes(32)`.
    - Endpoint `/api/me` đối chiếu cả `idleMs` (30 phút) lẫn `absMs` (8 giờ) trước khi cấp quyền, còn `/api/logout` xóa ngay bản ghi phiên phía server.
  - **Cấu hình Cookie phiên đầy đủ cờ bảo vệ (Vá 2):**
    - Gắn đủ `__Host-sid`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, `Max-Age=1800` và loại bỏ `sid` khỏi JSON body (trên môi trường production bắt buộc chạy qua HTTPS để trình duyệt chấp nhận tiền tố `__Host-` cùng cờ `Secure`).
  - **Chặn giả mạo chữ ký JWT (Vá 3):**
    - Hàm `verifyJwtRS256` kiểm tra `header` cùng `payload` là plain object (không crash với `null.null.x`), ghim cứng `RS256`, gọi trực tiếp `crypto.verify("RSA-SHA256", ...)` với khóa công khai RSA-3072 rồi kiểm tra đủ `iss`, `aud`, `exp`, `nbf`.
  - **Chuẩn hóa tham số OAuth 2.0 PKCE (Vá 4):**
    - Hàm `createOAuthPkceParams` so khớp chính xác `redirect_uri` theo `Set`, sinh `state` 256 bit cùng cặp PKCE `S256`, chỉ trả `codeChallenge` ra phản hồi và giữ kín `codeVerifier` phía server.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Áp dụng chính sách mật khẩu `NIST SP 800-63-4` (tối thiểu 15 ký tự cho SFA hoặc 8 ký tự kèm MFA, hỗ trợ ít nhất 64 ký tự cùng copy-paste, lọc blocklist mật khẩu lộ, bỏ ép đổi định kỳ).
  - Tái sinh Session ID ở mọi điểm đăng nhập hoặc thay đổi đặc quyền, ghim cứng thuật toán xác minh JWT, tách bạch hoàn toàn `ID Token` với `Access Token`.
- **Tầng Edge:**
  - Áp dụng **Backend-for-Frontend (BFF) pattern** cho ứng dụng SPA theo khuyến nghị `RFC 9700`:
    - Thay vì lưu OAuth Access Token cùng Refresh Token trong `localStorage` của trình duyệt (rất dễ bị mã XSS đánh cắp), hệ thống đặt một lớp backend mỏng cùng domain với SPA để giữ trọn bộ token ở phía server.
    - Trình duyệt chỉ giữ cookie phiên `__Host-` có cờ `HttpOnly` để giao tiếp với BFF, rồi BFF tự gắn `Authorization: Bearer` chuyển tiếp tới các API phía sau.
  - Bật Rate Limiting cùng chống credential stuffing tại API Gateway/WAF cho các endpoint `/login`, `/oauth/token`, `/password-reset`.
- **Tầng Hạ tầng:**
  - Sử dụng dịch vụ định danh được quản lý như [Amazon Cognito](../../../aws/output/cognito/01_tong_quan.md) (hỗ trợ User Pools chuẩn OAuth 2.0/OIDC, xoay vòng Refresh Token, phân phối `jwks_uri`, tích hợp MFA/Passkeys) thay vì tự viết lại toàn bộ Authorization Server từ đầu.
  - Bảo vệ private key ký JWT bên trong KMS/HSM và định kỳ luân chuyển cặp khóa theo `kid` mà không làm gián đoạn phiên đang hoạt động.
- **Tầng CI/CD:**
  - Tạo custom Semgrep rule chặn `jwt.decode()` trong luồng kiểm tra quyền, chặn gọi hàm xác minh JWT thiếu tham số `algorithms`, đồng thời cảnh báo mọi dòng thiết lập cookie phiên thiếu `httpOnly` hay `secure`.
  - Bổ sung unit test âm tính tự động trên mỗi Pull Request để xác nhận server từ chối JWT `alg: "none"`, từ chối JWT đổi sang `HS256`, từ chối token hết hạn `exp`, và xác nhận Session ID thay đổi sau khi đăng nhập.

## 7. Checklist kiểm tra

- **Cấu hình Cookie phiên chuẩn (`ASVS 5.0 V3.3.1`, `V3.3.2`, `V3.3.3`, `V3.3.4`):**
  - Mọi cookie phiên đều có `Secure` (`V3.3.1`), `SameSite=Lax` hoặc `Strict` (`V3.3.2`), tiền tố `__Host-` (`V3.3.3`, chỉ dùng `__Secure-` khi bắt buộc chia sẻ đa host) cùng `HttpOnly` (`V3.3.4`).
- **Chính sách mật khẩu hiện đại (`ASVS 5.0 V6.2`, `NIST SP 800-63-4`):**
  - Đạt ngưỡng tối thiểu 15 ký tự cho SFA (hoặc 8 ký tự kèm MFA), chấp nhận tối thiểu 64 ký tự cùng thao tác dán, kiểm tra blocklist mật khẩu lộ và không áp đặt quy tắc composition hay đổi mật khẩu định kỳ.
- **Khởi tạo cùng tái sinh Session an toàn (`ASVS 5.0 V7.2`):**
  - Sinh opaque Session ID bằng CSPRNG tối thiểu 128 bit entropy (khuyến nghị 256 bit) và luôn tái sinh Session ID mới ngay sau đăng nhập, đổi mật khẩu hoặc nâng quyền.
- **Vòng đời cùng hủy phiên phía server (`ASVS 5.0 V7.3.1`, `V7.3.2`, `V7.4.1`):**
  - Áp dụng đồng thời idle timeout (`V7.3.1`) cùng absolute timeout (`V7.3.2`) và xóa ngay bản ghi phiên trên server khi đăng xuất hoặc khóa tài khoản (`V7.4.1`).
- **Xác minh chữ ký JWT chặt chẽ (`ASVS 5.0 V9.1.1`–`V9.1.3`, `RFC 8725`):**
  - Kiểm tra chữ ký trước khi đọc claims (`V9.1.1`), ghim cứng danh sách thuật toán cho phép phía server như `RS256`/`ES256`/`EdDSA` và từ chối `alg: "none"` (`V9.1.2`), chỉ dùng khóa tin cậy gắn theo issuer và cấm tải khóa từ `jku`/`x5u` (`V9.1.3`).
- **Kiểm tra đầy đủ JWT claims (`ASVS 5.0 V9.2.1`–`V9.2.3`):**
  - Xác thực thời gian hiệu lực `nbf` tới `exp` (`V9.2.1`), phân tách đúng loại token (`V9.2.2`), kiểm tra khớp `aud` cùng `iss` (`V9.2.3`) và kết hợp Access Token sống ngắn với Refresh Token Rotation.
- **Tuân thủ chuẩn OAuth 2.0 hiện hành (`ASVS 5.0 V10.1`, `V10.2.1`, `V10.4.1`, `RFC 9700`):**
  - Chỉ dùng Authorization Code + PKCE (`S256`) kèm `state` (`V10.2.1`), so khớp chính xác từng ký tự `redirect_uri` (`V10.4.1`), loại bỏ Implicit/ROPC và cấm truyền bearer token trên query string.
- **Tách bạch OIDC cùng MFA chống Phishing (`ASVS 5.0 V9.1.3`, `V9.2.2`, `V10.3`, `V10.5.1`, `NIST SP 800-63-4`):**
  - Resource API từ chối `ID Token` (`V9.2.2`, `V10.3`), OIDC Client xác minh `nonce` chống phát lại (`V10.5.1`) cùng khóa công khai từ `jwks_uri` cố định (`V9.1.3`) và triển khai Passkeys/WebAuthn cho các tài khoản nhạy cảm.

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

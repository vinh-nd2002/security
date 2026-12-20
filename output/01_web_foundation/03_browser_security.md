# Bảo mật trình duyệt

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Khi bạn mở song song 2 tab trình duyệt — Tab 1 đang đăng nhập ngân hàng `https://bank.example.com` còn Tab 2 mở một trang lạ `https://evil.example.org` — **bảo mật trình duyệt** là tập hợp các rào chắn do trình duyệt áp đặt để Tab 2 không thể đọc trộm dữ liệu hay chạy mã phá hoại Tab 1.
- Trình duyệt xây dựng các rào chắn này dựa trên hai khái niệm ranh giới cốt lõi là **`Origin`** cùng **`Site`** kết hợp với các HTTP response headers mà server gửi về.
- **Phân biệt `Origin` với `Site` qua ví dụ URL cụ thể:**
  - **`Origin` (`scheme + host + port`):**
    - Là ranh giới cô lập chặt nhất của trình duyệt, áp dụng cho Same-Origin Policy (SOP), CORS, `localStorage`, `IndexedDB` cùng `window.postMessage`.
    - Ví dụ `https://app.example.com` khác origin với `https://api.example.com` (khác host), khác `http://app.example.com` (khác scheme cùng port) và khác `https://app.example.com:8443` (khác port).
  - **`Site` (`scheme + registrable domain / eTLD+1`):**
    - Là ranh giới rộng hơn xác định theo danh sách công khai **Public Suffix List** (`eTLD+1` là tên miền cấp chính người dùng có thể đăng ký, ví dụ `example.com`), được trình duyệt dùng cho cookie `SameSite` cùng tiêu đề `Sec-Fetch-Site`.
    - Ví dụ 1: `https://app.example.com` với `https://api.example.com` là **cross-origin** nhưng vẫn là **same-site** vì dùng chung scheme `https` cùng tên miền gốc `example.com`.
    - Ví dụ 2: `https://a.github.io` với `https://b.github.io` lại là **cross-site** vì `github.io` nằm trong Public Suffix List (bất kỳ ai cũng đăng ký được subdomain riêng trên đó nên trình duyệt cô lập từng subdomain như một site độc lập).
- **Tác động thực tế khi làm sai:**
  - Cấu hình CORS phản xạ `Origin` tùy ý đi cùng `Access-Control-Allow-Credentials: true` cho phép một trang web bên ngoài đọc trọn dữ liệu tài khoản bằng chính cookie phiên đang đăng nhập của nạn nhân.
  - Thiếu Strict CSP, Trusted Types, `frame-ancestors` hay kiểm tra Fetch Metadata khiến các lỗ hổng XSS, CSRF, Clickjacking cùng XS-Leaks dễ dàng bị khai thác ở mức tác động tối đa.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A02:2025` — Security Misconfiguration), `OWASP ASVS 5.0` (`V3.2.2`, `V3.4.2`, `V3.4.3`, `V3.4.6`–`V3.4.8`, `V3.5.1`–`V3.5.3`, `V3.5.5`, `V3.5.8`), W3C CSP Level 3, WHATWG Fetch Standard, W3C Fetch Metadata, W3C Trusted Types, `CWE-346`, `CWE-352`, `CWE-942`, `CWE-1021`.

## 2. Cơ chế hoạt động

### 2.1 Same-Origin Policy

- **Vấn đề cần giải quyết:**
  - Mọi trang web bạn mở đều chạy mã JavaScript trên cùng một trình duyệt. Nếu không có rào chắn mặc định, mã JavaScript trên một trang tin tức có thể âm thầm đọc số dư ngân hàng hoặc đọc nội dung email ở tab bên cạnh.
- **Cách hoạt động:**
  - **Same-Origin Policy (SOP)** quy định hai trang chỉ được xem là cùng nguồn gốc khi trùng khớp tuyệt đối cả 3 thành phần `(scheme, host, port)`.
- **Bảng đối chiếu 5 URL từ trang gốc `https://app.example.com/profile`:**

| URL đích | Kết quả | Thành phần khác biệt | Ghi chú |
| :--- | :--- | :--- | :--- |
| `https://app.example.com/api/me` | Cùng origin | Không có | Đường dẫn (`path`) không làm thay đổi origin |
| `https://app.example.com:443/settings` | Cùng origin | Không có | Cổng `443` là cổng mặc định của `https` |
| `http://app.example.com/profile` | Khác origin | `scheme` cùng `port` | `http` (`80`) khác `https` (`443`) |
| `https://api.example.com/profile` | Khác origin | `host` | Khác subdomain nhưng vẫn là same-site |
| `https://app.example.com:8443/profile` | Khác origin | `port` | Cổng `8443` khác cổng mặc định `443` |

- **Phân biệt quyền gửi cross-origin với quyền đọc cross-origin qua ví dụ cụ thể:**
  - **Quyền gửi yêu cầu cross-origin (SOP mặc định vẫn cho phép một số hành động):**
    - Tab 2 (`https://evil.example.org`) tạo một thẻ `<form method="POST" action="https://bank.example.com/api/transfer">` rồi tự động submit bằng JavaScript.
    - Trình duyệt vẫn gửi request đó sang ngân hàng (kèm cookie nếu thiếu bảo vệ `SameSite`), tạo ra bản chất của lỗ hổng **CSRF** *(Cross-Site Request Forgery)*.
  - **Quyền đọc phản hồi cross-origin (SOP chặn mặc định):**
    - Nếu Tab 2 gọi `fetch("https://bank.example.com/api/account")` nhằm đọc JSON số dư, SOP chặn đứng không bàn giao nội dung phản hồi cho JavaScript ở Tab 2 và chặn luôn truy cập DOM bên trong `<iframe>` khác origin, trừ khi server đích chủ động cấp phép bằng CORS.
- **Giao tiếp có chủ đích bằng `window.postMessage`:**
  - Khi hai tab hoặc trang cha với iframe khác origin cần trao đổi dữ liệu qua `window.postMessage`, phía nhận bắt buộc kiểm tra chính xác `if (event.origin !== "https://app.example.com") return` trước khi xử lý payload, còn phía gửi phải truyền `targetOrigin` cụ thể thay vì `"*"`.

### 2.2 Cross-Origin Resource Sharing

- **Vấn đề cần giải quyết:**
  - Trong kiến trúc web hiện đại, frontend chạy tại `https://app.example.com` thường phải gọi API đặt ở `https://api.example.com`. Vì khác subdomain nên SOP mặc định chặn frontend đọc JSON trả về.
  - **CORS** *(Cross-Origin Resource Sharing)* cho phép server API gửi các header `Access-Control-Allow-*` báo cho trình duyệt biết chính xác origin nào được phép đọc dữ liệu.
- **Phân biệt Simple Request với Preflight Request (`OPTIONS`):**
  - **Simple Request:**
    - Chỉ áp dụng cho 3 method `GET`, `HEAD`, `POST` kèm nhóm header cơ bản an toàn và `Content-Type` giới hạn ở `application/x-www-form-urlencoded`, `multipart/form-data` hoặc `text/plain`.
    - Trình duyệt gửi thẳng request thật kèm header `Origin` mà không gửi `OPTIONS` trước, rồi chỉ giao dữ liệu phản hồi cho JavaScript nếu server trả `Access-Control-Allow-Origin` khớp.
  - **Preflight Request (`OPTIONS`):**
    - Kích hoạt ngay khi request dùng method khác (`PUT`, `DELETE`, `PATCH`), gắn header tùy chỉnh (`Authorization`, `X-CSRF-Token`) hoặc dùng `Content-Type: application/json`.
    - Trình duyệt tự động gửi một gói `OPTIONS` hỏi ý kiến server trước, chỉ gửi request thật nếu server trả `200`/`204` chấp thuận.
- **Ví dụ minh họa gói `OPTIONS` Preflight Request thật cùng phản hồi `204 No Content` thật:**

```http
OPTIONS /api/orders HTTP/1.1
Host: api.example.com
Origin: https://app.example.com
Access-Control-Request-Method: POST
Access-Control-Request-Headers: Content-Type, X-CSRF-Token
```

```http
HTTP/1.1 204 No Content
Access-Control-Allow-Origin: https://app.example.com
Access-Control-Allow-Methods: GET, POST, OPTIONS
Access-Control-Allow-Headers: Content-Type, Authorization, X-CSRF-Token
Access-Control-Allow-Credentials: true
Access-Control-Max-Age: 600
Vary: Origin
```

```mermaid
sequenceDiagram
    participant App as SPA Frontend (https://app.example.com)
    participant Browser as Browser Fetch Engine
    participant API as Backend API (https://api.example.com)

    App->>Browser: 1. fetch POST /api/orders (JSON + credentials include)
    Browser->>API: 2. OPTIONS /api/orders (Origin: https://app.example.com, Access-Control-Request-Method: POST, Access-Control-Request-Headers: Content-Type)
    Note over API: Đối chiếu Origin chính xác trong ALLOWED_ORIGINS
    API-->>Browser: 3. 204 No Content (Access-Control-Allow-Origin: https://app.example.com, Access-Control-Allow-Methods: POST, Access-Control-Allow-Headers: Content-Type, Access-Control-Allow-Credentials: true, Vary: Origin)
    Browser->>API: 4. POST /api/orders (Origin: https://app.example.com, Cookie, Content-Type: application/json)
    API-->>Browser: 5. 200 OK (Access-Control-Allow-Origin: https://app.example.com, Access-Control-Allow-Credentials: true, Vary: Origin)
    Browser-->>App: 6. Bàn giao response body cho JavaScript
```

- **Hai quy tắc bắt buộc khi cấu hình CORS:**
  - **Cấm kết hợp `*` với `Credentials` cùng cấm phản xạ mọi `Origin`:**
    - Trình duyệt từ chối cặp `Access-Control-Allow-Origin: *` đi kèm `Access-Control-Allow-Credentials: true`, và developer tuyệt đối không được lấy thẳng `req.headers.origin` phản xạ ngược lại để lách giới hạn này.
  - **Vì sao bắt buộc gửi `Vary: Origin` (ví dụ sự cố CDN thực tế):**
    - Giả sử CDN đứng trước API phục vụ cả `https://app.example.com` lẫn `https://admin.example.com`.
    - Người dùng A truy cập từ `app.example.com` khiến CDN cache phản hồi mang `Access-Control-Allow-Origin: https://app.example.com`.
    - Nếu thiếu `Vary: Origin`, vài giây sau người dùng B từ `admin.example.com` gọi cùng URL sẽ nhận lại bản cache cũ của `app.example.com`, gây lỗi chặn CORS trên trình duyệt hoặc rò rỉ dữ liệu sai origin (**Cache Poisoning**).
    - Khi có `Vary: Origin`, CDN tách riêng kho cache theo từng giá trị `Origin`.

### 2.3 Content Security Policy

- **Vấn đề cần giải quyết:**
  - Ngay cả khi ứng dụng đã xử lý đầu vào cẩn thận, nếu một điểm nào đó phát sinh lỗ hổng XSS cho phép kẻ tấn công chèn `<script>...</script>` vào trang, **CSP** *(Content Security Policy)* đóng vai trò lớp chặn thứ hai ra lệnh cho trình duyệt chỉ được thực thi các script hợp pháp do server cấp phép.
- **Vì sao cấu hình CSP cũ rất dễ bị vô hiệu hóa:**
  - Thêm `'unsafe-inline'` cho phép chạy mọi thẻ `<script>` nội tuyến cùng thuộc tính sự kiện HTML (`onerror`, `onload`), khiến đoạn mã kẻ tấn công chèn vào cũng chạy bình thường.
  - Danh sách cho phép theo tên miền (như `script-src 'self' https://cdn.example.net`) thường bị vượt qua nếu trên cùng CDN có endpoint **JSONP** *(API kiểu cũ trả dữ liệu bọc trong lời gọi hàm JavaScript)* hoặc thư viện cũ chứa đoạn mã lạm dụng được.
- **Ví dụ trực quan cơ chế Strict CSP dùng `nonce` qua 2 request liên tiếp:**
  - **`nonce`** *(number used once)* là một chuỗi ngẫu nhiên mật mã dài tối thiểu 128 bit (`crypto.randomBytes(16).toString("base64")`) được server sinh mới riêng cho từng lần tải trang.
  - **Lần tải trang 1:**
    - Server sinh `nonce` là `R1x9kA2m`, trả header `Content-Security-Policy: script-src 'nonce-R1x9kA2m' 'strict-dynamic'` và gắn khớp vào thẻ `<script nonce="R1x9kA2m">` hợp lệ của ứng dụng.
    - Trình duyệt chạy thẻ `<script nonce="R1x9kA2m">`, đồng thời chặn đứng thẻ `<script>alert(1)</script>` do kẻ tấn công chèn vào vì không có đúng mã `R1x9kA2m`.
  - **Lần tải trang 2:**
    - Server sinh mã hoàn toàn mới `Z8p4wQ7v` nên kẻ tấn công không thể đoán trước hay tái sử dụng mã cũ từ lần tải trước.
- **Các chỉ thị cốt lõi của Strict CSP hiện đại:**
  - `script-src 'nonce-<random>' 'strict-dynamic'` (hoặc dùng hash `'sha256-...'` cho trang HTML tĩnh không chạy backend động):
    - Quy tắc quan trọng của `'strict-dynamic'` là trình duyệt hiện đại sẽ tự động bỏ qua `'self'`, `'unsafe-inline'` cùng mọi host allowlist trong `script-src`, chỉ chạy script mang đúng `nonce` hoặc hash `'sha256-...'` cùng các script phụ thuộc do chính chúng nạp động.
  - `object-src 'none'`:
    - Khóa hoàn toàn việc nạp plugin cũ qua thẻ `<object>` hoặc `<embed>`.
  - `base-uri 'none'`:
    - Chặn kẻ tấn công chèn thẻ `<base href="https://evil.example.org/">` để bẻ hướng mọi đường dẫn tải script tương đối trên trang.
  - `frame-ancestors 'none'`:
    - Chặn nhúng trang vào `<iframe>` của trang ngoài để chống Clickjacking, thay thế hiện đại cho header `X-Frame-Options` (đã được xếp loại cũ / obsolete).
- **Lộ trình triển khai an toàn không làm gián đoạn người dùng:**
  - Bật trước ở chế độ theo dõi bằng header `Content-Security-Policy-Report-Only`.
  - Cấu hình `Reporting-Endpoints: csp-endpoint="https://reports.example.com/csp"` đi kèm chỉ thị `report-to csp-endpoint` để thu thập danh sách vi phạm thực tế, điều chỉnh sạch rồi mới chuyển sang header thực thi `Content-Security-Policy`.

### 2.4 Trusted Types

- **Vấn đề cần giải quyết:**
  - Strict CSP chặn được script chèn vào HTML ban đầu, nhưng không ngăn được lỗi **DOM-based XSS** khi chính file JavaScript hợp lệ của ứng dụng (đã có `nonce` đúng) gán thẳng dữ liệu người dùng vào các điểm nguy hiểm như `element.innerHTML`, `document.write()` hoặc `script.src`.
- **Ví dụ code đối chiếu trực tiếp trước và sau khi bật Trusted Types:**
  - **Trước khi bật (trình duyệt chấp nhận mọi chuỗi văn bản thô):**

    ```javascript
    // Nếu userInput chứa <img src=x onerror=alert(1)>, trình duyệt chạy mã độc ngay
    commentBox.innerHTML = userInput;
    ```

  - **Sau khi bật CSP `require-trusted-types-for 'script'` cùng `trusted-types app-sanitizer`:**

    ```javascript
    // Gán chuỗi thô commentBox.innerHTML = userInput lập tức ném lỗi TypeError
    // Mọi HTML động buộc phải đi qua policy đã đăng ký (production bọc DOMPurify.sanitize)
    const policy = window.trustedTypes.createPolicy("app-sanitizer", {
      createHTML: (input) => String(input).replace(/[<>&"']/g, "")
    });
    commentBox.innerHTML = policy.createHTML(userInput);
    ```

- **Tách bạch hai cách viết an toàn trên Frontend:**
  - Khi chỉ cần hiển thị văn bản thuần không chứa thẻ HTML, luôn dùng `element.textContent = userInput` hoặc `document.createTextNode(userInput)` thay vì đụng vào `innerHTML`.
  - Khi bắt buộc phải render HTML động, bật **Trusted Types** trong CSP để gom toàn bộ điểm cần kiểm toán DOM XSS vào đúng các hàm `createPolicy`.

### 2.5 Fetch Metadata

- **Vấn đề cần giải quyết:**
  - Khi nhận một request nhạy cảm (như chuyển tiền hoặc đổi mật khẩu), backend cần biết request đó xuất phát từ chính trang của mình hay bị một trang bên ngoài lén kích hoạt.
- **Cách hoạt động của 4 header chuẩn W3C:**
  - Trên kết nối bảo mật (HTTPS hoặc `localhost`), trình duyệt tự động gắn 4 header thuộc nhóm **Forbidden Header Name**, nghĩa là mã JavaScript trên trang không thể tự sửa hay giả mạo giá trị của chúng:
    - `Sec-Fetch-Site`:
      - Quan hệ giữa trang gửi với server đích gồm `same-origin`, `same-site`, `cross-site` hoặc `none` (người dùng tự gõ URL hoặc mở từ bookmark).
    - `Sec-Fetch-Mode`:
      - Kiểu yêu cầu trình duyệt thực hiện gồm `navigate`, `cors`, `no-cors` hoặc `same-origin`.
    - `Sec-Fetch-Dest`:
      - Đích sử dụng dữ liệu trả về gồm `document`, `iframe`, `script`, `image` hoặc `empty` (khi gọi qua `fetch`/`XHR`).
    - `Sec-Fetch-User`:
      - Mang giá trị `?1` khi yêu cầu điều hướng phát sinh trực tiếp từ hành động bấm của người dùng, và vắng mặt nếu do mã script tự động khởi tạo.
- **Bảng đối chiếu 3 tình huống thực tế cùng quyết định của server:**

| Tình huống thực tế | `Sec-Fetch-Site` | `Sec-Fetch-Mode` | `Sec-Fetch-Dest` | `Sec-Fetch-User` | Hành động của server |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Người dùng gọi API `POST /api/transfer` ngay trong ứng dụng | `same-origin` | `cors` | `empty` | *(vắng mặt)* | Cho phép xử lý |
| Người dùng bấm link từ Google mở trang chủ công khai `GET /` | `cross-site` | `navigate` | `document` | `?1` | Cho phép hiển thị trang công khai |
| Trang xấu `evil.example.org` lén gửi `<form method="POST">` tới `/api/transfer` | `cross-site` | `navigate` | `document` | *(vắng mặt hoặc `?1`)* | Chặn ngay bằng `403 Forbidden` |

- **Quy tắc fallback fail-closed:**
  - Khi request không mang `Sec-Fetch-Site` (trình duyệt cũ hoặc công cụ non-browser), tuyệt đối không mặc định cho qua mà áp dụng **fail-closed**: bắt buộc kiểm tra đối chiếu `Origin` trong allowlist cùng `X-CSRF-Token` hợp lệ.

### 2.6 Cơ chế cô lập Cross-Origin

- Bộ ba header cô lập giúp tách riêng tiến trình trình duyệt, cắt đứt liên kết giữa các cửa sổ khác nguồn gốc và chặn kỹ thuật **XS-Leaks** *(Cross-Site Leaks — suy đoán trạng thái riêng tư của người dùng qua các dấu hiệu gián tiếp như kích thước, thời gian tải hay sự kiện `onload`/`onerror`)*:
  - `Cross-Origin-Opener-Policy` (`COOP`):
    - **Vấn đề:**
      - Khi trang của bạn mở một trang ngoài ở tab mới (hoặc bị trang ngoài mở qua `window.open`), hai tab có thể giữ tham chiếu `window.opener` cho phép trang ngoài âm thầm chuyển hướng tab gốc sang trang đăng nhập giả (**reverse tabnabbing**).
    - **Cách dùng:**
      - Gắn `Cross-Origin-Opener-Policy: same-origin` trên các tài liệu HTML (`text/html`) để cắt hoàn toàn tham chiếu `window.opener` với origin ngoài.
    - **Trường hợp dùng popup OAuth hoặc cổng thanh toán:**
      - Nếu popup con cần gọi ngược `postMessage` về trang gốc, chuyển sang `same-origin-allow-popups` để popup hợp lệ vẫn hoạt động mà vẫn cô lập chiều từ trang ngoài mở trang của bạn.
  - `Cross-Origin-Embedder-Policy` (`COEP`):
    - Đặt `Cross-Origin-Embedder-Policy: require-corp` buộc mọi tài nguyên nhúng từ origin khác phải cấp phép rõ ràng qua CORS hoặc `CORP`, kết hợp cùng `COOP: same-origin` để cô lập hoàn toàn vùng nhớ tiến trình trình duyệt.
  - `Cross-Origin-Resource-Policy` (`CORP`):
    - **Ví dụ thực tế:**
      - Trang xấu `https://evil.example.org` nhúng `<img src="https://app.example.com/api/private-avatar.png">` rồi nghe sự kiện `onload` hay `onerror` để dò xem nạn nhân đã đăng nhập hay chưa.
    - Khi server gắn `Cross-Origin-Resource-Policy: same-origin` (hoặc `same-site` nếu chia sẻ tài nguyên giữa các subdomain nội bộ), trình duyệt chặn trang ngoài tải tài nguyên đó qua `<img>`, `<audio>`, `<script>`, ngăn rò rỉ thông tin qua XS-Leaks.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - API cục bộ tại `http://127.0.0.1:3101/api/account` phản xạ thẳng `req.headers.origin` vào `Access-Control-Allow-Origin` kèm `Access-Control-Allow-Credentials: true`.
  - Server cho phép `Origin: null` hoặc kiểm tra tên miền bằng chuỗi con lỏng lẻo.
  - Trang giao diện đặt CSP có `'unsafe-inline'` và endpoint `POST /api/transfer` bỏ qua kiểm tra `Sec-Fetch-Site`, `Origin` cùng `Content-Type`.
- **Trình tự khai thác minh họa từng bước (trên sandbox cục bộ `127.0.0.1:3101`):**
  1. **Đánh cắp dữ liệu qua CORS phản xạ `Origin` tùy ý kèm credentials:**
     - **Bước 1:**
       - Kiểm tra nhanh bằng `curl` tới sandbox cục bộ kèm một `Origin` ngoài hệ thống:

       ```bash
       curl -i http://127.0.0.1:3101/api/account \
         -H "Origin: https://untrusted.example.com" \
         -H "Cookie: sid=demo-session-token"
       ```

     - **Bước 2:**
       - Server lỗi trả về `Access-Control-Allow-Origin: https://untrusted.example.com` đi cùng `Access-Control-Allow-Credentials: true`.
     - **Bước 3:**
       - Kẻ tấn công đặt đúng 5 dòng JavaScript sau trên trang `https://untrusted.example.com` để trình duyệt nạn nhân tự gọi API kèm cookie đăng nhập sẵn rồi đọc trọn JSON số dư:

       ```javascript
       fetch("http://127.0.0.1:3101/api/account", { credentials: "include" })
         .then((res) => res.json())
         .then((data) => {
           console.log("Account data exposed:", data);
         });
       ```

  2. **Lạm dụng `Origin: null` từ `<iframe sandbox="allow-scripts">`:**
     - **Bước 1:**
       - Nhiều developer thêm tạm `"null"` vào danh sách origin cho phép khi thử nghiệm mở file HTML trực tiếp từ ổ đĩa (`file://`).
     - **Bước 2:**
       - Bất kỳ trang web bên ngoài nào cũng có thể nhúng đoạn HTML ngắn sau để ép trình duyệt tự sinh header `Origin: null` khi gọi API:

       ```html
       <iframe sandbox="allow-scripts" srcdoc="
         <script>
           fetch('http://127.0.0.1:3101/api/account', { credentials: 'include' })
             .then((res) => res.text())
             .then(console.log);
         </script>
       "></iframe>
       ```

     - **Bước 3:**
       - Server thấy `"null"` nằm trong danh sách tin cậy nên trả `Access-Control-Allow-Origin: null` kèm `Access-Control-Allow-Credentials: true`, giúp trang xấu đọc dữ liệu tương tự lỗi phản xạ `Origin`.
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - **Kiểm tra `Origin` bằng `endsWith()`:**
    - Nếu code viết `origin.endsWith("example.com")`, miền độc hại `https://not-example.com` vẫn khớp đúng phần đuôi và vượt qua bộ lọc.
  - **Kiểm tra `Origin` bằng `startsWith()`:**
    - Nếu code viết `origin.startsWith("https://app.example.com")`, miền độc hại `https://app.example.com.attacker.example.org` vẫn khớp đúng phần đầu và qua mặt kiểm tra.
  - **Đặt CSP nhưng vẫn giữ `'unsafe-inline'`:**
    - Chỉ cần giữ lại `'unsafe-inline'` trong `script-src`, mọi thẻ script nội tuyến chèn vào trang vẫn chạy bình thường, làm mất tác dụng bảo vệ của CSP.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";

const server = http.createServer((req, res) => {
  // Lỗi 1: Phản xạ thẳng mọi Origin (gồm cả Origin: null) kèm Credentials và thiếu Vary: Origin
  if (req.headers.origin) {
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

  if (req.url === "/" && req.method === "GET") {
    // Lỗi 2: CSP chứa 'unsafe-inline' và 'unsafe-eval', thiếu frame-ancestors, Trusted Types, COOP/CORP
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'"
    });
    return res.end("<!doctype html><html><body><h1>Demo App</h1><script>console.log('inline');</script></body></html>");
  }

  if (req.url === "/api/account" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    return res.end(JSON.stringify({ userId: "u-1001", email: "dev@example.com", balance: 2500 }));
  }

  if (req.url === "/api/transfer" && req.method === "POST") {
    // Lỗi 3: Không kiểm tra Content-Type, Sec-Fetch-Site, Origin hay CSRF token
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    return res.end(JSON.stringify({ status: "transferred" }));
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(3101, "127.0.0.1", () => console.log("Vulnerable Browser demo on http://127.0.0.1:3101"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (CORS phản xạ mọi `Origin`):**
    - Gán thẳng `req.headers.origin` vào `Access-Control-Allow-Origin` kèm `Access-Control-Allow-Credentials: true` mở quyền đọc API có xác thực cho mọi trang web ngoài lẫn `Origin: null`, đồng thời bỏ quên `Vary: Origin`.
  - **Lỗi 2 (CSP vô hiệu cùng thiếu cô lập Cross-Origin):**
    - Trang HTML bật `'unsafe-inline'` cùng `'unsafe-eval'`, thiếu `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, Trusted Types cùng các header cô lập `COOP` và `CORP`.
  - **Lỗi 3 (Endpoint thay đổi trạng thái không chống CSRF):**
    - `POST /api/transfer` chấp nhận cả simple request lẫn yêu cầu từ trang ngoài mà không kiểm tra `Content-Type: application/json`, `Sec-Fetch-Site`, `Origin` hay `X-CSRF-Token`.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";

// Vá 1: Khóa chính xác danh sách Origin được phép, tuyệt đối không chứa "null"
const ALLOWED_ORIGINS = new Set(["http://127.0.0.1:3101", "https://app.example.com"]);
// Production sinh anti-CSRF token ngẫu nhiên riêng cho từng phiên đăng nhập
const DEMO_SESSION_CSRF_TOKEN = crypto.randomBytes(32).toString("hex");

// Header nền tảng cho mọi phản hồi (HTML cùng API)
function applyBaseHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
}

// Vá 2: Header riêng cho HTML document (COOP cùng X-Frame-Options fallback)
function applyDocumentHeaders(res) {
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("X-Frame-Options", "DENY");
}

function applyCorsHeaders(req, res) {
  const origin = req.headers.origin;
  res.setHeader("Vary", "Origin");
  if (!origin || origin === "null" || !ALLOWED_ORIGINS.has(origin)) return false;
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token");
  res.setHeader("Access-Control-Max-Age", "600");
  return true;
}

function verifyCsrfHeader(req, expectedToken) {
  const provided = req.headers["x-csrf-token"];
  if (typeof provided !== "string") return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expectedToken, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isJsonContentType(req) {
  const ct = (req.headers["content-type"] || "").toLowerCase().trim();
  return ct === "application/json" || ct.startsWith("application/json;");
}

// Vá 4: Kiểm tra nhất quán fail-closed qua Sec-Fetch-Site, Origin cùng X-CSRF-Token
function isAllowedStateChangeRequest(req) {
  const fetchSite = req.headers["sec-fetch-site"];
  const origin = req.headers.origin;
  const hasTrustedOrigin = Boolean(origin && origin !== "null" && ALLOWED_ORIGINS.has(origin));
  const hasValidCsrf = verifyCsrfHeader(req, DEMO_SESSION_CSRF_TOKEN);

  if (fetchSite) {
    if (fetchSite === "same-origin" || fetchSite === "none") return true;
    if (fetchSite === "same-site" || fetchSite === "cross-site") return hasTrustedOrigin && hasValidCsrf;
    return false;
  }
  return origin ? hasTrustedOrigin && hasValidCsrf : hasValidCsrf;
}

const server = http.createServer((req, res) => {
  applyBaseHeaders(res);

  if (req.method === "OPTIONS") {
    res.writeHead(applyCorsHeaders(req, res) ? 204 : 403);
    return res.end();
  }

  if (req.url === "/" && req.method === "GET") {
    applyDocumentHeaders(res);
    // Vá 3: Sinh nonce 128-bit mỗi request, Strict CSP + Trusted Types + Reporting-Endpoints
    const nonce = crypto.randomBytes(16).toString("base64");
    const strictCsp = [
      "default-src 'self'",
      `script-src 'nonce-${nonce}' 'strict-dynamic'`,
      "object-src 'none'",
      "base-uri 'none'",
      "frame-ancestors 'none'",
      "trusted-types app-sanitizer",
      "require-trusted-types-for 'script'",
      "report-to csp-endpoint"
    ].join("; ");

    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Reporting-Endpoints": 'csp-endpoint="https://reports.example.com/csp"',
      "Content-Security-Policy": strictCsp
    });
    const html = [
      '<!doctype html><html><body><h1>Hardened Demo App</h1><div id="notice"></div>',
      `<script nonce="${nonce}">`,
      'const sanitizer = window.trustedTypes?.createPolicy("app-sanitizer", {',
      '  createHTML: (input) => String(input).replace(/[<>&"\']/g, "")',
      "});",
      'const box = document.getElementById("notice");',
      'box.innerHTML = sanitizer ? sanitizer.createHTML("Session verified") : "Session verified";',
      "</script></body></html>"
    ].join("");
    return res.end(html);
  }

  if (req.url === "/api/account" && req.method === "GET") {
    applyCorsHeaders(req, res);
    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"
    });
    return res.end(JSON.stringify({ userId: "u-1001", email: "dev@example.com", balance: 2500 }));
  }

  if (req.url === "/api/transfer" && req.method === "POST") {
    applyCorsHeaders(req, res);
    // Vá 5: Chặn simple request (415) chống bypass CORS preflight
    if (!isJsonContentType(req)) {
      res.writeHead(415, { "Content-Type": "application/json; charset=utf-8" });
      return res.end(JSON.stringify({ error: "Unsupported Media Type: application/json required" }));
    }
    if (!isAllowedStateChangeRequest(req)) {
      res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
      return res.end(JSON.stringify({ error: "Cross-site request blocked" }));
    }
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
    return res.end(JSON.stringify({ status: "transferred" }));
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(3101, "127.0.0.1", () => console.log("Hardened Browser demo on http://127.0.0.1:3101"));
```

- **Giải thích thay đổi:**
  - **Tách header nền tảng với header tài liệu HTML:**
    - `applyBaseHeaders` gắn `X-Content-Type-Options: nosniff`, `Referrer-Policy` cùng `Cross-Origin-Resource-Policy: same-origin` cho toàn bộ response.
    - `applyDocumentHeaders` chỉ gắn `Cross-Origin-Opener-Policy: same-origin` cùng `X-Frame-Options: DENY` cho phản hồi HTML tại `GET /`.
  - **Khóa chặt CORS cùng `Vary: Origin`:**
    - `applyCorsHeaders` luôn gắn `Vary: Origin`, từ chối `"null"` cùng mọi origin không nằm trong `ALLOWED_ORIGINS`, và chỉ trả `204` cho `OPTIONS` preflight hợp lệ.
  - **Áp đặt Strict CSP cùng Trusted Types:**
    - Mỗi request `GET /` sinh mới `nonce` 128-bit, bật `script-src 'nonce-...' 'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, `trusted-types app-sanitizer`, `require-trusted-types-for 'script'` cùng `Reporting-Endpoints`.
    - Đoạn `<script nonce="${nonce}">` minh họa tạo policy `app-sanitizer` trước khi gán `innerHTML` (trong production bọc `DOMPurify.sanitize()`).
  - **Chặn bypass preflight cùng CSRF fail-closed trên `POST /api/transfer`:**
    - `isJsonContentType` từ chối simple request (`text/plain`, `application/x-www-form-urlencoded`) bằng mã `415 Unsupported Media Type`.
    - `isAllowedStateChangeRequest` cho qua `Sec-Fetch-Site` là `same-origin` hoặc `none`, yêu cầu đủ cả `Origin` khớp allowlist lẫn `X-CSRF-Token` (`crypto.timingSafeEqual`) đối với `same-site`/`cross-site`, và fallback fail-closed bằng `X-CSRF-Token` (cộng đối chiếu `Origin` nếu có) khi thiếu `Sec-Fetch-Site`.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Dùng `Set` đối chiếu chính xác `Origin`, luôn gửi `Vary: Origin`, triển khai Strict CSP với `nonce` sinh mới trên từng request và bật Trusted Types bọc thư viện sanitize uy tín (`DOMPurify`) cho mọi điểm tạo HTML động.
  - Kết hợp kiểm tra `Sec-Fetch-Site` với cookie `SameSite=Lax`/`Strict` cùng anti-CSRF token trên toàn bộ endpoint thay đổi trạng thái.
- **Tầng Edge:**
  - Chuẩn hóa các header bảo mật (`COOP`, `CORP`, `frame-ancestors`, chính sách CORS) ngay tại lớp CDN hoặc API Gateway (như AWS CloudFront Response Headers Policies) để bảo vệ đồng nhất cả trên các trang lỗi `4xx`/`5xx`.
  - Thu thập báo cáo từ `Content-Security-Policy-Report-Only` qua `Reporting-Endpoints` về hệ thống log tập trung trước khi chuyển sang chặn thật.
- **Tầng Hạ tầng:**
  - Phục vụ nội dung do người dùng tải lên (ảnh, HTML, báo cáo xuất) từ một **sandboxed domain** khác hoàn toàn `eTLD+1` so với ứng dụng chính để trình duyệt tự cô lập hoàn toàn cookie cùng DOM.
  - Tách riêng cấu hình `ALLOWED_ORIGINS` giữa local, staging cùng production để không lọt `http://localhost` hay `"null"` lên môi trường thật.
- **Tầng CI/CD:**
  - Viết custom Semgrep rule chặn `cors({ origin: true, credentials: true })`, cảnh báo kiểm tra `req.headers.origin` bằng `startsWith`/`endsWith`/`includes` và cảnh báo chuỗi CSP chứa `'unsafe-inline'` hay `'unsafe-eval'`.
  - Chạy kiểm thử tự động trong pipeline gửi các trường hợp biên (`Origin: https://untrusted.example.com`, `Origin: null`, `Sec-Fetch-Site: cross-site`, `Content-Type: text/plain`) để khẳng định server chặn đúng trước khi phát hành.

## 7. Checklist kiểm tra

- **Khóa chặt `Access-Control-Allow-Origin` cùng `Vary: Origin` (`ASVS 5.0 V3.4.2`):**
  - Chỉ trả giá trị cố định hoặc khớp chính xác từ danh sách allowlist tin cậy, từ chối `Origin: null`, cấm kết hợp `*` với `Access-Control-Allow-Credentials: true` và luôn gửi `Vary: Origin` trên phản hồi CORS động để chống Cache Poisoning.
- **Triển khai Strict CSP, Trusted Types cùng báo cáo vi phạm (`ASVS 5.0 V3.4.3`, `V3.4.7`):**
  - Trang HTML dùng `script-src 'nonce-...' 'strict-dynamic'` (hoặc `'sha256-...'` cho trang tĩnh), `object-src 'none'`, `base-uri 'none'`, không dùng `'unsafe-inline'` hay `'unsafe-eval'`, bật `trusted-types` cùng `require-trusted-types-for 'script'` và cấu hình `Reporting-Endpoints` (`V3.4.7`).
- **Ưu tiên API render văn bản an toàn (`ASVS 5.0 V3.2.2`):**
  - Dùng `textContent` hoặc `createTextNode` khi chỉ hiển thị chữ thuần thay vì gán vào `innerHTML` hay các HTML sink không cần thiết.
- **Chống Clickjacking bằng `frame-ancestors` (`ASVS 5.0 V3.4.6`):**
  - Đặt chỉ thị CSP `frame-ancestors 'none'` (hoặc danh sách origin cụ thể được phép nhúng). Lưu ý `X-Frame-Options` đã là cơ chế cũ (obsolete), chỉ giữ kèm để hỗ trợ trình duyệt quá cũ nếu cần.
- **Chống CSRF, chống bypass preflight cùng kiểm soát Fetch Metadata (`ASVS 5.0 V3.5.1`, `V3.5.2`, `V3.5.3`):**
  - Endpoint thay đổi trạng thái bảo vệ bằng anti-CSRF token hoặc non-safelisted header (`V3.5.1`), bắt buộc `Content-Type: application/json` trả `415` chống bypass CORS preflight (`V3.5.2`) và đối chiếu `Sec-Fetch-*` kết hợp HTTP methods hợp lệ (`V3.5.3`).
- **Kiểm soát chặt giao tiếp `window.postMessage` (`ASVS 5.0 V3.5.5`):**
  - Mọi listener `message` phải kiểm tra khớp chính xác `event.origin` trước khi xử lý dữ liệu, còn chiều gửi luôn truyền `targetOrigin` cụ thể thay vì `"*"`.
- **Áp đặt cô lập Cross-Origin (`ASVS 5.0 V3.4.8`, `V3.5.8`):**
  - Gắn `Cross-Origin-Opener-Policy` trên tài liệu HTML `text/html` (`same-origin` hoặc `same-origin-allow-popups` khi dùng OAuth popup — `V3.4.8`), gắn `Cross-Origin-Resource-Policy: same-origin` (hoặc kiểm soát `Sec-Fetch-*`) cho tài nguyên có xác thực (`V3.5.8`) và đánh giá `COEP` cho dữ liệu độ nhạy cảm cao.

### Tài liệu tham khảo

- [W3C — Content Security Policy Level 3](https://w3c.github.io/webappsec-csp/)
- [WHATWG — Fetch Living Standard](https://fetch.spec.whatwg.org/)
- [W3C — Fetch Metadata Request Headers](https://w3c.github.io/webappsec-fetch-metadata/)
- [W3C — Trusted Types](https://w3c.github.io/trusted-types/dist/spec/)
- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Cross-Site Leaks (XS-Leaks) Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XS_Leaks_Cheat_Sheet.html)
- [MDN — Same-origin policy](https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy)
- [CWE-346 — Origin Validation Error](https://cwe.mitre.org/data/definitions/346.html)
- [CWE-352 — Cross-Site Request Forgery (CSRF)](https://cwe.mitre.org/data/definitions/352.html)
- [CWE-942 — Permissive Cross-domain Policy with Untrusted Domains](https://cwe.mitre.org/data/definitions/942.html)
- [CWE-1021 — Improper Restriction of Rendered UI Layers or Frames](https://cwe.mitre.org/data/definitions/1021.html)

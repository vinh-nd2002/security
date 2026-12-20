# Bảo mật trình duyệt

---

## 1. Khái niệm

- **Bảo mật trình duyệt (Browser Security)** là tập hợp các ranh giới cô lập cùng cơ chế thực thi chính sách tại phía client do trình duyệt áp đặt dựa trên nguồn gốc trang web và các HTTP response headers từ server.
- Sai sót khi cấu hình các cơ chế bảo vệ trình duyệt thuộc nhóm `A02:2025 – Security Misconfiguration` trong **OWASP Top 10:2025**, đối chiếu trực tiếp tới **OWASP ASVS 5.0** (`V3.2.2`, `V3.4.2`, `V3.4.3`, `V3.4.6`, `V3.4.7`, `V3.4.8`, `V3.5.1`, `V3.5.2`, `V3.5.3`, `V3.5.5`, `V3.5.8`), đặc tả **W3C CSP Level 3**, **WHATWG Fetch Standard** cùng các mã `CWE-346` (lỗi xác thực Origin), `CWE-352` (CSRF), `CWE-942` (chính sách cross-domain quá rộng) và `CWE-1021` (Clickjacking).
- **Phân biệt `Origin` với `Site`:**
  - **`Origin` (`scheme + host + port`):**
    - Là đơn vị ranh giới cô lập chặt nhất của trình duyệt, áp dụng cho Same-Origin Policy (SOP), CORS, `localStorage`, `IndexedDB` cùng `window.postMessage`.
    - Ví dụ `https://app.example.com` khác origin với `https://api.example.com` (khác host), khác `http://app.example.com` (khác scheme cùng port) và khác `https://app.example.com:8443` (khác port).
  - **`Site` (`scheme + registrable domain / eTLD+1`):**
    - Là đơn vị rộng hơn xác định theo danh sách **Public Suffix List** (`eTLD+1`), được trình duyệt dùng để đánh giá cookie `SameSite` cùng tiêu đề `Sec-Fetch-Site`.
    - Ví dụ `https://app.example.com` với `https://api.example.com` là **cross-origin** nhưng vẫn là **same-site** vì chung scheme `https` cùng `eTLD+1` là `example.com`.
    - Ngược lại, `https://a.github.io` với `https://b.github.io` là **cross-site** do `github.io` nằm trong Public Suffix List nên mỗi subdomain được tính là một site riêng.
- **Hiểu đơn giản là:** Trình duyệt chạy nhiều ứng dụng web không tin cậy nhau trên cùng một máy người dùng, nên ranh giới `Origin` cùng các header như CORS, CSP, Fetch Metadata quyết định trang nào được phép đọc dữ liệu, chạy script hay tương tác chéo trang.
- **Tác động thực tế:**
  - Cấu hình CORS phản xạ `Origin` tùy ý kèm `Access-Control-Allow-Credentials: true` cho phép một trang web bên ngoài đánh cắp dữ liệu tài khoản bằng chính cookie phiên đang đăng nhập của người dùng (`CWE-942`).
  - Thiếu Strict CSP, Trusted Types, `frame-ancestors` hoặc kiểm soát Fetch Metadata khiến lỗ hổng XSS, CSRF (`CWE-352`), Clickjacking (`CWE-1021`) cùng XS-Leaks dễ bị khai thác ở mức tác động tối đa.

## 2. Cơ chế hoạt động

### 2.1 Same-Origin Policy

- **Same-Origin Policy (SOP)** quy định hai tài liệu chỉ được coi là cùng nguồn gốc khi trùng khớp hoàn toàn cả ba thành phần `(scheme, host, port)`.
- Đối chiếu từ URL gốc `https://app.example.com/profile`:

| URL đích | Kết quả | Thành phần khác biệt | Ghi chú |
| :--- | :--- | :--- | :--- |
| `https://app.example.com/api/me` | Cùng origin | Không có | Đường dẫn (`path`) không làm thay đổi origin |
| `https://app.example.com:443/settings` | Cùng origin | Không có | Cổng `443` là cổng mặc định của `https` |
| `http://app.example.com/profile` | Khác origin | `scheme` cùng `port` | `http` (`80`) khác `https` (`443`) |
| `https://api.example.com/profile` | Khác origin | `host` | Khác subdomain nhưng vẫn same-site |
| `https://app.example.com:8443/profile` | Khác origin | `port` | Cổng `8443` khác cổng mặc định `443` |

- **Phân biệt quyền gửi cross-origin với quyền đọc cross-origin:**
  - **Quyền gửi yêu cầu cross-origin:**
    - SOP mặc định vẫn cho phép trang ở origin A gửi một số yêu cầu sang origin B như điều hướng liên kết, nhúng tài nguyên (`<img>`, `<script>`, `<link>`) hay gửi biểu mẫu HTML `<form method="POST">`.
    - Do trình duyệt vẫn có thể gửi request kèm cookie sang origin đích, SOP tự nó không ngăn được **CSRF** nếu thiếu `SameSite`, CSRF token hoặc kiểm tra Fetch Metadata.
  - **Quyền đọc phản hồi cùng DOM cross-origin:**
    - SOP chặn tuyệt đối JavaScript tại origin A đọc nội dung phản hồi `fetch`/`XMLHttpRequest` hoặc truy cập DOM bên trong `<iframe>` của origin B, trừ khi server đích chủ động cấp phép qua CORS.

### 2.2 Cross-Origin Resource Sharing

- **CORS** là chuẩn nằm trong **WHATWG Fetch Standard** cho phép server nới lỏng có kiểm soát quy tắc chặn đọc cross-origin của SOP thông qua các response headers `Access-Control-Allow-*` (`ASVS 5.0 V3.4.2`).
- **Phân biệt Simple Request với Preflight Request:**
  - **Simple Request:**
    - Chỉ áp dụng cho ba method `GET`, `HEAD`, `POST` kèm các header nằm trong danh sách an toàn (CORS-safelisted) như `Accept`, `Accept-Language`, `Content-Language`, cùng `Content-Type` giới hạn ở `application/x-www-form-urlencoded`, `multipart/form-data` hoặc `text/plain`.
    - Trình duyệt gửi thẳng request thật kèm header `Origin` mà không gửi `OPTIONS` trước, sau đó chỉ bàn giao response body cho JavaScript nếu phản hồi chứa `Access-Control-Allow-Origin` hợp lệ.
  - **Preflight Request:**
    - Kích hoạt khi request dùng method khác (`PUT`, `DELETE`, `PATCH`), gắn header tùy chỉnh (`Authorization`, `X-CSRF-Token`) hoặc đặt `Content-Type: application/json`.
    - Trình duyệt tự động gửi trước một yêu cầu `OPTIONS` mang `Origin`, `Access-Control-Request-Method` cùng `Access-Control-Request-Headers` để hỏi phép server, chỉ thực hiện request thật nếu server trả `200`/`204` chấp thuận.
- **Quy tắc cấu hình an toàn bắt buộc:**
  - Tuyệt đối không kết hợp `Access-Control-Allow-Origin: *` với `Access-Control-Allow-Credentials: true` (Fetch Standard từ chối tổ hợp này), đồng thời cấm phản xạ tự động mọi `req.headers.origin` để lách giới hạn đó.
  - Luôn gắn `Vary: Origin` mỗi khi giá trị `Access-Control-Allow-Origin` được sinh động theo danh sách allowlist để ngăn CDN hoặc proxy cache nhầm quyền đọc từ origin này sang origin khác.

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

### 2.3 Content Security Policy

- **Content Security Policy (CSP — W3C CSP Level 3)** là lớp phòng thủ chiều sâu cho phép server quy định chính xác nguồn script, style, frame cùng kết nối mà trình duyệt được phép thực thi (`ASVS 5.0 V3.4.3`, `V3.4.6`).
- **Nhược điểm của mô hình domain allowlist truyền thống:**
  - Chính sách dựa trên danh sách tên miền như `script-src 'self' https://cdn.example.net` thường bị vượt qua qua các endpoint JSONP, thư viện JS có gadget hoặc kho lưu trữ tệp người dùng nằm chung trên cùng CDN.
  - Việc bổ sung `'unsafe-inline'` hoặc `'unsafe-eval'` khiến CSP mất gần như toàn bộ khả năng chặn thực thi mã chèn trái phép.
- **Cấu trúc Strict CSP hiện đại:**
  - `script-src 'nonce-<random>' 'strict-dynamic'`:
    - Sinh giá trị `nonce` ngẫu nhiên mật mã tối thiểu 128 bit (`crypto.randomBytes(16).toString("base64")`) duy nhất cho từng HTTP response rồi gắn khớp vào thẻ `<script nonce="...">` hợp lệ (với trang HTML tĩnh không tạo `nonce` động, thay bằng hash `'sha256-...'`).
    - Quy tắc cốt lõi của `'strict-dynamic'`: trình duyệt hỗ trợ sẽ tự bỏ qua `'self'`, `'unsafe-inline'` cùng mọi host allowlist trong `script-src`, chỉ tin cậy script mang đúng `nonce` hoặc `hash` `'sha256-...'` cùng các script phụ thuộc do chính chúng nạp động.
  - `object-src 'none'`:
    - Tắt hoàn toàn khả năng nạp plugin cũ qua `<object>` hoặc `<embed>`.
  - `base-uri 'none'`:
    - Ngăn kẻ tấn công chèn thẻ `<base href="...">` nhằm chuyển hướng đường dẫn tải script tương đối.
  - `frame-ancestors 'none'`:
    - Chặn nhúng trang trong `<iframe>` của mọi origin khác để chống Clickjacking, thay thế hiện đại cho `X-Frame-Options` (`ASVS 5.0 V3.4.6`).
- **Lộ trình triển khai an toàn (`ASVS 5.0 V3.4.7`):**
  - Bước đầu bật `Content-Security-Policy-Report-Only` để theo dõi vi phạm thực tế mà không chặn tính năng người dùng.
  - Cấu hình header `Reporting-Endpoints: csp-endpoint="https://reports.example.com/csp"` đi kèm chỉ thị `report-to csp-endpoint` nhằm thu thập báo cáo có cấu trúc trước khi chuyển sang header thực thi `Content-Security-Policy`.

### 2.4 Trusted Types

- CSP ngăn nạp script từ nguồn lạ, nhưng không tự ngăn lỗi **DOM-based XSS** khi đoạn mã JavaScript hợp lệ gán thẳng chuỗi chưa làm sạch vào các sink nguy hiểm của trình duyệt như `element.innerHTML`, `document.write()`, `script.src` hay `eval()`.
- Trong **OWASP ASVS 5.0**, Trusted Types thuộc nhóm chỉ thị CSP của `V3.4.3`, còn `V3.2.2` yêu cầu ưu tiên dùng các hàm render văn bản an toàn như `textContent` hoặc `createTextNode` khi chỉ hiển thị text thuần để tránh chạm vào HTML sink không cần thiết.
- **Cơ chế khóa DOM XSS sink:**
  - Bật chỉ thị CSP `require-trusted-types-for 'script'` kèm giới hạn tên policy bằng `trusted-types app-sanitizer`.
  - Khi kích hoạt, trình duyệt từ chối mọi chuỗi văn bản thuần gán vào sink nguy hiểm bằng lỗi `TypeError`, bắt buộc dữ liệu phải đi qua một policy khai báo qua `trustedTypes.createPolicy(...)` (ví dụ bọc `DOMPurify.sanitize()`) để trả về đối tượng `TrustedHTML`, `TrustedScript` hoặc `TrustedScriptURL`.
  - Kiến trúc này gom toàn bộ bề mặt kiểm toán DOM XSS vào đúng các hàm tạo policy thay vì phải rà soát từng dòng gán DOM rải rác trong ứng dụng frontend.

### 2.5 Fetch Metadata

- **Fetch Metadata Request Headers** gồm 4 header chuẩn W3C (`Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`, `Sec-Fetch-User`) do trình duyệt tự đính kèm trên kết nối bảo mật (HTTPS hoặc `localhost`) và thuộc nhóm `Forbidden Header Name` nên mã JavaScript trên trang không thể giả mạo (`ASVS 5.0 V3.5.3`).
- **Ý nghĩa bốn header chuẩn:**
  - `Sec-Fetch-Site`:
    - Cho biết ngữ cảnh nguồn khởi phát so với server đích: `same-origin`, `same-site`, `cross-site` hoặc `none` (người dùng tự gõ URL hay mở từ bookmark).
  - `Sec-Fetch-Mode`:
    - Xác định kiểu yêu cầu như `navigate`, `cors`, `no-cors` hoặc `same-origin`.
  - `Sec-Fetch-Dest`:
    - Xác định đích sử dụng tài nguyên như `document`, `iframe`, `script`, `image` hoặc `empty` (từ `fetch`/`XHR`).
  - `Sec-Fetch-User`:
    - Mang giá trị `?1` khi yêu cầu điều hướng xuất phát trực tiếp từ thao tác kích hoạt của người dùng (như bấm liên kết hoặc gửi biểu mẫu), và vắng mặt với các yêu cầu điều hướng tự động do mã script khởi tạo.
- **Chính sách Resource Isolation phía server chống CSRF cùng XS-Leaks:**
  - Chấp nhận request khi `Sec-Fetch-Site` là `same-origin` hoặc `none` (cùng `same-site` nếu ứng dụng cố ý chia tách frontend/API trên hai subdomain chung site).
  - Chấp nhận điều hướng cấp cao công khai khi `Sec-Fetch-Mode: navigate` kèm `Sec-Fetch-Dest: document` với method `GET`.
  - Chặn bằng `403 Forbidden` mọi request thay đổi trạng thái (`POST`, `PUT`, `DELETE`, `PATCH`) hoặc endpoint dữ liệu riêng tư mang `Sec-Fetch-Site: cross-site`.
  - **Cơ chế fallback:**
    - Khi request không mang `Sec-Fetch-Site` (trình duyệt rất cũ hoặc công cụ non-browser), áp dụng nguyên tắc fail-closed kết hợp đối chiếu chính xác `Origin` allowlist, cookie `SameSite` cùng anti-CSRF token thay vì mặc định cho phép.

### 2.6 Cơ chế cô lập Cross-Origin

- Bộ ba header cô lập giúp tách biệt tiến trình bộ nhớ trình duyệt, cắt đứt tham chiếu cửa sổ chéo nguồn gốc và phòng chống nhóm tấn công **XS-Leaks** (`ASVS 5.0 V3.4.8`, `V3.5.8`):
  - `Cross-Origin-Opener-Policy` (`COOP`, `ASVS 5.0 V3.4.8`):
    - Giá trị `same-origin` cô lập tài liệu vào một Browsing Context Group riêng, vô hiệu hóa tham chiếu `window.opener` giữa trang ứng dụng với các cửa sổ từ origin ngoài.
    - Lưu ý khi ứng dụng dùng popup OAuth hoặc cổng thanh toán cần gọi ngược `postMessage` về cửa sổ gốc: sử dụng `same-origin-allow-popups` thay cho `same-origin` để giữ đúng luồng nghiệp vụ mà vẫn cô lập chiều ngược lại.
  - `Cross-Origin-Embedder-Policy` (`COEP`):
    - Giá trị `require-corp` buộc mọi tài nguyên nhúng từ cross-origin phải cho phép rõ ràng thông qua CORS hoặc `CORP`, kết hợp cùng `COOP: same-origin` tạo trạng thái Cross-Origin Isolated hoàn chỉnh.
  - `Cross-Origin-Resource-Policy` (`CORP`, `ASVS 5.0 V3.5.8`):
    - Giá trị `same-origin` (hoặc `same-site` khi chia sẻ tài nguyên nội bộ giữa các subdomain) ngăn trang web ngoài tải tài nguyên nhạy cảm qua thẻ `<img>`, `<audio>`, `<script>` nhằm chặn đọc thông tin trạng thái qua XS-Leaks.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - API thử nghiệm cục bộ tại `http://127.0.0.1:3101/api/account` phản xạ nguyên giá trị `req.headers.origin` vào `Access-Control-Allow-Origin` kèm `Access-Control-Allow-Credentials: true`.
  - Server cho phép `Origin: null` hoặc kiểm tra tên miền bằng chuỗi con lỏng lẻo (`endsWith`/`startsWith`).
  - Trang giao diện đặt CSP chứa `'unsafe-inline'` cùng `'unsafe-eval'`, còn endpoint `POST /api/transfer` bỏ qua kiểm tra `Sec-Fetch-Site`.
- **Trình tự minh họa trên môi trường cục bộ (`127.0.0.1:3101`):**
  1. **Kiểm chứng CORS phản xạ `Origin` tùy ý kèm credentials (`CWE-942`):**
     - Gửi request kiểm thử tới sandbox cục bộ kèm header `Origin` không nằm trong hệ thống:

     ```bash
     curl -i http://127.0.0.1:3101/api/account \
       -H "Origin: https://untrusted.example.com" \
       -H "Cookie: sid=demo-session-token"
     ```

     - Server lỗi trả về `Access-Control-Allow-Origin: https://untrusted.example.com` đi kèm `Access-Control-Allow-Credentials: true`, cho phép mã JavaScript chạy tại `https://untrusted.example.com` gọi `fetch(..., { credentials: "include" })` rồi đọc trọn vẹn thông tin tài khoản bằng phiên đang đăng nhập của nạn nhân.
  2. **Lạm dụng `Origin: null` từ `<iframe sandbox>`:**
     - Nếu danh sách tin cậy phía server có chứa `"null"` (thường do developer thêm tạm khi mở file cục bộ), một trang web ngoài có thể tạo `<iframe sandbox="allow-scripts">` để trình duyệt gán opaque origin phát ra header `Origin: null`, từ đó đọc dữ liệu API kèm cookie tương tự lỗi phản xạ `Origin`.
  3. **Vượt qua CSP yếu chứa `'unsafe-inline'`:**
     - Khi trang HTML trả về header `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'`, bất kỳ thẻ script nội tuyến hoặc thuộc tính sự kiện HTML nào bị chèn vào trang đều được trình duyệt thực thi ngay lập tức, làm vô hiệu hóa lớp phòng thủ thứ hai của CSP.
- **Kỹ thuật vượt bộ lọc yếu:**
  - **Kiểm tra `Origin` bằng `endsWith()` hoặc `startsWith()` (`CWE-346`):**
    - Nếu code kiểm tra `origin.endsWith("example.com")`, miền `https://not-example.com` vẫn đi qua.
    - Nếu code kiểm tra `origin.startsWith("https://app.example.com")`, miền `https://app.example.com.attacker.example.org` vẫn vượt qua bộ lọc.
  - **Thiếu `Vary: Origin` sau lớp cache trung gian:**
    - Phản hồi cấp phép CORS cho một origin tin cậy nếu bị proxy hoặc CDN cache lại mà không phân tách khóa cache theo `Origin` sẽ dẫn tới phản hồi sai lệch hoặc rò rỉ cấu hình giữa các origin khác nhau.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";

const PORT = 3101;
const HOST = "127.0.0.1";

const server = http.createServer((req, res) => {
  // Lỗi 1: Phản xạ trực tiếp mọi Origin (kể cả Origin: null) kèm Credentials và thiếu Vary: Origin
  if (req.headers.origin) {
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.url === "/" && req.method === "GET") {
    // Lỗi 2: CSP chứa 'unsafe-inline' và 'unsafe-eval', thiếu frame-ancestors, Trusted Types, COOP/CORP
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'"
    });
    res.end(
      "<!doctype html><html><body><h1>Demo App</h1><script>console.log('inline script');</script></body></html>"
    );
    return;
  }

  if (req.url === "/api/account" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(
      JSON.stringify({
        userId: "u-1001",
        email: "dev@example.com",
        balance: 2500
      })
    );
    return;
  }

  if (req.url === "/api/transfer" && req.method === "POST") {
    // Lỗi 3: Không kiểm tra Sec-Fetch-Site hay Origin trên endpoint thay đổi trạng thái
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ status: "transferred" }));
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, HOST, () => {
  console.log(`Vulnerable Browser Security demo listening on http://${HOST}:${PORT}`);
});
```

- **Nguyên nhân gây lỗi:**
  - Đoạn `res.setHeader("Access-Control-Allow-Origin", req.headers.origin)` đi cùng `Access-Control-Allow-Credentials: true` mở toàn quyền đọc API có xác thực cho mọi trang web trên Internet lẫn `Origin: null`, đồng thời thiếu `Vary: Origin`.
  - Chính sách CSP tại `/` cho phép `'unsafe-inline'` cùng `'unsafe-eval'`, thiếu `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, `require-trusted-types-for 'script'` cùng các header cô lập `COOP`/`CORP`.
  - Endpoint `POST /api/transfer` xử lý trực tiếp yêu cầu mà không kiểm tra `Sec-Fetch-Site` hay đối chiếu `Origin` tin cậy.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = 3101;
const HOST = "127.0.0.1";

// Khóa chặt danh sách Origin được phép bằng exact match, tuyệt đối không chứa "null"
const ALLOWED_ORIGINS = new Set([
  "http://127.0.0.1:3101",
  "https://app.example.com"
]);
// Trong production, anti-CSRF token được sinh ngẫu nhiên riêng cho từng phiên đăng nhập
const DEMO_SESSION_CSRF_TOKEN = crypto.randomBytes(32).toString("hex");

// Header nền tảng gắn trên mọi phản hồi (HTML cùng API)
function applyBaseHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
}

// Header riêng cho HTML document (COOP theo ASVS 5.0 V3.4.8 cùng X-Frame-Options fallback)
function applyDocumentHeaders(res) {
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("X-Frame-Options", "DENY");
}

function applyCorsHeaders(req, res) {
  const origin = req.headers.origin;
  res.setHeader("Vary", "Origin");
  if (!origin || origin === "null" || !ALLOWED_ORIGINS.has(origin)) {
    return false;
  }
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token");
  res.setHeader("Access-Control-Max-Age", "600");
  return true;
}

function verifyCsrfHeader(req, expectedToken) {
  const provided = req.headers["x-csrf-token"];
  if (typeof provided !== "string") {
    return false;
  }
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expectedToken, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isJsonContentType(req) {
  const contentType = (req.headers["content-type"] || "").toLowerCase().trim();
  return contentType === "application/json" || contentType.startsWith("application/json;");
}

function isAllowedStateChangeRequest(req) {
  const fetchSite = req.headers["sec-fetch-site"];
  const origin = req.headers.origin;
  const hasTrustedOrigin = Boolean(origin && origin !== "null" && ALLOWED_ORIGINS.has(origin));
  const hasValidCsrf = verifyCsrfHeader(req, DEMO_SESSION_CSRF_TOKEN);

  if (fetchSite) {
    if (fetchSite === "same-origin" || fetchSite === "none") {
      return true;
    }
    if (fetchSite === "same-site" || fetchSite === "cross-site") {
      return hasTrustedOrigin && hasValidCsrf;
    }
    return false;
  }

  // Fallback fail-closed khi thiếu Sec-Fetch-Site
  if (origin) {
    return hasTrustedOrigin && hasValidCsrf;
  }
  return hasValidCsrf;
}

const server = http.createServer((req, res) => {
  applyBaseHeaders(res);

  if (req.method === "OPTIONS") {
    const allowed = applyCorsHeaders(req, res);
    res.writeHead(allowed ? 204 : 403);
    res.end();
    return;
  }

  if (req.url === "/" && req.method === "GET") {
    applyDocumentHeaders(res);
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
      "<!doctype html><html><body><h1>Hardened Demo App</h1><div id=\"notice\"></div>",
      `<script nonce="${nonce}">`,
      'const sanitizer = window.trustedTypes?.createPolicy("app-sanitizer", {',
      '  createHTML: (input) => String(input).replace(/[<>&"\']/g, "")',
      "});",
      'const box = document.getElementById("notice");',
      'box.innerHTML = sanitizer ? sanitizer.createHTML("Session verified") : "Session verified";',
      "</script></body></html>"
    ].join("");
    res.end(html);
    return;
  }

  if (req.url === "/api/account" && req.method === "GET") {
    applyCorsHeaders(req, res);
    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"
    });
    res.end(
      JSON.stringify({
        userId: "u-1001",
        email: "dev@example.com",
        balance: 2500
      })
    );
    return;
  }

  if (req.url === "/api/transfer" && req.method === "POST") {
    applyCorsHeaders(req, res);
    if (!isJsonContentType(req)) {
      res.writeHead(415, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Unsupported Media Type: application/json required" }));
      return;
    }
    if (!isAllowedStateChangeRequest(req)) {
      res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Cross-site request blocked" }));
      return;
    }

    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    });
    res.end(JSON.stringify({ status: "transferred" }));
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, HOST, () => {
  console.log(`Hardened Browser Security demo listening on http://${HOST}:${PORT}`);
});
```

- **Giải thích thay đổi:**
  - Tách bạch `applyBaseHeaders` (gắn `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cross-Origin-Resource-Policy: same-origin` cho toàn bộ response) khỏi `applyDocumentHeaders` (chỉ gắn `Cross-Origin-Opener-Policy: same-origin` theo `ASVS 5.0 V3.4.8` cùng `X-Frame-Options: DENY` fallback cho tài liệu HTML tại `GET /`).
  - Hàm `applyCorsHeaders` luôn gắn `Vary: Origin`, từ chối hẳn `"null"` cùng mọi `Origin` không khớp chính xác trong `ALLOWED_ORIGINS`, đồng thời chỉ trả `204` cho `OPTIONS` preflight đến từ origin hợp lệ.
  - Trang HTML sinh mới `nonce` 128 bit bằng `crypto.randomBytes(16).toString("base64")` trên từng response, áp đặt Strict CSP kèm `script-src 'nonce-...' 'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, `trusted-types app-sanitizer`, `require-trusted-types-for 'script'` cùng `Reporting-Endpoints`, đồng thời minh họa tạo Trusted Types policy bên trong `<script nonce="...">` (trong production bọc `DOMPurify.sanitize()`).
  - Endpoint `POST /api/transfer` kiểm tra bắt buộc `Content-Type` bắt đầu bằng `application/json` (trả `415 Unsupported Media Type` nếu là simple request như `text/plain` hoặc form-urlencoded nhằm chống bypass CORS preflight theo `ASVS 5.0 V3.5.2`).
  - Hàm `isAllowedStateChangeRequest` thực thi nhất quán `ASVS 5.0 V3.5.1` cùng `V3.5.3`:
    - Cho phép request mang `Sec-Fetch-Site` là `same-origin` hoặc `none`.
    - Với `Sec-Fetch-Site` là `same-site` hoặc `cross-site`, bắt buộc đồng thời `Origin` khớp `ALLOWED_ORIGINS` cùng `X-CSRF-Token` hợp lệ (`crypto.timingSafeEqual`).
    - Ở nhánh fallback khi thiếu `Sec-Fetch-Site`, luôn kiểm tra fail-closed bằng `X-CSRF-Token` (và đối chiếu thêm `ALLOWED_ORIGINS` nếu request có gửi `Origin`).

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Dùng `Set` đối chiếu chính xác `Origin`, luôn gửi `Vary: Origin`, triển khai Strict CSP dựa trên `nonce` sinh mới mỗi request cùng bật Trusted Types bọc thư viện sanitize uy tín (`DOMPurify`) cho mọi điểm tạo HTML động.
  - Kết hợp kiểm tra `Sec-Fetch-Site` với cookie `SameSite=Lax`/`Strict` cùng anti-CSRF token cho các hành động làm thay đổi trạng thái.
- **Tầng Edge:**
  - Chuẩn hóa các response headers bảo mật (`COOP`, `CORP`, `frame-ancestors`, chính sách CORS) ngay tại lớp CDN hoặc API Gateway (như AWS CloudFront Response Headers Policies) để bảo vệ đồng nhất cả trên phản hồi lỗi `4xx`/`5xx`.
  - Gom dữ liệu báo cáo từ `Content-Security-Policy-Report-Only` qua `Reporting-Endpoints` về hệ thống log tập trung trước khi bật cưỡng chế.
- **Tầng Hạ tầng:**
  - Phục vụ nội dung do người dùng tải lên (ảnh, HTML, tệp xuất báo cáo) trên một **sandboxed domain** tách riêng `eTLD+1` so với ứng dụng chính, tận dụng ranh giới SOP cùng Site của trình duyệt để cô lập hoàn toàn cookie và DOM.
  - Rà soát tách bạch biến môi trường cấu hình `ALLOWED_ORIGINS` giữa local, staging cùng production để không lọt `http://localhost` hay `"null"` lên môi trường thật.
- **Tầng CI/CD:**
  - Viết custom Semgrep rule cảnh báo khi cấu hình `cors({ origin: true, credentials: true })`, khi kiểm tra `req.headers.origin` bằng `startsWith`/`endsWith`/`includes`, hoặc khi khai báo CSP chứa `'unsafe-inline'` hay `'unsafe-eval'`.
  - Chạy kiểm thử tự động trong pipeline gửi các trường hợp biên (`Origin: https://untrusted.example.com`, `Origin: null`, `Sec-Fetch-Site: cross-site`) để xác nhận server chặn đúng trước khi phát hành.

## 7. Checklist kiểm tra

- **Khóa chặt `Access-Control-Allow-Origin` cùng `Vary: Origin` (`ASVS 5.0 V3.4.2`):**
  - Chỉ trả giá trị cố định hoặc khớp chính xác từ danh sách allowlist tin cậy, từ chối `Origin: null`, không kết hợp `*` với `Access-Control-Allow-Credentials: true` và luôn gửi `Vary: Origin` trên phản hồi CORS động để tránh Cache Poisoning tại proxy/CDN.
- **Triển khai Strict CSP, Trusted Types cùng báo cáo vi phạm (`ASVS 5.0 V3.4.3`, `V3.4.7`):**
  - Trang HTML dùng `script-src 'nonce-...' 'strict-dynamic'` (hoặc `'sha256-...'` cho trang tĩnh), `object-src 'none'`, `base-uri 'none'`, không dùng `'unsafe-inline'` hay `'unsafe-eval'`, bật `trusted-types` cùng `require-trusted-types-for 'script'` và cấu hình `Reporting-Endpoints` (`V3.4.7`).
- **Ưu tiên API render văn bản an toàn (`ASVS 5.0 V3.2.2`):**
  - Dùng `textContent` hoặc `createTextNode` khi chỉ hiển thị chuỗi văn bản thuần thay vì đưa vào `innerHTML` hay các HTML sink không cần thiết.
- **Chống Clickjacking bằng `frame-ancestors` (`ASVS 5.0 V3.4.6`):**
  - Mọi phản hồi đặt chỉ thị CSP `frame-ancestors 'none'` (hoặc danh sách origin cụ thể được phép nhúng). Lưu ý `X-Frame-Options` là cơ chế cũ (obsolete), chỉ giữ thêm cho trình duyệt lạc hậu nếu cần.
- **Chống CSRF, chống bypass preflight cùng kiểm soát Fetch Metadata (`ASVS 5.0 V3.5.1`, `V3.5.2`, `V3.5.3`):**
  - Endpoint thay đổi trạng thái bảo vệ bằng anti-CSRF token hoặc non-safelisted header (`V3.5.1`), kiểm tra bắt buộc `Content-Type: application/json` trả `415` để chống bypass CORS preflight (`V3.5.2`) và đối chiếu `Sec-Fetch-*` kết hợp HTTP methods hợp lệ (`V3.5.3`).
- **Kiểm soát chặt giao tiếp `window.postMessage` (`ASVS 5.0 V3.5.5`):**
  - Mọi listener `message` phải kiểm tra khớp chính xác `event.origin` trước khi xử lý payload, còn chiều gửi phải truyền `targetOrigin` cụ thể thay vì `"*"`.
- **Áp đặt cô lập Cross-Origin (`ASVS 5.0 V3.4.8`, `V3.5.8`):**
  - Cấu hình `Cross-Origin-Opener-Policy` trên tài liệu HTML `text/html` (`same-origin` hoặc `same-origin-allow-popups` khi cần OAuth popup — `V3.4.8`), gắn `Cross-Origin-Resource-Policy: same-origin` (hoặc kiểm soát `Sec-Fetch-*`) cho tài nguyên có xác thực (`V3.5.8`) và đánh giá `COEP` cho dữ liệu độ nhạy cảm cao.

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

# Giao thức HTTP

---

## 1. Khái niệm

- **HTTP (Hypertext Transfer Protocol)** là giao thức tầng ứng dụng không trạng thái (stateless) theo mô hình request/response, được chuẩn hóa trong bộ đặc tả `RFC 9110` (ngữ nghĩa HTTP), `RFC 9112` (HTTP/1.1), `RFC 9113` (HTTP/2) cùng `RFC 9114` (HTTP/3).
- **HTTPS** chạy HTTP trên kênh mã hóa **TLS 1.3** (`RFC 8446`) kết hợp cơ chế thỏa thuận khóa lai hậu lượng tử trong `RFC 10024` để bảo đảm tính bí mật (confidentiality), tính toàn vẹn (integrity) cùng xác thực danh tính máy chủ.
- Lỗi cấu hình giao thức truyền tải, thiếu security headers hoặc xử lý sai ranh giới HTTP message liên quan trực tiếp tới `A02:2025` (Security Misconfiguration) trong **OWASP Top 10:2025**, các yêu cầu `V3.4.1`, `V3.4.4`, `V3.4.5`, `V4.1`, `V12.1.1`, `V12.1.2`, `V12.1.5`, `V12.2`, `V12.3` của **OWASP ASVS 5.0** cùng các mã `CWE-319` (truyền dữ liệu nhạy cảm dạng văn bản thuần), `CWE-444` (diễn giải không nhất quán HTTP request) cùng `CWE-693` (thiếu cơ chế bảo vệ).
- **Hiểu đơn giản là:** HTTP quy định cấu trúc request, response, cookie, token cùng các header bảo mật trao đổi giữa trình duyệt và backend, còn TLS 1.3 mã hóa toàn bộ nội dung đó trên đường truyền.
- **Tác động thực tế:**
  - Lộ thông tin đăng nhập, session token hoặc dữ liệu cá nhân khi kết nối chạy qua HTTP không mã hóa (`CWE-319`) hoặc bị hạ cấp kết nối (SSL stripping).
  - Cho phép kẻ tấn công đầu độc liên kết đặt lại mật khẩu qua `Host` header, ép trình duyệt thực thi sai kiểu MIME hoặc gây lệch phân tích ranh giới request giữa reverse proxy với backend (`CWE-444`).

## 2. Cơ chế hoạt động

### 2.1 Cấu trúc HTTP Message

- Mọi trao đổi HTTP gồm hai thông điệp tách biệt là **Request** từ client tới server cùng **Response** từ server trả về client, đều cấu thành từ 4 phần: start-line, header fields, một dòng trống (`CRLF`) cùng body tùy chọn.
- **Request-line cùng Status-line:**
  - Request-line có dạng `<Method> <Request-Target> <HTTP-Version>`, ví dụ `POST /api/password-reset HTTP/1.1`.
  - Status-line có dạng `<HTTP-Version> <Status-Code> <Reason-Phrase>`, ví dụ `HTTP/1.1 200 OK`.
- **Phân loại HTTP Methods theo `RFC 9110`:**
  - **Safe methods (`GET`, `HEAD`, `OPTIONS`):**
    - Chỉ đọc dữ liệu hoặc hỏi khả năng hỗ trợ, không làm thay đổi trạng thái tài nguyên trên server.
    - Trình duyệt, proxy cùng cơ chế prefetch có thể tự gọi lại các method này, vì vậy tuyệt đối không đặt hành động xóa dữ liệu, chuyển tiền hay đổi quyền vào endpoint `GET`.
  - **Idempotent methods (`PUT`, `DELETE`, cùng nhóm Safe):**
    - Gửi lặp lại cùng một request nhiều lần tạo ra trạng thái cuối cùng tương đương nhau trên server.
  - **Non-safe cùng non-idempotent (`POST`, `PATCH` tùy thiết kế):**
    - Tạo mới tài nguyên hoặc kích hoạt nghiệp vụ làm thay đổi trạng thái, cần cơ chế chống gửi trùng cùng kiểm soát phân quyền chặt chẽ.
- **HTTP Headers cùng Body:**
  - Header là cặp `Header-Name: value` (tên header không phân biệt chữ hoa chữ thường) mang siêu dữ liệu định tuyến (`Host`), xác thực (`Authorization`, `Cookie`), định dạng (`Content-Type`), độ dài dữ liệu (`Content-Length`, `Transfer-Encoding`) cùng chính sách bảo mật trả về cho trình duyệt.
  - Body mang payload (`JSON`, form data, tệp nhị phân) được phân giải căn cứ theo `Content-Type`.
- **Phân biệt mã trạng thái quan trọng (`Status Codes`):**
  - `401 Unauthorized`:
    - Client chưa được xác thực danh tính (thiếu token, cookie hết hạn hoặc chữ ký sai), cần thực hiện đăng nhập lại.
  - `403 Forbidden`:
    - Server đã nhận diện được danh tính client nhưng tài khoản đó không có quyền thực thi hành động hoặc truy cập tài nguyên yêu cầu.
  - `405 Method Not Allowed`:
    - Endpoint tồn tại nhưng không chấp nhận HTTP method vừa gửi, bắt buộc trả kèm header `Allow` theo `RFC 9110` (`ASVS 5.0 V4.1.4`).

### 2.2 Tiến hóa phiên bản HTTP

- **HTTP/1.1 (`RFC 9112`):**
  - Truyền tải dạng văn bản thuần (text-based) trên kết nối TCP, hỗ trợ giữ kết nối sống (`keep-alive`) để gửi nối tiếp nhiều request trên cùng một socket.
  - Ranh giới kết thúc body được xác định bằng `Content-Length` (số byte cố định) hoặc `Transfer-Encoding: chunked` (chia nhỏ từng khối kèm độ dài hệ thập lục phân).
  - Việc hai thành phần trung gian phân tích khác nhau giữa hai header này tạo ra nguy cơ lệch đồng bộ request (`CWE-444`).
- **HTTP/2 (`RFC 9113`):**
  - Chuyển sang đóng khung nhị phân (binary framing) cùng ghép kênh (multiplexing) cho phép nhiều luồng request/response đi song song trên một kết nối TCP duy nhất, nén header bằng `HPACK`.
  - Trong khung nhị phân HTTP/2, độ dài dữ liệu được ghi rõ ở từng DATA frame nên kết nối thuần HTTP/2 không mơ hồ về ranh giới gói tin.
  - Rủi ro xuất hiện khi tầng Edge/Reverse Proxy nhận HTTP/2 từ Internet rồi hạ cấp (downgrade) sang HTTP/1.1 để nói chuyện với backend nội bộ, có thể sinh lỗi **H2.CL** hoặc **H2.TE** nếu proxy không đối chiếu chặt `Content-Length` hoặc không từ chối header `Transfer-Encoding` bị cấm trong HTTP/2.
- **HTTP/3 (`RFC 9114`):**
  - Chạy trên giao thức vận chuyển **QUIC** (nền UDP) thay cho TCP, tích hợp trực tiếp **TLS 1.3** ngay trong lớp vận chuyển, khắc phục tắc nghẽn đầu hàng (head-of-line blocking) ở tầng TCP cùng rút ngắn độ trễ thiết lập kết nối.
  - Khi triển khai HTTP/3 ở CDN hoặc Load Balancer nhưng chuyển tiếp HTTP/1.1 vào backend, nguyên tắc chuẩn hóa header tại tầng Edge vẫn bắt buộc áp dụng nghiêm ngặt.

### 2.3 Mã hóa truyền tải TLS 1.3

- **TLS 1.3 (`RFC 8446`)** loại bỏ toàn bộ thuật toán lỗi thời (RSA key transport tĩnh, RC4, 3DES, CBC mode, SHA-1) để thu gọn quá trình bắt tay xuống còn **1-RTT** (một vòng khứ hồi mạng).
- **Thuộc tính bảo mật bắt buộc:**
  - **Forward Secrecy (PFS):**
    - Mọi phiên đều dùng trao đổi khóa tạm thời (ephemeral key exchange), nên dù khóa bí mật chứng chỉ (certificate private key) bị lộ trong tương lai, lưu lượng đã bị thu thập trước đó vẫn không thể bị giải mã.
  - **AEAD (Authenticated Encryption with Associated Data):**
    - Chỉ cho phép các bộ mã hóa vừa mã hóa vừa xác thực tính toàn vẹn cùng lúc như `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256` cùng `TLS_CHACHA20_POLY1305_SHA256`.
- **Encrypted Client Hello (`ECH`):**
  - Theo `ASVS 5.0 V12.1.5`, ở TLS truyền thống trường **SNI (Server Name Indication)** trong gói `ClientHello` vẫn gửi dạng văn bản thuần khiến bên trung gian thấy tên miền đích.
  - Cơ chế `ECH` mã hóa phần `ClientHelloInner` chứa tên miền thật bằng khóa công khai phân phối qua bản ghi DNS `HTTPS`, giảm rò rỉ siêu dữ liệu mạng.
- **Thỏa thuận khóa lai hậu lượng tử (`RFC 10024`):**
  - Ban hành tháng 08/2026, chuẩn hóa cơ chế **Post-Quantum Traditional (PQ/T) Hybrid Key Agreement** cho TLS 1.3, với thuật toán khuyến nghị mặc định là `X25519MLKEM768` (kết hợp đường cong elliptic cổ điển `X25519` với cơ chế đóng gói khóa hậu lượng tử `ML-KEM-768` theo NIST FIPS 203).
  - Cơ chế lai này chống chiến thuật thu thập dữ liệu mã hóa hôm nay để giải mã bằng máy tính lượng tử trong tương lai (harvest now, decrypt later), đồng thời vẫn giữ nguyên mức an toàn cổ điển nếu một trong hai thành phần phát sinh điểm yếu.

```mermaid
sequenceDiagram
    participant Client as Browser / Client
    participant Server as Reverse Proxy / Server

    Client->>Server: 1. ClientHello (TLS 1.3, Cipher Suites, Key Share X25519MLKEM768)
    Server-->>Client: 2. ServerHello (Selected Cipher Suite, Server Key Share)
    Server-->>Client: 3. EncryptedExtensions, Certificate, CertificateVerify, Finished
    Note over Client,Server: Hoàn tất 1-RTT Handshake cùng khóa phiên AEAD (Forward Secrecy)
    Client->>Server: 4. Finished + HTTP Request được mã hóa
    Server-->>Client: 5. HTTP Response được mã hóa + Security Headers
```

### 2.4 Bộ HTTP Security Headers

- Theo **OWASP HTTP Headers Cheat Sheet** cùng **OWASP ASVS 5.0**, server cần gửi nhất quán các header sau trên phản hồi HTTP:
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains` (`ASVS 5.0 V3.4.1`):
    - Ép trình duyệt chỉ kết nối bằng HTTPS trong 2 năm (`63072000` giây) cho cả tên miền chính lẫn toàn bộ subdomain, chặn hạ cấp sang HTTP.
    - Chỉ gửi header này trên phản hồi HTTPS hợp lệ, cân nhắc thêm `preload` sau khi chắc chắn mọi subdomain đều chạy HTTPS ổn định.
  - `X-Content-Type-Options: nosniff` (`ASVS 5.0 V3.4.4`):
    - Cấm trình duyệt tự đoán (MIME sniffing) định dạng tệp trái với `Content-Type` do server khai báo, ngăn tệp văn bản hoặc ảnh chứa mã script bị thực thi như HTML/JavaScript.
  - `Referrer-Policy: strict-origin-when-cross-origin` (`ASVS 5.0 V3.4.5`):
    - Gửi đầy đủ URL khi điều hướng trong cùng origin, chỉ gửi phần origin (`https://app.example.com`) khi đi sang trang HTTPS ngoài, cắt hoàn toàn khi hạ từ HTTPS xuống HTTP nhằm tránh rò rỉ token hoặc mã nội bộ nằm trong query string.
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`:
    - Vô hiệu hóa rõ ràng các API phần cứng nhạy cảm của trình duyệt nếu ứng dụng không sử dụng, thu hẹp bề mặt rủi ro khi trang nhúng iframe hoặc mã bên thứ ba.
  - `X-Frame-Options: DENY`:
    - Ngăn trang bị nhúng trong `<iframe>` để phòng Clickjacking trên trình duyệt cũ.
    - Đây là header kế thừa (legacy), trong ứng dụng hiện đại bắt buộc kết hợp chỉ thị `frame-ancestors 'none'` bên trong `Content-Security-Policy` (học chi tiết ở `03_browser_security.md`).
  - `Cache-Control: no-store`:
    - Bắt buộc đặt trên mọi phản hồi chứa dữ liệu cá nhân, thông tin phiên hoặc kết quả API nhạy cảm để ngăn trình duyệt hay shared proxy lưu bản sao ra đĩa.
  - `X-XSS-Protection: 0` (hoặc loại bỏ hoàn toàn):
    - Bộ lọc XSS cũ của trình duyệt đã bị khai tử trên trình duyệt hiện đại và từng gây lỗi lộ thông tin giữa các trang khi đặt chế độ `1`.
    - Theo OWASP mới nhất, đặt `X-XSS-Protection: 0` (hoặc không gửi) để tắt hẳn bộ lọc lỗi thời này, thay bằng `Content-Security-Policy` cùng output encoding chuẩn.
  - **Loại bỏ header lộ dấu vết công nghệ:**
    - Tắt `X-Powered-By` (ví dụ `app.disable("x-powered-by")` trong Express) cùng cắt chi tiết phiên bản trong `Server` header để không cung cấp miễn phí thông tin phiên bản framework cho công cụ quét tự động.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Dịch vụ cục bộ tại `http://127.0.0.1:3101` tin tưởng trực tiếp header `Host` hoặc `X-Forwarded-Host` từ client để dựng đường dẫn tuyệt đối.
  - Phản hồi phục vụ tệp do người dùng tải lên thiếu `X-Content-Type-Options: nosniff` cùng `Content-Disposition: attachment`.
  - Kiến trúc gồm reverse proxy chuyển tiếp HTTP/1.1 tới backend không thống nhất cách xử lý khi một request gửi đồng thời cả `Content-Length` lẫn `Transfer-Encoding: chunked`.
- **Trình tự minh họa trên môi trường cục bộ (`127.0.0.1:3101`):**
  1. **Host Header Poisoning (đầu độc liên kết đặt lại mật khẩu):**
     - Khi backend dựng URL đặt lại mật khẩu từ `X-Forwarded-Host` mà không khóa allowlist, client gửi request yêu cầu reset tài khoản thử nghiệm trên sandbox `127.0.0.1:3101` kèm header giả mạo:

     ```bash
     curl -i -X POST http://127.0.0.1:3101/api/password-reset \
       -H "Content-Type: application/json" \
       -H "X-Forwarded-Host: attacker.example.com" \
       -d '{"email":"victim@example.com"}'
     ```

     - Server lỗi tự ghép chuỗi trả ra liên kết dạng `http://attacker.example.com/reset?token=<reset_token>` gửi vào hộp thư nạn nhân.
     - Nếu người dùng bấm vào liên kết đó, trình duyệt sẽ gửi thẳng `reset_token` sang máy chủ kiểm soát bởi `attacker.example.com`.
  2. **MIME Sniffing khi thiếu `X-Content-Type-Options: nosniff`:**
     - Endpoint `http://127.0.0.1:3101/api/files/report` trả nội dung tệp người dùng với `Content-Type: text/plain` (hoặc bỏ trống `Content-Type`) mà không có `nosniff` cùng không có `Content-Disposition: attachment`.
     - Khi nội dung tệp bắt đầu bằng thẻ đánh dấu HTML, một số trình duyệt hoặc công cụ hiển thị nhúng có thể đoán nhầm kiểu tài liệu sang `text/html` rồi diễn giải nội dung thay vì hiển thị văn bản thuần.
  3. **Nguyên lý HTTP Request Smuggling (`CL.TE`):**
     - Trên một kết nối TCP giữ sống (keep-alive) đi từ Reverse Proxy vào Backend, nếu một request bất thường mang đồng thời `Content-Length` cùng `Transfer-Encoding: chunked`:
       - Front-end Proxy chỉ đọc `Content-Length` nên chuyển tiếp trọn vẹn toàn bộ số byte vào backend như một request duy nhất.
       - Back-end Server ưu tiên `Transfer-Encoding: chunked`, thấy khối kết thúc `0` liền đóng request thứ nhất sớm hơn, để lại phần byte dư nằm sẵn trong bộ đệm socket TCP.
       - Phần byte dư này bị ghép làm phần mở đầu cho request hợp lệ của người dùng kế tiếp đi chung kết nối backend, gây lệch phiên, vượt kiểm soát truy cập ở tầng Edge hoặc đầu độc phản hồi (`CWE-444`).
- **Kỹ thuật vượt bộ lọc yếu:**
  - **Kiểm tra `Host` bằng `includes()` hoặc tiền tố lỏng:**
    - Nếu code chỉ kiểm tra `host.includes("localhost")` hoặc `host.startsWith("127.0.0.1")`, chuỗi như `localhost.attacker.example.com` vẫn vượt qua phép kiểm tra rồi tạo liên kết trỏ ra miền ngoài.
  - **Tin tưởng `X-Forwarded-Host` từ mọi nguồn:**
    - Kể cả khi code đã kiểm tra `req.headers.host`, nếu đoạn mã ưu tiên đọc `req.headers["x-forwarded-host"]` khi không đứng sau reverse proxy đáng tin cậy (hoặc proxy không ghi đè header này), client bên ngoài vẫn tự chèn giá trị tùy ý (`ASVS 5.0 V4.1.3`).

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = 3101;
const HOST = "127.0.0.1";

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

const server = http.createServer(async (req, res) => {
  // Lỗi 1: Lộ thông tin công nghệ và thiếu toàn bộ HTTP Security Headers
  res.setHeader("X-Powered-By", "NodeJS-Custom-Demo/1.0");

  if (req.url === "/api/password-reset" && req.method === "POST") {
    const raw = await readBody(req);
    const { email } = JSON.parse(raw || "{}");
    const token = crypto.randomBytes(16).toString("hex");

    // Lỗi 2: Tin tưởng trực tiếp X-Forwarded-Host / Host từ client
    const untrustedHost = req.headers["x-forwarded-host"] || req.headers.host;
    const resetLink = `http://${untrustedHost}/reset?token=${token}`;

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ email, resetLink }));
    return;
  }

  if (req.url === "/api/profile" && req.method === "GET") {
    // Lỗi 3: Phản hồi dữ liệu nhạy cảm thiếu Cache-Control: no-store và charset
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        userId: "u-1001",
        email: "dev@example.com",
        apiQuota: 5000
      })
    );
    return;
  }

  if (req.url === "/api/files/report" && req.method === "GET") {
    // Lỗi 4: Trả nội dung do người dùng tải lên thiếu nosniff và Content-Disposition
    const userUploadedContent = "<html><body><h1>Demo Report</h1></body></html>";
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(userUploadedContent);
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, HOST, () => {
  console.log(`Vulnerable HTTP demo listening on http://${HOST}:${PORT}`);
});
```

- **Nguyên nhân gây lỗi:**
  - Dòng `const untrustedHost = req.headers["x-forwarded-host"] || req.headers.host` lấy thẳng header do client kiểm soát để dựng `resetLink`, tạo lỗ hổng Host Header Poisoning.
  - Toàn bộ phản hồi thiếu `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options` cùng `Content-Security-Policy`, đồng thời chủ động gửi `X-Powered-By`.
  - Endpoint `/api/profile` không đặt `Cache-Control: no-store`, còn `/api/files/report` không đặt `Content-Disposition: attachment` cùng `nosniff`.
  - Hàm `readBody` không giới hạn dung lượng payload nhận vào và không xử lý rõ lỗi JSON hay từ chối HTTP method không hợp lệ bằng mã `405`.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = 3101;
const HOST = "127.0.0.1";
const MAX_BODY_BYTES = 4096;

// Khóa cứng danh sách Host hợp lệ cùng URL công khai từ cấu hình server
const ALLOWED_HOSTS = new Set(["127.0.0.1:3101", "localhost:3101"]);
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || "http://127.0.0.1:3101";

function applySecurityHeaders(res) {
  // Production chỉ gửi HSTS trên phản hồi HTTPS (trình duyệt bỏ qua HSTS trên HTTP thuần)
  // Ở server demo cục bộ gắn sẵn để quan sát đầy đủ header qua curl -i
  res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  res.setHeader("X-XSS-Protection", "0");
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) {
        return;
      }
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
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

const server = http.createServer({ maxHeaderSize: 8192 }, async (req, res) => {
  // Kiểm tra chính xác Host header theo allowlist, bỏ qua X-Forwarded-Host từ client ngoài
  const requestHost = (req.headers.host || "").toLowerCase();
  if (!ALLOWED_HOSTS.has(requestHost)) {
    sendJson(res, 400, { error: "Invalid Host header" });
    return;
  }

  const parsedUrl = new URL(req.url || "/", PUBLIC_BASE_URL);

  if (parsedUrl.pathname === "/api/password-reset") {
    if (req.method !== "POST") {
      sendJson(res, 405, { error: "Method not allowed" }, { Allow: "POST" });
      return;
    }

    try {
      const body = await readJsonBody(req);
      const email = typeof body.email === "string" ? body.email.trim() : "";
      if (!email || !email.includes("@")) {
        sendJson(res, 400, { error: "Valid email is required" });
        return;
      }

      const token = crypto.randomBytes(32).toString("hex");
      const resetUrl = new URL("/reset", PUBLIC_BASE_URL);
      resetUrl.searchParams.set("token", token);

      sendJson(res, 200, {
        status: "reset_link_generated",
        email,
        resetLink: resetUrl.toString()
      });
    } catch (err) {
      if (err.message === "PAYLOAD_TOO_LARGE") {
        sendJson(res, 413, { error: "Payload too large" }, { Connection: "close" });
        return;
      }
      sendJson(res, 400, { error: "Invalid JSON body" });
    }
    return;
  }

  if (parsedUrl.pathname === "/api/profile") {
    if (req.method !== "GET") {
      sendJson(res, 405, { error: "Method not allowed" }, { Allow: "GET" });
      return;
    }

    sendJson(res, 200, {
      userId: "u-1001",
      email: "dev@example.com",
      apiQuota: 5000
    });
    return;
  }

  if (parsedUrl.pathname === "/api/files/report") {
    if (req.method !== "GET") {
      sendJson(res, 405, { error: "Method not allowed" }, { Allow: "GET" });
      return;
    }

    const userUploadedContent = "<html><body><h1>Demo Report</h1></body></html>";
    applySecurityHeaders(res);
    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Content-Disposition": 'attachment; filename="report.txt"',
      "Cache-Control": "no-store"
    });
    res.end(userUploadedContent);
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, HOST, () => {
  console.log(`Hardened HTTP demo listening on http://${HOST}:${PORT}`);
});
```

- **Giải thích thay đổi:**
  - Hàm `applySecurityHeaders` gắn đồng bộ `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options: DENY`, `Content-Security-Policy` cùng `X-XSS-Protection: 0` trên mọi phản hồi, đồng thời không gửi `X-Powered-By` (trong production chỉ gửi HSTS trên phản hồi HTTPS vì trình duyệt bỏ qua HSTS trên HTTP thuần, còn server demo cục bộ gắn sẵn để quan sát trực tiếp qua `curl -i`).
  - Đối chiếu chính xác `req.headers.host` với tập `ALLOWED_HOSTS` và bỏ qua hoàn toàn `X-Forwarded-Host` từ bên ngoài, chặn triệt để Host Header Poisoning kể cả khi kiểm thử gửi header giả mạo.
  - Đường dẫn đặt lại mật khẩu được dựng từ biến cấu hình cố định `PUBLIC_BASE_URL` bằng API `new URL()` thay vì nối chuỗi từ request header.
  - Phản hồi JSON đặt đủ `Content-Type: application/json; charset=utf-8` cùng `Cache-Control: no-store`, còn tệp người dùng tại `/api/files/report` gắn thêm `Content-Disposition: attachment; filename="report.txt"` kết hợp `nosniff` để ép trình duyệt tải về thay vì tự diễn giải.
  - Hàm `readJsonBody` ép payload phải là plain JSON object, dùng `req.resume()` kết hợp trả `413 Payload Too Large` kèm `Connection: close` khi vượt `MAX_BODY_BYTES = 4096` để không ngắt socket đột ngột trước khi phản hồi ghi xong, đồng thời giữ `maxHeaderSize: 8192` và trả `405 Method Not Allowed` cho HTTP method không hợp lệ.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Dùng middleware chuẩn hóa security headers tập trung (như `helmet` trong Express hoặc helper riêng như ví dụ trên) và tắt `X-Powered-By`.
  - Không bao giờ dùng `Host`, `X-Forwarded-Host` hay `Origin` để dựng đường dẫn nghiệp vụ (reset mật khẩu, OAuth callback, webhook). Luôn đọc tên miền gốc từ biến cấu hình cố định của server.
  - Luôn khai báo rõ `Content-Type` kèm `charset=utf-8`, gắn `Cache-Control: no-store` cho dữ liệu nhạy cảm cùng `Content-Disposition: attachment` cho tệp người dùng.
- **Tầng Edge:**
  - Chấm dứt kết nối bằng **TLS 1.3** (`RFC 8446`) có bật trao đổi khóa lai hậu lượng tử `X25519MLKEM768` (`RFC 10024`), tắt hoàn toàn TLS 1.0/1.1, chỉ redirect HTTP sang HTTPS trên endpoint hướng trình duyệt (`ASVS 5.0 V4.1.2`).
  - Tại Reverse Proxy / Load Balancer (Nginx, Envoy, AWS ALB, CloudFront), xóa bỏ mọi header `X-Forwarded-*` đến từ Internet trước khi tự ghi lại giá trị tin cậy, đồng thời từ chối (trả `400`) mọi request chứa đồng thời `Content-Length` với `Transfer-Encoding` hoặc trùng lặp `Content-Length` để chặn Request Smuggling (`CWE-444`).
  - Dùng HTTP/2 xuyên suốt từ Edge xuống Backend (end-to-end HTTP/2) hoặc tắt tái sử dụng kết nối HTTP/1.1 cho các upstream nhạy cảm để triệt tiêu rủi ro downgrade H2.CL.
- **Tầng Hạ tầng:**
  - Mã hóa cả lưu lượng nội bộ giữa các microservice (service-to-service TLS hoặc mTLS trong VPC/Service Mesh) theo `ASVS 5.0 V12.3`, không mặc định mạng nội bộ là an toàn tuyệt đối.
  - Quản lý vòng đời chứng chỉ TLS tự động (ACM, cert-manager) kèm giám sát hạn chứng chỉ để tránh lỗi khóa người dùng khi đã bật HSTS thời hạn dài.
- **Tầng CI/CD:**
  - Thêm bài test tích hợp (integration test) gọi thẳng các endpoint chính để khẳng định mọi phản hồi đều mang đủ bộ Security Headers, không lộ `X-Powered-By` và từ chối `Host` lạ với mã `400`.
  - Dùng Semgrep phát hiện sớm mẫu code đọc `req.headers["x-forwarded-host"]` hoặc `req.headers.host` đưa vào template email, đồng thời dùng OWASP ZAP hoặc `testssl.sh` kiểm tra cấu hình TLS trên môi trường staging.

## 7. Checklist kiểm tra

- **TLS 1.3 cùng bộ mã hóa mạnh (`ASVS 5.0 V12.1.1`, `V12.1.2`, `V12.2`):**
  - Endpoint công khai chỉ cho phép TLS 1.2 trở lên (ưu tiên TLS 1.3 với AEAD, Forward Secrecy cùng khóa lai `X25519MLKEM768` khi hạ tầng hỗ trợ), tắt hoàn toàn SSL/TLS 1.0/1.1.
- **HSTS trên toàn bộ phản hồi HTTPS (`ASVS 5.0 V3.4.1`):**
  - Phản hồi HTTPS mang `Strict-Transport-Security` với `max-age` tối thiểu 1 năm (khuyến nghị `63072000; includeSubDomains`).
- **Chống MIME Sniffing cùng `Content-Type` chính xác (`ASVS 5.0 V3.4.4`, `V4.1.1`):**
  - Mọi phản hồi có body đều khai báo đúng `Content-Type` kèm `charset=utf-8` và đi kèm `X-Content-Type-Options: nosniff`.
- **Chính sách Referrer an toàn (`ASVS 5.0 V3.4.5`):**
  - Gắn `Referrer-Policy: strict-origin-when-cross-origin` (hoặc chặt hơn như `no-referrer`) để không rò rỉ đường dẫn hay tham số truy vấn sang bên thứ ba.
- **Chặn giả mạo proxy headers (`ASVS 5.0 V4.1.3`):**
  - Reverse Proxy ghi đè toàn bộ `X-Forwarded-*` từ bên ngoài, ứng dụng xác thực `Host` theo allowlist cố định và không dùng `Host` từ request để tạo liên kết nhạy cảm.
- **Giới hạn HTTP methods cùng kiểm soát cache (`ASVS 5.0 V4.1.4`):**
  - Mỗi endpoint chỉ chấp nhận đúng HTTP method cần dùng (trả `405` cho method khác) và đặt `Cache-Control: no-store` trên phản hồi chứa dữ liệu nhạy cảm.
- **Bảo vệ siêu dữ liệu TLS cùng lưu lượng nội bộ (`ASVS 5.0 V12.1.5`, `V12.3`):**
  - Mã hóa kênh giao tiếp giữa các dịch vụ nội bộ (TLS/mTLS) và đánh giá bật `ECH` ở tầng CDN/Edge cho ứng dụng mức kiểm định cao.

### Tài liệu tham khảo

- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)
- [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 10024 — Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [CWE-319 — Cleartext Transmission of Sensitive Information](https://cwe.mitre.org/data/definitions/319.html)
- [CWE-444 — Inconsistent Interpretation of HTTP Requests](https://cwe.mitre.org/data/definitions/444.html)
- [CWE-693 — Protection Mechanism Failure](https://cwe.mitre.org/data/definitions/693.html)

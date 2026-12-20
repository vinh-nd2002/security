# Chương 1: Bài tập thực hành

---

## Chuẩn bị môi trường

- **Giới hạn an toàn:**
  - Toàn bộ 4 bài lab chạy cô lập trên máy cục bộ tại địa chỉ `127.0.0.1` bằng Docker Compose cùng Node.js ESM với chi phí **\$0.00**.
  - Mọi tệp `docker-compose.yml` bắt buộc bind cổng theo dạng `127.0.0.1:<port>:<port>`, tuyệt đối không mở cổng ra `0.0.0.0`.
  - Tuyệt đối không dùng các lệnh kiểm thử trong tài liệu này gửi request sang tên miền hoặc địa chỉ IP bên ngoài môi trường sandbox cục bộ.
- **Công cụ cần có:**
  - Docker Desktop (hoặc Docker Engine kèm Docker Compose v2).
  - Node.js 22 trở lên (khuyến nghị **Node.js 24 LTS**).
  - `curl` để quan sát HTTP request/response thô từ terminal.
  - Burp Suite Community chạy proxy cục bộ tại `127.0.0.1:8080` để ghi lại HTTP History cùng kiểm tra header/cookie trực quan.

## Danh sách bài Lab

| Bài Lab | Công việc chính | Môi trường | Thời gian | Chi phí |
| :--- | :--- | :--- | :--- | :--- |
| **Lab 01** | Kiểm tra HTTP Security Headers | Local Docker (`127.0.0.1`) | \~25 phút | \$0.00 |
| **Lab 02** | Kiểm thử Cookie phiên | Local Docker (`127.0.0.1`) | \~30 phút | \$0.00 |
| **Lab 03** | Kiểm thử chữ ký JWT | Local Docker (`127.0.0.1`) | \~35 phút | \$0.00 |
| **Lab 04** | Kiểm thử chính sách CORS | Local Docker (`127.0.0.1`) | \~30 phút | \$0.00 |

---

## Lab 01: Kiểm tra HTTP Security Headers

### 1. Bài toán

- **Mô tả:**
  - Dựng song song hai container Node.js ESM cô lập trên `127.0.0.1`: bản chứa lỗ hổng tại `127.0.0.1:3101` (`app-vulnerable`) thiếu toàn bộ HTTP Security Headers và tin tưởng `X-Forwarded-Host`, đối chiếu với bản đã vá tại `127.0.0.1:3102` (`app-fixed`) gắn đủ bộ Security Headers cùng khóa cứng `ALLOWED_HOSTS`.
  - Quan sát trực tiếp phản hồi thô bằng `curl -i` và ghi nhận lưu lượng qua proxy cục bộ của Burp Suite Community (`127.0.0.1:8080`).
- **Điều bạn sẽ trực tiếp chứng kiến:**
  - Bạn sẽ tự tay thấy cùng một lệnh `curl` gửi `X-Forwarded-Host: example.com` làm server lỗi `3101` tạo liên kết đặt lại mật khẩu trỏ nhầm sang miền giả `http://example.com/reset?token=...`, còn server vá `3102` vừa trả đủ 7 HTTP Security Headers vừa chặn thẳng `Host` lạ bằng `400`.
  - Bài lab này thực hành trực tiếp kiến thức về cấu trúc HTTP, Security Headers cùng Host Header Poisoning trong `01_http.md`.
- **Tài liệu tham khảo:**
  - [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
  - [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Curl["curl / Burp Suite<br/>(Proxy 127.0.0.1:8080)"]
    end

    subgraph Sandbox["Docker Compose Sandbox (127.0.0.1 Only)"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3101 -> 3000)<br/>Thiếu Headers + Tin X-Forwarded-Host"]
        Fixed["app-fixed<br/>(127.0.0.1:3102 -> 3000)<br/>Đủ Security Headers + ALLOWED_HOSTS"]
    end

    Curl -->|"1. Test Host Poisoning (3101)"| Vuln
    Curl -->|"2. Kiểm chứng bản vá (3102)"| Fixed
    Fixed --x|"400 Invalid Host"| Curl

    style ClientZone fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Sandbox fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Curl fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Vuln fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Fixed fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2. Thời gian thực hành

- **Thời gian ước tính:** **\~25 phút**
- **Chi phí dự kiến:** **\$0.00** (100% chạy cục bộ bằng Docker Compose trên `127.0.0.1`).

### 3. Thứ tự thực hiện

1. Tạo thư mục sandbox `labs/ch01_lab01_http/` cùng hai thư mục con `app-vulnerable` và `app-fixed`.
   - Lý do làm trước:
     - Chuẩn bị cấu trúc rõ ràng để Docker Compose build tách biệt hai image độc lập.
2. Tạo mã nguồn `server.mjs` cùng `Dockerfile` chạy non-root cho cả bản lỗi lẫn bản vá.
   - Lý do làm trước:
     - Docker Compose cần có sẵn ngữ cảnh build của từng dịch vụ trước khi khởi chạy.
3. Khởi chạy `docker compose up --build -d` với cổng bind chặt `127.0.0.1:3101` và `127.0.0.1:3102`.
   - Lý do làm trước:
     - Đảm bảo hai dịch vụ sẵn sàng nhận request trước khi gửi lệnh `curl` và ghi nhận qua Burp Suite.
4. Thực hiện đối chiếu bộ kịch bản kiểm thử hợp lệ cùng kịch bản bị chặn, sau đó dọn dẹp container.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo thư mục làm việc cô lập cho Lab 01 bên trong `labs/`.
- **Thao tác:**
  1. Tạo cây thư mục cho hai ứng dụng đối chiếu:

```bash
mkdir -p labs/ch01_lab01_http/app-vulnerable labs/ch01_lab01_http/app-fixed
```

#### Bước 2: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Xây dựng dịch vụ `app-vulnerable` thiếu Security Headers, lộ `X-Powered-By` và tin `X-Forwarded-Host`.
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab01_http/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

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
  res.setHeader("X-Powered-By", "Demo-Legacy/1.0");

  if (req.url === "/api/password-reset" && req.method === "POST") {
    const raw = await readBody(req);
    const { email } = JSON.parse(raw || "{}");
    const token = crypto.randomBytes(16).toString("hex");
    const untrustedHost = req.headers["x-forwarded-host"] || req.headers.host;
    const resetLink = `http://${untrustedHost}/reset?token=${token}`;

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ email, resetLink }));
    return;
  }

  if (req.url === "/api/files/report" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("<html><body><h1>User Uploaded Report</h1></body></html>");
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab01 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch01_lab01_http/app-vulnerable/Dockerfile` chạy bằng user non-root `node`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 3: Tạo mã nguồn bản vá

- **Mục đích:**
  - Xây dựng dịch vụ `app-fixed` áp đặt đầy đủ bộ Security Headers, khóa `ALLOWED_HOSTS` và dựng liên kết reset từ `PUBLIC_BASE_URL` cố định.
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab01_http/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || "http://127.0.0.1:3102";
const ALLOWED_HOSTS = new Set(["127.0.0.1:3102", "localhost:3102"]);
const MAX_BODY_BYTES = 4096;

function applySecurityHeaders(res) {
  // Production chỉ gửi HSTS trên phản hồi HTTPS (trình duyệt bỏ qua HSTS trên HTTP thuần)
  // Server demo cục bộ gắn sẵn để quan sát đủ bộ header qua curl -i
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
    let total = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) {
        return;
      }
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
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
      sendJson(res, 200, { email, resetLink: resetUrl.toString() });
    } catch (err) {
      if (err.message === "PAYLOAD_TOO_LARGE") {
        sendJson(res, 413, { error: "Payload too large" }, { Connection: "close" });
        return;
      }
      sendJson(res, 400, { error: "Invalid request body" });
    }
    return;
  }

  if (parsedUrl.pathname === "/api/files/report") {
    if (req.method !== "GET") {
      sendJson(res, 405, { error: "Method not allowed" }, { Allow: "GET" });
      return;
    }
    applySecurityHeaders(res);
    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Content-Disposition": 'attachment; filename="report.txt"',
      "Cache-Control": "no-store"
    });
    res.end("<html><body><h1>User Uploaded Report</h1></body></html>");
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab01 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch01_lab01_http/app-fixed/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 4: Cấu hình Docker Compose

- **Mục đích:**
  - Khai báo hai container với cổng gắn chặt vào `127.0.0.1` (`3101` và `3102`).
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab01_http/docker-compose.yml`:

```yaml
services:
  app-vulnerable:
    build: ./app-vulnerable
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3101:3000"

  app-fixed:
    build: ./app-fixed
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
      PUBLIC_BASE_URL: "http://127.0.0.1:3102"
    ports:
      - "127.0.0.1:3102:3000"
```

#### Bước 5: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build image và chạy đồng thời hai ứng dụng đối chiếu trên `127.0.0.1`.
- **Thao tác:**
  1. Khởi động container bằng Docker Compose:

```bash
cd labs/ch01_lab01_http
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận `app-fixed` trả đủ bộ Security Headers, `Content-Disposition: attachment`, không lộ `X-Powered-By`, đồng thời quan sát được phản hồi qua Burp Suite Community.
  - **Cách thực hiện:**
    - Gọi trực tiếp endpoint tải báo cáo trên cả hai cổng để so sánh header:

```bash
curl -i http://127.0.0.1:3101/api/files/report
curl -i http://127.0.0.1:3102/api/files/report
```

    - Khi muốn xem trực quan trên Burp Suite Community (đang bật Proxy tại `127.0.0.1:8080`, tắt Intercept), chuyển tiếp request qua cờ `-x`:

```bash
curl -i -x http://127.0.0.1:8080 http://127.0.0.1:3102/api/files/report
```

  - **Kết quả mong đợi:**
    - Bản `3101` lộ `X-Powered-By: Demo-Legacy/1.0`, thiếu toàn bộ Security Headers và thiếu `Content-Disposition`.
    - Bản `3102` trả `200 OK` kèm đủ `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options: DENY`, `Content-Security-Policy`, `X-XSS-Protection: 0`, `Cache-Control: no-store` cùng `Content-Disposition: attachment; filename="report.txt"`, xuất hiện đầy đủ trong mục Proxy → HTTP history của Burp Suite.
  - **Giải thích điều vừa xảy ra:**
    - Khi gọi `/api/files/report` trên `3101`, phản hồi chỉ có `Content-Type: text/plain` và lộ `X-Powered-By: Demo-Legacy/1.0`, khiến trình duyệt dễ tự đoán nhầm chuỗi `<html>...` thành trang HTML (MIME sniffing).
    - Trên `3102`, hàm `applySecurityHeaders(res)` trong `app-fixed/server.mjs` gắn đồng bộ 7 Security Headers (gồm `X-Content-Type-Options: nosniff`) đi kèm `Content-Disposition: attachment; filename="report.txt"` để ép trình duyệt tải tệp xuống thay vì mở trực tiếp.
    - Cờ `-x http://127.0.0.1:8080` định tuyến gói tin qua Burp Suite Proxy cục bộ để bạn đối chiếu từng dòng header trực quan trong tab HTTP history.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Xác nhận Host Header Poisoning thành công trên bản lỗi `3101` nhưng bị vô hiệu hóa hoàn toàn trên bản vá `3102`.
  - **Cách thực hiện:**
    - Gửi yêu cầu đặt lại mật khẩu kèm `X-Forwarded-Host: example.com` vào cả hai dịch vụ và gửi thêm `Host: example.com` vào bản vá:

```bash
curl -i -X POST http://127.0.0.1:3101/api/password-reset \
  -H "Content-Type: application/json" \
  -H "X-Forwarded-Host: example.com" \
  -d '{"email":"alice@example.com"}'

curl -i -X POST http://127.0.0.1:3102/api/password-reset \
  -H "Content-Type: application/json" \
  -H "X-Forwarded-Host: example.com" \
  -d '{"email":"alice@example.com"}'

curl -i -X POST http://127.0.0.1:3102/api/password-reset \
  -H "Host: example.com" \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@example.com"}'
```

  - **Kết quả mong đợi:**
    - Bản `3101` trả `resetLink` bị đầu độc thành `http://example.com/reset?token=...`.
    - Bản `3102` bỏ qua `X-Forwarded-Host`, vẫn sinh liên kết đúng `http://127.0.0.1:3102/reset?token=...` và trả `400 Bad Request` (`Invalid Host header`) khi nhận `Host: example.com`.
  - **Giải thích điều vừa xảy ra:**
    - Ở `app-vulnerable/server.mjs`, dòng `const untrustedHost = req.headers["x-forwarded-host"] || req.headers.host` tin thẳng header do client gửi lên, nên chỉ cần chèn `X-Forwarded-Host: example.com` là liên kết reset bị đổi hướng sang miền ngoài.
    - Ở `app-fixed/server.mjs`, kiểm tra `ALLOWED_HOSTS.has(requestHost)` chặn ngay mọi `Host` không nằm trong allowlist bằng `400 Bad Request`.
    - Khi nhận `X-Forwarded-Host: example.com` kèm `Host` hợp lệ, `app-fixed/server.mjs` bỏ qua hoàn toàn header này và dựng `new URL("/reset", PUBLIC_BASE_URL)` từ biến cấu hình cố định của server nên liên kết vẫn trỏ về `http://127.0.0.1:3102`.

### 6. Dọn dẹp

1. Dừng và xóa toàn bộ container cùng mạng tạm của Lab 01:

```bash
cd labs/ch01_lab01_http
docker compose down -v --remove-orphans
```

---

## Lab 02: Kiểm thử Cookie phiên

### 1. Bài toán

- **Mô tả:**
  - Dựng song song hai container trên `127.0.0.1`: bản lỗi tại `127.0.0.1:3103` (`app-vulnerable`) cấp cookie phiên thiếu `HttpOnly`, `Secure`, `SameSite` và giữ nguyên `sid` do client gửi sẵn (Session Fixation), đối chiếu với bản vá tại `127.0.0.1:3104` (`app-fixed`) luôn tái sinh Session ID 256-bit mới sau đăng nhập, xóa phiên cũ, gắn đầy đủ cờ bảo mật và hỗ trợ chuyển đổi chế độ `ENABLE_HTTPS_COOKIE=true` để bật cờ `Secure` cùng tiền tố `__Host-sid`.
  - Kiểm chứng luồng đăng nhập, kiểm tra Session Fixation và đối chiếu header `Set-Cookie` trên cả `curl` lẫn Burp Suite Community.
- **Điều bạn sẽ trực tiếp chứng kiến:**
  - Bạn sẽ tự tay tái hiện lỗi Session Fixation bằng cách chèn trước `Cookie: sid=fixed-session-demo` lúc đăng nhập vào `3103` rồi dùng chính chuỗi đó đọc được `/api/me`, sau đó đối chiếu với `3104` nơi server hủy phiên cũ, cấp mới Session ID 256-bit và trả `401` cho cookie cũ.
  - Bài lab này thực hành trực tiếp kiến thức về Cookie bảo mật (`HttpOnly`, `Secure`, `SameSite`, `__Host-`) cùng vòng đời Session trong `02_authentication.md`.
- **Tài liệu tham khảo:**
  - [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
  - [IETF Draft — Cookies: HTTP State Management Mechanism (RFC 6265bis)](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Tester["curl / Burp Suite<br/>(Cookie: sid=fixed-session-demo)"]
    end

    subgraph Sandbox["Docker Compose Sandbox (127.0.0.1 Only)"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3103 -> 3000)<br/>Giữ nguyên sid cũ + Thiếu cờ Cookie"]
        Fixed["app-fixed<br/>(127.0.0.1:3104 -> 3000)<br/>Tái sinh sid 256-bit + HttpOnly + SameSite"]
    end

    Tester -->|"1. POST /api/login kèm sid cũ (3103)"| Vuln
    Tester -->|"2. POST /api/login kèm sid cũ (3104)"| Fixed
    Fixed --x|"401 Unauthorized với sid cũ"| Tester

    style ClientZone fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Sandbox fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Tester fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Vuln fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Fixed fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2. Thời gian thực hành

- **Thời gian ước tính:** **\~30 phút**
- **Chi phí dự kiến:** **\$0.00** (100% chạy cục bộ bằng Docker Compose trên `127.0.0.1`).

### 3. Thứ tự thực hiện

1. Tạo thư mục `labs/ch01_lab02_cookies/` cùng hai thư mục dịch vụ `app-vulnerable` và `app-fixed`.
   - Lý do làm trước:
     - Tách riêng môi trường quản lý phiên của Lab 02 khỏi Lab 01 để tránh đụng cổng cùng tên container.
2. Tạo mã nguồn `server.mjs` cùng `Dockerfile` non-root cho bản lỗi và bản vá.
   - Lý do làm trước:
     - Cài đặt chính xác hành vi tái sử dụng phiên cũ ở bản lỗi để đối chiếu với cơ chế tái sinh `sid` ở bản vá.
3. Tạo `docker-compose.yml` bind chặt `127.0.0.1:3103` và `127.0.0.1:3104` rồi khởi chạy.
   - Lý do làm trước:
     - Cung cấp hai điểm cuối song song để kiểm thử cùng một payload Session Fixation.
4. Thực hiện bộ kiểm thử đăng nhập hợp lệ, kiểm thử Session Fixation cùng kiểm chứng cờ `ENABLE_HTTPS_COOKIE=true`, sau đó dọn dẹp container.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo không gian thực hành độc lập cho Lab 02.
- **Thao tác:**
  1. Tạo các thư mục con cần thiết:

```bash
mkdir -p labs/ch01_lab02_cookies/app-vulnerable labs/ch01_lab02_cookies/app-fixed
```

#### Bước 2: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Tạo ứng dụng `app-vulnerable` mắc đồng thời lỗi Session Fixation và thiếu các cờ bảo vệ cookie phiên.
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab02_cookies/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const sessions = new Map();

function parseCookies(cookieHeader = "") {
  const result = {};
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      result[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  return result;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
    });
    req.on("end", () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  if (req.url === "/api/login" && req.method === "POST") {
    const body = await readJsonBody(req).catch(() => ({}));
    if (body.username !== "alice" || body.password !== "CorrectHorseBatteryStaple2026") {
      res.writeHead(401, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Invalid credentials" }));
      return;
    }

    const incoming = parseCookies(req.headers.cookie);
    const sid = incoming.sid || crypto.randomBytes(8).toString("hex");
    sessions.set(sid, { username: "alice", role: "member" });

    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Set-Cookie": `sid=${sid}; Path=/`
    });
    res.end(JSON.stringify({ status: "logged_in", sid }));
    return;
  }

  if (req.url === "/api/me" && req.method === "GET") {
    const cookies = parseCookies(req.headers.cookie);
    const record = cookies.sid ? sessions.get(cookies.sid) : null;
    if (!record) {
      res.writeHead(401, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ authenticated: true, user: record }));
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab02 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch01_lab02_cookies/app-vulnerable/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 3: Tạo mã nguồn bản vá

- **Mục đích:**
  - Tạo ứng dụng `app-fixed` luôn tái sinh Session ID 256-bit khi đăng nhập, xóa phiên cũ, áp đặt timeout và hỗ trợ đầy đủ cookie bảo mật gồm cả biến `ENABLE_HTTPS_COOKIE=true` cho chế độ HTTPS.
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab02_cookies/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const ENABLE_HTTPS_COOKIE = process.env.ENABLE_HTTPS_COOKIE === "true";
const COOKIE_NAME = ENABLE_HTTPS_COOKIE ? "__Host-sid" : "sid";
const IDLE_TIMEOUT_MS = 30 * 60 * 1000;
const ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60 * 1000;
const sessions = new Map();

function buildSessionCookie(value, maxAgeSeconds) {
  const attrs = [
    `${COOKIE_NAME}=${value}`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/",
    `Max-Age=${maxAgeSeconds}`
  ];
  if (ENABLE_HTTPS_COOKIE) {
    attrs.splice(2, 0, "Secure");
  }
  return attrs.join("; ");
}

function parseCookies(cookieHeader = "") {
  const result = {};
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      result[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  }
  return result;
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

function lookupSession(sid) {
  if (!sid || !sessions.has(sid)) {
    return null;
  }
  const record = sessions.get(sid);
  const now = Date.now();
  if (now - record.lastActivityAt > IDLE_TIMEOUT_MS || now - record.createdAt > ABSOLUTE_TIMEOUT_MS) {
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
      sendJson(res, 400, { error: "Invalid JSON body" });
      return;
    }

    if (body.username !== "alice" || body.password !== "CorrectHorseBatteryStaple2026") {
      sendJson(res, 401, { error: "Invalid credentials" });
      return;
    }

    const incoming = parseCookies(req.headers.cookie);
    if (incoming[COOKIE_NAME]) {
      sessions.delete(incoming[COOKIE_NAME]);
    }
    if (incoming.sid) {
      sessions.delete(incoming.sid);
    }

    const newSid = crypto.randomBytes(32).toString("hex");
    const now = Date.now();
    sessions.set(newSid, {
      username: "alice",
      role: "member",
      createdAt: now,
      lastActivityAt: now
    });

    sendJson(
      res,
      200,
      { status: "logged_in", cookieMode: ENABLE_HTTPS_COOKIE ? "https-strict" : "local-http" },
      { "Set-Cookie": buildSessionCookie(newSid, 1800) }
    );
    return;
  }

  if (req.url === "/api/me" && req.method === "GET") {
    const cookies = parseCookies(req.headers.cookie);
    const record = lookupSession(cookies[COOKIE_NAME]);
    if (!record) {
      sendJson(res, 401, { error: "Unauthorized" });
      return;
    }
    sendJson(res, 200, {
      authenticated: true,
      user: { username: record.username, role: record.role }
    });
    return;
  }

  if (req.url === "/api/logout" && req.method === "POST") {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies[COOKIE_NAME]) {
      sessions.delete(cookies[COOKIE_NAME]);
    }
    sendJson(
      res,
      200,
      { status: "logged_out" },
      { "Set-Cookie": buildSessionCookie("", 0) }
    );
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab02 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Lưu ý về hành vi `ENABLE_HTTPS_COOKIE`:
     - Trên kết nối HTTP thuần `http://127.0.0.1:3104`, `curl -b` cùng trình duyệt không gửi lại cookie mang thuộc tính `Secure` và tiền tố `__Host-` vì chưa có lớp TLS.
     - Do đó lab đặt mặc định `ENABLE_HTTPS_COOKIE=false` để thực hành đầy đủ luồng đăng nhập/đọc phiên qua `curl -c`/`-b` trên HTTP cục bộ, đồng thời cho phép bật `ENABLE_HTTPS_COOKIE=true` (dùng trong môi trường đứng sau Reverse Proxy HTTPS hoặc để kiểm tra trực tiếp chuỗi header `Set-Cookie: __Host-sid=...; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1800`).
  3. Tạo tệp `labs/ch01_lab02_cookies/app-fixed/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 4: Cấu hình Docker Compose

- **Mục đích:**
  - Khai báo hai container với cổng gắn chặt vào `127.0.0.1` (`3103` và `3104`).
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab02_cookies/docker-compose.yml`:

```yaml
services:
  app-vulnerable:
    build: ./app-vulnerable
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3103:3000"

  app-fixed:
    build: ./app-fixed
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
      ENABLE_HTTPS_COOKIE: "${ENABLE_HTTPS_COOKIE:-false}"
    ports:
      - "127.0.0.1:3104:3000"
```

#### Bước 5: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build và khởi chạy đồng thời hai dịch vụ đối chiếu của Lab 02 trên `127.0.0.1`.
- **Thao tác:**
  1. Khởi chạy Docker Compose:

```bash
cd labs/ch01_lab02_cookies
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận bản vá `3104` cấp cookie 256-bit mới kèm `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age=1800`, đọc được `/api/me` hợp lệ và hiển thị đầy đủ trên Burp Suite Proxy History.
  - **Cách thực hiện:**
    - Đăng nhập lưu cookie vào tệp tạm rồi gọi `/api/me` bằng chính cookie vừa nhận:

```bash
rm -f /tmp/lab02_cookie.txt

curl -i -c /tmp/lab02_cookie.txt -X POST http://127.0.0.1:3104/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"CorrectHorseBatteryStaple2026"}'

curl -i -b /tmp/lab02_cookie.txt http://127.0.0.1:3104/api/me
```

    - Gửi qua Burp Suite Community (`127.0.0.1:8080`) để đối chiếu trực quan header `Set-Cookie` giữa hai bản:

```bash
curl -i -x http://127.0.0.1:8080 -X POST http://127.0.0.1:3103/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"CorrectHorseBatteryStaple2026"}'

curl -i -x http://127.0.0.1:8080 -X POST http://127.0.0.1:3104/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"CorrectHorseBatteryStaple2026"}'
```

    - Tùy chọn kiểm chứng chế độ HTTPS (`__Host-sid` kèm `Secure`):

```bash
ENABLE_HTTPS_COOKIE=true docker compose up -d app-fixed

curl -i -X POST http://127.0.0.1:3104/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"CorrectHorseBatteryStaple2026"}'

ENABLE_HTTPS_COOKIE=false docker compose up -d app-fixed
```

  - **Kết quả mong đợi:**
    - Lệnh gọi `/api/me` trên `3104` trả `200 OK` kèm `{"authenticated":true,"user":{"username":"alice","role":"member"}}`.
    - Trong Burp Suite Proxy History, bản `3103` chỉ trả `Set-Cookie: sid=...; Path=/`, còn bản `3104` trả `Set-Cookie: sid=<64-hex>; HttpOnly; SameSite=Lax; Path=/; Max-Age=1800` (và chuyển thành `__Host-sid=<64-hex>; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=1800` khi bật `ENABLE_HTTPS_COOKIE=true`).
  - **Giải thích điều vừa xảy ra:**
    - Cờ `-c /tmp/lab02_cookie.txt` lưu header `Set-Cookie` từ server vào tệp tạm, rồi cờ `-b /tmp/lab02_cookie.txt` gửi lại giá trị đó trong header `Cookie` giống cách trình duyệt tự đính kèm cookie ở các request tiếp theo.
    - Trong `app-fixed/server.mjs`, hàm `buildSessionCookie(newSid, 1800)` luôn gắn `HttpOnly` (chặn `document.cookie`), `SameSite=Lax` (chặn form `POST` cross-site) cùng `Max-Age=1800`, và khi bật `ENABLE_HTTPS_COOKIE=true` sẽ tự đổi tên thành `__Host-sid` kèm cờ `Secure`.
    - Biến mặc định `ENABLE_HTTPS_COOKIE=false` được dùng cho môi trường HTTP cục bộ vì không có TLS thì `curl -b` và trình duyệt sẽ không gửi lại cookie có cờ `Secure`.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Xác nhận tấn công Session Fixation thành công trên bản lỗi `3103` nhưng bị chặn hoàn toàn trên bản vá `3104`.
  - **Cách thực hiện:**
    - Gửi request đăng nhập kèm cookie cố định `sid=fixed-session-demo` rồi dùng lại chính `sid=fixed-session-demo` để đọc `/api/me` trên cả hai dịch vụ:

```bash
curl -i -X POST http://127.0.0.1:3103/api/login \
  -H "Content-Type: application/json" \
  -H "Cookie: sid=fixed-session-demo" \
  -d '{"username":"alice","password":"CorrectHorseBatteryStaple2026"}'

curl -i http://127.0.0.1:3103/api/me \
  -H "Cookie: sid=fixed-session-demo"

curl -i -X POST http://127.0.0.1:3104/api/login \
  -H "Content-Type: application/json" \
  -H "Cookie: sid=fixed-session-demo" \
  -d '{"username":"alice","password":"CorrectHorseBatteryStaple2026"}'

curl -i http://127.0.0.1:3104/api/me \
  -H "Cookie: sid=fixed-session-demo"
```

  - **Kết quả mong đợi:**
    - Trên bản lỗi `3103`, `/api/login` giữ nguyên `sid=fixed-session-demo` và lệnh gọi `/api/me` bằng cookie cố định trả `200 OK` (lộ dữ liệu tài khoản).
    - Trên bản vá `3104`, `/api/login` bỏ qua cookie cũ để sinh `sid` 256-bit hoàn toàn mới, và lệnh gọi `/api/me` dùng lại `Cookie: sid=fixed-session-demo` bị từ chối với mã `401 Unauthorized`.
  - **Giải thích điều vừa xảy ra:**
    - Ở `app-vulnerable/server.mjs`, dòng `const sid = incoming.sid || crypto.randomBytes(8).toString("hex")` tái sử dụng thẳng `fixed-session-demo` từ client để gắn phiên của `alice`, nên ai biết trước chuỗi đó đều đọc được `/api/me`.
    - Ở `app-fixed/server.mjs`, ngay sau khi đăng nhập thành công, server xóa cả `incoming[COOKIE_NAME]` lẫn `incoming.sid` khỏi `sessions` rồi gọi `crypto.randomBytes(32).toString("hex")` tạo một `newSid` 256-bit hoàn toàn mới.
    - Do `fixed-session-demo` không có trong bản đồ `sessions` của bản vá, hàm `lookupSession()` trả về `null` và chặn yêu cầu bằng `401 Unauthorized`.

### 6. Dọn dẹp

1. Xóa tệp cookie tạm và dừng toàn bộ container của Lab 02:

```bash
rm -f /tmp/lab02_cookie.txt
cd labs/ch01_lab02_cookies
docker compose down -v --remove-orphans
```

---

## Lab 03: Kiểm thử chữ ký JWT

### 1. Bài toán

- **Mô tả:**
  - Dựng song song hai container Node.js ESM thuần `node:http` cùng `node:crypto` (không cần cài gói ngoài) trên `127.0.0.1`: bản chứa lỗi tại `127.0.0.1:3105` (`app-vulnerable`, RSA-2048) tin trực tiếp trường `header.alg` từ token (chấp nhận `alg: "none"`, bỏ qua `aud` cùng `exp`), đối chiếu với bản đã vá tại `127.0.0.1:3106` (`app-fixed`, RSA-3072 đạt ngưỡng 128-bit) ghim cứng thuật toán `RS256` bằng `crypto.verify("RSA-SHA256", ...)`, kiểm tra đầy đủ `iss`, `aud`, `exp`, `nbf` và kiểm soát quyền `role === "admin"` tại `/api/admin`.
  - Thực hiện kiểm thử hợp lệ lẫn kiểm thử âm tính với token không ký bằng `curl`, lệnh `node -e` cùng Burp Suite Community Repeater qua proxy cục bộ `127.0.0.1:8080`.
- **Điều bạn sẽ trực tiếp chứng kiến:**
  - Bạn sẽ tự tạo bằng `node -e` một chuỗi JWT giả có `alg: "none"` cùng `role: "admin"` không hề có chữ ký mật mã, gửi lên `3105` để thấy server lỗi mở thẳng `/api/admin`, rồi gửi đúng chuỗi đó sang `3106` để chứng kiến bản vá chặn ngay bằng `401 Unauthorized`.
  - Bài lab này thực hành trực tiếp kiến thức về cấu trúc JWT, chữ ký bất đối xứng `RS256` cùng lỗ hổng giả mạo thuật toán trong `02_authentication.md`.
- **Tài liệu tham khảo:**
  - [RFC 7519 — JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519)
  - [RFC 8725 — JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Tester["curl / Burp Repeater<br/>(Proxy 127.0.0.1:8080)"]
    end

    subgraph Sandbox["Docker Compose Sandbox (127.0.0.1 Only)"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3105 -> 3000)<br/>Chấp nhận alg none + Thiếu check claims"]
        Fixed["app-fixed<br/>(127.0.0.1:3106 -> 3000)<br/>Ghim RS256 + Verify RSA-SHA256 + Claims"]
    end

    Tester -->|"1. Test unsigned JWT (3105)"| Vuln
    Tester -->|"2. Kiểm chứng bản vá (3106)"| Fixed
    Fixed --x|"401 Unauthorized / 403 Forbidden"| Tester

    style ClientZone fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Sandbox fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Tester fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Vuln fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Fixed fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2. Thời gian thực hành

- **Thời gian ước tính:** **\~35 phút**
- **Chi phí dự kiến:** **\$0.00** (100% chạy cục bộ bằng Docker Compose trên `127.0.0.1`).

### 3. Thứ tự thực hiện

1. Tạo thư mục `labs/ch01_lab03_jwt/` cùng hai thư mục dịch vụ `app-vulnerable` và `app-fixed`.
   - Lý do làm trước:
     - Tách riêng cặp ứng dụng xác minh JWT của Lab 03 khỏi các bài lab khác.
2. Tạo mã nguồn `server.mjs` cùng `Dockerfile` non-root cho cả bản lỗi lẫn bản vá.
   - Lý do làm trước:
     - Mỗi container tự sinh cặp khóa RSA độc lập lúc khởi động (bản vá dùng RSA-3072) để đối chiếu cơ chế xác minh chữ ký.
3. Tạo tệp `docker-compose.yml` bind chặt `127.0.0.1:3105` cùng `127.0.0.1:3106` rồi khởi chạy.
   - Lý do làm trước:
     - Đảm bảo cả hai endpoint sẵn sàng cấp token RS256 hợp lệ và tiếp nhận kiểm thử âm tính.
4. Thực hiện kiểm thử token hợp lệ, kiểm thử âm tính token không chữ ký bằng `curl` cùng Burp Suite Repeater, sau đó dọn dẹp container.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo thư mục làm việc cô lập cho Lab 03.
- **Thao tác:**
  1. Tạo hai thư mục con cho bản lỗi và bản vá:

```bash
mkdir -p labs/ch01_lab03_jwt/app-vulnerable labs/ch01_lab03_jwt/app-fixed
```

#### Bước 2: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Xây dựng dịch vụ `app-vulnerable` cấp JWT `RS256` nhưng bộ xác minh chấp nhận `header.alg === "none"` và bỏ qua kiểm tra `aud` cùng `exp`.
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab03_jwt/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048
});

function signToken(payload) {
  const header = { alg: "RS256", typ: "JWT" };
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto
    .sign("RSA-SHA256", Buffer.from(`${h}.${p}`), privateKey)
    .toString("base64url");
  return `${h}.${p}.${sig}`;
}

function verifyTokenInsecure(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [h, p, s] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
    payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  } catch {
    return null;
  }

  // Lỗi: chấp nhận alg "none" không kiểm tra chữ ký và bỏ qua aud/exp
  if (header.alg === "none") {
    return payload;
  }

  if (header.alg === "RS256") {
    const ok = crypto.verify(
      "RSA-SHA256",
      Buffer.from(`${h}.${p}`),
      publicKey,
      Buffer.from(s, "base64url")
    );
    return ok ? payload : null;
  }

  return null;
}

const server = http.createServer((req, res) => {
  if (req.url === "/api/token" && req.method === "POST") {
    const now = Math.floor(Date.now() / 1000);
    const token = signToken({
      iss: "http://127.0.0.1:3105",
      aud: "lab03-api",
      sub: "u-alice",
      role: "user",
      iat: now,
      exp: now + 600
    });
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ accessToken: token }));
    return;
  }

  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const claims = token ? verifyTokenInsecure(token) : null;

  if (req.url === "/api/profile" && req.method === "GET") {
    if (!claims) {
      res.writeHead(401, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ sub: claims.sub, role: claims.role }));
    return;
  }

  if (req.url === "/api/admin" && req.method === "GET") {
    if (!claims) {
      res.writeHead(401, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }
    if (claims.role !== "admin") {
      res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Forbidden" }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ secretConfig: "lab03-admin-panel-access" }));
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab03 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch01_lab03_jwt/app-vulnerable/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 3: Tạo mã nguồn bản vá

- **Mục đích:**
  - Xây dựng dịch vụ `app-fixed` ghim cứng `RS256` phía server, xác minh chữ ký bằng `crypto.verify("RSA-SHA256", ...)`, đối chiếu chặt `iss`, `aud`, `exp`, `nbf` và kiểm tra `role === "admin"` tại `/api/admin`.
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab03_jwt/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const EXPECTED_ISS = "http://127.0.0.1:3106";
const EXPECTED_AUD = "lab03-api";

// Khóa RSA-3072 đạt ngưỡng an toàn 128-bit theo NIST SP 800-57 cùng ASVS 5.0 V11.2.3
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 3072
});

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(payload));
}

function signTokenRS256(claims) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT", kid: "lab03-rsa-1" };
  const payload = {
    iss: EXPECTED_ISS,
    aud: EXPECTED_AUD,
    iat: now,
    nbf: now,
    exp: now + 600,
    jti: crypto.randomUUID(),
    ...claims
  };
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto
    .sign("RSA-SHA256", Buffer.from(`${h}.${p}`), privateKey)
    .toString("base64url");
  return `${h}.${p}.${sig}`;
}

function verifyTokenRS256(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [h, p, s] = parts;
  if (!h || !p || !s) {
    return null;
  }

  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
    payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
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

  const validSig = crypto.verify(
    "RSA-SHA256",
    Buffer.from(`${h}.${p}`),
    publicKey,
    Buffer.from(s, "base64url")
  );
  if (!validSig) {
    return null;
  }

  const now = Math.floor(Date.now() / 1000);
  if (payload.iss !== EXPECTED_ISS || payload.aud !== EXPECTED_AUD) {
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

const server = http.createServer((req, res) => {
  if (req.url === "/api/token" && req.method === "POST") {
    const token = signTokenRS256({ sub: "u-alice", role: "user" });
    sendJson(res, 200, { accessToken: token });
    return;
  }

  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const claims = token ? verifyTokenRS256(token) : null;

  if (req.url === "/api/profile" && req.method === "GET") {
    if (!claims) {
      sendJson(res, 401, { error: "Unauthorized" });
      return;
    }
    sendJson(res, 200, { sub: claims.sub, role: claims.role });
    return;
  }

  if (req.url === "/api/admin" && req.method === "GET") {
    if (!claims) {
      sendJson(res, 401, { error: "Unauthorized" });
      return;
    }
    if (claims.role !== "admin") {
      sendJson(res, 403, { error: "Forbidden" });
      return;
    }
    sendJson(res, 200, { secretConfig: "lab03-admin-panel-access" });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab03 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch01_lab03_jwt/app-fixed/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 4: Cấu hình Docker Compose

- **Mục đích:**
  - Khai báo hai container JWT với cổng gắn chặt vào `127.0.0.1` (`3105` và `3106`).
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab03_jwt/docker-compose.yml`:

```yaml
services:
  app-vulnerable:
    build: ./app-vulnerable
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3105:3000"

  app-fixed:
    build: ./app-fixed
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3106:3000"
```

#### Bước 5: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build image và chạy song song hai ứng dụng xác minh JWT trên `127.0.0.1`.
- **Thao tác:**
  1. Khởi chạy Docker Compose:

```bash
cd labs/ch01_lab03_jwt
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận token `RS256` hợp lệ đọc được `/api/profile` trả `200 OK` trên cả hai dịch vụ, đồng thời tài khoản `role: "user"` gọi `/api/admin` trên bản vá `3106` bị chặn đúng với mã `403 Forbidden`.
  - **Cách thực hiện:**
    - Lấy token hợp lệ từ từng cổng rồi gọi `/api/profile` và `/api/admin`:

```bash
TOKEN_VULN=$(curl -s -X POST http://127.0.0.1:3105/api/token | node -e "const d = JSON.parse(require('node:fs').readFileSync(0,'utf8')); console.log(d.accessToken);")
curl -i http://127.0.0.1:3105/api/profile -H "Authorization: Bearer $TOKEN_VULN"

TOKEN_FIXED=$(curl -s -X POST http://127.0.0.1:3106/api/token | node -e "const d = JSON.parse(require('node:fs').readFileSync(0,'utf8')); console.log(d.accessToken);")
curl -i http://127.0.0.1:3106/api/profile -H "Authorization: Bearer $TOKEN_FIXED"
curl -i http://127.0.0.1:3106/api/admin -H "Authorization: Bearer $TOKEN_FIXED"
```

  - **Kết quả mong đợi:**
    - Hai lệnh gọi `/api/profile` trả `200 OK` với `{"sub":"u-alice","role":"user"}`.
    - Lệnh gọi `/api/admin` trên `3106` trả `403 Forbidden` vì token có chữ ký hợp lệ nhưng không mang quyền `admin`.
  - **Giải thích điều vừa xảy ra:**
    - Endpoint `POST /api/token` phát hành JWT thật được ký bằng Private Key RSA với `role: "user"`, nên `verifyTokenRS256(token)` xác minh chữ ký khớp và cho phép đọc `GET /api/profile`.
    - Khi dùng đúng token hợp lệ đó gọi `GET /api/admin` trên `3106`, bước xác thực danh tính (**Authentication**) đã qua nhưng kiểm tra phân quyền (`if (claims.role !== "admin")`) thất bại nên server trả `403 Forbidden`.
    - Kết quả này minh họa rõ sự khác biệt giữa `401 Unauthorized` (token sai hoặc hết hạn) với `403 Forbidden` (token đúng nhưng không đủ quyền).
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Xác minh kiểm thử âm tính với mẫu token không chữ ký (`alg: "none"`, `role: "admin"`): bản lỗi `3105` chấp nhận sai, bản vá `3106` từ chối `401 Unauthorized`.
  - **Cách thực hiện:**
    - Tạo mẫu JWT kiểm thử không chữ ký bằng `node -e` rồi gửi tới `/api/admin` trên hai cổng sandbox cục bộ (có thể thêm `-x http://127.0.0.1:8080` để đưa request vào Burp Suite Proxy → Send to Repeater và tự chỉnh phần header/payload trực tiếp):

```bash
UNSIGNED_TEST_JWT=$(node -e "
  const h = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ sub: 'u-alice', role: 'admin' })).toString('base64url');
  console.log(h + '.' + p + '.');
")

curl -i http://127.0.0.1:3105/api/admin \
  -H "Authorization: Bearer $UNSIGNED_TEST_JWT"

curl -i http://127.0.0.1:3106/api/admin \
  -H "Authorization: Bearer $UNSIGNED_TEST_JWT"

curl -i -x http://127.0.0.1:8080 http://127.0.0.1:3106/api/admin \
  -H "Authorization: Bearer $UNSIGNED_TEST_JWT"
```

  - **Kết quả mong đợi:**
    - Bản lỗi `3105` chấp nhận mẫu token không chữ ký và trả `200 OK` kèm dữ liệu `/api/admin`.
    - Bản vá `3106` lập tức từ chối mẫu token không hợp lệ với mã `401 Unauthorized` (hiển thị rõ trong tab Repeater của Burp Suite khi gửi qua `127.0.0.1:8080`).
  - **Giải thích điều vừa xảy ra:**
    - Chuỗi `UNSIGNED_TEST_JWT` khai báo `"alg":"none"` cùng phần chữ ký rỗng sau dấu chấm thứ hai, khiến nhánh `if (header.alg === "none") return payload` trong `app-vulnerable/server.mjs` bỏ qua toàn bộ kiểm tra mật mã và tin luôn `"role":"admin"`.
    - Trong `app-fixed/server.mjs`, hàm `verifyTokenRS256(token)` chặn ngay từ dòng `if (!h || !p || !s) return null` (từ chối chữ ký rỗng) đồng thời ghim cứng `if (header.alg !== "RS256" || header.typ !== "JWT") return null`.
    - Tiếp đó server mới gọi `crypto.verify("RSA-SHA256", ...)` với `publicKey` RSA-3072 cùng đối chiếu đủ `iss`, `aud`, `exp`, `nbf`, nên mọi token giả đều bị chặn với `401 Unauthorized`.

### 6. Dọn dẹp

1. Dừng và xóa toàn bộ container cùng mạng tạm của Lab 03:

```bash
cd labs/ch01_lab03_jwt
docker compose down -v --remove-orphans
```

---

## Lab 04: Kiểm thử chính sách CORS

### 1. Bài toán

- **Mô tả:**
  - Dựng song song hai container Node.js ESM trên `127.0.0.1`: bản chứa lỗi tại `127.0.0.1:3107` (`app-vulnerable`) phản xạ thẳng mọi `req.headers.origin` (kể cả `Origin: null`) vào `Access-Control-Allow-Origin` kèm `Access-Control-Allow-Credentials: true`, thiếu `Vary: Origin`, đồng thời trả CSP yếu có `'unsafe-inline'`, đối chiếu với bản đã vá tại `127.0.0.1:3108` (`app-fixed`) khóa allowlist chính xác `http://127.0.0.1:5173`, từ chối `Origin: null`, luôn gửi `Vary: Origin`, sinh `nonce` mới trên từng response cho Strict CSP cùng gắn `Cross-Origin-Opener-Policy` và `Cross-Origin-Resource-Policy`.
  - Đối chiếu trực tiếp phản hồi Preflight `OPTIONS`, API `/api/account` và Strict CSP tại `/` bằng `curl` cùng Burp Suite Repeater.
- **Điều bạn sẽ trực tiếp chứng kiến:**
  - Bạn sẽ thấy server lỗi `3107` phản xạ nguyên cả `Origin: http://example.com` lẫn `Origin: null` đi kèm `Access-Control-Allow-Credentials: true`, trong khi server vá `3108` chỉ cấp phép cho đúng `http://127.0.0.1:5173`, trả `403` cho Preflight `OPTIONS` từ origin lạ và sinh `nonce` mới trên mỗi lần tải trang `GET /`.
  - Bài lab này thực hành trực tiếp kiến thức về CORS allowlist, `Vary: Origin`, Strict CSP dùng `nonce` cùng header cô lập `COOP`/`CORP` trong `03_browser_security.md`.
- **Tài liệu tham khảo:**
  - [WHATWG — Fetch Living Standard](https://fetch.spec.whatwg.org/)
  - [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Tester["curl / Burp Repeater<br/>(Origin: 127.0.0.1:5173 vs example.com / null)"]
    end

    subgraph Sandbox["Docker Compose Sandbox (127.0.0.1 Only)"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3107 -> 3000)<br/>Phản xạ mọi Origin + CSP unsafe-inline"]
        Fixed["app-fixed<br/>(127.0.0.1:3108 -> 3000)<br/>Allowlist Origin + Vary + Strict CSP Nonce"]
    end

    Tester -->|"1. Test CORS phản xạ (3107)"| Vuln
    Tester -->|"2. Kiểm chứng bản vá (3108)"| Fixed
    Fixed --x|"Từ chối Origin lạ / null"| Tester

    style ClientZone fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Sandbox fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Tester fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Vuln fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Fixed fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2. Thời gian thực hành

- **Thời gian ước tính:** **\~30 phút**
- **Chi phí dự kiến:** **\$0.00** (100% chạy cục bộ bằng Docker Compose trên `127.0.0.1`).

### 3. Thứ tự thực hiện

1. Tạo thư mục `labs/ch01_lab04_cors/` cùng hai thư mục con `app-vulnerable` và `app-fixed`.
   - Lý do làm trước:
     - Độc lập hóa mã nguồn CORS cùng CSP của Lab 04 khỏi các bài lab trước.
2. Tạo tệp `server.mjs` cùng `Dockerfile` non-root cho cả bản lỗi lẫn bản vá.
   - Lý do làm trước:
     - Cài đặt chính xác hành vi phản xạ `Origin` ở bản lỗi và đối chiếu `Set` allowlist kèm Strict CSP `nonce` ở bản vá.
3. Tạo tệp `docker-compose.yml` bind chặt `127.0.0.1:3107` cùng `127.0.0.1:3108` rồi khởi chạy.
   - Lý do làm trước:
     - Đưa hai ứng dụng vào trạng thái lắng nghe trên loopback để so sánh header phản hồi trực tiếp.
4. Thực hiện kiểm thử origin hợp lệ (`http://127.0.0.1:5173`), kiểm thử origin không tin cậy (`http://example.com`, `null`) cùng kiểm chứng `nonce` động, sau đó dọn dẹp container.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo không gian thực hành độc lập cho Lab 04.
- **Thao tác:**
  1. Tạo hai thư mục cho hai phiên bản đối chiếu:

```bash
mkdir -p labs/ch01_lab04_cors/app-vulnerable labs/ch01_lab04_cors/app-fixed
```

#### Bước 2: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Tạo ứng dụng `app-vulnerable` phản xạ trực tiếp mọi `Origin` (kể cả `null`) kèm `Access-Control-Allow-Credentials: true`, thiếu `Vary: Origin` và đặt CSP chứa `'unsafe-inline'`.
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab04_cors/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

const server = http.createServer((req, res) => {
  if (req.headers.origin) {
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.url === "/" && req.method === "GET") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"
    });
    res.end(
      "<!doctype html><html><body><h1>Lab04 Vulnerable</h1><script>console.log('inline');</script></body></html>"
    );
    return;
  }

  if (req.url === "/api/account" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ userId: "u-alice", email: "alice@example.com", balance: 4200 }));
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab04 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch01_lab04_cors/app-vulnerable/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 3: Tạo mã nguồn bản vá

- **Mục đích:**
  - Tạo ứng dụng `app-fixed` chỉ chấp nhận chính xác `Origin` nằm trong `ALLOWED_ORIGINS`, từ chối `Origin: null`, luôn gửi `Vary: Origin`, sinh `nonce` mới mỗi request cho Strict CSP và gắn `COOP` cùng `CORP`.
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab04_cors/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const ALLOWED_ORIGINS = new Set(["http://127.0.0.1:5173"]);

function applyIsolationHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
}

function applyCors(req, res) {
  const origin = req.headers.origin;
  res.setHeader("Vary", "Origin");
  if (!origin || origin === "null" || !ALLOWED_ORIGINS.has(origin)) {
    return false;
  }
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Max-Age", "600");
  return true;
}

const server = http.createServer((req, res) => {
  applyIsolationHeaders(res);

  if (req.method === "OPTIONS") {
    const allowed = applyCors(req, res);
    res.writeHead(allowed ? 204 : 403);
    res.end();
    return;
  }

  if (req.url === "/" && req.method === "GET") {
    const nonce = crypto.randomBytes(16).toString("base64");
    const csp = [
      "default-src 'self'",
      `script-src 'nonce-${nonce}' 'strict-dynamic'`,
      "object-src 'none'",
      "base-uri 'none'",
      "frame-ancestors 'none'"
    ].join("; ");

    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": csp
    });
    res.end(
      `<!doctype html><html><body><h1>Lab04 Hardened</h1><script nonce="${nonce}">console.log("trusted");</script></body></html>`
    );
    return;
  }

  if (req.url === "/api/account" && req.method === "GET") {
    applyCors(req, res);
    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"
    });
    res.end(JSON.stringify({ userId: "u-alice", email: "alice@example.com", balance: 4200 }));
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab04 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch01_lab04_cors/app-fixed/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 4: Cấu hình Docker Compose

- **Mục đích:**
  - Khai báo hai container CORS với cổng gắn chặt vào `127.0.0.1` (`3107` và `3108`).
- **Thao tác:**
  1. Tạo tệp `labs/ch01_lab04_cors/docker-compose.yml`:

```yaml
services:
  app-vulnerable:
    build: ./app-vulnerable
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3107:3000"

  app-fixed:
    build: ./app-fixed
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3108:3000"
```

#### Bước 5: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build và khởi chạy đồng thời hai ứng dụng kiểm thử CORS cùng Strict CSP trên `127.0.0.1`.
- **Thao tác:**
  1. Khởi chạy Docker Compose:

```bash
cd labs/ch01_lab04_cors
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận bản vá `3108` cấp phép CORS đầy đủ kèm `Vary: Origin` cho đúng origin tin cậy `http://127.0.0.1:5173`, đồng thời sinh giá trị `nonce` mới trên mỗi lần gọi `GET /`.
  - **Cách thực hiện:**
    - Gửi Preflight `OPTIONS` cùng `GET /api/account` với `Origin: http://127.0.0.1:5173`, sau đó gọi `GET /` hai lần liên tiếp để kiểm tra `nonce`:

```bash
curl -i -X OPTIONS http://127.0.0.1:3108/api/account \
  -H "Origin: http://127.0.0.1:5173" \
  -H "Access-Control-Request-Method: GET"

curl -i http://127.0.0.1:3108/api/account \
  -H "Origin: http://127.0.0.1:5173"

curl -sD - -o /dev/null http://127.0.0.1:3108/ | grep -i "content-security-policy"
curl -sD - -o /dev/null http://127.0.0.1:3108/ | grep -i "content-security-policy"
```

  - **Kết quả mong đợi:**
    - Preflight trả `204 No Content` và `GET /api/account` trả `200 OK`, đều chứa `Access-Control-Allow-Origin: http://127.0.0.1:5173`, `Access-Control-Allow-Credentials: true`, `Vary: Origin`, `Cross-Origin-Opener-Policy: same-origin` cùng `Cross-Origin-Resource-Policy: same-origin`.
    - Hai lần gọi `GET /` trả hai giá trị `script-src 'nonce-<random-base64>' 'strict-dynamic'` hoàn toàn khác nhau, kèm `object-src 'none'`, `base-uri 'none'` và `frame-ancestors 'none'`.
  - **Giải thích điều vừa xảy ra:**
    - Vì `http://127.0.0.1:5173` khớp chính xác trong tập `ALLOWED_ORIGINS` của `app-fixed/server.mjs`, hàm `applyCors(req, res)` cấp đầy đủ header CORS kèm `Vary: Origin` để proxy/CDN không cache nhầm quyền đọc giữa các origin.
    - Hàm `applyIsolationHeaders(res)` bổ sung `Cross-Origin-Opener-Policy: same-origin` cùng `Cross-Origin-Resource-Policy: same-origin` nhằm cô lập cửa sổ tab và chặn nhúng tài nguyên trái phép.
    - Ở hai lần gọi `GET /`, dòng `crypto.randomBytes(16).toString("base64")` tạo hai mã `nonce` 128-bit khác nhau cho Strict CSP để kẻ tấn công không thể đoán trước mã nhằm chèn script độc hại.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Xác nhận bản lỗi `3107` phản xạ cả `Origin: http://example.com` lẫn `Origin: null` kèm `Access-Control-Allow-Credentials: true`, trong khi bản vá `3108` từ chối cấp phép đọc cross-origin.
  - **Cách thực hiện:**
    - Gửi cùng cặp header `Origin: http://example.com` và `Origin: null` tới cả hai cổng (tùy chọn gửi qua Burp Suite Proxy `-x http://127.0.0.1:8080` rồi mở Repeater để đổi nhanh giá trị `Origin`):

```bash
curl -i http://127.0.0.1:3107/api/account -H "Origin: http://example.com"
curl -i http://127.0.0.1:3107/api/account -H "Origin: null"

curl -i http://127.0.0.1:3108/api/account -H "Origin: http://example.com"
curl -i http://127.0.0.1:3108/api/account -H "Origin: null"

curl -i -x http://127.0.0.1:8080 -X OPTIONS http://127.0.0.1:3108/api/account \
  -H "Origin: http://example.com" \
  -H "Access-Control-Request-Method: GET"
```

  - **Kết quả mong đợi:**
    - Bản lỗi `3107` phản xạ nguyên `Access-Control-Allow-Origin: http://example.com` và `Access-Control-Allow-Origin: null` đi kèm `Access-Control-Allow-Credentials: true`.
    - Bản vá `3108` vẫn trả `Vary: Origin`, tuyệt đối không xuất hiện `Access-Control-Allow-Origin` hay `Access-Control-Allow-Credentials` trên `GET`, và trả `403 Forbidden` cho Preflight `OPTIONS` từ origin không nằm trong danh sách tin cậy.
  - **Giải thích điều vừa xảy ra:**
    - Ở `app-vulnerable/server.mjs`, dòng `res.setHeader("Access-Control-Allow-Origin", req.headers.origin)` chép thẳng mọi `Origin` (kể cả `http://example.com` hay `null` từ `<iframe sandbox>`) vào phản hồi, mở quyền cho trang web ngoài đọc dữ liệu kèm cookie của nạn nhân.
    - Ở `app-fixed/server.mjs`, điều kiện `if (!origin || origin === "null" || !ALLOWED_ORIGINS.has(origin)) return false` không gắn header `Access-Control-Allow-*` trên `GET` (trình duyệt lập tức chặn mã JavaScript trang ngoài đọc nội dung) và trả `403 Forbidden` ở Preflight `OPTIONS`.
    - Ngay cả khi từ chối, server vẫn gửi `Vary: Origin` để các tầng cache trung gian phân tách khóa lưu trữ rõ ràng theo từng origin.

### 6. Dọn dẹp

1. Dừng và xóa toàn bộ container cùng mạng tạm của Lab 04:

```bash
cd labs/ch01_lab04_cors
docker compose down -v --remove-orphans
```

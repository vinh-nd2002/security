# Chương 2: Bài tập thực hành

---

## Chuẩn bị môi trường

- **Giới hạn an toàn:**
  - Toàn bộ 5 bài lab chạy cô lập trên máy cục bộ tại địa chỉ `127.0.0.1` bằng Docker Compose cùng Node.js 24 LTS ESM với chi phí **\$0.00**.
  - Mọi tệp `docker-compose.yml` bắt buộc bind cổng theo dạng `127.0.0.1:<port>:<port>`, container chạy bằng tài khoản non-root `USER node`, tuyệt đối không mở cổng ra `0.0.0.0`.
  - Tuyệt đối không dùng các lệnh kiểm thử trong tài liệu này gửi request tới bất kỳ tên miền hoặc địa chỉ IP bên ngoài môi trường sandbox cục bộ.
  - Người học muốn luyện tập mở rộng thêm tình huống thực tế có thể sử dụng nền tảng hợp pháp [PortSwigger Web Security Academy](https://portswigger.net/web-security).
- **Công cụ cần có:**
  - Docker Desktop (hoặc Docker Engine kèm Docker Compose v2).
  - Node.js 24 LTS.
  - `curl` để gửi request và quan sát HTTP response thô trên terminal.
  - Burp Suite Community chạy proxy cục bộ tại `127.0.0.1:8080` để ghi nhận HTTP History và kiểm tra header, payload trực quan.

## Danh sách bài Lab

| Bài Lab | Công việc chính | Môi trường | Thời gian | Chi phí |
| :--- | :--- | :--- | :--- | :--- |
| **Lab 01** | Kiểm thử lỗi BOLA | Local Docker (`127.0.0.1:3201` / `3202`, `labs/ch02_lab01_bola/`) | \~30 phút | \$0.00 |
| **Lab 02** | Kiểm thử lỗi SSRF | Local Docker (`127.0.0.1:3203` / `3204`, `labs/ch02_lab02_ssrf/`) | \~35 phút | \$0.00 |
| **Lab 03** | Kiểm thử lỗi Injection | Local Docker (`127.0.0.1:3205` / `3206`, `labs/ch02_lab03_injection/`) | \~35 phút | \$0.00 |
| **Lab 04** | Kiểm thử lỗi XSS | Local Docker (`127.0.0.1:3207` / `3208`, `labs/ch02_lab04_xss/`) | \~30 phút | \$0.00 |
| **Lab 05** | Kiểm thử lỗi Mass Assignment | Local Docker (`127.0.0.1:3209` / `3210`, `labs/ch02_lab05_api_logic/`) | \~35 phút | \$0.00 |

---

## Lab 01: Kiểm thử lỗi BOLA

### 1. Bài toán

- **Mô tả:**
  - Dựng song song hai dịch vụ Node.js 24 LTS ESM cô lập trên `127.0.0.1` trong thư mục `labs/ch02_lab01_bola/`:
    - `app-vulnerable` (`127.0.0.1:3201`) cho phép tài khoản đã đăng nhập đọc đơn hàng của người dùng khác tại `GET /api/orders/:id` do thiếu kiểm tra `ownerId` cùng `tenantId` (BOLA) và cho phép người dùng thường xóa tài khoản tại `DELETE /api/admin/users/:id` do thiếu kiểm tra vai trò quản trị (BFLA).
    - `app-fixed` (`127.0.0.1:3202`) ép điều kiện kiểm tra đồng thời `ownerId` cùng `tenantId` ngay bước truy xuất bản ghi (trả đồng nhất `404 Not Found` khi nằm ngoài quyền sở hữu) và đặt chốt kiểm tra quyền tập trung `users:delete` theo nguyên tắc Deny-by-Default (trả `403 Forbidden` cho tài khoản `member`).
  - Đối chiếu kết quả bằng `curl` và ghi nhận luồng request qua Burp Suite Community tại `127.0.0.1:8080`.
- **Tài liệu tham khảo:**
  - [OWASP API Security Top 10:2023 — API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
  - [OWASP API Security Top 10:2023 — API5:2023 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)
  - [OWASP ASVS v5.0.0 — Chapter V8: Authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)
  - [PortSwigger Web Security Academy — Access Control Vulnerabilities](https://portswigger.net/web-security/access-control)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Tester["curl / Burp Suite<br/>(Bearer token-alice-member)"]
    end

    subgraph Sandbox["Docker Compose Sandbox (127.0.0.1 Only)"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3201 -> 3000)<br/>Thiếu kiểm tra ownerId + role"]
        Fixed["app-fixed<br/>(127.0.0.1:3202 -> 3000)<br/>Kiểm tra ownerId + tenantId + users:delete"]
    end

    Tester -->|"1. Kiểm thử bản lỗi (3201)"| Vuln
    Tester -->|"2. Kiểm chứng bản vá (3202)"| Fixed
    Fixed --x|"404 Order not found / 403 Forbidden"| Tester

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

1. Tạo cây thư mục `labs/ch02_lab01_bola/` với hai thư mục dịch vụ `app-vulnerable` cùng `app-fixed`.
   - Lý do làm trước:
     - Chuẩn bị ngữ cảnh build độc lập để Docker Compose đóng gói riêng từng container.
2. Tạo mã nguồn `server.mjs` cùng `Dockerfile` chạy non-root `USER node` cho bản lỗi và bản vá.
   - Lý do làm trước:
     - Docker Compose cần sẵn mã nguồn cùng chỉ thị build trước khi khởi tạo image.
3. Khai báo `docker-compose.yml` bind chặt cổng `127.0.0.1:3201:3000` và `127.0.0.1:3202:3000`, sau đó chạy `docker compose up --build -d`.
   - Lý do làm trước:
     - Đảm bảo hai ứng dụng cùng lắng nghe trên `127.0.0.1` trước khi thực hiện bộ lệnh kiểm chứng.
4. Thực hiện đối chiếu Test 1 (kịch bản hợp lệ) cùng Test 2 (kịch bản bị chặn), rồi dừng và xóa toàn bộ container.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo thư mục làm việc cô lập cho Lab 01 bên trong `labs/`.
- **Thao tác:**
  1. Tạo hai thư mục ứng dụng đối chiếu:

```bash
mkdir -p labs/ch02_lab01_bola/app-vulnerable labs/ch02_lab01_bola/app-fixed
```

#### Bước 2: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Xây dựng dịch vụ `app-vulnerable` có xác thực token nhưng thiếu kiểm tra quyền sở hữu đối tượng (`ownerId`, `tenantId`) tại `GET /api/orders/:id` và thiếu kiểm tra vai trò quản trị tại `DELETE /api/admin/users/:id`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab01_bola/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

const SESSIONS = new Map([
  ["token-alice-member", { userId: "u-alice", tenantId: "tenant-a", role: "member" }],
  ["token-carol-admin", { userId: "u-carol", tenantId: "tenant-a", role: "admin" }],
  ["token-bob-member", { userId: "u-bob", tenantId: "tenant-b", role: "member" }]
]);

const users = new Map([
  ["u-alice", { id: "u-alice", tenantId: "tenant-a", email: "alice@tenant-a.example.com", role: "member" }],
  ["u-carol", { id: "u-carol", tenantId: "tenant-a", email: "carol@tenant-a.example.com", role: "admin" }],
  ["u-dave", { id: "u-dave", tenantId: "tenant-a", email: "dave@tenant-a.example.com", role: "member" }],
  ["u-bob", { id: "u-bob", tenantId: "tenant-b", email: "bob@tenant-b.example.com", role: "member" }]
]);

const orders = new Map([
  ["ord-1001", { id: "ord-1001", ownerId: "u-alice", tenantId: "tenant-a", item: "Starter Plan", totalUsd: 49 }],
  ["ord-1002", { id: "ord-1002", ownerId: "u-carol", tenantId: "tenant-a", item: "Team Plan", totalUsd: 199 }],
  ["ord-2001", { id: "ord-2001", ownerId: "u-bob", tenantId: "tenant-b", item: "Enterprise Plan", totalUsd: 899 }]
]);

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

function requireAuth(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    return null;
  }
  const token = header.slice(7).trim();
  return SESSIONS.get(token) || null;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);
  const user = requireAuth(req);
  if (!user) {
    sendJson(res, 401, { error: "Unauthorized" });
    return;
  }

  // Lỗi BOLA: truy xuất trực tiếp theo :id, bỏ qua kiểm tra ownerId và tenantId
  const orderMatch = url.pathname.match(/^\/api\/orders\/([^/]+)$/);
  if (req.method === "GET" && orderMatch) {
    const order = orders.get(orderMatch[1]);
    if (!order) {
      sendJson(res, 404, { error: "Order not found" });
      return;
    }
    sendJson(res, 200, order);
    return;
  }

  // Lỗi BFLA: chỉ kiểm tra đã đăng nhập, quên kiểm tra quyền admin và ranh giới tenant
  const adminUserMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)$/);
  if (req.method === "DELETE" && adminUserMatch) {
    const targetId = adminUserMatch[1];
    if (!users.has(targetId)) {
      sendJson(res, 404, { error: "User not found" });
      return;
    }
    users.delete(targetId);
    sendJson(res, 200, { deletedUserId: targetId });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab01 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab01_bola/app-vulnerable/Dockerfile` chạy dưới user non-root `node`:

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
  - Xây dựng dịch vụ `app-fixed` áp dụng bảng quyền Deny-by-Default, đối chiếu token an toàn thời gian hằng số, ép điều kiện `ownerId` cùng `tenantId` ngay bước truy xuất đơn hàng và khóa quyền chức năng `users:delete` trong phạm vi cùng `tenantId`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab01_bola/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

// Danh sách quyền cho phép tường minh theo mô hình Deny-by-Default
const ROLE_PERMISSIONS = Object.freeze({
  member: new Set(["orders:read:own"]),
  admin: new Set(["orders:read:own", "orders:read:tenant", "users:delete"])
});

const SESSIONS = new Map([
  ["token-alice-member", { userId: "u-alice", tenantId: "tenant-a", role: "member" }],
  ["token-carol-admin", { userId: "u-carol", tenantId: "tenant-a", role: "admin" }],
  ["token-bob-member", { userId: "u-bob", tenantId: "tenant-b", role: "member" }]
]);

const users = new Map([
  ["u-alice", { id: "u-alice", tenantId: "tenant-a", email: "alice@tenant-a.example.com", role: "member" }],
  ["u-carol", { id: "u-carol", tenantId: "tenant-a", email: "carol@tenant-a.example.com", role: "admin" }],
  ["u-dave", { id: "u-dave", tenantId: "tenant-a", email: "dave@tenant-a.example.com", role: "member" }],
  ["u-bob", { id: "u-bob", tenantId: "tenant-b", email: "bob@tenant-b.example.com", role: "member" }]
]);

const orders = new Map([
  ["ord-1001", { id: "ord-1001", ownerId: "u-alice", tenantId: "tenant-a", item: "Starter Plan", totalUsd: 49 }],
  ["ord-1002", { id: "ord-1002", ownerId: "u-carol", tenantId: "tenant-a", item: "Team Plan", totalUsd: 199 }],
  ["ord-2001", { id: "ord-2001", ownerId: "u-bob", tenantId: "tenant-b", item: "Enterprise Plan", totalUsd: 899 }]
]);

function sendJson(res, statusCode, body, extraHeaders = {}) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders
  });
  res.end(JSON.stringify(body));
}

function timingSafeEquals(a, b) {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function authenticateRequest(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    return null;
  }
  const incomingToken = header.slice(7).trim();
  if (!incomingToken) {
    return null;
  }
  for (const [storedToken, session] of SESSIONS.entries()) {
    if (timingSafeEquals(incomingToken, storedToken)) {
      return Object.freeze({
        userId: session.userId,
        tenantId: session.tenantId,
        role: session.role
      });
    }
  }
  return null;
}

function hasPermission(principal, permission) {
  const allowed = ROLE_PERMISSIONS[principal.role];
  return Boolean(allowed && allowed.has(permission));
}

function requirePermission(principal, permission, res) {
  if (!hasPermission(principal, permission)) {
    sendJson(res, 403, { error: "Forbidden" });
    return false;
  }
  return true;
}

// Ép điều kiện sở hữu ownerId cùng ranh giới tenantId ngay bước truy xuất bản ghi
function findOrderForPrincipal(orderId, principal) {
  const order = orders.get(orderId);
  if (!order || order.tenantId !== principal.tenantId) {
    return null;
  }
  if (hasPermission(principal, "orders:read:tenant")) {
    return order;
  }
  if (hasPermission(principal, "orders:read:own") && order.ownerId === principal.userId) {
    return order;
  }
  return null;
}

function normalizePathname(rawPathname) {
  if (rawPathname.length > 1 && rawPathname.endsWith("/")) {
    return rawPathname.slice(0, -1);
  }
  return rawPathname;
}

const server = http.createServer((req, res) => {
  if (req.headers["x-http-method-override"] || req.headers["x-method-override"]) {
    sendJson(res, 400, { error: "Method override headers are not permitted" });
    return;
  }

  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);
  const pathname = normalizePathname(url.pathname);
  const principal = authenticateRequest(req);
  if (!principal) {
    sendJson(res, 401, { error: "Unauthorized" });
    return;
  }

  // Route 1: Đọc đơn hàng kèm ràng buộc ownerId và tenantId
  const orderMatch = pathname.match(/^\/api\/orders\/([a-zA-Z0-9-]+)$/);
  if (orderMatch) {
    if (req.method !== "GET") {
      sendJson(res, 405, { error: "Method not allowed" }, { Allow: "GET" });
      return;
    }
    if (!hasPermission(principal, "orders:read:own") && !hasPermission(principal, "orders:read:tenant")) {
      sendJson(res, 403, { error: "Forbidden" });
      return;
    }
    const order = findOrderForPrincipal(orderMatch[1], principal);
    if (!order) {
      // Trả đồng nhất 404 khi đơn hàng không tồn tại hoặc thuộc chủ sở hữu khác
      sendJson(res, 404, { error: "Order not found" });
      return;
    }
    sendJson(res, 200, order);
    return;
  }

  // Route 2: Xóa tài khoản yêu cầu quyền chức năng tập trung users:delete và cùng tenantId
  const adminUserMatch = pathname.match(/^\/api\/admin\/users\/([a-zA-Z0-9-]+)$/);
  if (adminUserMatch) {
    if (req.method !== "DELETE") {
      sendJson(res, 405, { error: "Method not allowed" }, { Allow: "DELETE" });
      return;
    }
    if (!requirePermission(principal, "users:delete", res)) {
      return;
    }
    const targetUser = users.get(adminUserMatch[1]);
    if (!targetUser || targetUser.tenantId !== principal.tenantId) {
      sendJson(res, 404, { error: "User not found" });
      return;
    }
    if (targetUser.id === principal.userId) {
      sendJson(res, 400, { error: "Cannot delete active administrator account" });
      return;
    }
    users.delete(targetUser.id);
    sendJson(res, 200, { deletedUserId: targetUser.id });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab01 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab01_bola/app-fixed/Dockerfile`:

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
  - Khai báo hai container đối chiếu với cổng gắn chặt vào `127.0.0.1` (`3201` và `3202`).
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab01_bola/docker-compose.yml`:

```yaml
services:
  app-vulnerable:
    build: ./app-vulnerable
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3201:3000"

  app-fixed:
    build: ./app-fixed
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3202:3000"
```

#### Bước 5: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build image và chạy đồng thời hai ứng dụng trên `127.0.0.1`.
- **Thao tác:**
  1. Khởi chạy Docker Compose từ thư mục Lab 01:

```bash
cd labs/ch02_lab01_bola
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận chủ sở hữu `u-alice` vẫn đọc được đơn hàng của chính mình (`ord-1001`) và quản trị viên `u-carol` vẫn xóa được tài khoản cùng tổ chức (`u-dave`) trên bản vá `3202`.
  - **Cách thực hiện:**
    - Gửi hai yêu cầu hợp lệ vào `127.0.0.1:3202` (có thể gắn thêm `-x http://127.0.0.1:8080` để quan sát trong HTTP History của Burp Suite Community):

```bash
curl -i http://127.0.0.1:3202/api/orders/ord-1001 \
  -H "Authorization: Bearer token-alice-member"

curl -i -X DELETE http://127.0.0.1:3202/api/admin/users/u-dave \
  -H "Authorization: Bearer token-carol-admin"
```

  - **Kết quả mong đợi:**
    - Yêu cầu thứ nhất trả `200 OK` kèm JSON đơn hàng `ord-1001` (`ownerId: "u-alice"`, `tenantId: "tenant-a"`).
    - Yêu cầu thứ hai trả `200 OK` kèm `{"deletedUserId":"u-dave"}`.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Đối chiếu trực tiếp lỗi BOLA cùng BFLA xảy ra trên bản lỗi `3201` với hành vi chặn hoàn toàn trên bản vá `3202`, đồng thời xác nhận cô lập đa khách hàng đối với tài khoản `admin`.
  - **Cách thực hiện:**
    - Dùng token của `u-alice` (`member`, `tenant-a`) đọc đơn hàng `ord-2001` của `u-bob` (`tenant-b`) và gọi xóa `u-bob` trên cả hai cổng, rồi thử dùng `u-carol` (`admin`, `tenant-a`) xóa `u-bob` (`tenant-b`) trên bản vá:

```bash
# Kiểm tra BOLA trên bản lỗi (3201) và bản vá (3202)
curl -i http://127.0.0.1:3201/api/orders/ord-2001 \
  -H "Authorization: Bearer token-alice-member"

curl -i http://127.0.0.1:3202/api/orders/ord-2001 \
  -H "Authorization: Bearer token-alice-member"

# Kiểm tra BFLA trên bản lỗi (3201) và bản vá (3202)
curl -i -X DELETE http://127.0.0.1:3201/api/admin/users/u-bob \
  -H "Authorization: Bearer token-alice-member"

curl -i -X DELETE http://127.0.0.1:3202/api/admin/users/u-bob \
  -H "Authorization: Bearer token-alice-member"

# Kiểm tra ranh giới tenant đối với tài khoản admin trên bản vá (3202)
curl -i -X DELETE http://127.0.0.1:3202/api/admin/users/u-bob \
  -H "Authorization: Bearer token-carol-admin"
```

  - **Kết quả mong đợi:**
    - Trên `3201`, `u-alice` đọc được đơn hàng `ord-2001` (`Enterprise Plan`) của `u-bob` với mã `200 OK` và xóa thành công tài khoản `u-bob` với mã `200 OK`.
    - Trên `3202`, yêu cầu đọc `ord-2001` của `u-alice` trả `404 Not Found` (`{"error":"Order not found"}`), yêu cầu `DELETE` của `u-alice` trả `403 Forbidden` (`{"error":"Forbidden"}`) và yêu cầu `DELETE` xuyên tổ chức của `u-carol` lên `u-bob` trả `404 Not Found` (`{"error":"User not found"}`).

### 6. Dọn dẹp

1. Dừng và xóa toàn bộ container cùng mạng tạm của Lab 01:

```bash
cd labs/ch02_lab01_bola
docker compose down -v --remove-orphans
```

---

## Lab 02: Kiểm thử lỗi SSRF

### 1. Bài toán

- **Mô tả:**
  - Dựng 3 container chạy trong cùng một mạng Docker Compose nội bộ tại thư mục `labs/ch02_lab02_ssrf/`:
    - `internal-service` không publish cổng ra máy host, chỉ lắng nghe bên trong mạng nội bộ Docker tại `http://internal-service:8080/internal/metadata` để mô phỏng một dịch vụ nội bộ trả về dữ liệu kiểm thử vô hại `{"service":"internal-demo","env":"sandbox"}`.
    - `app-vulnerable` (`127.0.0.1:3203`) cung cấp endpoint `POST /api/fetch-preview` chỉ kiểm tra chuỗi `"localhost"` và `"127.0.0.1"` đồng thời giữ nguyên hành vi tự động đi theo chuyển hướng HTTP mặc định. Ngoài ra, dịch vụ này có thêm `GET /public/health` (`200 OK`) và `GET /public/redirect-internal` (`302 Found` trỏ sang `http://internal-service:8080/internal/metadata`) để đối chiếu cả SSRF trực tiếp lẫn SSRF qua chuyển hướng ngay trên sandbox không cần Internet.
    - `app-fixed` (`127.0.0.1:3204`) chuẩn hóa URL bằng `new URL()`, áp dụng danh sách tên miền cho phép `ALLOWED_HOSTS` (tách riêng biến môi trường `ALLOW_SANDBOX_DEMO_HOST` phục vụ kiểm thử cục bộ `http://app-fixed:3000/public/health`), lọc toàn diện dải IP không công khai (`10/8`, `172.16/12`, `192.168/16`, `127/8`, `169.254/16` cùng IPv6 nội bộ), ghim cứng IP sau `dns.lookup` và từ chối mọi mã chuyển hướng HTTP `3xx`.
  - Đối chiếu kết quả bằng `curl` trên `127.0.0.1` và theo dõi lưu lượng qua Burp Suite Community (`127.0.0.1:8080`).
- **Tài liệu tham khảo:**
  - [OWASP API Security Top 10:2023 — API7:2023 Server Side Request Forgery](https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/)
  - [OWASP Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
  - [OWASP ASVS v5.0.0 — Chapter V1: Encoding and Sanitization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
  - [OWASP ASVS v5.0.0 — Chapter V13: Configuration](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)
  - [PortSwigger Web Security Academy — Server-Side Request Forgery (SSRF)](https://portswigger.net/web-security/ssrf)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Tester["curl / Burp Suite<br/>(POST /api/fetch-preview)"]
    end

    subgraph Sandbox["Docker Compose Internal Network"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3203 -> 3000)<br/>Blacklist yếu + Auto-Redirect"]
        Fixed["app-fixed<br/>(127.0.0.1:3204 -> 3000)<br/>Allowlist + isBlockedIp + DNS Pin + No 3xx"]
        Internal["internal-service<br/>(Internal Only :8080)<br/>/internal/metadata"]
    end

    Tester -->|"1. Gửi URL kiểm thử (3203)"| Vuln
    Vuln -->|"Đọc dữ liệu nội bộ trực tiếp hoặc qua 302"| Internal
    Tester -->|"2. Kiểm chứng bản vá (3204)"| Fixed
    Fixed --x|"Chặn host lạ + IP nội bộ + 3xx"| Internal
    Fixed --x|"400 URL could not be fetched safely"| Tester

    style ClientZone fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Sandbox fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Tester fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Vuln fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Fixed fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Internal fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2. Thời gian thực hành

- **Thời gian ước tính:** **\~35 phút**
- **Chi phí dự kiến:** **\$0.00** (100% chạy cục bộ bằng Docker Compose trên `127.0.0.1`).

### 3. Thứ tự thực hiện

1. Tạo cây thư mục `labs/ch02_lab02_ssrf/` gồm 3 thư mục dịch vụ `internal-service`, `app-vulnerable` và `app-fixed`.
   - Lý do làm trước:
     - Cô lập mã nguồn cùng `Dockerfile` của từng container trước khi đóng gói bằng Docker Compose.
2. Tạo mã nguồn cùng `Dockerfile` chạy `USER node` cho dịch vụ nội bộ giả lập `internal-service`.
   - Lý do làm trước:
     - Hai dịch vụ preview cần có đích nội bộ sẵn sàng trong mạng Docker để đối chiếu hành vi lọc kết nối outbound.
3. Tạo mã nguồn cùng `Dockerfile` cho `app-vulnerable` và `app-fixed`.
   - Lý do làm trước:
     - Hoàn tất toàn bộ ngữ cảnh build trước khi tạo tệp điều phối `docker-compose.yml`.
4. Khai báo `docker-compose.yml` bind chặt `127.0.0.1:3203:3000` cùng `127.0.0.1:3204:3000` (không mở cổng host cho `internal-service`), khởi chạy, thực hiện kiểm tra Test 1 và Test 2, sau đó dọn dẹp môi trường.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo thư mục làm việc cô lập cho 3 dịch vụ của Lab 02 bên trong `labs/`.
- **Thao tác:**
  1. Tạo ba thư mục dịch vụ:

```bash
mkdir -p labs/ch02_lab02_ssrf/internal-service labs/ch02_lab02_ssrf/app-vulnerable labs/ch02_lab02_ssrf/app-fixed
```

#### Bước 2: Tạo dịch vụ nội bộ giả lập

- **Mục đích:**
  - Xây dựng dịch vụ `internal-service` chỉ truy cập được từ bên trong mạng Docker nội bộ tại cổng `8080`, trả về JSON kiểm thử vô hại ở đường dẫn `/internal/metadata`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab02_ssrf/internal-service/server.mjs`:

```javascript
import http from "node:http";

const PORT = Number(process.env.PORT || 8080);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  if (req.method === "GET" && url.pathname === "/internal/metadata") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ service: "internal-demo", env: "sandbox" }));
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab02 internal-service listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab02_ssrf/internal-service/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 8080
CMD ["node", "server.mjs"]
```

#### Bước 3: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Xây dựng dịch vụ `app-vulnerable` chỉ lọc chuỗi `"localhost"` cùng `"127.0.0.1"`, để bật mặc định auto-redirect ở `fetch()`, kèm hai endpoint cục bộ `GET /public/health` và `GET /public/redirect-internal`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab02_ssrf/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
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

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  if (req.method === "GET" && url.pathname === "/public/health") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<html><head><title>Sandbox Health OK</title></head><body>OK</body></html>");
    return;
  }

  if (req.method === "GET" && url.pathname === "/public/redirect-internal") {
    res.writeHead(302, { Location: "http://internal-service:8080/internal/metadata" });
    res.end();
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/fetch-preview") {
    let payload;
    try {
      const raw = await readBody(req);
      payload = JSON.parse(raw || "{}");
    } catch {
      sendJson(res, 400, { error: "Invalid JSON body" });
      return;
    }

    const targetUrl = typeof payload.url === "string" ? payload.url.trim() : "";
    if (!targetUrl) {
      sendJson(res, 400, { error: "Missing url field" });
      return;
    }

    // Lỗi 1: Blacklist chuỗi sơ sài chỉ chặn "localhost" và "127.0.0.1"
    const lowerUrl = targetUrl.toLowerCase();
    if (lowerUrl.includes("localhost") || lowerUrl.includes("127.0.0.1")) {
      sendJson(res, 400, { error: "Blocked host" });
      return;
    }

    try {
      // Lỗi 2: Không xác minh IP sau phân giải DNS và để mặc định auto-redirect (redirect: "follow")
      const upstream = await fetch(targetUrl, { signal: AbortSignal.timeout(5000) });
      const text = await upstream.text();
      sendJson(res, 200, {
        status: upstream.status,
        finalUrl: upstream.url,
        bodyPreview: text.slice(0, 500)
      });
    } catch {
      sendJson(res, 502, { error: "Upstream request failed" });
    }
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab02 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab02_ssrf/app-vulnerable/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 4: Tạo mã nguồn bản vá

- **Mục đích:**
  - Xây dựng dịch vụ `app-fixed` phân tích URL bằng `new URL()`, kiểm tra `ALLOWED_HOSTS` (tách riêng biến môi trường `ALLOW_SANDBOX_DEMO_HOST` cho chế độ lab cục bộ), áp dụng hàm `isBlockedIp()` đầy đủ trên cả IPv4 lẫn IPv6, ghim cứng IP sau `dns.lookup` và từ chối mọi mã HTTP `3xx`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab02_ssrf/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import https from "node:https";
import dns from "node:dns/promises";
import net from "node:net";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const REQUEST_TIMEOUT_MS = 5000;
const MAX_BODY_BYTES = 4096;
const MAX_RESPONSE_BYTES = 64 * 1024;

// Danh sách tên miền được phép truy xuất ở môi trường production (HTTPS cổng 443)
const ALLOWED_HOSTS = new Set(["docs.example.com"]);

// Cấu hình chỉ dùng trong sandbox Docker cục bộ để kiểm thử offline Test 1
// Môi trường production bắt buộc để trống hai biến này
const ALLOW_SANDBOX_DEMO_HOST = (process.env.ALLOW_SANDBOX_DEMO_HOST || "").trim().toLowerCase();
const ALLOW_SANDBOX_DEMO_PORT = (process.env.ALLOW_SANDBOX_DEMO_PORT || "3000").trim();

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(body));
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

function parseIpv4Octets(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const num = Number(part);
    if (num < 0 || num > 255) {
      return null;
    }
    octets.push(num);
  }
  return octets;
}

function isBlockedIpv4Octets(octets) {
  const [a, b] = octets;
  if (a === 0) return true;                         // 0.0.0.0/8 (Unspecified)
  if (a === 10) return true;                        // 10.0.0.0/8 (RFC 1918 Private)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (Shared Address Space)
  if (a === 127) return true;                       // 127.0.0.0/8 (Loopback)
  if (a === 169 && b === 254) return true;          // 169.254.0.0/16 (Link-Local)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918 Private)
  if (a === 192 && b === 168) return true;          // 192.168.0.0/16 (RFC 1918 Private)
  if (a >= 224) return true;                        // 224.0.0.0/4 (Multicast) và 240.0.0.0/4 (Reserved)
  return false;
}

function parseIpv6ToGroups(ip) {
  let normalized = ip.toLowerCase().split("%")[0];
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const embeddedV4 = parseIpv4Octets(normalized.slice(lastColon + 1));
    if (!embeddedV4) {
      return null;
    }
    const hi = ((embeddedV4[0] << 8) | embeddedV4[1]).toString(16);
    const lo = ((embeddedV4[2] << 8) | embeddedV4[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) {
    return null;
  }

  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) {
    return null;
  }

  const hexParts = [...left, ...Array(missing).fill("0"), ...right];
  if (hexParts.length !== 8) {
    return null;
  }

  const groups = [];
  for (const part of hexParts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) {
      return null;
    }
    groups.push(Number.parseInt(part, 16));
  }
  return groups;
}

// Chặn toàn bộ IPv4 và IPv6 nội bộ theo nguyên tắc Fail-Closed
function isBlockedIp(ip) {
  const cleanIp = String(ip || "").trim().replace(/^\[|\]$/g, "").split("%")[0];
  const version = net.isIP(cleanIp);

  if (version === 4) {
    const octets = parseIpv4Octets(cleanIp);
    return !octets || isBlockedIpv4Octets(octets);
  }

  if (version === 6) {
    const groups = parseIpv6ToGroups(cleanIp);
    if (!groups) {
      return true;
    }
    if (groups.slice(0, 6).every((g) => g === 0)) {
      return true; // ::, ::1 và ::/96
    }

    const isIpv4Mapped =
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff;
    if (isIpv4Mapped) {
      return isBlockedIpv4Octets([
        groups[6] >> 8,
        groups[6] & 0xff,
        groups[7] >> 8,
        groups[7] & 0xff
      ]);
    }

    const isNat64 =
      groups[0] === 0x0064 &&
      groups[1] === 0xff9b &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0;
    if (isNat64) {
      return isBlockedIpv4Octets([
        groups[6] >> 8,
        groups[6] & 0xff,
        groups[7] >> 8,
        groups[7] & 0xff
      ]);
    }

    if ((groups[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 (Unique Local)
    if ((groups[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 (Link-Local)
    if ((groups[0] & 0xff00) === 0xff00) return true; // ff00::/8 (Multicast)
    return false;
  }

  return true;
}

function validateTargetUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("INVALID_URL");
  }

  if (parsed.username || parsed.password) {
    throw new Error("CREDENTIALS_NOT_ALLOWED");
  }

  const bareHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (bareHost.endsWith(".") || net.isIP(bareHost) !== 0) {
    throw new Error("RAW_IP_NOT_ALLOWED");
  }

  const effectivePort = parsed.port || (parsed.protocol === "https:" ? "443" : "80");
  const isSandboxTarget =
    Boolean(ALLOW_SANDBOX_DEMO_HOST) &&
    bareHost === ALLOW_SANDBOX_DEMO_HOST &&
    parsed.protocol === "http:" &&
    effectivePort === ALLOW_SANDBOX_DEMO_PORT;

  if (isSandboxTarget) {
    return { parsed, isSandboxTarget: true };
  }

  if (parsed.protocol !== "https:") {
    throw new Error("PROTOCOL_NOT_ALLOWED");
  }

  if (parsed.port !== "" && parsed.port !== "443") {
    throw new Error("PORT_NOT_ALLOWED");
  }

  if (!ALLOWED_HOSTS.has(bareHost)) {
    throw new Error("HOST_NOT_ALLOWED");
  }

  return { parsed, isSandboxTarget: false };
}

function extractTitle(html) {
  const match = html.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
  return match ? match[1].trim() : "Untitled";
}

async function safeFetchPreview(rawUrl) {
  const { parsed, isSandboxTarget } = validateTargetUrl(rawUrl);

  // Phân giải DNS một lần duy nhất và kiểm tra mọi địa chỉ IP trả về
  const records = await dns.lookup(parsed.hostname, { all: true, verbatim: true });
  if (records.length === 0) {
    throw new Error("DNS_NO_RECORDS");
  }

  if (!isSandboxTarget) {
    for (const record of records) {
      if (isBlockedIp(record.address)) {
        throw new Error("BLOCKED_IP");
      }
    }
  }

  const pinned = records[0];
  const transport = parsed.protocol === "https:" ? https : http;
  const targetPort = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finishError = (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    const options = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: targetPort,
      path: `${parsed.pathname}${parsed.search}`,
      method: "GET",
      autoSelectFamily: false,
      timeout: REQUEST_TIMEOUT_MS,
      headers: {
        "User-Agent": "SafePreviewBot/1.0",
        Accept: "text/html, text/plain"
      },
      // Ghim cứng IP đã xác minh vào socket để chặn DNS Rebinding
      lookup: (_host, lookupOpts, callback) => {
        const cb = typeof lookupOpts === "function" ? lookupOpts : callback;
        if (typeof lookupOpts === "object" && lookupOpts !== null && lookupOpts.all) {
          cb(null, [{ address: pinned.address, family: pinned.family }]);
          return;
        }
        cb(null, pinned.address, pinned.family);
      }
    };

    if (parsed.protocol === "https:") {
      options.servername = parsed.hostname;
      options.rejectUnauthorized = true;
    }

    const upstreamReq = transport.request(options, (upstreamRes) => {
      const statusCode = upstreamRes.statusCode || 0;
      // Từ chối toàn bộ mã chuyển hướng HTTP 3xx
      if (statusCode >= 300 && statusCode < 400) {
        upstreamRes.resume();
        finishError(new Error("REDIRECT_BLOCKED"));
        return;
      }

      const chunks = [];
      let totalBytes = 0;

      upstreamRes.on("data", (chunk) => {
        totalBytes += chunk.length;
        if (totalBytes > MAX_RESPONSE_BYTES) {
          upstreamRes.destroy();
          finishError(new Error("RESPONSE_TOO_LARGE"));
          return;
        }
        chunks.push(chunk);
      });

      upstreamRes.on("end", () => {
        if (settled) {
          return;
        }
        settled = true;
        const body = Buffer.concat(chunks).toString("utf8");
        resolve({ statusCode, title: extractTitle(body) });
      });

      upstreamRes.on("error", finishError);
    });

    upstreamReq.on("timeout", () => {
      upstreamReq.destroy(new Error("UPSTREAM_TIMEOUT"));
    });
    upstreamReq.on("error", finishError);
    upstreamReq.end();
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  if (req.method === "GET" && url.pathname === "/public/health") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    });
    res.end("<html><head><title>Sandbox Preview Target</title></head><body>OK</body></html>");
    return;
  }

  if (req.method === "GET" && url.pathname === "/public/redirect-internal") {
    res.writeHead(302, { Location: "http://internal-service:8080/internal/metadata" });
    res.end();
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/fetch-preview") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      if (err.message === "PAYLOAD_TOO_LARGE") {
        sendJson(res, 413, { error: "Payload too large" });
        return;
      }
      sendJson(res, 400, { error: "Invalid request body" });
      return;
    }

    const targetUrl = typeof body.url === "string" ? body.url.trim() : "";
    if (!targetUrl) {
      sendJson(res, 400, { error: "Missing url field" });
      return;
    }

    try {
      const preview = await safeFetchPreview(targetUrl);
      sendJson(res, 200, { status: preview.statusCode, title: preview.title });
    } catch {
      sendJson(res, 400, { error: "URL could not be fetched safely" });
    }
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab02 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab02_ssrf/app-fixed/Dockerfile`:

```dockerfile
FROM node:24-alpine
WORKDIR /app
COPY --chown=node:node server.mjs ./server.mjs
USER node
EXPOSE 3000
CMD ["node", "server.mjs"]
```

#### Bước 5: Cấu hình Docker Compose

- **Mục đích:**
  - Khai báo 3 dịch vụ trong cùng mạng Docker nội bộ, bind chặt `127.0.0.1:3203:3000` cho `app-vulnerable` cùng `127.0.0.1:3204:3000` cho `app-fixed`, đồng thời không publish bất kỳ cổng host nào cho `internal-service`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab02_ssrf/docker-compose.yml`:

```yaml
services:
  internal-service:
    build: ./internal-service
    environment:
      PORT: "8080"
      BIND_HOST: "0.0.0.0"

  app-vulnerable:
    build: ./app-vulnerable
    depends_on:
      - internal-service
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3203:3000"

  app-fixed:
    build: ./app-fixed
    depends_on:
      - internal-service
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
      ALLOW_SANDBOX_DEMO_HOST: "app-fixed"
      ALLOW_SANDBOX_DEMO_PORT: "3000"
    ports:
      - "127.0.0.1:3204:3000"
```

#### Bước 6: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build image và chạy đồng thời 3 dịch vụ trong mạng Docker nội bộ cục bộ.
- **Thao tác:**
  1. Khởi chạy Docker Compose từ thư mục Lab 02:

```bash
cd labs/ch02_lab02_ssrf
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận bản vá `3204` vẫn truy xuất được URL hợp lệ đã khai báo cho chế độ kiểm thử cục bộ (`ALLOW_SANDBOX_DEMO_HOST=app-fixed`, `ALLOW_SANDBOX_DEMO_PORT=3000`) và đọc đúng tiêu đề trang HTML.
  - **Cách thực hiện:**
    - Gửi yêu cầu `POST` tới `http://127.0.0.1:3204/api/fetch-preview` với đích `http://app-fixed:3000/public/health`, kèm một lệnh gửi qua proxy Burp Suite Community tại `127.0.0.1:8080` để theo dõi chi tiết trong HTTP History:

```bash
curl -i -X POST http://127.0.0.1:3204/api/fetch-preview \
  -H "Content-Type: application/json" \
  -d '{"url":"http://app-fixed:3000/public/health"}'

# Kiểm tra lại qua Burp Suite Community proxy để quan sát HTTP History
curl -i -x http://127.0.0.1:8080 -X POST http://127.0.0.1:3204/api/fetch-preview \
  -H "Content-Type: application/json" \
  -d '{"url":"http://app-fixed:3000/public/health"}'
```

  - **Kết quả mong đợi:**
    - Cả hai lệnh trả mã `200 OK` cùng nội dung `{"status":200,"title":"Sandbox Preview Target"}` và hiển thị đầy đủ trên bảng HTTP History của Burp Suite Community.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Đối chiếu trực tiếp hai biến thể SSRF (truy cập thẳng dịch vụ nội bộ cùng đi theo chuyển hướng `302`) trên bản lỗi `3203` với cơ chế chặn toàn diện trên bản vá `3204`.
  - **Cách thực hiện:**
    - Gửi lần lượt URL dịch vụ nội bộ `http://internal-service:8080/internal/metadata` và URL chuyển hướng `302` `http://app-vulnerable:3000/public/redirect-internal` tới cả `127.0.0.1:3203` lẫn `127.0.0.1:3204`, sau đó gửi thêm `http://app-fixed:3000/public/redirect-internal` tới `127.0.0.1:3204` để kiểm chứng cơ chế chặn chuyển hướng `3xx` ngay cả khi host ban đầu nằm trong danh sách cho phép:

```bash
# 1. SSRF trực tiếp tới dịch vụ nội bộ trên bản lỗi (3203) và bản vá (3204)
curl -i -X POST http://127.0.0.1:3203/api/fetch-preview \
  -H "Content-Type: application/json" \
  -d '{"url":"http://internal-service:8080/internal/metadata"}'

curl -i -X POST http://127.0.0.1:3204/api/fetch-preview \
  -H "Content-Type: application/json" \
  -d '{"url":"http://internal-service:8080/internal/metadata"}'

# 2. SSRF qua chuyển hướng 302 trên bản lỗi (3203) và bản vá (3204)
curl -i -X POST http://127.0.0.1:3203/api/fetch-preview \
  -H "Content-Type: application/json" \
  -d '{"url":"http://app-vulnerable:3000/public/redirect-internal"}'

curl -i -X POST http://127.0.0.1:3204/api/fetch-preview \
  -H "Content-Type: application/json" \
  -d '{"url":"http://app-vulnerable:3000/public/redirect-internal"}'

# 3. Kiểm chứng chặn 302 trên host thuộc allowlist sandbox tại bản vá (3204)
curl -i -X POST http://127.0.0.1:3204/api/fetch-preview \
  -H "Content-Type: application/json" \
  -d '{"url":"http://app-fixed:3000/public/redirect-internal"}'
```

  - **Kết quả mong đợi:**
    - Trên `3203`, cả hai yêu cầu đầu đều trả `200 OK` kèm `finalUrl` là `http://internal-service:8080/internal/metadata` và `bodyPreview` chứa dữ liệu nội bộ `{"service":"internal-demo","env":"sandbox"}`.
    - Trên `3204`, toàn bộ ba yêu cầu đều bị từ chối nhất quán với mã `400 Bad Request` kèm JSON `{"error":"URL could not be fetched safely"}`, không rò rỉ dữ liệu từ `internal-service`.

### 6. Dọn dẹp

1. Dừng và xóa toàn bộ container cùng mạng tạm của Lab 02:

```bash
cd labs/ch02_lab02_ssrf
docker compose down -v --remove-orphans
```

---

## Lab 03: Kiểm thử lỗi Injection

### 1. Bài toán

- **Mô tả:**
  - Dựng song song hai dịch vụ Node.js 24 LTS ESM cô lập trên `127.0.0.1` trong thư mục `labs/ch02_lab03_injection/` bằng module `node:sqlite` (`DatabaseSync(":memory:")`) tích hợp sẵn không cần cài gói ngoài:
    - `app-vulnerable` (`127.0.0.1:3205`) ghép trực tiếp tham số `q` cùng `sort` vào câu truy vấn SQL tại `GET /api/products` và ghép trực tiếp tham số `host` vào chuỗi lệnh `getent hosts` chạy qua `child_process.exec` tại `GET /api/diagnostics/host`.
    - `app-fixed` (`127.0.0.1:3206`) sử dụng Parameterized Query (`db.prepare(...).all(...)`) kèm danh sách cột hợp lệ `SORT_COLUMNS` cho `GET /api/products`, đồng thời xác thực hostname bằng biểu thức chính quy chặt và thay thế lệnh shell bằng API gốc `dns.lookup` tại `GET /api/diagnostics/host`.
  - Đối chiếu phản hồi giữa bản lỗi (`3205`) với bản vá (`3206`) bằng `curl` trên `127.0.0.1` và quan sát gói tin qua Burp Suite Community (`127.0.0.1:8080`).
- **Tài liệu tham khảo:**
  - [OWASP Top 10:2025 — A05:2025 Injection](https://owasp.org/Top10/2025/A05_2025-Injection/)
  - [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
  - [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
  - [OWASP ASVS v5.0.0 — Chapter V1: Encoding and Sanitization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
  - [PortSwigger Web Security Academy — SQL Injection](https://portswigger.net/web-security/sql-injection)
  - [PortSwigger Web Security Academy — OS Command Injection](https://portswigger.net/web-security/os-command-injection)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Tester["curl / Burp Suite<br/>(GET /api/products + /api/diagnostics/host)"]
    end

    subgraph Sandbox["Docker Compose Sandbox (127.0.0.1 Only)"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3205 -> 3000)<br/>SQL nối chuỗi + exec shell"]
        Fixed["app-fixed<br/>(127.0.0.1:3206 -> 3000)<br/>Parameterized Query + Allowlist + dns.lookup"]
    end

    Tester -->|"1. Kiểm thử bản lỗi (3205)"| Vuln
    Tester -->|"2. Kiểm chứng bản vá (3206)"| Fixed
    Fixed --x|"400 Invalid input / Xử lý như dữ liệu thuần"| Tester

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

1. Tạo cây thư mục `labs/ch02_lab03_injection/` gồm hai thư mục dịch vụ `app-vulnerable` cùng `app-fixed`.
   - Lý do làm trước:
     - Chuẩn bị ngữ cảnh build độc lập cho từng container trước khi tạo mã nguồn.
2. Tạo mã nguồn `server.mjs` cùng `Dockerfile` chạy non-root `USER node` cho bản lỗi và bản vá.
   - Lý do làm trước:
     - Docker Compose cần sẵn mã nguồn Node.js 24 LTS ESM cùng chỉ thị build trước khi dựng image.
3. Khai báo `docker-compose.yml` bind chặt `127.0.0.1:3205:3000` cùng `127.0.0.1:3206:3000`, sau đó chạy `docker compose up --build -d`.
   - Lý do làm trước:
     - Đảm bảo hai ứng dụng cùng lắng nghe trên `127.0.0.1` trước khi chạy bộ kiểm chứng đối chiếu.
4. Thực hiện đối chiếu Test 1 (kịch bản hợp lệ) cùng Test 2 (kịch bản bị chặn), sau đó dừng và xóa toàn bộ container.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo thư mục làm việc cô lập cho Lab 03 bên trong `labs/`.
- **Thao tác:**
  1. Tạo hai thư mục ứng dụng đối chiếu:

```bash
mkdir -p labs/ch02_lab03_injection/app-vulnerable labs/ch02_lab03_injection/app-fixed
```

#### Bước 2: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Xây dựng dịch vụ `app-vulnerable` minh họa mẫu nối chuỗi SQL trực tiếp tại `GET /api/products` và gọi lệnh `getent hosts` qua `child_process.exec` tại `GET /api/diagnostics/host` trong môi trường sandbox cục bộ.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab03_injection/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import { exec } from "node:child_process";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

// Khởi tạo cơ sở dữ liệu SQLite trong bộ nhớ (tích hợp sẵn trên Node.js 24 LTS)
const db = new DatabaseSync(":memory:");
db.exec(`
  CREATE TABLE products (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    is_public INTEGER NOT NULL
  );
  INSERT INTO products (id, name, category, is_public) VALUES
    (1, 'USB Security Key', 'hardware', 1),
    (2, 'Audit Checklist Book', 'books', 1),
    (3, 'Internal Draft Spec', 'internal', 0);
`);

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  // Lỗi 1: Nối trực tiếp tham số q và sort vào chuỗi SQL mà không tham số hóa
  if (req.method === "GET" && url.pathname === "/api/products") {
    const q = url.searchParams.get("q") || "";
    const sort = url.searchParams.get("sort") || "id";
    const sql =
      `SELECT id, name, category FROM products ` +
      `WHERE is_public = 1 AND name LIKE '%${q}%' ORDER BY ${sort}`;
    try {
      const items = db.prepare(sql).all();
      sendJson(res, 200, { queryExecuted: sql, items });
    } catch (err) {
      sendJson(res, 500, { error: err.message });
    }
    return;
  }

  // Lỗi 2: Nối trực tiếp tham số host vào lệnh shell qua child_process.exec
  if (req.method === "GET" && url.pathname === "/api/diagnostics/host") {
    const host = url.searchParams.get("host") || "localhost";
    const command = `getent hosts ${host}`;
    exec(command, { timeout: 3000 }, (err, stdout, stderr) => {
      sendJson(res, 200, {
        command,
        output: stdout || stderr || (err ? err.message : "")
      });
    });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab03 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab03_injection/app-vulnerable/Dockerfile`:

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
  - Xây dựng dịch vụ `app-fixed` áp dụng Parameterized Query kèm allowlist `SORT_COLUMNS` tại `GET /api/products` và kiểm tra regex hostname nghiêm ngặt kết hợp `dns.lookup` tại `GET /api/diagnostics/host`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab03_injection/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import dns from "node:dns/promises";
import { DatabaseSync } from "node:sqlite";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

const db = new DatabaseSync(":memory:");
db.exec(`
  CREATE TABLE products (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    is_public INTEGER NOT NULL
  );
  INSERT INTO products (id, name, category, is_public) VALUES
    (1, 'USB Security Key', 'hardware', 1),
    (2, 'Audit Checklist Book', 'books', 1),
    (3, 'Internal Draft Spec', 'internal', 0);
`);

// Allowlist tĩnh cho cột ORDER BY vì định danh cột không thể bind bằng dấu '?'
const SORT_COLUMNS = new Map([
  ["id", "id"],
  ["name", "name"],
  ["category", "category"]
]);

// Kiểm tra hostname dài 1-63 ký tự, chỉ gồm chữ, số, dấu chấm, gạch ngang và cấm dấu '-' ở đầu
const HOSTNAME_REGEX =
  /^(?=.{1,63}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*$/;

function escapeLikePattern(text) {
  return text.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
}

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(body));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  // Vá 1: Parameterized Query kết hợp kiểm tra allowlist SORT_COLUMNS
  if (req.method === "GET" && url.pathname === "/api/products") {
    const rawQuery = url.searchParams.get("q") || "";
    const rawSort = url.searchParams.get("sort") || "id";

    if (rawQuery.length > 64) {
      sendJson(res, 400, { error: "Search query exceeds maximum length" });
      return;
    }

    const sortColumn = SORT_COLUMNS.get(rawSort);
    if (!sortColumn) {
      sendJson(res, 400, { error: "Unsupported sort column" });
      return;
    }

    const stmt = db.prepare(
      `SELECT id, name, category FROM products ` +
        `WHERE is_public = 1 AND name LIKE ? ESCAPE '\\' ORDER BY ${sortColumn} ASC`
    );
    const items = stmt.all(`%${escapeLikePattern(rawQuery)}%`);
    sendJson(res, 200, { items });
    return;
  }

  // Vá 2: Kiểm tra định dạng hostname và dùng trực tiếp API gốc dns.lookup thay cho OS shell
  if (req.method === "GET" && url.pathname === "/api/diagnostics/host") {
    const host = (url.searchParams.get("host") || "").trim();
    if (!HOSTNAME_REGEX.test(host)) {
      sendJson(res, 400, { error: "Invalid hostname format" });
      return;
    }

    try {
      const addresses = await dns.lookup(host, { all: true });
      sendJson(res, 200, { host, addresses });
    } catch {
      sendJson(res, 404, { error: "Hostname resolution failed" });
    }
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab03 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab03_injection/app-fixed/Dockerfile`:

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
  - Khai báo hai dịch vụ đối chiếu của Lab 03 và bind chặt `127.0.0.1:3205:3000` cho `app-vulnerable` cùng `127.0.0.1:3206:3000` cho `app-fixed`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab03_injection/docker-compose.yml`:

```yaml
services:
  app-vulnerable:
    build: ./app-vulnerable
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3205:3000"

  app-fixed:
    build: ./app-fixed
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3206:3000"
```

#### Bước 5: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build image và chạy đồng thời hai ứng dụng đối chiếu trên `127.0.0.1`.
- **Thao tác:**
  1. Khởi chạy Docker Compose từ thư mục Lab 03:

```bash
cd labs/ch02_lab03_injection
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận bản vá `3206` vẫn tìm kiếm sản phẩm công khai theo từ khóa cùng cột sắp xếp hợp lệ và phân giải chính xác tên miền cục bộ `localhost` thông qua `dns.lookup`.
  - **Cách thực hiện:**
    - Gửi hai yêu cầu hợp lệ vào `127.0.0.1:3206` (có thể thêm cờ `-x http://127.0.0.1:8080` để ghi nhận luồng request trong HTTP History của Burp Suite Community):

```bash
curl -i -G http://127.0.0.1:3206/api/products \
  --data-urlencode "q=USB" \
  --data-urlencode "sort=name"

curl -i -G http://127.0.0.1:3206/api/diagnostics/host \
  --data-urlencode "host=localhost"
```

  - **Kết quả mong đợi:**
    - Yêu cầu tìm kiếm sản phẩm trả `200 OK` kèm JSON chứa sản phẩm `USB Security Key` (`is_public = 1`).
    - Yêu cầu chẩn đoán `localhost` trả `200 OK` kèm danh sách địa chỉ loopback (`127.0.0.1` hoặc `::1`) từ `dns.lookup`.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Đối chiếu trực tiếp hành vi ghép chuỗi không an toàn trên bản lỗi `3205` với cơ chế tham số hóa, kiểm tra allowlist `SORT_COLUMNS` cùng kiểm tra định dạng hostname trên bản vá `3206`.
  - **Cách thực hiện:**
    - Gửi đầu vào chứa dấu nháy đơn hợp lệ về mặt văn bản (`O'Reilly`), giá trị cột sắp xếp ngoài allowlist (`unknown_col`), tên miền bắt đầu bằng dấu gạch ngang (`-localhost`) và chuỗi tên miền có chứa dấu phân tách `;` (`localhost;`) tới cả hai cổng `3205` cùng `3206`:

```bash
# 1. Đối chiếu xử lý ký tự nháy đơn trong tham số q giữa bản lỗi (3205) và bản vá (3206)
curl -i -G http://127.0.0.1:3205/api/products \
  --data-urlencode "q=O'Reilly"

curl -i -G http://127.0.0.1:3206/api/products \
  --data-urlencode "q=O'Reilly"

# 2. Đối chiếu kiểm tra cột sắp xếp ngoài allowlist trên bản lỗi (3205) và bản vá (3206)
curl -i -G http://127.0.0.1:3205/api/products \
  --data-urlencode "q=USB" \
  --data-urlencode "sort=unknown_col"

curl -i -G http://127.0.0.1:3206/api/products \
  --data-urlencode "q=USB" \
  --data-urlencode "sort=unknown_col"

# 3. Đối chiếu xử lý dấu phân tách lệnh ';' và cờ '-' ở đầu hostname trên bản lỗi (3205) và bản vá (3206)
curl -i -G http://127.0.0.1:3205/api/diagnostics/host \
  --data-urlencode "host=localhost;"

curl -i -G http://127.0.0.1:3206/api/diagnostics/host \
  --data-urlencode "host=localhost;"

curl -i -G http://127.0.0.1:3206/api/diagnostics/host \
  --data-urlencode "host=-localhost"
```

  - **Kết quả mong đợi:**
    - Trên `3205`, ký tự nháy đơn trong `O'Reilly` phá vỡ cú pháp chuỗi SQL và trả `500 Internal Server Error` kèm thông báo lỗi SQLite, `sort=unknown_col` trả lỗi SQLite trực tiếp do nội suy vào `ORDER BY`, còn `host=localhost;` vẫn được shell diễn giải dấu `;` và trả `200 OK` cùng kết quả thực thi lệnh `getent hosts localhost;`.
    - Trên `3206`, tham số `O'Reilly` được truyền qua placeholder `?` như dữ liệu thuần nên trả `200 OK` với `{"items":[]}` không lỗi cú pháp, `sort=unknown_col` bị chặn sớm với `400 Bad Request` (`{"error":"Unsupported sort column"}`), còn cả `host=localhost;` lẫn `host=-localhost` đều bị từ chối với `400 Bad Request` (`{"error":"Invalid hostname format"}`).

### 6. Dọn dẹp

1. Dừng và xóa toàn bộ container cùng mạng tạm của Lab 03:

```bash
cd labs/ch02_lab03_injection
docker compose down -v --remove-orphans
```

---

## Lab 04: Kiểm thử lỗi XSS

### 1. Bài toán

- **Mô tả:**
  - Dựng song song hai dịch vụ Node.js 24 LTS ESM cô lập trên `127.0.0.1` trong thư mục `labs/ch02_lab04_xss/` chỉ sử dụng module gốc `node:http` cùng `node:crypto`:
    - `app-vulnerable` (`127.0.0.1:3207`) chèn trực tiếp tham số `bio` cùng `website` vào chuỗi HTML chưa mã hóa tại `GET /profile` (thiếu CSP, `X-Frame-Options`, `X-Content-Type-Options`), đồng thời gộp đệ quy đối tượng JSON tại `POST /api/preferences` bằng hàm `unsafeMerge` không lọc khóa chuỗi nguyên mẫu làm thay đổi kết quả `Boolean(session.isAdmin)` ở `GET /api/session-status`.
    - `app-fixed` (`127.0.0.1:3208`) mã hóa đủ 5 ký tự HTML bằng `escapeHtml`, lọc lược đồ URL `http:`/`https:` bằng `sanitizeHttpUrl`, gắn đầy đủ header `Content-Security-Policy` kèm `nonce` động mỗi request cùng `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, chặn các khóa `__proto__`, `constructor`, `prototype`, lưu tùy chọn trên `Object.create(null)` theo danh sách `ALLOWED_PREFS` và xác minh vai trò trực tiếp bằng `Object.hasOwn(session, "role")`.
  - Đối chiếu kết quả giữa bản lỗi (`3207`) với bản vá (`3208`) bằng `curl` trên `127.0.0.1` và theo dõi header phản hồi qua Burp Suite Community (`127.0.0.1:8080`).
- **Tài liệu tham khảo:**
  - [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
  - [OWASP Prototype Pollution Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html)
  - [OWASP ASVS v5.0.0 — Chapter V1: Encoding and Sanitization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
  - [OWASP ASVS v5.0.0 — Chapter V3: Web Frontend Security](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
  - [PortSwigger Web Security Academy — Cross-site scripting (XSS)](https://portswigger.net/web-security/cross-site-scripting)
  - [PortSwigger Web Security Academy — Prototype Pollution](https://portswigger.net/web-security/prototype-pollution)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Tester["curl / Burp Suite<br/>(GET /profile + POST /api/preferences)"]
    end

    subgraph Sandbox["Docker Compose Sandbox (127.0.0.1 Only)"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3207 -> 3000)<br/>HTML chưa escape + unsafeMerge"]
        Fixed["app-fixed<br/>(127.0.0.1:3208 -> 3000)<br/>escapeHtml + CSP nonce + Object.create(null)"]
    end

    Tester -->|"1. Kiểm thử bản lỗi (3207)"| Vuln
    Tester -->|"2. Kiểm chứng bản vá (3208)"| Fixed
    Fixed --x|"HTML đã mã hóa / 400 Forbidden key"| Tester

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

1. Tạo cây thư mục `labs/ch02_lab04_xss/` gồm hai thư mục dịch vụ `app-vulnerable` cùng `app-fixed`.
   - Lý do làm trước:
     - Chuẩn bị ngữ cảnh build độc lập để Docker Compose đóng gói riêng từng container.
2. Tạo mã nguồn `server.mjs` cùng `Dockerfile` chạy non-root `USER node` cho bản lỗi và bản vá.
   - Lý do làm trước:
     - Docker Compose cần sẵn mã nguồn Node.js 24 LTS ESM cùng chỉ thị build trước khi khởi tạo image.
3. Khai báo `docker-compose.yml` bind chặt `127.0.0.1:3207:3000` cùng `127.0.0.1:3208:3000`, sau đó chạy `docker compose up --build -d`.
   - Lý do làm trước:
     - Đảm bảo hai ứng dụng cùng lắng nghe trên `127.0.0.1` trước khi thực hiện kiểm chứng đối chiếu.
4. Thực hiện đối chiếu Test 1 (kịch bản hợp lệ) cùng Test 2 (kịch bản bị chặn), rồi dừng và xóa toàn bộ container.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo thư mục làm việc cô lập cho Lab 04 bên trong `labs/`.
- **Thao tác:**
  1. Tạo hai thư mục ứng dụng đối chiếu:

```bash
mkdir -p labs/ch02_lab04_xss/app-vulnerable labs/ch02_lab04_xss/app-fixed
```

#### Bước 2: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Xây dựng dịch vụ `app-vulnerable` chèn thô `bio` cùng `website` vào HTML không có CSP tại `GET /profile` và gộp đối tượng JSON không lọc khóa nguyên mẫu tại `POST /api/preferences`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab04_xss/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

const userPreferences = {
  theme: "light",
  language: "vi"
};

const session = {
  username: "alice",
  role: "member"
};

// Lỗi 2: Gộp đệ quy đối tượng từ JSON đầu vào mà không chặn __proto__, constructor, prototype
function unsafeMerge(target, source) {
  for (const key of Object.keys(source)) {
    const incoming = source[key];
    if (incoming && typeof incoming === "object" && !Array.isArray(incoming)) {
      if (!target[key] || (typeof target[key] !== "object" && typeof target[key] !== "function")) {
        target[key] = {};
      }
      unsafeMerge(target[key], incoming);
    } else {
      target[key] = incoming;
    }
  }
  return target;
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
    });
    req.on("end", () => resolve(raw));
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  // Lỗi 1: Phản xạ trực tiếp bio và website vào HTML chưa escape, thiếu CSP và header bảo vệ
  if (req.method === "GET" && url.pathname === "/profile") {
    const bio = url.searchParams.get("bio") || "Backend Developer";
    const website = url.searchParams.get("website") || "https://example.com";
    const html = `<!doctype html>
<html lang="vi">
<head><meta charset="utf-8"><title>Profile</title></head>
<body>
  <h1>Ho so nguoi dung</h1>
  <p id="bio">${bio}</p>
  <a id="website" href="${website}">Trang ca nhan</a>
</body>
</html>`;
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/preferences") {
    try {
      const raw = await readRawBody(req);
      const parsed = raw ? JSON.parse(raw) : {};
      unsafeMerge(userPreferences, parsed);
      sendJson(res, 200, { status: "updated", preferences: userPreferences });
    } catch {
      sendJson(res, 400, { error: "Invalid JSON body" });
    }
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/session-status") {
    sendJson(res, 200, {
      username: session.username,
      role: session.role,
      isAdmin: Boolean(session.isAdmin)
    });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab04 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab04_xss/app-vulnerable/Dockerfile`:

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
  - Xây dựng dịch vụ `app-fixed` mã hóa HTML đủ 5 ký tự bằng `escapeHtml`, lọc lược đồ URL `http:`/`https:` bằng `sanitizeHttpUrl`, gắn CSP `nonce` động kèm `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, chặn khóa chuỗi nguyên mẫu bằng `FORBIDDEN_KEYS` cùng `ALLOWED_PREFS`, lưu trữ trên `Object.create(null)` và kiểm tra quyền sở hữu thuộc tính bằng `Object.hasOwn()`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab04_xss/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const MAX_BODY_BYTES = 4096;

// Chặn toàn bộ khóa liên quan tới chuỗi nguyên mẫu JavaScript
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

// Allowlist khóa và giá trị hợp lệ cho tùy chọn người dùng
const ALLOWED_PREFS = new Map([
  ["theme", new Set(["light", "dark"])],
  ["language", new Set(["vi", "en"])]
]);

// Dùng Object.create(null) để cô lập hoàn toàn khỏi Object.prototype
const userPreferences = Object.assign(Object.create(null), {
  theme: "light",
  language: "vi"
});

const session = Object.assign(Object.create(null), {
  username: "alice",
  role: "member"
});

// Mã hóa đủ 5 ký tự HTML cho cả nội dung phần tử lẫn thuộc tính HTML
function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// Chỉ chấp nhận giao thức http: hoặc https:, mọi lược đồ khác trả về "#"
function sanitizeHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2048) {
    return "#";
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "#";
    }
    return parsed.href;
  } catch {
    return "#";
  }
}

function hasForbiddenKey(node) {
  if (!node || typeof node !== "object") {
    return false;
  }
  if (Array.isArray(node)) {
    return node.some((item) => hasForbiddenKey(item));
  }
  for (const key of Object.keys(node)) {
    if (!Object.hasOwn(node, key)) {
      continue;
    }
    if (FORBIDDEN_KEYS.has(key)) {
      return true;
    }
    if (hasForbiddenKey(node[key])) {
      return true;
    }
  }
  return false;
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

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Frame-Options": "DENY"
  });
  res.end(JSON.stringify(body));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  // Vá 1: Mã hóa đầu ra HTML, lọc lược đồ URL và gắn CSP nonce + header chống Clickjacking
  if (req.method === "GET" && url.pathname === "/profile") {
    const bio = url.searchParams.get("bio") || "Backend Developer";
    const website = url.searchParams.get("website") || "https://example.com";
    const safeBio = escapeHtml(bio);
    const safeWebsite = escapeHtml(sanitizeHttpUrl(website));
    const nonce = crypto.randomBytes(16).toString("base64");

    const html = `<!doctype html>
<html lang="vi">
<head><meta charset="utf-8"><title>Profile</title></head>
<body>
  <h1>Ho so nguoi dung</h1>
  <p id="bio">${safeBio}</p>
  <a id="website" href="${safeWebsite}" rel="noopener noreferrer">Trang ca nhan</a>
  <script nonce="${nonce}">document.documentElement.dataset.ready = "true";</script>
</body>
</html>`;

    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy":
        `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'`,
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff"
    });
    res.end(html);
    return;
  }

  // Vá 2: Chặn khóa nguyên mẫu, xác thực theo ALLOWED_PREFS và ghi vào Object.create(null)
  if (req.method === "POST" && url.pathname === "/api/preferences") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      if (err.message === "PAYLOAD_TOO_LARGE") {
        sendJson(res, 413, { error: "Payload too large" });
        return;
      }
      sendJson(res, 400, { error: "Invalid request body" });
      return;
    }

    if (hasForbiddenKey(body)) {
      sendJson(res, 400, { error: "Forbidden property name" });
      return;
    }

    for (const key of Object.keys(body)) {
      if (!Object.hasOwn(body, key)) {
        continue;
      }
      const allowedValues = ALLOWED_PREFS.get(key);
      if (!allowedValues) {
        sendJson(res, 400, { error: "Unsupported preference key" });
        return;
      }
      if (typeof body[key] !== "string" || !allowedValues.has(body[key])) {
        sendJson(res, 400, { error: "Invalid preference value" });
        return;
      }
    }

    for (const key of Object.keys(body)) {
      if (Object.hasOwn(body, key) && ALLOWED_PREFS.has(key)) {
        userPreferences[key] = body[key];
      }
    }

    sendJson(res, 200, {
      status: "updated",
      preferences: {
        theme: userPreferences.theme,
        language: userPreferences.language
      }
    });
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/session-status") {
    const isAdmin = Object.hasOwn(session, "role") && session.role === "admin";
    sendJson(res, 200, {
      username: session.username,
      role: session.role,
      isAdmin
    });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab04 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab04_xss/app-fixed/Dockerfile`:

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
  - Khai báo hai dịch vụ đối chiếu của Lab 04 và bind chặt `127.0.0.1:3207:3000` cho `app-vulnerable` cùng `127.0.0.1:3208:3000` cho `app-fixed`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab04_xss/docker-compose.yml`:

```yaml
services:
  app-vulnerable:
    build: ./app-vulnerable
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3207:3000"

  app-fixed:
    build: ./app-fixed
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3208:3000"
```

#### Bước 5: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build image và chạy đồng thời hai ứng dụng đối chiếu trên `127.0.0.1`.
- **Thao tác:**
  1. Khởi chạy Docker Compose từ thư mục Lab 04:

```bash
cd labs/ch02_lab04_xss
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận bản vá `3208` hiển thị đúng hồ sơ kèm liên kết `https://example.com`, trả đầy đủ header `Content-Security-Policy` dùng `nonce` động cùng `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` và cập nhật thành công tùy chọn hợp lệ `{"theme":"dark"}`.
  - **Cách thực hiện:**
    - Gửi yêu cầu `GET /profile` kèm tham số hợp lệ, kiểm tra lại qua proxy Burp Suite Community tại `127.0.0.1:8080` để đối chiếu header phản hồi trong HTTP History, sau đó gửi `POST /api/preferences` với khóa hợp lệ:

```bash
curl -i "http://127.0.0.1:3208/profile?bio=Backend+Engineer&website=https://example.com"

# Kiểm tra lại qua Burp Suite Community proxy để quan sát đầy đủ header CSP trong HTTP History
curl -i -x http://127.0.0.1:8080 \
  "http://127.0.0.1:3208/profile?bio=Backend+Engineer&website=https://example.com"

curl -i -X POST http://127.0.0.1:3208/api/preferences \
  -H "Content-Type: application/json" \
  -d '{"theme":"dark"}'
```

  - **Kết quả mong đợi:**
    - Yêu cầu `GET /profile` trả `200 OK` kèm đầy đủ header `Content-Security-Policy` chứa `nonce-...` ngẫu nhiên từng request, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` và HTML hiển thị đúng `Backend Engineer` cùng liên kết `https://example.com/`.
    - Yêu cầu `POST /api/preferences` trả `200 OK` với JSON `{"status":"updated","preferences":{"theme":"dark","language":"vi"}}`.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Đối chiếu trực tiếp hành vi phản xạ thô thẻ đánh dấu HTML, giữ nguyên lược đồ URL không hợp lệ cùng chấp nhận khóa nguyên mẫu trên bản lỗi `3207` với cơ chế mã hóa ngữ cảnh, lọc lược đồ URL và từ chối khóa cấm trên bản vá `3208`.
  - **Cách thực hiện:**
    - Gửi thẻ đánh dấu HTML vô hại (`bio=%3Cb%3Eraw-tag%3C%2Fb%3E`) kèm liên kết ngoài danh sách giao thức `http:`/`https:` (`website=ftp://example.com`) tới cả `3207` và `3208`, sau đó gửi JSON chứa khóa thuộc chuỗi nguyên mẫu (`__proto__` cùng `constructor`) tới `POST /api/preferences` và đối chiếu trạng thái tại `GET /api/session-status`:

```bash
# 1. Đối chiếu mã hóa HTML và lọc lược đồ URL giữa bản lỗi (3207) và bản vá (3208)
curl -i "http://127.0.0.1:3207/profile?bio=%3Cb%3Eraw-tag%3C%2Fb%3E&website=ftp://example.com"

curl -i "http://127.0.0.1:3208/profile?bio=%3Cb%3Eraw-tag%3C%2Fb%3E&website=ftp://example.com"

# 2. Đối chiếu lọc khóa chuỗi nguyên mẫu trên bản lỗi (3207) và bản vá (3208)
curl -i -X POST http://127.0.0.1:3207/api/preferences \
  -H "Content-Type: application/json" \
  -d '{"__proto__":{}}'

curl -i -X POST http://127.0.0.1:3208/api/preferences \
  -H "Content-Type: application/json" \
  -d '{"__proto__":{}}'

curl -i -X POST http://127.0.0.1:3208/api/preferences \
  -H "Content-Type: application/json" \
  -d '{"constructor":{}}'

curl -i http://127.0.0.1:3208/api/session-status
```

  - **Kết quả mong đợi:**
    - Trên `3207`, phản hồi `GET /profile` trả thô thẻ `<b>raw-tag</b>` cùng thuộc tính `href="ftp://example.com"` và không có header CSP, còn `POST /api/preferences` trả `200 OK` chấp nhận trực tiếp khóa `__proto__` đi vào hàm `unsafeMerge` (cho phép ghi đè thuộc tính kế thừa của `Object.prototype` làm sai lệch trường `isAdmin` tại `/api/session-status`).
    - Trên `3208`, phản hồi `GET /profile` mã hóa `<b>raw-tag</b>` thành `&lt;b&gt;raw-tag&lt;/b&gt;`, thay mọi lược đồ ngoài `http:`/`https:` (như `ftp:`, `data:`, `javascript:`) thành `href="#"` kèm đầy đủ CSP `nonce`, còn mọi yêu cầu chứa `__proto__` hoặc `constructor` tại `POST /api/preferences` đều bị từ chối với mã `400 Bad Request` (`{"error":"Forbidden property name"}`) và `GET /api/session-status` luôn giữ `isAdmin: false`.

### 6. Dọn dẹp

1. Dừng và xóa toàn bộ container cùng mạng tạm của Lab 04:

```bash
cd labs/ch02_lab04_xss
docker compose down -v --remove-orphans
```

---

## Lab 05: Kiểm thử lỗi Mass Assignment

### 1. Bài toán

- **Mô tả:**
  - Dựng song song hai dịch vụ Node.js 24 LTS ESM cô lập trên `127.0.0.1` trong thư mục `labs/ch02_lab05_api_logic/` chỉ dùng module gốc `node:http` cùng `node:crypto`:
    - `app-vulnerable` (`127.0.0.1:3209`) sử dụng `Object.assign(user, body)` tại `PATCH /api/profile` khiến client có thể ghi đè trực tiếp trường nhạy cảm như `role` hoặc `balance` (Mass Assignment — `API3:2023`) đồng thời trả nguyên đối tượng `user` kèm `internalNotes` cùng `passwordHash` (Excessive Data Exposure). Ngoài ra, `POST /api/wallet/withdraw` kiểm tra số dư trước khi chờ tác vụ bất đồng bộ `delay(80)` rồi mới trừ `user.balance -= amount` (TOCTOU Race Condition — `CWE-367`) mà không xác thực số nguyên dương.
    - `app-fixed` (`127.0.0.1:3210`) áp dụng allowlist trường cố định (`displayName`, `locale`) và từ chối mọi trường lạ với mã `400 Bad Request`, ánh xạ đầu ra qua DTO công khai `toPublicProfile(user)`, yêu cầu `Number.isInteger(amount) && amount > 0`, bắt buộc header `Idempotency-Key` và tuần tự hóa thao tác kiểm tra cùng trừ số dư bằng `withAccountLock` để ngăn rút vượt số dư khi nhiều yêu cầu đến đồng thời (kèm `POST /api/wallet/reset` phục vụ đặt lại số dư khi luyện tập lặp lại trên sandbox cục bộ).
  - Đối chiếu hành vi giữa bản lỗi (`3209`) với bản vá (`3210`) bằng `curl` trên `127.0.0.1` và quan sát gói tin qua Burp Suite Community (`127.0.0.1:8080`).
- **Tài liệu tham khảo:**
  - [OWASP API Security Top 10:2023 — API3:2023 Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
  - [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
  - [OWASP ASVS v5.0.0 — Chapter V2: Validation and Business Logic](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)
  - [OWASP ASVS v5.0.0 — Chapter V8: Authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)
  - [PortSwigger Web Security Academy — Race Conditions](https://portswigger.net/web-security/race-conditions)
- **Sơ đồ thực hành:**

```mermaid
flowchart LR
    subgraph ClientZone["Local Tester (127.0.0.1)"]
        Tester["curl / Burp Suite<br/>(PATCH /api/profile + 5x POST /api/wallet/withdraw)"]
    end

    subgraph Sandbox["Docker Compose Sandbox (127.0.0.1 Only)"]
        Vuln["app-vulnerable<br/>(127.0.0.1:3209 -> 3000)<br/>Object.assign + TOCTOU delay(80)"]
        Fixed["app-fixed<br/>(127.0.0.1:3210 -> 3000)<br/>Allowlist DTO + Idempotency-Key + withAccountLock"]
    end

    Tester -->|"1. Kiểm thử bản lỗi (3209)"| Vuln
    Tester -->|"2. Kiểm chứng bản vá (3210)"| Fixed
    Fixed --x|"400 Field not allowed / 409 Insufficient balance"| Tester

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

1. Tạo cây thư mục `labs/ch02_lab05_api_logic/` gồm hai thư mục dịch vụ `app-vulnerable` cùng `app-fixed`.
   - Lý do làm trước:
     - Chuẩn bị ngữ cảnh build độc lập để Docker Compose đóng gói riêng từng container.
2. Tạo mã nguồn `server.mjs` cùng `Dockerfile` chạy non-root `USER node` cho bản lỗi và bản vá.
   - Lý do làm trước:
     - Docker Compose cần sẵn mã nguồn Node.js 24 LTS ESM cùng chỉ thị build trước khi khởi tạo image.
3. Khai báo `docker-compose.yml` bind chặt `127.0.0.1:3209:3000` cùng `127.0.0.1:3210:3000`, sau đó chạy `docker compose up --build -d`.
   - Lý do làm trước:
     - Đảm bảo hai ứng dụng cùng lắng nghe trên `127.0.0.1` trước khi thực hiện kiểm chứng Mass Assignment và chạy song song giao dịch rút tiền.
4. Thực hiện đối chiếu Test 1 (kịch bản hợp lệ) cùng Test 2 (kịch bản bị chặn), rồi dừng và xóa toàn bộ container.

### 4. Các bước thao tác

#### Bước 1: Tạo cấu trúc thư mục

- **Mục đích:**
  - Khởi tạo thư mục làm việc cô lập cho Lab 05 bên trong `labs/`.
- **Thao tác:**
  1. Tạo hai thư mục ứng dụng đối chiếu:

```bash
mkdir -p labs/ch02_lab05_api_logic/app-vulnerable labs/ch02_lab05_api_logic/app-fixed
```

#### Bước 2: Tạo mã nguồn bản lỗi

- **Mục đích:**
  - Xây dựng dịch vụ `app-vulnerable` gán trực tiếp request body bằng `Object.assign`, trả lộ toàn bộ trường nội bộ và xử lý rút tiền tồn tại cửa sổ TOCTOU Race Condition (`delay(80)`).
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab05_api_logic/app-vulnerable/server.mjs`:

```javascript
import http from "node:http";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

const user = {
  id: "u-alice",
  displayName: "Alice Nguyen",
  locale: "vi-VN",
  role: "member",
  balance: 100,
  internalNotes: "Manual review pending",
  passwordHash: "scrypt-demo-hash-not-for-production"
};

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  if (req.method === "GET" && url.pathname === "/api/profile") {
    sendJson(res, 200, { user });
    return;
  }

  // Lỗi 1: Mass Assignment (Object.assign trực tiếp) và Excessive Data Exposure (trả toàn bộ object)
  if (req.method === "PATCH" && url.pathname === "/api/profile") {
    try {
      const body = await readJsonBody(req);
      Object.assign(user, body);
      sendJson(res, 200, { user });
    } catch {
      sendJson(res, 400, { error: "Invalid JSON body" });
    }
    return;
  }

  // Lỗi 2: TOCTOU Race Condition (đọc balance, chờ bất đồng bộ rồi mới trừ) và thiếu kiểm tra số nguyên dương
  if (req.method === "POST" && url.pathname === "/api/wallet/withdraw") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      sendJson(res, 400, { error: "Invalid JSON body" });
      return;
    }

    const amount = Number(body.amount);
    if (Number.isNaN(amount)) {
      sendJson(res, 400, { error: "Invalid amount" });
      return;
    }

    if (user.balance < amount) {
      sendJson(res, 409, { error: "Insufficient balance", balance: user.balance });
      return;
    }

    await delay(80);
    user.balance -= amount;
    sendJson(res, 200, {
      status: "withdrawn",
      amount,
      remainingBalance: user.balance
    });
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/wallet/reset") {
    user.balance = 100;
    user.role = "member";
    sendJson(res, 200, { status: "reset", balance: user.balance, role: user.role });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab05 app-vulnerable listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab05_api_logic/app-vulnerable/Dockerfile`:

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
  - Xây dựng dịch vụ `app-fixed` kiểm tra chặt allowlist trường cập nhật (`displayName`, `locale`), chỉ trả DTO công khai `toPublicProfile(user)`, bắt buộc số nguyên dương cùng header `Idempotency-Key` và tuần tự hóa giao dịch ví bằng `withAccountLock`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab05_api_logic/app-fixed/server.mjs`:

```javascript
import http from "node:http";
import crypto from "node:crypto";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const MAX_BODY_BYTES = 4096;

const ALLOWED_PROFILE_FIELDS = new Set(["displayName", "locale"]);
const ALLOWED_LOCALES = new Set(["vi-VN", "en-US", "ja-JP"]);
const IDEMPOTENCY_KEY_REGEX = /^[a-zA-Z0-9_-]{8,64}$/;

const user = {
  id: "u-alice",
  displayName: "Alice Nguyen",
  locale: "vi-VN",
  role: "member",
  balance: 100,
  internalNotes: "Manual review pending",
  passwordHash: "scrypt-demo-hash-not-for-production"
};

const accountQueues = new Map();
const idempotencyRecords = new Map();

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Output DTO chỉ chứa trường công khai, loại bỏ hoàn toàn internalNotes và passwordHash
function toPublicProfile(record) {
  return {
    id: record.id,
    displayName: record.displayName,
    locale: record.locale,
    role: record.role,
    balance: record.balance
  };
}

// Tuần tự hóa toàn bộ thao tác kiểm tra cùng cập nhật số dư theo từng tài khoản
function withAccountLock(accountId, task) {
  const previous = accountQueues.get(accountId) || Promise.resolve();
  const current = previous.then(task, task);
  const tail = current.then(
    () => {
      if (accountQueues.get(accountId) === tail) {
        accountQueues.delete(accountId);
      }
    },
    () => {
      if (accountQueues.get(accountId) === tail) {
        accountQueues.delete(accountId);
      }
    }
  );
  accountQueues.set(accountId, tail);
  return current;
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

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(body));
}

function validateProfilePatch(body) {
  const keys = Object.keys(body);
  if (keys.length === 0) {
    return { error: "Request body must contain at least one updatable field" };
  }

  for (const key of keys) {
    if (!Object.hasOwn(body, key) || !ALLOWED_PROFILE_FIELDS.has(key)) {
      return { error: "Field is not allowed to be updated" };
    }
  }

  const updates = {};
  if (Object.hasOwn(body, "displayName")) {
    if (
      typeof body.displayName !== "string" ||
      body.displayName.trim().length === 0 ||
      body.displayName.trim().length > 80
    ) {
      return { error: "displayName must be a non-empty string up to 80 characters" };
    }
    updates.displayName = body.displayName.trim();
  }

  if (Object.hasOwn(body, "locale")) {
    if (typeof body.locale !== "string" || !ALLOWED_LOCALES.has(body.locale)) {
      return { error: "Unsupported locale value" };
    }
    updates.locale = body.locale;
  }

  return { updates };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${BIND_HOST}:${PORT}`);

  if (req.method === "GET" && url.pathname === "/api/profile") {
    sendJson(res, 200, { profile: toPublicProfile(user) });
    return;
  }

  // Vá 1: Schema allowlist chặt cho PATCH /api/profile và phản hồi qua Output DTO
  if (req.method === "PATCH" && url.pathname === "/api/profile") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      if (err.message === "PAYLOAD_TOO_LARGE") {
        sendJson(res, 413, { error: "Payload too large" });
        return;
      }
      sendJson(res, 400, { error: "Invalid request body" });
      return;
    }

    const result = validateProfilePatch(body);
    if (result.error) {
      sendJson(res, 400, { error: result.error });
      return;
    }

    if (Object.hasOwn(result.updates, "displayName")) {
      user.displayName = result.updates.displayName;
    }
    if (Object.hasOwn(result.updates, "locale")) {
      user.locale = result.updates.locale;
    }

    sendJson(res, 200, { profile: toPublicProfile(user) });
    return;
  }

  // Vá 2: Ràng buộc số nguyên dương, bắt buộc Idempotency-Key và vùng tới hạn withAccountLock
  if (req.method === "POST" && url.pathname === "/api/wallet/withdraw") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      if (err.message === "PAYLOAD_TOO_LARGE") {
        sendJson(res, 413, { error: "Payload too large" });
        return;
      }
      sendJson(res, 400, { error: "Invalid request body" });
      return;
    }

    const rawKey = req.headers["idempotency-key"];
    if (typeof rawKey !== "string" || !IDEMPOTENCY_KEY_REGEX.test(rawKey)) {
      sendJson(res, 400, { error: "Valid Idempotency-Key header is required" });
      return;
    }

    const amount = body.amount;
    if (!Number.isInteger(amount) || amount <= 0 || amount > 10000) {
      sendJson(res, 400, { error: "amount must be a positive integer up to 10000" });
      return;
    }

    const outcome = await withAccountLock(user.id, async () => {
      const storeKey = `${user.id}:${rawKey}`;
      const existing = idempotencyRecords.get(storeKey);
      if (existing) {
        if (existing.amount !== amount) {
          return {
            status: 409,
            payload: { error: "Idempotency-Key already used with a different amount" }
          };
        }
        return {
          status: 200,
          payload: { ...existing.response, idempotentReplay: true }
        };
      }

      if (user.balance < amount) {
        return {
          status: 409,
          payload: { error: "Insufficient balance", balance: user.balance }
        };
      }

      await delay(80);
      user.balance -= amount;

      const response = {
        status: "withdrawn",
        transactionId: crypto.randomUUID(),
        amount,
        remainingBalance: user.balance
      };
      idempotencyRecords.set(storeKey, { amount, response });
      return { status: 200, payload: response };
    });

    sendJson(res, outcome.status, outcome.payload);
    return;
  }

  // Endpoint tiện ích chỉ dùng trên sandbox cục bộ để đặt lại số dư giữa các lượt kiểm thử
  if (req.method === "POST" && url.pathname === "/api/wallet/reset") {
    const profile = await withAccountLock(user.id, async () => {
      user.balance = 100;
      idempotencyRecords.clear();
      return toPublicProfile(user);
    });
    sendJson(res, 200, { status: "reset", profile });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, BIND_HOST, () => {
  console.log(`Lab05 app-fixed listening on http://${BIND_HOST}:${PORT}`);
});
```

  2. Tạo tệp `labs/ch02_lab05_api_logic/app-fixed/Dockerfile`:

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
  - Khai báo hai dịch vụ đối chiếu của Lab 05 và bind chặt `127.0.0.1:3209:3000` cho `app-vulnerable` cùng `127.0.0.1:3210:3000` cho `app-fixed`.
- **Thao tác:**
  1. Tạo tệp `labs/ch02_lab05_api_logic/docker-compose.yml`:

```yaml
services:
  app-vulnerable:
    build: ./app-vulnerable
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3209:3000"

  app-fixed:
    build: ./app-fixed
    environment:
      PORT: "3000"
      BIND_HOST: "0.0.0.0"
    ports:
      - "127.0.0.1:3210:3000"
```

#### Bước 5: Khởi chạy sandbox cục bộ

- **Mục đích:**
  - Build image và chạy đồng thời hai ứng dụng đối chiếu trên `127.0.0.1`.
- **Thao tác:**
  1. Khởi chạy Docker Compose từ thư mục Lab 05:

```bash
cd labs/ch02_lab05_api_logic
docker compose up --build -d
docker compose ps
```

### 5. Kiểm tra kết quả

- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:**
    - Xác nhận bản vá `3210` cập nhật đúng trường hợp lệ (`displayName`, `locale`), trả về DTO công khai không chứa trường nội bộ, xử lý giao dịch rút `80` hợp lệ kèm `Idempotency-Key` và trả lại đúng kết quả cũ khi gửi lặp cùng khóa idempotency.
  - **Cách thực hiện:**
    - Gửi yêu cầu `PATCH /api/profile` hợp lệ (có thể gắn `-x http://127.0.0.1:8080` để quan sát trong HTTP History của Burp Suite Community), sau đó gửi hai lần liên tiếp `POST /api/wallet/withdraw` dùng cùng khóa `Idempotency-Key: lab05-valid-0001`:

```bash
curl -i -X PATCH http://127.0.0.1:3210/api/profile \
  -H "Content-Type: application/json" \
  -d '{"displayName":"Alice Tran","locale":"en-US"}'

# Giao dịch rút 80 lần đầu
curl -i -X POST http://127.0.0.1:3210/api/wallet/withdraw \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: lab05-valid-0001" \
  -d '{"amount":80}'

# Gửi lặp cùng Idempotency-Key để xác minh không trừ số dư lần thứ hai
curl -i -X POST http://127.0.0.1:3210/api/wallet/withdraw \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: lab05-valid-0001" \
  -d '{"amount":80}'
```

  - **Kết quả mong đợi:**
    - Yêu cầu `PATCH /api/profile` trả `200 OK` kèm DTO công khai gồm `id`, `displayName`, `locale`, `role`, `balance` (không chứa `internalNotes` hay `passwordHash`).
    - Giao dịch rút lần đầu trả `200 OK` với `remainingBalance: 20`.
    - Lần gửi lặp cùng khóa `lab05-valid-0001` trả `200 OK` với `idempotentReplay: true` và giữ nguyên `remainingBalance: 20`.
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:**
    - Đối chiếu trực tiếp lỗi Mass Assignment cùng Excessive Data Exposure và lỗi điều kiện tranh chấp TOCTOU trên bản lỗi `3209` với cơ chế khóa allowlist cùng `withAccountLock` trên bản vá `3210`.
  - **Cách thực hiện:**
    - Thử chèn thêm trường `"role":"admin"` vào `PATCH /api/profile` trên cả hai cổng, sau đó gọi `POST /api/wallet/reset` đặt lại số dư `100` và gửi đồng thời 5 yêu cầu rút `80` tới `3209` đối chiếu `3210`:

```bash
# 1. Đối chiếu Mass Assignment và Excessive Data Exposure trên bản lỗi (3209) và bản vá (3210)
curl -i -X PATCH http://127.0.0.1:3209/api/profile \
  -H "Content-Type: application/json" \
  -d '{"displayName":"Alice Test","role":"admin"}'

curl -i -X PATCH http://127.0.0.1:3210/api/profile \
  -H "Content-Type: application/json" \
  -d '{"displayName":"Alice Test","role":"admin"}'

# 2. Đặt lại số dư về 100 trên cả hai dịch vụ trước khi chạy kiểm thử đồng thời
curl -s -X POST http://127.0.0.1:3209/api/wallet/reset
echo ""
curl -s -X POST http://127.0.0.1:3210/api/wallet/reset
echo ""

# 3. Gửi đồng thời 5 yêu cầu rút 80 vào bản lỗi (3209)
for i in 1 2 3 4 5; do
  curl -s -w " [HTTP %{http_code}]\n" -X POST http://127.0.0.1:3209/api/wallet/withdraw \
    -H "Content-Type: application/json" \
    -d '{"amount":80}' &
done
wait

# 4. Gửi đồng thời 5 yêu cầu rút 80 với 5 khóa Idempotency-Key khác nhau vào bản vá (3210)
for i in 1 2 3 4 5; do
  curl -s -w " [HTTP %{http_code}]\n" -X POST http://127.0.0.1:3210/api/wallet/withdraw \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: lab05-race-000$i" \
    -d '{"amount":80}' &
done
wait
```

  - **Kết quả mong đợi:**
    - Trên `3209`, `PATCH /api/profile` trả `200 OK` ghi đè thành công `role` thành `admin` đồng thời làm lộ `internalNotes` cùng `passwordHash`.
    - Trong đợt gửi đồng thời 5 yêu cầu rút `80` vào `3209`, nhiều yêu cầu cùng vượt qua bước kiểm tra `user.balance < amount` trước khi `delay(80)` kết thúc và làm số dư âm (`-300`).
    - Trên `3210`, `PATCH /api/profile` từ chối ngay với `400 Bad Request` (`{"error":"Field is not allowed to be updated"}`).
    - Trong đợt gửi đồng thời 5 yêu cầu rút `80` vào `3210`, chỉ duy nhất 1 giao dịch thành công (`200 OK`, `remainingBalance: 20`) và 4 giao dịch còn lại bị từ chối với `409 Conflict` (`Insufficient balance`, `balance: 20`).

### 6. Dọn dẹp

1. Dừng và xóa toàn bộ container cùng mạng tạm của Lab 05:

```bash
cd labs/ch02_lab05_api_logic
docker compose down -v --remove-orphans
```

---

## Lộ trình luyện tập PortSwigger

- Sau khi hoàn thành 5 bài lab cục bộ trên `127.0.0.1`, người học nên thực hành thêm các phòng lab miễn phí hợp pháp trên [PortSwigger Web Security Academy](https://portswigger.net/web-security) theo thứ tự khớp từng chủ đề của Chương 2 để rèn phản xạ phân tích request cùng payload trong Burp Suite Community:
  1. **Kiểm soát truy cập (`01_access_control.md`):**
     - [PortSwigger Web Security Academy — Access Control Vulnerabilities](https://portswigger.net/web-security/access-control)
     - Trọng tâm luyện tập gồm IDOR/BOLA, leo thang đặc quyền dọc sang chức năng quản trị (BFLA) và bỏ qua kiểm tra vai trò theo tham số đường dẫn.
  2. **Giả mạo yêu cầu phía máy chủ (`02_ssrf.md`):**
     - [PortSwigger Web Security Academy — Server-Side Request Forgery (SSRF)](https://portswigger.net/web-security/ssrf)
     - Trọng tâm luyện tập gồm truy cập dịch vụ nội bộ, vượt bộ lọc blacklist yếu và lợi dụng chuyển hướng HTTP mở.
  3. **SQL Injection (`03_injection.md`):**
     - [PortSwigger Web Security Academy — SQL Injection](https://portswigger.net/web-security/sql-injection)
     - Trọng tâm luyện tập gồm UNION-based SQLi, Blind SQLi theo điều kiện đúng/sai cùng phát hiện truy vấn nối chuỗi trong mệnh đề lọc.
  4. **OS Command Injection (`03_injection.md`):**
     - [PortSwigger Web Security Academy — OS Command Injection](https://portswigger.net/web-security/os-command-injection)
     - Trọng tâm luyện tập gồm phát hiện lệnh hệ điều hành nối chuỗi trực tiếp và kiểm chứng dạng Blind OS Command Injection.
  5. **Server-Side Template Injection (`03_injection.md`):**
     - [PortSwigger Web Security Academy — Server-Side Template Injection](https://portswigger.net/web-security/server-side-template-injection)
     - Trọng tâm luyện tập gồm nhận diện cú pháp template engine phía server và phân biệt ngữ cảnh dữ liệu tĩnh với mã mẫu động.
  6. **Cross-Site Scripting (`04_client_side_attacks.md`):**
     - [PortSwigger Web Security Academy — Cross-site scripting (XSS)](https://portswigger.net/web-security/cross-site-scripting)
     - Trọng tâm luyện tập gồm Reflected XSS, Stored XSS, DOM-based XSS và đánh giá hiệu lực của Content Security Policy.
  7. **Cross-Site Request Forgery (`04_client_side_attacks.md`):**
     - [PortSwigger Web Security Academy — Cross-site request forgery (CSRF)](https://portswigger.net/web-security/csrf)
     - Trọng tâm luyện tập gồm kiểm tra thiếu token chống giả mạo, bỏ qua ràng buộc `SameSite` và xác minh header `Origin` cùng `Sec-Fetch-Site`.
  8. **Clickjacking (`04_client_side_attacks.md`):**
     - [PortSwigger Web Security Academy — Clickjacking](https://portswigger.net/web-security/clickjacking)
     - Trọng tâm luyện tập gồm kiểm tra thiếu chỉ thị `frame-ancestors` trong CSP cùng lớp dự phòng `X-Frame-Options`.
  9. **Prototype Pollution (`04_client_side_attacks.md`):**
     - [PortSwigger Web Security Academy — Prototype Pollution](https://portswigger.net/web-security/prototype-pollution)
     - Trọng tâm luyện tập gồm phát hiện ô nhiễm chuỗi nguyên mẫu phía client lẫn phía server trên ứng dụng JavaScript và Node.js.
  10. **Lỗ hổng xác thực (`05_authentication_flaws.md`):**
      - [PortSwigger Web Security Academy — Authentication](https://portswigger.net/web-security/authentication)
      - Trọng tâm luyện tập gồm Account Enumeration theo thông báo cùng thời gian phản hồi, vượt giới hạn thử sai đăng nhập và lỗi xác minh bước MFA.
  11. **Điều kiện tranh chấp (`06_api_logic_flaws.md`):**
      - [PortSwigger Web Security Academy — Race Conditions](https://portswigger.net/web-security/race-conditions)
      - Trọng tâm luyện tập gồm phát hiện lỗi TOCTOU khi gửi nhiều yêu cầu đồng thời vào luồng giới hạn hạn mức, mã giảm giá và giao dịch số dư.
  12. **Vượt ranh giới thư mục (`07_file_flaws.md`):**
      - [PortSwigger Web Security Academy — Path Traversal](https://portswigger.net/web-security/file-path-traversal)
      - Trọng tâm luyện tập gồm kiểm chứng đọc tệp ngoài thư mục gốc, bỏ qua kiểm tra đường dẫn yếu và chuẩn hóa chuỗi đường dẫn tuyệt đối.
  13. **Tải tệp lên không an toàn (`07_file_flaws.md`):**
      - [PortSwigger Web Security Academy — File Upload Vulnerabilities](https://portswigger.net/web-security/file-upload)
      - Trọng tâm luyện tập gồm giả mạo `Content-Type`, kiểm tra đuôi tệp yếu và xác minh cô lập thư mục lưu trữ.
  14. **Thực thể ngoài XML (`07_file_flaws.md`):**
      - [PortSwigger Web Security Academy — XML External Entity (XXE) Injection](https://portswigger.net/web-security/xxe)
      - Trọng tâm luyện tập gồm phát hiện parser XML chưa vô hiệu hóa `DOCTYPE` cùng thực thể ngoài trong API trao đổi dữ liệu XML.

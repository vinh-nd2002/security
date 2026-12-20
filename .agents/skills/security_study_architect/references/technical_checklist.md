# Danh mục rà soát kỹ thuật

> [!NOTE]
> Dùng ở Giai đoạn 1 (lập đề cương) cùng Giai đoạn 3 (kiểm định) để rà soát không bỏ sót các điểm kỹ thuật cốt lõi theo chuẩn mới nhất cho 7 chương trong `security_roadmap.md`.

---

## 1. Chương 1: Nền tảng Web

- **HTTP (`RFC 9110–9114`, `RFC 8446`, `RFC 10024`):**
  - Đủ 7 nhóm security headers (`HSTS`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options`, `Cache-Control: no-store`, `X-XSS-Protection: 0` cùng tắt `X-Powered-By`).
  - TLS 1.3 (1-RTT, Forward Secrecy, AEAD, `X25519MLKEM768` hậu lượng tử theo `RFC 10024`), chặn Host Header Poisoning cùng HTTP Request Smuggling (`CL.TE`, `H2.CL`).
- **Authentication (`NIST SP 800-63-4`, `RFC 6265bis`, `RFC 8725`, `RFC 9700`):**
  - Cookie phiên đặt đủ `HttpOnly`, `Secure`, `SameSite=Lax` (hoặc `Strict`), ưu tiên tiền tố `__Host-` (`ASVS 5.0 V3.3.3`).
  - JWT bắt buộc ghim thuật toán phía server (`RS256`/`ES256`/`EdDSA`), cấm tin trường `alg` hoặc tải khóa từ `jku`/`x5u` tùy ý.
  - Bắt buộc xác minh đủ `iss`, `aud`, `exp`, `nbf`, `typ` trên mọi JWT.
  - OAuth 2.0 bắt buộc **Authorization Code + PKCE (`S256`)** kèm `state` cho mọi loại client (`RFC 9700`), cấm Implicit Flow cùng ROPC.
  - Tách bạch tuyệt đối `ID Token` (dành cho Client App) với `Access Token` (dành cho Resource API).
  - Mật khẩu theo `NIST SP 800-63-4`: tối thiểu 15 ký tự cho đơn yếu tố (8 ký tự kèm MFA), hỗ trợ tối thiểu 64 ký tự, kiểm tra breach blocklist, cấm composition rules cùng ép đổi định kỳ, ưu tiên Passkeys/WebAuthn.
- **Browser Security (`ASVS 5.0 V3.2`–`V3.5`):**
  - Phân biệt `Origin` với `Site` (`eTLD+1`), Same-Origin Policy (SOP) với CORS.
  - Cấm phản xạ `Origin` tùy ý đi kèm `Access-Control-Allow-Credentials: true` (trình duyệt tự chặn `*` kết hợp `Credentials: true`) và luôn gắn `Vary: Origin`.
  - Strict CSP dùng `nonce` hoặc `strict-dynamic`, tránh `'unsafe-inline'`, `'unsafe-eval'`, luôn có `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`.
  - Bổ trợ riêng `Trusted Types` (W3C) cho DOM XSS cùng các header cô lập `COOP`, `CORP`, `Sec-Fetch-*`.
- **Cryptography (`ASVS 5.0 V11`):**
  - Băm mật khẩu bằng `Argon2id` (tích hợp sẵn `crypto.argon2` từ Node.js v24.7.0+) hoặc `scrypt`/`bcrypt`, cấm `MD5`/`SHA-1`/`SHA-256` trần.
  - Mã hóa đối xứng dùng `AES-256-GCM` kèm 96-bit nonce duy nhất không bao giờ tái sử dụng cùng AAD, cấm `AES-ECB` cùng `AES-CBC` trần.
  - So sánh chữ ký HMAC hoặc token bằng `crypto.timingSafeEqual`.

---

## 2. Chương 2: Lỗ hổng ứng dụng

- **Access Control (`A01:2025`, `API1:2023`, `API5:2023`, `ASVS 5.0 V8`):**
  - Không dùng UUID ngẫu nhiên hay ẩn nút Frontend thay cho kiểm tra ownership.
  - Mọi truy vấn đọc/sửa/xóa theo ID phải ép điều kiện thuộc chủ sở hữu cùng tổ chức (`AND owner_id = $2 AND tenant_id = $3`), áp dụng Deny-by-Default và trả đồng nhất `404` để chống object enumeration.
- **SSRF (`A01:2025` — hợp nhất từ `A10:2021`, `API7:2023`, `CWE-918`, `ASVS 5.0 V1.3.6`, `V1.5.3`, `V12.3.1`–`V12.3.2` Level 2, `V13.2.4`–`V13.2.5`, `V15.3.2`):**
  - Parse bằng duy nhất WHATWG `URL`, gỡ ngoặc vuông IPv6 (`bareHost`) trước `net.isIP`, kiểm tra allowlist domain, resolve DNS một lần kiểm tra chặn loopback (`127.0.0.0/8`, `::1`), private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), link-local (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:...`) cùng NAT64 (`64:ff9b::/96`), ghim IP đã kiểm tra vào `lookup` chống DNS Rebinding và tắt auto-redirect.
  - Trên AWS EC2 bắt buộc **IMDSv2** (`HttpTokens = required`, `HttpPutResponseHopLimit = 1` để chặn container trên node truy cập IMDS host), còn workload container dùng ECS Task IAM Role hoặc EKS Pod Identity.
- **Injection (`A05:2025`, `CWE-89`, `CWE-943`, `CWE-78`, `CWE-88`, `CWE-1336`, `ASVS 5.0 V1.2`, `V1.3.7`, `V2.2`):**
  - SQL dùng Parameterized Query kết hợp allowlist tĩnh cho tên cột `ORDER BY` và escape ký tự đại diện `LIKE`.
  - NoSQL ép kiểu chặt `typeof === "string"` chặn operator `{ "$ne": null }`.
  - Command Injection ưu tiên API gốc ngôn ngữ (`node:dns`), khi buộc gọi binary dùng `execFile` với `shell: false`, mảng tham số cùng dấu `--` chống Argument Injection (`CWE-88`), cấm `exec` nối chuỗi.
  - SSTI giữ template là hằng số tĩnh phía server, tuyệt đối không biên dịch input thành mã mẫu.
- **Client-side Attacks (`A05:2025` XSS, `A01:2025` CSRF, `A06:2025` Clickjacking, `CWE-1321`, `ASVS 5.0 V1.2`, `V1.3`, `V3.2`–`V3.5`, `V15.3.6`):**
  - Context-aware Output Encoding cho 4 ngữ cảnh (HTML body, Attribute, URL cấm `javascript:`/`data:`, JS/JSON).
  - Dùng `DOMPurify` cho Rich HTML và `Trusted Types` (W3C) bổ trợ cho DOM sinks (không thay thế `nonce`/hash của `V3.4.3`).
  - Chống CSRF đa lớp: `SameSite=Lax`, Synchronizer Token (`timingSafeEqual`), `Content-Type: application/json` cùng `Sec-Fetch-Site`.
  - Trong JavaScript/Node.js, dùng `Map()`/`Object.create(null)`, allowlist khóa, chặn `__proto__`, `constructor`, `prototype`, kiểm tra `Object.hasOwn()` và bổ trợ bằng cờ `--disable-proto=throw`.
- **Authentication Flaws (`A07:2025`, `API2:2023`, `ASVS 5.0 V6`, `V9`, `V10`, `V15.3.4`):**
  - Không tin `X-Forwarded-For` chưa qua Trusted Proxy cho rate limiting (`V15.3.4`) và dùng Progressive Delay thay khóa cứng vĩnh viễn.
  - Chống Timing Account Enumeration bằng `DUMMY_HASH` kết hợp `timingSafeEqual` (`V6.3.8`).
  - Tra khóa JWT từ bảng tĩnh cố định thay vì đọc tệp theo `header.kid`, giới hạn thử sai OTP (`V6.6.3`) và đảm bảo đặt lại mật khẩu không bypass MFA (`V6.4.3`).
  - Tầng Edge kết hợp AWS WAF `AWSManagedRulesATPRuleSet`.
- **API Logic Flaws (`A06:2025`, `API3:2023`, `API4:2023`, `API6:2023`, `CWE-915`, `CWE-367`, `ASVS 5.0 V2.2`–`V2.4`, `V4.3`, `V8.2.3`, `V15.3.1`, `V15.3.3`):**
  - Tách biệt Input Allowlist Schema (chặn Mass Assignment) với Output DTO (chặn Excessive Data Exposure).
  - Đặt ngưỡng trần `limit`, payload size (`V2.2.1`, `V5.2.1`, `V15.2.2`), GraphQL depth/cost limit (`V4.3.1`) cùng tắt introspection (`V4.3.2`).
  - Chống Race Condition TOCTOU (gồm **HTTP/2 Single-Packet Attack**) bằng cập nhật nguyên tử có điều kiện tại Database (`UPDATE ... WHERE balance >= $1` kèm `CHECK`, `UNIQUE` và `Idempotency-Key`).
- **File Flaws (`A01:2025` Path Traversal, `A02:2025` XXE, `A06:2025` File Upload, `A08:2025` Deserialization, `ASVS 5.0 V1.5`, `V5.2`–`V5.4`):**
  - Kiểm tra Magic Bytes thực tế trên `Buffer`, tái mã hóa ảnh, đổi tên thành UUID, khóa đường dẫn bằng `path.resolve` + `fs.realpath` đối chiếu `BASE_DIR + path.sep` (bắt buộc có `path.sep`), trả `Content-Disposition: attachment` (`RFC 6266`), `nosniff` (`V3.4.4`) cùng `CSP default-src 'none'` (`V3.4.3`).
  - Tải thẳng lên Amazon S3 dùng **S3 Presigned POST** kèm POST Policy `["content-length-range", min, max]` (phân biệt rõ với Presigned PUT không hỗ trợ khoảng dung lượng) kết hợp **GuardDuty Malware Protection for S3** theo mô hình Landing → Clean Bucket.
  - Tắt hoàn toàn DTD/External Entities ở mọi XML parser và cấm deserializer thực thi mã động (`node-serialize`, `new Function`).
- **Misconfiguration (`A02:2025`, `A09:2025`, `A10:2025`, `API8:2023`, `API9:2023`, `ASVS 5.0 V13`, `V16`):**
  - Xử lý ngoại lệ theo nguyên tắc **Fail-Closed (`CWE-636`)**, trả thông điệp lỗi chung kèm `correlationId` (`CWE-209`, `V16.5.1`–`V16.5.4`), tắt debug cùng Zombie/Shadow API (`410 Gone` + OpenAPI Gateway allowlist).
  - Ghi Structured JSON log 1 dòng chuẩn UTC, khử ký tự `\r`/`\n` chống Log Injection (`CWE-117`), che trường nhạy cảm chống lộ secret (`CWE-532`) kết hợp CloudWatch Logs Data Protection Policy và Metric Filters/Alarms hành động được.

---

## 3. Chương 3: Quy trình AppSec

- **Threat Modeling:**
  - Phân định rõ Assets, Entry Points, Trust Boundaries, Attacker Model trước khi lập bảng STRIDE-A.
- **Secure Code Review:**
  - Áp dụng tư duy `Source → Sanitizer → Sink`, quét Sharp Edges, Insecure Defaults, bắt buộc qua bước phản biện False Positive trước khi chốt báo cáo.

---

## 4. Chương 4: Công cụ DevSecOps

- **CI/CD Hardening:**
  - Cấm checkout mã PR dưới trigger `pull_request_target`, cấm nội suy trực tiếp `github.event.*` vào shell `run:`.
  - Pin toàn bộ third-party action theo full 40-char commit SHA, dùng AWS OIDC thay static key.
- **Supply Chain (`A03:2025`, SLSA v1.2):**
  - Commit lockfile, kiểm tra gói giả mạo AI bịa ra (**Slopsquatting**), đánh giá SCA kết hợp Reachability/EPSS/KEV, sinh SBOM CycloneDX, ký artifact bằng Cosign.

---

## 5. Chương 5: Bảo mật Container

- **Docker:**
  - Non-root user, không `privileged: true`, drop Linux capabilities (`DROP ALL`), `readOnlyRootFilesystem: true`, không nướng secret trong `Dockerfile`.
- **Kubernetes:**
  - Pod Security Standards (`restricted`), NetworkPolicy deny-all mặc định, RBAC tối thiểu, Admission Policy (Kyverno/OPA), Runtime monitoring (Falco).

---

## 6. Chương 6: Bảo mật AWS

- **IAM:**
  - Rà soát đường leo thang đặc quyền (`iam:PassRole`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:CreatePolicyVersion`), bật IAM Access Analyzer (External + Unused Access).
- **Governance:**
  - Multi-Account Organizations kèm SCP/RCP, KMS CMK cho chia sẻ Cross-Account, AWS Security Hub hợp nhất + Security Hub CSPM + GuardDuty + Inspector, chuẩn ôn thi **`AWS SCS-C03`**.

---

## 7. Chương 7: Bảo mật AI

- **LLM:**
  - Coi dữ liệu RAG/web là Untrusted Data, áp dụng Document-level ACL trước khi nạp context vào LLM, không đưa thẳng LLM output vào SQL/shell/HTML.
- **Agentic AI (`ASI01`–`ASI10`, `AST10`):**
  - Tool/MCP theo Least Privilege, bắt buộc Human-in-the-loop cho hành động phá hủy, chạy `scripts/audit_skill_safety.py` trước khi cài bất kỳ third-party skill nào.

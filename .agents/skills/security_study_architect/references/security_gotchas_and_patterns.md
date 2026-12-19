# Danh mục Rà soát Kỹ thuật theo 6 Nhóm Chuyên đề Security

> [!NOTE]
> Tài liệu này dùng ở Giai đoạn 1 (lập đề cương) và Giai đoạn 3 (kiểm định) để rà soát không bỏ sót các điểm kỹ thuật cốt lõi và lỗi dễ gặp trong thực chiến.

---

## 1. Nền tảng Web, Xác thực và Mật mã

- **HTTP, Cookie, CORS và CSP:**
  - Phân biệt rõ **Same-Origin Policy (SOP)** và **CORS** (CORS không phải cơ chế chống CSRF khi request thuộc loại Simple Request hoặc cấu hình phản xạ `Origin` tùy ý kết hợp `Access-Control-Allow-Credentials: true`).
  - Cookie phiên bắt buộc đặt đủ `HttpOnly`, `Secure`, `SameSite=Lax` (hoặc `Strict`) và prefix `__Host-` khi phù hợp.
  - CSP cần tránh `'unsafe-inline'` và `'unsafe-eval'`, ưu tiên `nonce` hoặc `strict-dynamic`.
- **Session, JWT, OAuth 2.0 và OIDC:**
  - JWT bắt buộc cố định thuật toán kỳ vọng ở server (`algorithms: ["RS256"]`), tuyệt đối không tin `alg` trong header (`alg: none` hoặc nhầm lẫn `RS256` sang `HS256` dùng public key làm HMAC secret).
  - Bắt buộc kiểm tra `iss`, `aud`, `exp`, `nbf` và thiết kế cơ chế thu hồi token (short-lived access token + refresh token rotation).
  - OAuth 2.0 cho SPA/Mobile bắt buộc dùng **Authorization Code Flow + PKCE** và kiểm tra `state` chống CSRF; cấm Implicit Flow.
- **Mật mã ứng dụng:**
  - Mật khẩu bắt buộc băm bằng `Argon2id` hoặc `bcrypt`/`scrypt` có salt duy nhất, cấm `MD5`, `SHA-1` hoặc `SHA-256` trần không salt/KDF.
  - Mã hóa đối xứng dùng `AES-256-GCM` (Authenticated Encryption) kèm nonce/IV duy nhất không bao giờ tái sử dụng với cùng key; cấm `AES-ECB`.
  - Dùng so sánh hằng thời gian (`crypto.timingSafeEqual`) khi đối chiếu HMAC hoặc API token để tránh Timing Attack.

---

## 2. OWASP Top 10:2025 và OWASP API Security Top 10:2023

- **Broken Access Control, BOLA/IDOR và BFLA (`A01:2025`, `API1:2023`, `API5:2023`):**
  - Không bao giờ dựa vào UUID ngẫu nhiên để thay thế kiểm tra ownership phía server.
  - Mọi truy vấn đọc/sửa/xóa tài nguyên phải kèm điều kiện thuộc chủ sở hữu (`WHERE id = $1 AND user_id = $2` hoặc tenant isolation) từ identity đã xác thực.
  - Kiểm tra phân quyền ở cả mức Function/Role (BFLA) cho các endpoint admin hoặc bulk action.
- **SSRF (`A01:2025`, `API7:2023`, `CWE-918`):**
  - Chỉ kiểm tra chuỗi URL bằng regex là chưa đủ; phải resolve DNS, kiểm tra IP đích không thuộc loopback (`127.0.0.0/8`), private (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254.0.0/16` — AWS IMDS), IPv6 local (`::1`, `fc00::/7`) và tắt tự động theo HTTP `3xx` redirect (hoặc kiểm tra lại ở mọi bước redirect).
  - Trên AWS EC2 luôn bắt buộc **IMDSv2** (`HttpTokens = required`).
- **Injection (`A05:2025`):**
  - SQL/NoSQL Injection: bắt buộc Parameterized Queries hoặc ép kiểu dữ liệu nghiêm ngặt (chặn truyền object `{ "$ne": null }` vào MongoDB/Mongoose query).
  - Command Injection: ưu tiên API native của Node.js; nếu buộc phải gọi tiến trình con thì dùng `execFile` với mảng tham số và `shell: false`, cấm nối chuỗi vào `exec`.
- **XSS, CSRF và Prototype Pollution:**
  - Phân biệt Output Encoding theo ngữ cảnh (HTML body, HTML attribute, JS string, URL); dùng `DOMPurify` nếu buộc phải render HTML người dùng.
  - Trong JavaScript/Node.js, chặn các key nguy hiểm (`__proto__`, `constructor`, `prototype`) khi merge object lồng nhau hoặc dùng `Object.create(null)` / `Map`.
- **BOPLA / Mass Assignment và Xử lý Ngoại lệ (`API3:2023`, `A10:2025`):**
  - Luôn dùng schema allowlist (như Zod) để lọc trường được phép cập nhật, cấm truyền thẳng `req.body` vào `User.update(req.body)` (nguy cơ tự nâng `role: "admin"` hoặc `isVerified: true`).
  - Xử lý ngoại lệ theo nguyên tắc **Fail-Closed** (lỗi kiểm tra quyền phải trả `Deny`, không bao giờ rơi vào nhánh cho qua), không trả stack trace hoặc cấu trúc DB ra response production.

---

## 3. Threat Modeling và Secure Code Review

- **Threat Modeling:**
  - Bắt buộc phân định rõ **Assets**, **Entry Points**, **Trust Boundaries** và **Attacker Model** trước khi liệt kê mối đe dọa theo STRIDE-A.
  - Mỗi mối đe dọa mức High/Critical phải gắn rõ biện pháp giảm thiểu cụ thể (Mitigation) và chủ sở hữu thực hiện.
- **Secure Code Review:**
  - Áp dụng tư duy **Source → Sanitizer → Sink**, kiểm tra thêm các mẫu **Sharp Edges** (API dễ dùng sai) và **Insecure Defaults** (fallback secret rỗng, bỏ qua lỗi xác minh TLS `NODE_TLS_REJECT_UNAUTHORIZED=0`).
  - Mọi phát hiện phải vượt qua bước **False Positive Refutation** (chứng minh attacker kiểm soát được input và đường thực thi có thể chạm tới sink trong thực tế).

---

## 4. DevSecOps, CI/CD và Software Supply Chain

- **GitHub Actions và CI/CD Hardening:**
  - Cẩn trọng tối đa với trigger `pull_request_target` kết hợp checkout mã PR không tin cậy và chèn trực tiếp `${{ github.event.pull_request.title }}` vào block `run:` (Script Injection).
  - Pin toàn bộ third-party action theo **full commit SHA 40 ký tự** thay vì tag `@v3` có thể bị ghi đè.
  - Đặt `permissions: contents: read` ở mức tối thiểu và dùng **OIDC Federation** sang AWS thay vì lưu tĩnh `AWS_ACCESS_KEY_ID`.
- **Supply Chain và SLSA v1.2:**
  - Sử dụng lockfile (`package-lock.json` + `npm ci`) kết hợp kiểm tra gói giả mạo do AI bịa ra (**Slopsquatting**).
  - Khi đánh giá CVE thư viện (SCA), kết hợp **Reachability**, **EPSS** và **CISA KEV** để ưu tiên lỗ hổng thực sự khai thác được thay vì chạy theo số lượng CVE thô.
  - Sinh **SBOM** (CycloneDX/SPDX) và ký image bằng **Sigstore Cosign** theo chuẩn SLSA v1.2 (Source Track và Build Track).

---

## 5. Container, Kubernetes và AWS Cloud Security

- **Container và Kubernetes:**
  - Không chạy container bằng `root`, không cấp `privileged: true`, bỏ toàn bộ Linux capabilities (`DROP ALL`), đặt `readOnlyRootFilesystem: true`, không nướng secret vào layer `Dockerfile` (`ARG`/`ENV`).
  - Áp dụng Pod Security Standards (`restricted`), NetworkPolicy deny-all mặc định, RBAC tối thiểu và Admission Policy (Kyverno/OPA).
- **AWS Cloud Security (Tokyo `ap-northeast-1`):**
  - Kiểm tra đường leo thang đặc quyền IAM (`iam:PassRole`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:CreatePolicyVersion`, `sts:AssumeRole` lỏng lẻo).
  - Bật **IAM Access Analyzer** (External Access và Unused Access), tách môi trường bằng **AWS Organizations + SCP**, mã hóa bằng **KMS CMK** khi chia sẻ Cross-Account.
  - Hiểu rõ lớp hợp nhất mới của **AWS Security Hub** (kết hợp **Security Hub CSPM**, GuardDuty, Inspector, Macie) và lộ trình thi **`AWS SCS-C03`** (có bổ sung GenAI/ML security trên Bedrock và SageMaker AI).

---

## 6. AI và Agentic Application Security

- **LLM và RAG:**
  - Luôn xem nội dung tài liệu truy xuất từ RAG hoặc dữ liệu web là **Untrusted Data** (nguy cơ Indirect Prompt Injection).
  - Áp dụng kiểm tra quyền truy cập tài liệu (Document-level ACL) trước khi đưa chunk vào context của LLM để tránh rò rỉ dữ liệu liên phòng ban.
  - Không bao giờ đưa thẳng output của LLM vào `eval`, SQL query, lệnh shell hoặc HTML chưa encode (`Improper Output Handling`).
- **Agentic AI (`ASI01`–`ASI10`) và Agent Skills (`AST10`):**
  - Mọi tool hoặc MCP server gắn vào AI Agent phải tuân thủ Least Privilege; các hành động phá hủy hoặc thay đổi dữ liệu production bắt buộc có **Human-in-the-loop**.
  - Kiểm tra an toàn file `SKILL.md` và script bên thứ ba trước khi cài đặt để chặn prompt injection ẩn và đánh cắp biến môi trường.

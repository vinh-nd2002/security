# Danh mục rà soát kỹ thuật

> [!NOTE]
> Dùng ở Giai đoạn 1 (lập đề cương) cùng Giai đoạn 3 (kiểm định) để rà soát không bỏ sót các điểm kỹ thuật cốt lõi theo 7 chương trong `security_roadmap.md`.

---

## 1. Chương 1: Nền tảng Web

- **HTTP:**
  - Đủ các security headers cơ bản (`HSTS`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `X-Frame-Options`).
- **Authentication:**
  - Cookie phiên đặt đủ `HttpOnly`, `Secure`, `SameSite=Lax` (hoặc `Strict`), ưu tiên prefix `__Host-`.
  - JWT bắt buộc ghim thuật toán phía server (`algorithms: ["RS256"]`), cấm tin trường `alg` trong header; bắt buộc xác minh `iss`, `aud`, `exp`, `nbf`.
  - OAuth 2.0 cho SPA/Mobile bắt buộc dùng **Authorization Code + PKCE** kèm `state`, cấm Implicit Flow.
- **Browser Security:**
  - Phân biệt Same-Origin Policy (SOP) với CORS; cấm phản xạ `Origin` tùy ý đi kèm `Access-Control-Allow-Credentials: true`.
  - CSP tránh `'unsafe-inline'`, `'unsafe-eval'`, ưu tiên `nonce` hoặc `strict-dynamic`.
- **Cryptography:**
  - Băm mật khẩu bằng `Argon2id` hoặc `bcrypt`/`scrypt`, cấm `MD5`/`SHA-1`/`SHA-256` trần.
  - Mã hóa đối xứng dùng `AES-256-GCM` kèm nonce duy nhất không bao giờ tái sử dụng; cấm `AES-ECB`.
  - So sánh chữ ký HMAC hoặc token bằng `crypto.timingSafeEqual`.

---

## 2. Chương 2: Lỗ hổng ứng dụng

- **Access Control (`A01:2025`, `API1:2023`, `API5:2023`):**
  - Không dùng UUID ngẫu nhiên thay cho kiểm tra ownership; mọi truy vấn đọc/sửa/xóa theo ID phải ép điều kiện thuộc chủ sở hữu (`AND user_id = $2` hoặc `tenant_id`).
- **SSRF (`A01:2025`, `API7:2023`, `CWE-918`):**
  - Resolve DNS trước khi kết nối, chặn loopback (`127.0.0.0/8`), private (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254.0.0/16` — AWS IMDS), IPv6 nội bộ (`::1`, `fc00::/7`), tắt auto-redirect.
  - Trên AWS EC2 bắt buộc **IMDSv2** (`HttpTokens = required`).
- **Injection (`A05:2025`):**
  - SQL/NoSQL dùng Parameterized Query kết hợp ép kiểu dữ liệu chặn operator `{ "$ne": null }`.
  - Command Injection dùng `execFile` với mảng tham số (`shell: false`), cấm `exec` nối chuỗi.
- **Client-side Attacks:**
  - Context-aware Output Encoding; dùng `DOMPurify` khi buộc phải render HTML người dùng.
  - Trong JavaScript/Node.js, chặn key `__proto__`, `constructor`, `prototype` khi merge object (chống Prototype Pollution).
- **API Logic (`API3:2023`, `A06:2025`, `A10:2025`):**
  - Validate `req.body` bằng schema allowlist (Zod/Joi), cấm truyền thẳng `req.body` vào hàm `update` (chặn Mass Assignment).
  - Xử lý ngoại lệ theo nguyên tắc **Fail-Closed**, không rò rỉ stack trace ra response production.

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

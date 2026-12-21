# Danh mục rà soát kỹ thuật

> [!NOTE]
> Dùng ở Giai đoạn 1 (lập đề cương) cùng Giai đoạn 3 (kiểm định) để rà soát không bỏ sót các điểm kỹ thuật cốt lõi theo chuẩn chính thống mới nhất (cuối 2026) cho **7 tuần (24 session lý thuyết)** trong `security_roadmap.md`.

---

## 1. Tuần 1: Foundations (`S01`–`S04`)

- **S01 — Secure Design Principles:**
  - Bộ ba CIA (Confidentiality, Integrity, Availability) mở rộng thêm Authenticity, Non-repudiation; phân biệt chính xác Threat, Threat Actor, Vulnerability, Asset, Exploit, Impact, Risk, Attack Surface.
  - Đủ **10 nguyên tắc thiết kế bảo mật**: Least Privilege, Defense in Depth (các lớp phải độc lập), Fail Secure (Fail-Closed), Secure Defaults, Separation of Duties, Minimize Attack Surface, Keep It Simple (Economy of Mechanism), Complete Mediation, No Security by Obscurity (Open Design), Zero Trust cùng Trust Boundaries; đối chiếu `CISA Secure by Design` cùng `OWASP Developer Guide`.
  - **OWASP Top 10:2025 (`A01:2025`–`A10:2025`):** phân biệt Category với CWE (248 CWE ánh xạ) với CVE; phân tích thay đổi 2021→2025 (`A03` mở rộng Supply Chain, `A10` mới Exception Handling, SSRF gộp vào `A01`, `A02` Misconfiguration lên #2, `A09` nhấn Alerting).
  - **Error Handling (`A10:2025`, `CWE-636`, `CWE-209`, `ASVS v5.0.0 V16.5`):** 4 dạng lỗi (Fail-Open, Verbose errors/stack traces, Swallowed exceptions, Half-done transactions thiếu rollback — gồm bẫy `@Transactional` của Spring với checked exception), Global Error Handler kèm `correlationId`, kiểm thử unhappy path.
  - **Security Logging (`A09:2025`, `CWE-778`, `CWE-532`, `CWE-117`, `ASVS v5.0.0 V16.1–V16.4`):** sự kiện cần log (who/what/when/where/outcome theo `OWASP Logging Vocabulary`), dữ liệu cấm log, Structured JSON 1 dòng UTC, chống Log Injection, bảo vệ kho log tập trung, phân biệt 3 dạng tấn công đăng nhập (Brute Force, Credential Stuffing, Password Spraying) cùng cảnh báo hành động được.
  - **Design Review (`S01-M05`):** quy trình 5 bước (Assets → Entry points → Trust boundaries → 10 Principles/Top 10 → Abuse cases), đọc cả điểm bị bỏ sót, cấu trúc Issue Card 5 phần (Title, Principle, Category, Risk từ góc nhìn attacker, Fix cụ thể).
- **S02 — Web Basics:**
  - **HTTP (`RFC 9110–9114`):** giải phẫu URL, Request/Response, Safe/Idempotent methods, Status codes (gồm rò rỉ thông tin qua khác biệt mã trả về), multipart body, HTTP/1.1–HTTP/2–HTTP/3 cùng Request Smuggling (`CL.TE`, `H2.CL`), Cookie attributes (`HttpOnly`, `Secure`, `SameSite`, tiền tố `__Host-`/`__Secure-`), so sánh Sessions với Tokens, dùng `curl` cùng Browser DevTools.
  - **Security Headers (`ASVS v5.0.0 V3.4`):** `HSTS` (kèm thận trọng `preload` trên server test), `CSP` (triển khai từng bước bằng `Content-Security-Policy-Report-Only`), `X-Content-Type-Options: nosniff`, `frame-ancestors` + `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, ẩn `Server`/`X-Powered-By`, lý do đặt `X-XSS-Protection: 0`; cấu hình trên Express `helmet`, `nginx`, Spring Security.
  - **Proxy Tools:** kiến trúc intercepting proxy, Rule Zero (Scope & Permission), Burp Suite Community (Proxy Intercept, HTTP History, Mapping APIs, Scope, Repeater loop, Intruder 4 chế độ Sniper/Battering Ram/Pitchfork/Cluster Bomb, Decoder, Comparer), ZAP (Passive scan, Spider/AJAX Spider, Active scan, điểm mù cookie ghi bằng JS), 3 câu hỏi đọc scanner alert.
  - **OWASP Standards:** Top 10:2025 (awareness), **ASVS `v5.0.0`** (17 chương `V1`–`V17`, L1 ~20% / L2 +50% / L3 +30%, yêu cầu documentation, định dạng `v5.0.0-X.Y.Z`), **WSTG `v4.2`** (12 nhóm `INFO`..`APIT`, định dạng `WSTG-v42-CAT-NN`), Cheat Sheet Series (`ASVS Index`), **Proactive Controls 2024 (`C1`–`C10`)**, lộ trình tra cứu 6 bước From Finding to Fix.
- **S03 — Cryptography Basics:**
  - **Primitives (`ASVS v5.0.0 V11`, `NIST SP 800-38D`):** Encoding đối chiếu Encryption đối chiếu Hashing; Symmetric (`AES-256-GCM`, `ChaCha20-Poly1305`/`XChaCha20-Poly1305`, lỗi rò mẫu `AES-ECB`, giới hạn $2^{32}$ nonce ngẫu nhiên của GCM 96-bit, AAD); Asymmetric (`RSA-3072`, `ECDSA P-256`, `Ed25519`, trao đổi khóa `ECDHE`); Hash (`SHA-256`/`SHA-3`, hiệu ứng avalanche, lỗi length-extension khi viết `sha256(secret + msg)`); HMAC + `timingSafeEqual` (`CWE-208`); Digital Signatures; dùng thư viện chuẩn (`libsodium`, WebCrypto, Node `node:crypto`).
  - **Passwords (`NIST SP 800-63-4`, `CWE-916`, `CWE-338`):** cấm mã hóa mật khẩu, tốc độ crack GPU với fast hash, Salt đối chiếu Pepper, tham số OWASP (`Argon2id`, `scrypt`, `bcrypt`), PRNG đối chiếu CSPRNG (`crypto.randomBytes`, `SecureRandom`, `secrets`), tính toán entropy (tối thiểu 128 bit cho token).
  - **Keys (`NIST SP 800-57 Part 1 Rev. 5`):** vòng đời khóa, nguyên tắc one key one purpose, cryptoperiod, KMS đối chiếu HSM đối chiếu Vault, Envelope Encryption (DEK + KEK), hạn chế của biến môi trường (`env` lộ qua crash dump/`/proc`) cùng Kubernetes Secrets (chỉ Base64 nếu thiếu EncryptionConfiguration), Secret Scanning.
  - **TLS (`RFC 8446`, `RFC 10024`, `TLSRef`):** TLS 1.3 handshake 1-RTT, cipher suites, Forward Secrecy, `X25519MLKEM768` hậu lượng tử, PKI Chain of Trust, ACME, CRL đối chiếu OCSP đối chiếu OCSP Stapling, lỗi tắt xác minh chứng chỉ (`CWE-295`), cấu hình **TLSRef** (kế thừa Mozilla Server Side TLS: Modern/Intermediate/Old), tên các tấn công cổ điển (POODLE, BEAST, Heartbleed, ROBOT, CRIME/BREACH), kiểm tra bằng `openssl s_client` / `testssl.sh`.
  - **Crypto Misuse (`S03-M05`):** đủ 10 nhóm CWE (`CWE-327`, `328`, `321`, `329`, `323`, `338`, `295`, `916`/`759`, `649`/`353`, `326`, thêm `CWE-208` + `NIST SP 800-131A`), CBC bit-flipping + Padding Oracle, Fixed IV / Reused Nonce keystream XOR leak, checklist review 5 câu hỏi đa ngôn ngữ.
- **S04 — Injection:**
  - **Basics (`A05:2025`, `CWE-74`):** Code trộn Data, Source-to-Sink, thứ tự ưu tiên sửa lỗi (1. API an toàn / Parameterization → 2. Context-aware Encoding → 3. Allowlist Validation), 4 tín hiệu phát hiện, nhận diện LDAP/XPath/CRLF/EL/SSTI.
  - **SQLi (`CWE-89`, `WSTG-v42-INPV-05`):** 4 SQL dialects (MySQL/PostgreSQL/MSSQL/SQLite), In-band (Error `CAST`/`EXTRACTVALUE`, UNION), Blind (Boolean, Time), Out-of-band, Login bypass, Second-order SQLi, bẫy Stored Procedure chạy dynamic SQL, allowlist cho định danh (`ORDER BY`/tên cột), vá trên Node.js (`pg`/`mysql2`/Sequelize `replacements`/`bind`), Java (`PreparedStatement`), Python (`psycopg2`), Go (`database/sql`), chứng minh bằng `node:test`.
  - **ORM + NoSQL (`CWE-943`, `WSTG-v42-INPV-05`):** ORM escape hatches (`sequelize.query`/`literal`, Hibernate HQL/JPQL, Django `.raw`/`.extra`, GORM `Raw`), client-chosen filter object, MongoDB operator injection (`$ne`/`$gt`/`$regex`/`$where`), Express `qs` biến query thành object (`user[$ne]=1`), Mongoose `sanitizeFilter`/`trusted()`.
  - **Command Injection (`CWE-78`, `CWE-88`, `WSTG-v42-INPV-12`):** Shell vs `argv`, shell operators, Argument Injection (`--`), vì sao blocklist thất bại, lưu ý Windows `.bat`/`.cmd` trên Node.js `execFile`, vá trên Node.js (`execFile` + `shell: false`), Python (`subprocess.run(list, shell=False)`), Java (`ProcessBuilder`), Go (`exec.Command`).

---

## 2. Tuần 2: Web Vulnerabilities (`S06`–`S09`)

- **S06 — Browser-Side (`ASVS v5.0.0 V1.2–V1.3`, `V3.2–V3.5`):**
  - Origin đối chiếu Site (`eTLD+1`), SOP, CORS Preflight, cấm phản xạ `Origin` kèm `Access-Control-Allow-Credentials: true`, gắn `Vary: Origin`.
  - Reflected/Stored/DOM XSS, Context-aware Output Encoding 4 ngữ cảnh, `DOMPurify`, `Trusted Types`, Strict CSP (`nonce`/`strict-dynamic`, `object-src 'none'`, `base-uri 'none'`).
  - CSRF (`SameSite`, Synchronizer Token + `timingSafeEqual`, `Sec-Fetch-Site`), Clickjacking (`frame-ancestors 'none'`).
- **S07 — Server-Side:**
  - SSRF (`A01:2025`, `CWE-918`, `ASVS v5.0.0 V12.3/V13.2`): WHATWG `URL`, gỡ ngoặc IPv6, allowlist domain, resolve DNS 1 lần chặn loopback/private/link-local/CGNAT/IPv4-mapped IPv6/NAT64, DNS pinning, tắt auto-redirect, AWS EC2 `IMDSv2` (`HttpPutResponseHopLimit = 1`).
  - File Upload (`V5.2–V5.4`) & Path Traversal (`CWE-22`): Magic Bytes, tái mã hóa ảnh, đổi tên UUID, `path.resolve` + `fs.realpath` đối chiếu `BASE_DIR + path.sep`, `Content-Disposition: attachment`, S3 Presigned POST (`content-length-range`) + GuardDuty Malware Protection.
  - XXE (`CWE-611`: tắt DTD/External Entities), SSTI (`CWE-1336`: template tĩnh không biên dịch input), Deserialization (`CWE-502`: Java/Python `pickle`/Node `node-serialize`), Prototype Pollution (`CWE-1321`: `Map`/`Object.create(null)`, chặn `__proto__`/`constructor`/`prototype`, `--disable-proto=throw`).
- **S08 — Authorization:**
  - Mô hình RBAC, ABAC, ReBAC; Deny-by-Default; IDOR/BOLA (`API1:2023`, `CWE-639`) ép `owner_id`/`tenant_id` tại DB query; BFLA (`API5:2023`); thiết kế **Role Access Matrix**.
  - Mass Assignment (`API3:2023`, `CWE-915`: tách Input Allowlist Schema với Output DTO), Race Condition TOCTOU (`CWE-367`, HTTP/2 Single-Packet Attack: atomic `UPDATE ... WHERE`, `CHECK`/`UNIQUE`, `Idempotency-Key`), Workflow Bypass (state machine kiểm tra trạng thái phía server).
- **S09 — Authentication:**
  - `NIST SP 800-63-4` (07/2025: tối thiểu 15 ký tự đơn yếu tố / 8 ký tự kèm MFA, breach blocklist, cấm composition rules, Passkeys syncable, chống deepfake/injection), MFA, bảo mật Password Reset (token CSPRNG một lần hết hạn ngắn, không bypass MFA `v5.0.0-6.4.3`), chống Timing Enumeration (`DUMMY_HASH`), Rate Limiting qua Trusted Proxy (`v5.0.0-15.3.4`).
  - Session lifecycle (`V7`: xoay ID sau login `v5.0.0-7.2.4`, idle/absolute timeout, thu hồi phiên khi đổi mật khẩu).
  - OAuth 2.0 bắt buộc **Authorization Code + PKCE (`S256`)** + `state` (`RFC 9700`), OIDC tách bạch `ID Token` với `Access Token`, JWT attacks (`alg:none`, RS256→HS256, `kid` path/SQLi, `jku`/`x5u` SSRF, thiếu `iss`/`aud`/`exp`/`typ`), **SAML basics** (IdP/SP, SAML Assertion XML, xác minh chữ ký toàn vẹn, chống XML Signature Wrapping — XSW).

---

## 3. Tuần 3: API — AI — Threat Modeling (`S11`–`S14`)

- **S11 — API Security (`OWASP API Top 10:2023`):**
  - Toàn bộ `API1:2023`–`API10:2023`, REST security, rate limiting & pagination bounds (`API4`), Shadow/Zombie API inventory (`API9`).
  - **GraphQL:** tắt introspection production (`v5.0.0-4.3.2`), giới hạn query depth/complexity/batching (`v5.0.0-4.3.1`), phân quyền trên từng resolver.
  - **Service-to-service mTLS:** xác thực chứng chỉ hai chiều, quản lý CA nội bộ, tự động xoay vòng chứng chỉ ngắn hạn (SPIFFE/SPIRE, Service Mesh).
- **S12 — LLM Security (`OWASP Top 10 for LLM Applications 2026`):**
  - Đầy đủ 10 nhóm **`LLM01:2026`–`LLM10:2026`** (kèm đối chiếu thứ tự 2025): Prompt Injection, Sensitive Information Disclosure, Excessive Agency, Supply Chain, Data/Model Poisoning, Unbounded Consumption, Misinformation, **Hidden Context Exposure** (`LLM08:2026`), Vector/Embedding Weaknesses, Improper Output Handling.
  - Phòng thủ RAG Document-level ACL trước khi nạp context, xử lý LLM output như untrusted input, Guardrails (Amazon Bedrock Guardrails, WAF cho Bedrock AgentCore Gateway), kiểm thử hồi quy bằng bộ prompt (`Promptfoo`).
- **S13 — Agentic AI (`OWASP Agentic 2026` + `AST10`):**
  - Đầy đủ **`ASI01`–`ASI10`** cùng nguyên tắc **Minimum Agency (Least Agency)** song hành Least Privilege.
  - Tool Misuse (JSON Schema/Zod allowlist, Human-in-the-loop cho hành động thay đổi trạng thái), Agent Identity ngắn hạn, bảo mật **MCP Server**, quy trình **Skill Vetting (`OWASP AST10`)** bằng `scripts/audit_skill_safety.py`.
  - **Rủi ro AI Coding Assistants:** Slopsquatting, rules-file/instruction poisoning, rò rỉ secret vào prompt, gợi ý code lỗ hổng, rủi ro thực thi lệnh tự trị; khung chính sách quản trị cho đội phát triển.
- **S14 — Threat Modeling:**
  - Phân rã Assets, Attacker Model, Entry Points, DFD + Trust Boundaries, **STRIDE-A**, ma trận **Risk Rating (Likelihood × Impact)**, chuyển hóa mối đe dọa thành yêu cầu kiểm chứng **OWASP ASVS `v5.0.0-X.Y.Z`** và Abuse Cases kiểm thử được.

---

## 4. Tuần 4: Code Review — Pentest Methodology (`S16`–`S18`)

- **S16 — Secure Code Review:**
  - Entry Point Inventory, Source-to-Sink tracing, Differential PR Review, Variant Analysis, phản biện False Positive 5 cổng, Sharp Edges, Insecure Defaults.
  - **Framework Pitfalls 4 ngôn ngữ:** Node.js (Express/Sequelize/Mongoose/child_process), Java (Spring Boot Actuator/`@Transactional`/JDBC/Hibernate/Jackson/Cipher), Python (Django/Flask/FastAPI/Jinja2/`pickle`/`yaml.load`/`subprocess`), Go (`net/http`, `database/sql`, `text/template` vs `html/template`, `filepath.Join` traversal, goroutine data races).
- **S17 — Code Review Tools:**
  - SAST AST/Taint mode (Semgrep, CodeQL), viết custom rules có test `ruleid:`/`ok:`, quản trị False Positives.
  - **OpenAI Codex Security (`@openai/codex-security`):** kiến trúc threat model → scan → validate → patch → revalidate, nguyên tắc human review mọi finding và kiểm duyệt bản vá tối thiểu.
- **S18 — Pentest Methodology:**
  - Scope, Rules of Engagement (RoE), phương pháp luận theo **OWASP WSTG v4.2**, chấm điểm **CVSS v4.0** (`CVSS-B/BT/BE/BTE`, `AT`, `UI` Passive/Active, Vulnerable vs Subsequent System), giải phẫu 1 finding chất lượng cao (bằng chứng tái hiện, rủi ro, cách vá), lý thuyết re-testing.

---

## 5. Tuần 5: DevSecOps (`S21`–`S24`)

- **S21 — DevOps / DevSecOps:**
  - Secure SDLC (`NIST SP 800-218 v1.1`, `Rev. 1 / SSDF v1.2 Draft`, `SP 800-218A`), bảo mật CI/CD trên GitHub Actions, GitLab CI, Azure DevOps (`pull_request_target`, script injection, pin action bằng 40-char commit SHA, `GITHUB_TOKEN` least privilege), Secret Scanning (Gitleaks, TruffleHog), AI trong quy trình bảo mật.
- **S22 — Pipeline Tools:**
  - Tích hợp SAST, DAST, **Authenticated DAST & API Scan** (OWASP ZAP + OpenAPI/Spectral, Nuclei), Quality Gates 3 pha (Audit → Diff-Only Warn → Selective Hard Gate), Codex Security PR scan, kiểm chứng cổng build bằng seeded vulnerability.
- **S23 — Supply Chain (`A03:2025`, `SLSA v1.2`):**
  - Lockfile, Dependency attacks, **Dependency Confusion** (scoped registry `.npmrc`, ưu tiên private index), **Slopsquatting**, SCA + Reachability, SBOM (`CycloneDX`/`SPDX` qua Syft/Trivy), ký số Cosign keyless OIDC, **SLSA v1.2** (Source Track + Build Track).
- **S24 — Containers / Kubernetes:**
  - Docker hardening (Multi-stage, Distroless, non-root, read-only rootfs, `DROP ALL` capabilities), Hadolint, Trivy image scanning.
  - Kubernetes security (RBAC tối thiểu, Pod Security Standards `restricted`, NetworkPolicy deny-all, Admission Control OPA/Kyverno, Runtime eBPF Falco, quét manifest K8s).

---

## 6. Tuần 6: Cloud — Vulnerability Management — Communication (`S26`–`S29`)

- **S26 — Cloud / IaC / Secrets:**
  - Shared Responsibility Model, IAM Least Privilege cùng đường leo thang đặc quyền AWS (`iam:PassRole`, `AttachRolePolicy`, `CreatePolicyVersion`), liên kết chéo `../aws/output/`, Multi-Account Organizations SCP/RCP, Security Hub + GuardDuty + Inspector (`AWS SCS-C03`).
  - Quét sai cấu hình IaC Terraform (Checkov, Trivy Config), quản lý bí mật (HashiCorp Vault, AWS Secrets Manager, KMS, di chuyển secret khỏi config/env), OIDC từ CI (GitHub Actions / GitLab CI) sang Cloud.
- **S27 — Vulnerability Management:**
  - Xếp hạng 4 chiều (`CVSS v4.0`, `EPSS v4/v5`, `CISA KEV`, `Reachability` + `Exposure` + `Asset Criticality`), thiết lập SLA theo P0–P3, khung **Risk Acceptance** có thời hạn, chỉ số MTTR / FP rate, vòng đời tiếp nhận **Bug Bounty reports**.
- **S28 — Triage Methodology:**
  - Triage cảnh báo SAST, SCA, DAST và **AI / Codex Security** (phát hiện hallucination, kiểm tra ngữ cảnh và độ tối thiểu của patch AI), ASPM khử trùng lặp (DefectDojo / SARIF), phân công chủ sở hữu và theo dõi đóng lỗi.
- **S29 — Security Communication:**
  - Lý thuyết tách biệt Executive Summary với Technical Findings, cách điều chỉnh ngôn ngữ cho Developer đối chiếu Manager đối chiếu Client, cấu trúc Readout, xử lý tranh luận finding khách quan bằng bằng chứng kỹ thuật, tiêu chí Fix Confirmation.

---

## 7. Tuần 7: AppSec Engineer Role (`S31`)

- **S31 — AppSec Engineer Role:**
  - Vòng lặp công việc hàng ngày của AppSec Engineer, hợp tác Developer và Customer, xây dựng mạng lưới Security Champions, xây dựng Secure Coding Standards dựa trên `OWASP Proactive Controls 2024` và `OWASP SAMM v2.2.0`.
  - Kiến thức nền **Compliance & Privacy** cho AppSec (`GDPR`, `ISO/IEC 27001`, `SOC 2`, `PCI-DSS v4.0.1`, `APPI` Nhật Bản), quản trị việc sử dụng AI trong công việc bảo mật và nguyên tắc trình bày khuyến nghị kiến trúc ngắn gọn.

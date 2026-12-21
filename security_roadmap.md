# Lộ trình học AppSec theo 7 tuần

> File này lưu bản đồ toàn bộ **tài liệu học tập kèm bài tập thực hành thiết kế mới** của chương trình AppSec Training (**7 tuần / 24 session / 53 file Markdown**) đặt tại `output/week_0X_<ten_tuan>/`.
> Loại bỏ hoàn toàn phần Kickoff, các bài thi Mid-term / Final-term cùng đề/đáp án `assignment.html` gốc (để tự giải độc lập); mỗi bài học gồm trọn lý thuyết từ gốc, cơ chế hoạt động, code lỗi đối chiếu code vá, test chứng minh bản vá và **2–3 bài Assignment / Mini-Lab thiết kế mới hoàn toàn** có gợi ý ẩn trong `<details>`.
> Đánh dấu tiến độ từ `- [ ]` sang `- [x]` khi hoàn thành từng file.

---

## Tuần 1: Foundations (`output/week_01_foundations/`)

- [x] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan tuần)*
  - *Trọng tâm:* Bản đồ kết nối 4 session nền tảng (`S01`–`S04`) và hệ thống ví dụ xuyên suốt `DocShare`.

### Session 1: Secure Design Principles (`S01_secure_design/`)

- [x] **`01_security_principles.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* CIA Triad, Authenticity, Non-repudiation, Threat/Vulnerability/Asset/Impact/Risk, 10 nguyên tắc thiết kế bảo mật (Least Privilege đến Zero Trust), `CISA Secure by Design`, kiến trúc `DocShare`.
- [x] **`02_owasp_top10_2025.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Vai trò awareness của OWASP Top 10:2025, phân biệt Category / CWE / CVE, thay đổi từ 2021 sang 2025, phân tích đủ 10 nhóm `A01:2025`–`A10:2025`.
- [x] **`03_error_handling.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* `A10:2025`, Fail-Open đối chiếu Fail-Closed (`CWE-636`), lộ stack trace (`CWE-209`), swallowed exceptions (`CWE-390`), Transaction Rollback (gồm bẫy Spring `@Transactional`), Global Error Handler kèm `correlationId`, kiểm thử unhappy path.
- [x] **`04_security_logging.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* `A09:2025`, sự kiện cần log theo `OWASP Logging Vocabulary`, dữ liệu cấm log (`CWE-532`), Structured JSON Logging, chống Log Injection (`CWE-117`), bảo vệ kho log tập trung, nhận diện Brute Force / Credential Stuffing / Password Spraying cùng cảnh báo.
- [x] **`05_design_review.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Quy trình Design Review 5 bước (Assets → Entry points → Trust boundaries → 10 Principles/Top 10 → Abuse cases), đọc điểm bị bỏ sót, cấu trúc Issue Card 5 phần trên các đặc tả tính năng mới của `DocShare`.

### Session 2: Web Basics (`S02_web_basics/`)

- [x] **`01_http_cookies.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Giải phẫu URL, HTTP Request/Response, Safe/Idempotent methods, Status codes cùng rò rỉ thông tin, multipart body, HTTP/1.1–HTTP/2–HTTP/3 cùng Request Smuggling, Cookie (`HttpOnly`, `Secure`, `SameSite`, `__Host-`/`__Secure-`), Sessions đối chiếu Tokens, `curl` cùng DevTools.
- [x] **`02_security_headers.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* HSTS (`preload`), CSP (triển khai `Report-Only`), `X-Content-Type-Options: nosniff`, `frame-ancestors` / `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, ẩn `Server`/`X-Powered-By`, `X-XSS-Protection: 0`, cấu hình trên Express `helmet` / `nginx` / Spring Security.
- [x] **`03_proxy_tools.md`** *(Thể loại 3 — Bài học lý thuyết Công cụ)*
  - *Trọng tâm:* Intercepting proxy, Rule Zero (Scope & Permission), Burp Suite Community (Proxy Intercept, HTTP History, Mapping APIs, Repeater, Intruder 4 chế độ, Decoder, Comparer), OWASP ZAP (Passive/Spider/Active cùng giới hạn cookie JS), 3 câu hỏi đọc scanner alert.
- [x] **`04_owasp_standards.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Hệ sinh thái chuẩn OWASP: Top 10:2025, ASVS `v5.0.0` (17 chương `V1`–`V17`, L1/L2/L3, cú pháp `v5.0.0-X.Y.Z`), WSTG `v4.2` (12 nhóm, cú pháp `WSTG-v42-CAT-NN`), Cheat Sheet Series (`ASVS Index`), Proactive Controls 2024 (`C1`–`C10`), lộ trình tra cứu 6 bước From Finding to Fix.

### Session 3: Cryptography Basics (`S03_cryptography/`)

- [x] **`01_crypto_primitives.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Encoding đối chiếu Encryption đối chiếu Hashing; Symmetric (`AES-256-GCM`, `ChaCha20-Poly1305`, lỗi `AES-ECB`, giới hạn nonce GCM `NIST SP 800-38D`, AAD); Asymmetric (`RSA-3072`, `ECDSA`, `Ed25519`, `ECDHE`); Hash (`SHA-256`/`SHA-3`, length-extension trap); HMAC + `timingSafeEqual`; Digital Signatures; `libsodium`.
- [x] **`02_passwords_randomness.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Vì sao cấm mã hóa mật khẩu, tốc độ crack GPU, Salt đối chiếu Pepper, tham số OWASP (`Argon2id`, `scrypt`, `bcrypt`), PRNG đối chiếu CSPRNG (`crypto.randomBytes`, `SecureRandom`, `secrets`), entropy tối thiểu 128 bit.
- [x] **`03_keys_secrets.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Vòng đời khóa (`NIST SP 800-57 Part 1 Rev. 5`), one key one purpose, cryptoperiod, KMS / HSM / Vault, Envelope Encryption (liên kết [AWS KMS](../aws/output/kms/01_tong_quan.md) cùng [Secrets Manager](../aws/output/secrets_manager/01_tong_quan.md)), hạn chế biến môi trường cùng K8s Secrets, nguyên lý Secret Scanning.
- [x] **`04_tls_pki.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* TLS 1.3 handshake 1-RTT (`RFC 8446`), cipher suites, Forward Secrecy, `X25519MLKEM768` (`RFC 10024`), PKI Chain of Trust, ACME, CRL/OCSP/OCSP Stapling, lỗi tắt xác minh chứng chỉ (`CWE-295`), cấu hình **TLSRef**, các tấn công TLS cổ điển, kiểm tra bằng `openssl` / `testssl.sh`.
- [x] **`05_crypto_misuse.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Danh mục 10 mẫu Crypto Misuse kèm mã CWE (`CWE-327`, `328`, `321`, `329`, `323`, `338`, `295`, `916`/`759`, `649`/`353`, `326`, `208`), CBC bit-flipping cùng Padding Oracle, Fixed IV / Reused Nonce XOR leak, checklist review 5 câu hỏi đa ngôn ngữ.

### Session 4: Injection (`S04_injection/`)

- [x] **`01_injection_basics.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Code trộn Data trong cùng chuỗi, Source-to-Sink, `A05:2025`, thứ tự ưu tiên sửa lỗi (API an toàn → Encoding → Allowlist), 4 tín hiệu phát hiện, nhận diện LDAP / XPath / CRLF / EL / SSTI.
- [x] **`02_sql_injection.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* SQL cho tester (4 dialect MySQL/PostgreSQL/MSSQL/SQLite), In-band (Error, UNION), Blind (Boolean, Time), Out-of-band, Login bypass, Second-order SQLi, bẫy Stored Procedure động, vá trên Node.js / Java / Python / Go + allowlist định danh + test chứng minh bản vá.
- [x] **`03_orm_nosql_injection.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* ORM escape hatches (`sequelize.query`/`literal`, Hibernate HQL/JPQL, Django `.raw`/`.extra`, GORM `Raw`), client-chosen filter object, MongoDB operator injection (`$ne`, `$gt`, `$regex`, `$where`), Express `qs` object parsing, Mongoose `sanitizeFilter`/`trusted()`.
- [x] **`04_command_injection.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Shell là interpreter, shell operators, Shell đối chiếu `argv`, Argument Injection (`CWE-88`, dấu `--`), vì sao blocklist thất bại, lưu ý Windows `.bat`/`.cmd` trên Node.js `execFile`, vá trên Node.js / Python / Java / Go.

---

## Tuần 2: Web Vulnerabilities (`output/week_02_web_vulnerabilities/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan tuần)*
  - *Trọng tâm:* Bản đồ lỗ hổng phía trình duyệt, phía máy chủ, phân quyền cùng xác thực (`S06`–`S09`).

### Session 6: Browser-Side Vulnerabilities (`S06_browser_side/`)

- [ ] **`01_sop_cors.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Origin đối chiếu Site (`eTLD+1`), Same-Origin Policy, CORS Preflight, sai cấu hình phản xạ `Origin` kèm `credentials: true`, `Vary: Origin`.
- [ ] **`02_xss_csp.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Reflected / Stored / DOM XSS, Context-aware Output Encoding 4 ngữ cảnh, `DOMPurify`, `Trusted Types`, Strict CSP (`nonce`, `strict-dynamic`).
- [ ] **`03_csrf_clickjacking.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Cơ chế CSRF, phòng thủ đa lớp (`SameSite`, Synchronizer Token + `timingSafeEqual`, `Sec-Fetch-Site`), Clickjacking cùng `frame-ancestors`.

### Session 7: Server-Side Vulnerabilities (`S07_server_side/`)

- [ ] **`01_ssrf.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* `A01:2025`, `API7:2023`, `CWE-918`, Classic/Blind SSRF, DNS Rebinding, allowlist + DNS pinning + tắt redirect, AWS EC2 `IMDSv2` (`HttpPutResponseHopLimit = 1`).
- [ ] **`02_file_upload_traversal.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Path Traversal (`CWE-22`, `path.resolve` + `fs.realpath` + `BASE_DIR + path.sep`), File Upload (Magic Bytes, tái mã hóa ảnh, UUID, S3 Presigned POST + GuardDuty Malware Protection; liên kết [Amazon S3](../aws/output/s3/01_tong_quan.md)).
- [ ] **`03_xxe_ssti.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* XML External Entity (`CWE-611`, tắt DTD/External Entities đa ngôn ngữ) cùng Server-Side Template Injection (`CWE-1336` trên Jinja2, Pug, Handlebars, Freemarker).
- [ ] **`04_deserialization_prototype.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Insecure Deserialization (`CWE-502` trên Java `ObjectInputStream`, Python `pickle`/`yaml.load`, Node.js) cùng Prototype Pollution (`CWE-1321`, `Map`/`Object.create(null)`, `--disable-proto=throw`).

### Session 8: Authorization (`S08_authorization/`)

- [ ] **`01_access_control.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Mô hình RBAC / ABAC / ReBAC, Deny-by-Default, IDOR/BOLA (`API1:2023`), BFLA (`API5:2023`), ép ownership ở tầng DB query, phương pháp Role Access Matrix.
- [ ] **`02_business_logic.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* `A06:2025`, Mass Assignment (`API3:2023`, `CWE-915`), Race Condition TOCTOU (`CWE-367`, HTTP/2 Single-Packet Attack, cập nhật nguyên tử DB + `Idempotency-Key`), Workflow Bypass.

### Session 9: Authentication (`S09_authentication/`)

- [ ] **`01_passwords_sessions_mfa.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* `A07:2025`, `NIST SP 800-63-4` (Passkeys, breach blocklist, chống deepfake/injection), MFA, Password Reset an toàn (`v5.0.0-6.4.3`), Session lifecycle (`v5.0.0-7.2.4`), chống Timing Enumeration cùng Rate Limiting; liên kết [AWS WAF](../aws/output/waf/01_tong_quan.md) cùng [Cognito](../aws/output/cognito/01_tong_quan.md).
- [ ] **`02_oauth_oidc_jwt_saml.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* OAuth 2.0 Authorization Code + PKCE (`RFC 9700`), OIDC tách bạch `ID Token` với `Access Token`, các tấn công JWT (`alg:none`, RS256→HS256, `kid`/`jku`), nền tảng SAML (IdP/SP, SAML Assertion, XML Signature Wrapping).

---

## Tuần 3: API — AI — Threat Modeling (`output/week_03_api_ai_threat_modeling/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan tuần)*
  - *Trọng tâm:* Bản đồ bảo mật API hiện đại, ứng dụng LLM/Agentic AI và Threat Modeling (`S11`–`S14`).

### Session 11: API Security (`S11_api_security/`)

- [ ] **`01_owasp_api_rest.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Đủ 10 nhóm OWASP API Security Top 10:2023 (`API1:2023`–`API10:2023`), REST BOLA, BOPLA/Mass Assignment, Rate Limiting (`API4`), Shadow/Zombie API Inventory (`API9`).
- [ ] **`02_graphql_mtls.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Bảo mật GraphQL (introspection, depth/complexity limit, batching, phân quyền từng resolver) cùng xác thực mTLS giữa các dịch vụ (CA nội bộ, xoay vòng chứng chỉ ngắn hạn).

### Session 12: LLM Security (`S12_llm_security/`)

- [ ] **`01_owasp_llm_top10.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Đầy đủ **OWASP Top 10 for LLM Applications 2026 (`LLM01:2026`–`LLM10:2026`)**, Direct/Indirect Prompt Injection, Improper Output Handling, RAG ACL/Data Leaks, Guardrails (AWS Bedrock Guardrails) cùng kiểm thử bằng bộ prompt (`Promptfoo`).

### Session 13: Agentic AI Security (`S13_agentic_ai_security/`)

- [ ] **`01_owasp_agentic_top10.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* **OWASP Top 10 for Agentic Applications 2026 (`ASI01`–`ASI10`)**, nguyên tắc **Minimum Agency (Least Agency)**, Tool Misuse, Agent Identity, bảo mật MCP Server, Skill Vetting (`OWASP AST10`).
- [ ] **`02_ai_coding_assistants.md`** *(Thể loại 2 — Bài học lý thuyết AppSec)*
  - *Trọng tâm:* Năm nhóm rủi ro AI coding assistants (Slopsquatting, rules-file poisoning, rò rỉ secret, tái tạo code lỗi, thực thi tự trị) cùng khung nguyên tắc chính sách cho đội phát triển.

### Session 14: Threat Modeling (`S14_threat_modeling/`)

- [ ] **`01_threat_modeling.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Phân rã hệ thống (Assets, Attacker Model, Entry Points), vẽ DFD + Trust Boundaries, STRIDE-A, Risk Rating (`Likelihood × Impact`), chuyển hóa thành yêu cầu **OWASP ASVS `v5.0.0`** và Abuse Cases.

---

## Tuần 4: Code Review — Pentest Methodology (`output/week_04_code_review_pentest/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan tuần)*
  - *Trọng tâm:* Chuyển từ hiểu lỗ hổng sang quy trình review mã nguồn thủ công, review có công cụ (SAST + Codex Security) và phương pháp luận kiểm thử (`S16`–`S18`).

### Session 16: Secure Code Review (`S16_secure_code_review/`)

- [ ] **`01_review_methodology.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Entry Point Inventory, truy vết Source-to-Sink, Differential PR Review, Variant Analysis, phản biện False Positive 5 cổng, Sharp Edges, Insecure Defaults.
- [ ] **`02_framework_pitfalls.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Bẫy bảo mật đặc thù và mẫu vá chuẩn trên **4 hệ sinh thái: Node.js, Java (Spring Boot), Python (Django/Flask/FastAPI), Go**.

### Session 17: Code Review Tools (`S17_code_review_tools/`)

- [ ] **`01_sast_custom_rules.md`** *(Thể loại 3 — Bài học lý thuyết Công cụ)*
  - *Trọng tâm:* Cơ chế AST cùng Taint Analysis của Semgrep/CodeQL, viết custom rule YAML có test `ruleid:`/`ok:`, kiểm soát False Positive.
- [ ] **`02_codex_security.md`** *(Thể loại 3 — Bài học lý thuyết Công cụ)*
  - *Trọng tâm:* **OpenAI Codex Security (`@openai/codex-security`)**: luồng `Threat Model → Scan → Validate → Patch → Revalidate`, xác minh phát hiện chống hallucination, kiểm duyệt bản vá tối thiểu bằng con người.

### Session 18: Pentest Methodology (`S18_pentest_methodology/`)

- [ ] **`01_pentest_method.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Scope, Rules of Engagement, phương pháp luận kiểm thử theo `OWASP WSTG v4.2`, chấm điểm **CVSS v4.0**, giải phẫu 1 finding chất lượng và nguyên lý re-testing.

---

## Tuần 5: DevSecOps (`output/week_05_devsecops/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan tuần)*
  - *Trọng tâm:* Tự động hóa bảo mật xuyên suốt CI/CD, chuỗi cung ứng phần mềm, container và Kubernetes (`S21`–`S24`).

### Session 21: DevSecOps Foundation (`S21_devsecops_foundation/`)

- [ ] **`01_secure_sdlc_cicd.md`** *(Thể loại 3 — Bài học lý thuyết Công cụ)*
  - *Trọng tâm:* Secure SDLC (`NIST SP 800-218 v1.1 / Rev. 1 Draft / 218A`), bảo mật CI/CD trên GitHub Actions / GitLab CI / Azure DevOps (`pull_request_target`, script injection, pin action theo Commit SHA), Secret Scanning (Gitleaks, TruffleHog), AI trong quy trình bảo mật; liên kết [CodeBuild](../aws/output/codebuild/01_tong_quan.md) cùng [CodePipeline](../aws/output/codepipeline/01_tong_quan.md).

### Session 22: Pipeline Tools (`S22_pipeline_tools/`)

- [ ] **`01_pipeline_scanners.md`** *(Thể loại 3 — Bài học lý thuyết Công cụ)*
  - *Trọng tâm:* Tích hợp SAST, DAST, **Authenticated DAST** cùng **API OpenAPI scan** (ZAP, Nuclei, Spectral), Quality Gates 3 pha (Audit → Warn → Block), Codex Security PR scan, kiểm chứng gate bằng seeded vulnerability.

### Session 23: Software Supply Chain (`S23_supply_chain/`)

- [ ] **`01_supply_chain_security.md`** *(Thể loại 3 — Bài học lý thuyết Công cụ)*
  - *Trọng tâm:* `A03:2025`, tấn công chuỗi phụ thuộc, **Dependency Confusion**, **Slopsquatting**, SCA + Reachability (Trivy/Grype), sinh SBOM (`CycloneDX`/`SPDX` qua Syft), ký số artifact bằng Sigstore Cosign, chuẩn **SLSA v1.2** (Source Track + Build Track).

### Session 24: Containers (`S24_containers_kubernetes/`)

- [ ] **`01_docker_hardening.md`** *(Thể loại 3 — Bài học lý thuyết Công cụ)*
  - *Trọng tâm:* Multi-stage build, Distroless, non-root, read-only rootfs, drop Linux capabilities, Hadolint, quét image bằng Trivy; liên kết [Amazon ECS](../aws/output/ecs/01_tong_quan.md).
- [ ] **`02_kubernetes_security.md`** *(Thể loại 3 — Bài học lý thuyết Công cụ)*
  - *Trọng tâm:* Kubernetes RBAC tối thiểu, Pod Security Standards (`restricted`), NetworkPolicy deny-all, quét manifest K8s (Checkov/Trivy), Admission Control (OPA/Kyverno), Runtime Security eBPF (Falco).

---

## Tuần 6: Cloud — Vulnerability Management — Communication (`output/week_06_cloud_vuln_management/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan tuần)*
  - *Trọng tâm:* Bảo mật hạ tầng Cloud/IaC/Vault, quản trị vòng đời lỗ hổng, triage đa nguồn (gồm AI) và nguyên tắc truyền đạt bảo mật (`S26`–`S29`).

### Session 26: Cloud Infrastructure (`S26_cloud_iac_secrets/`)

- [ ] **`01_cloud_iam_iac.md`** *(Thể loại 3 — Bài học lý thuyết Cloud)*
  - *Trọng tâm:* Shared Responsibility Model, IAM Least Privilege cùng đường leo thang đặc quyền AWS (liên kết [IAM](../aws/output/iam/01_tong_quan.md), [Organizations](../aws/output/organizations/01_tong_quan.md), [CloudTrail](../aws/output/cloudtrail/01_tong_quan.md), [CloudFormation](../aws/output/cloudformation/01_tong_quan.md)), quét IaC Terraform (Checkov/Trivy), Multi-Account SCP/RCP, Security Hub + GuardDuty + Inspector (`AWS SCS-C03`).
- [ ] **`02_secrets_oidc.md`** *(Thể loại 3 — Bài học lý thuyết Cloud)*
  - *Trọng tâm:* Quản trị bí mật tập trung với HashiCorp Vault / AWS Secrets Manager / KMS, quy trình chuyển secret từ config sang Vault, Workload Identity cùng OIDC Federation từ CI/CD sang Cloud.

### Session 27: Vulnerability Management (`S27_vuln_management/`)

- [ ] **`01_vuln_management.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Đánh giá rủi ro 4 chiều (`CVSS v4.0`, `EPSS v4–v5`, `CISA KEV`, `Reachability` + `Exposure` + `Asset Criticality`), SLA theo P0–P3, khung Risk Acceptance có thời hạn, chỉ số MTTR/FP rate, vòng đời xử lý Bug Bounty reports.

### Session 28: Triage Methodology (`S28_triage_methodology/`)

- [ ] **`01_triage_methodology.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Quy trình triage cảnh báo SAST / SCA / DAST / AI (`Codex Security`), kiểm chứng hallucination và bản vá tối thiểu, tổng hợp khử trùng lặp trên ASPM (DefectDojo / SARIF), phân công owner và theo dõi đóng lỗi.

### Session 29: Security Communication (`S29_reporting_communication/`)

- [ ] **`01_reporting_communication.md`** *(Thể loại 3 — Bài học lý thuyết Quy trình)*
  - *Trọng tâm:* Lý thuyết cấu trúc Executive Summary đối chiếu Technical Findings, khung ngôn ngữ cho Developer / Manager / Client, cấu trúc buổi Readout, nguyên tắc xử lý Disputed Findings bằng bằng chứng, tiêu chí Fix Confirmation.

---

## Tuần 7: AppSec Engineer Role (`output/week_07_appsec_role/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan tuần)*
  - *Trọng tâm:* Tổng hợp vai trò nghề nghiệp, quản trị chương trình AppSec, Compliance/Privacy và quản trị AI trong công việc bảo mật (`S31`).

### Session 31: AppSec Engineer (`S31_appsec_engineer/`)

- [ ] **`01_appsec_engineer_role.md`** *(Thể loại 3 — Bài học lý thuyết Quản trị)*
  - *Trọng tâm:* Công việc hàng ngày của AppSec Engineer, hợp tác Developer cùng khách hàng, xây dựng Security Champions, Secure Coding Standards (`OWASP Proactive Controls 2024`, `NIST SSDF`, `OWASP SAMM v2.2.0`).
- [ ] **`02_compliance_privacy_ai_gov.md`** *(Thể loại 3 — Bài học lý thuyết Quản trị)*
  - *Trọng tâm:* Kiến thức nền Compliance cùng Privacy cho AppSec (`GDPR`, `APPI`, `ISO/IEC 27001`, `SOC 2`, `PCI-DSS v4.0.1`), quản trị sử dụng AI an toàn trong công việc bảo mật, cấu trúc khuyến nghị kiến trúc ngắn gọn.

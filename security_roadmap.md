# Lộ trình học Security theo 7 chương

> File này lưu bản đồ học tập đầy đủ (**7 chương lớn / 47 file độc lập**) đặt tại `output/<chuong>/<bai_hoc>.md`.
> Đánh dấu tiến độ từ `- [ ]` sang `- [x]` khi hoàn thành từng file. Mở đúng 1 file là học trọn vẹn 1 chủ đề, không xé vụn thành nhiều file rời rạc.

---

## Top 10 bài ưu tiên học trước

1. `01_web_foundation/01_http.md` → 2. `01_web_foundation/02_authentication.md` → 3. `01_web_foundation/03_browser_security.md` → 4. `02_app_vulnerabilities/01_access_control.md` → 5. `02_app_vulnerabilities/02_ssrf.md` → 6. `02_app_vulnerabilities/03_injection.md` → 7. `03_appsec_process/01_threat_modeling.md` → 8. `03_appsec_process/02_secure_code_review.md` → 9. `04_devsecops/01_secret_scanning.md` → 10. `04_devsecops/02_sast.md`

---

## Chương 1: Nền tảng Web (`output/01_web_foundation/`)

- [x] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan chương)*
  - *Trọng tâm:* Bản đồ kiến thức tầng Web/App, luồng 1 HTTP request từ Browser qua Reverse Proxy tới Backend/Database.
- [x] **`01_http.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* Cấu trúc HTTP/HTTPS, Request/Response, Methods, Security Headers (`HSTS`, `X-Content-Type-Options`, `Referrer-Policy`), TLS 1.3.
- [x] **`02_authentication.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* Cookie (`HttpOnly`, `Secure`, `SameSite`), Session, JWT, OAuth 2.0 (Authorization Code + PKCE), OIDC, MFA/Passkeys; liên kết [Cognito](../aws/output/cognito/01_tong_quan.md).
- [x] **`03_browser_security.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* Same-Origin Policy (SOP), cơ chế CORS, Content Security Policy (CSP), cơ chế cô lập phía trình duyệt.
- [x] **`04_cryptography.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* Băm mật khẩu (`Argon2id`, `bcrypt`), `AES-256-GCM`, `RSA`/`ECDSA`, `HMAC`, Envelope Encryption; liên kết [AWS KMS](../aws/output/kms/01_tong_quan.md) cùng [Secrets Manager](../aws/output/secrets_manager/01_tong_quan.md).
- [x] **`05_labs.md`** *(Thể loại 4 — Thực hành chương)*
  - *Trọng tâm:* Quan sát HTTP/Cookie/JWT/CORS bằng `curl` cùng Burp Suite Community trên ứng dụng Node.js cục bộ (`127.0.0.1`).

---

## Chương 2: Lỗ hổng ứng dụng (`output/02_app_vulnerabilities/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan chương)*
  - *Trọng tâm:* Bản đồ **OWASP Top 10:2025**, **OWASP API Security Top 10:2023**, tư duy truy vết `Source → Sanitizer → Sink`.
- [ ] **`01_access_control.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* `A01:2025`, `API1:2023` (IDOR / BOLA), `API5:2023` (BFLA), vượt quyền ngang/dọc, kiểm tra ownership ở tầng truy vấn, RBAC/ABAC.
- [ ] **`02_ssrf.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* `A01:2025`, `API7:2023`, `CWE-918`, Classic/Blind SSRF, DNS Rebinding, bảo vệ AWS EC2 `IMDSv2`, chặn dải IP nội bộ.
- [ ] **`03_injection.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* `A05:2025`, SQL Injection, NoSQL Injection, Command Injection, Server-Side Template Injection (SSTI), Parameterized Queries.
- [ ] **`04_client_side_attacks.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* Reflected/Stored/DOM XSS, CSRF, Clickjacking, Prototype Pollution đặc thù JavaScript/Node.js.
- [ ] **`05_authentication_flaws.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* `A07:2025`, `API2:2023`, JWT algorithm confusion, Brute-force, Credential Stuffing, Session Hijacking, OAuth misconfiguration; liên kết [AWS WAF](../aws/output/waf/01_tong_quan.md).
- [ ] **`06_api_logic_flaws.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* `A06:2025`, `API3:2023` (Mass Assignment / BOPLA), `API4:2023` (Resource Exhaustion), `API6:2023` (Business Flow Abuse), Race Condition (TOCTOU).
- [ ] **`07_file_flaws.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* `A08:2025`, File Upload không an toàn, Path Traversal, XXE, Insecure Deserialization; liên kết [Amazon S3](../aws/output/s3/01_tong_quan.md).
- [ ] **`08_misconfiguration.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* `A02:2025` (Security Misconfiguration), `A09:2025` (Security Logging), `A10:2025` (Exception Handling Fail-Open), API Inventory (`API9:2023`); liên kết [CloudWatch](../aws/output/cloudwatch/01_tong_quan.md).
- [ ] **`09_labs.md`** *(Thể loại 4 — Thực hành chương)*
  - *Trọng tâm:* Chuỗi Local Docker Lab (Node.js `app-vulnerable` đối chiếu `app-fixed` trên `127.0.0.1`) cho BOLA, SSRF, Injection, XSS, Mass Assignment kèm luyện PortSwigger Academy.

---

## Chương 3: Quy trình AppSec (`output/03_appsec_process/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan chương)*
  - *Trọng tâm:* Vòng đời Secure SDLC, công việc thực tế hàng ngày của AppSec Engineer trong đội phát triển.
- [ ] **`01_threat_modeling.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Vẽ Data Flow Diagram (DFD), xác định Assets/Trust Boundaries, phân tích STRIDE-A, cập nhật theo từng tính năng mới (dùng kèm skill `threat_modeling_stride`).
- [ ] **`02_secure_code_review.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Lập bản đồ Entry Points, Differential PR Review, Variant Analysis, phản biện loại False Positive, Sharp Edges, Insecure Defaults, kiểm chứng theo **OWASP ASVS 5.0** (dùng kèm skill `secure_code_audit`).
- [ ] **`03_vulnerability_triage.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Xếp hạng ưu tiên lỗ hổng bằng CVSS 4.0, EPSS, CISA KEV, Reachability, SLA vá lỗi, viết báo cáo thuyết phục Dev (dùng kèm skill `vulnerability_triage`).
- [ ] **`04_security_governance.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Khung **NIST SSDF (`SP 800-218 v1.1` / `SP 800-218A`)**, mô hình **OWASP SAMM v2.2.0**, xây dựng đội ngũ Security Champions.
- [ ] **`05_labs.md`** *(Thể loại 4 — Thực hành chương)*
  - *Trọng tâm:* Tự lập 1 bản Threat Model hoàn chỉnh, thực hành Differential PR Review trên repo mẫu có ẩn lỗi, phân loại danh sách cảnh báo mẫu.

---

## Chương 4: Công cụ DevSecOps (`output/04_devsecops/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan chương)*
  - *Trọng tâm:* Bản đồ DevSecOps Pipeline từ Local tới Production, chiến lược triển khai an toàn (Audit → Warn → Selective Hard Gate).
- [ ] **`01_secret_scanning.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Chặn lộ API key/mật khẩu từ pre-commit local tới CI bằng Gitleaks, TruffleHog, quy trình revoke/rotate khẩn cấp.
- [ ] **`02_sast.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Cơ chế AST/Taint Analysis của Semgrep, CodeQL, xuất báo cáo SARIF lên Pull Request, viết Custom Semgrep Rules chặn lỗi đặc thù công ty.
- [ ] **`03_supply_chain.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* `A03:2025`, SCA bằng Trivy/Grype, Reachability, chống Slopsquatting (gói AI bịa ra), sinh SBOM CycloneDX bằng Syft, ký artifact Cosign theo **SLSA v1.2**.
- [ ] **`04_dast.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Kiểm thử động Web/API bằng Burp Suite, OWASP ZAP, Nuclei, lint OpenAPI spec bằng Spectral trên môi trường local/staging hợp pháp.
- [ ] **`05_cicd_hardening.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Bảo mật GitHub Actions, GitLab CI, chặn `pull_request_target` injection, pin action theo Commit SHA, AWS OIDC Federation, kiểm toán Agentic Workflows; liên kết [CodeBuild](../aws/output/codebuild/01_tong_quan.md) cùng [CodePipeline](../aws/output/codepipeline/01_tong_quan.md).
- [ ] **`06_aspm.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Gom kết quả SAST/SCA/DAST/IaC về DefectDojo hoặc GitHub Security tab, khử trùng lặp, theo dõi chỉ số MTTR.
- [ ] **`07_labs.md`** *(Thể loại 4 — Thực hành chương)*
  - *Trọng tâm:* Dựng trọn bộ DevSecOps Pipeline mẫu bằng `templates/devsecops_github_actions.yml`, tự viết Custom Semgrep Rule có test `ruleid:`/`ok:`, kiểm chứng Pass/Fail Gate.

---

## Chương 5: Bảo mật Container (`output/05_container_security/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan chương)*
  - *Trọng tâm:* Bề mặt tấn công vòng đời Cloud-Native từ Dockerfile, IaC, Container Registry tới Cluster Runtime; liên kết [Amazon ECS](../aws/output/ecs/01_tong_quan.md).
- [ ] **`01_docker_hardening.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Multi-stage build, Distroless base image, non-root user, read-only rootfs, drop Linux capabilities, lint bằng Hadolint, quét image bằng Trivy.
- [ ] **`02_iac_security.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Quét Terraform, [CloudFormation](../aws/output/cloudformation/01_tong_quan.md) cùng Kubernetes YAML bằng Checkov, Trivy Config, viết Policy-as-Code bằng Open Policy Agent (Rego).
- [ ] **`03_kubernetes_security.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* EKS Pod Identity / IRSA, Kubernetes RBAC tối thiểu, Pod Security Standards, NetworkPolicy, Admission Control bằng Kyverno (hướng thi `CKS`).
- [ ] **`04_runtime_security.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Giám sát hành vi container theo thời gian thực qua eBPF bằng Falco, phát hiện shell spawn hoặc đọc file nhạy cảm trái phép.
- [ ] **`05_labs.md`** *(Thể loại 4 — Thực hành chương)*
  - *Trọng tâm:* So sánh `Dockerfile` lỗi với bản hardening, quét file Terraform lỗi bằng Checkov/Trivy, viết 1 policy OPA/Kyverno chặn container chạy `root`.

---

## Chương 6: Bảo mật AWS (`output/06_aws_security/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan chương)*
  - *Trọng tâm:* Mô hình trách nhiệm chia sẻ trên AWS, bản đồ liên kết chéo sang kho `../aws/output/`, cấu trúc đề thi **`AWS SCS-C03`** (hiện hành thay `SCS-C02`).
- [ ] **`01_iam_security.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Liên kết [AWS IAM](../aws/output/iam/01_tong_quan.md); đường leo thang đặc quyền IAM (`PassRole`, `AttachRolePolicy`, `CreatePolicyVersion`), Permissions Boundary, IAM Access Analyzer.
- [ ] **`02_multi_account.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Liên kết [AWS Organizations](../aws/output/organizations/01_tong_quan.md), [AWS Config](../aws/output/aws_config/01_tong_quan.md) cùng [VPC Endpoints](../aws/output/vpc_endpoint/01_tong_quan.md); thiết kế SCP, RCP, Data Perimeter chống rò rỉ dữ liệu.
- [ ] **`03_threat_detection.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Lớp tương quan rủi ro hợp nhất của AWS Security Hub, Security Hub CSPM, Amazon GuardDuty (gồm Runtime Monitoring), Amazon Inspector, Amazon Macie; liên kết [CloudTrail](../aws/output/cloudtrail/01_tong_quan.md) cùng [EventBridge](../aws/output/eventbridge/01_tong_quan.md).
- [ ] **`04_incident_response.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Playbook ứng phó lộ IAM Access Key hoặc xâm nhập EC2/ECS, cô lập mạng, điều tra CloudTrail/VPC Flow Logs, AWS Security Incident Response.
- [ ] **`05_labs.md`** *(Thể loại 4 — Thực hành chương)*
  - *Trọng tâm:* Kiểm toán IAM Policy mẫu, rà soát cấu hình AWS tại Region **Tokyo (`ap-northeast-1`)** kèm bảng chi phí đối chiếu 100%, tự động hóa cảnh báo Security Hub qua EventBridge/Lambda.

---

## Chương 7: Bảo mật AI (`output/07_ai_security/`)

- [ ] **`00_tong_quan.md`** *(Thể loại 1 — Tổng quan chương)*
  - *Trọng tâm:* Bề mặt tấn công mới của ứng dụng tích hợp LLM, RAG, AI Agent, MCP Server cùng quy chuẩn **OWASP LLM**, **OWASP Agentic 2026 (`ASI01`–`ASI10`)** và **`AST10`**.
- [ ] **`01_llm_security.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* Direct/Indirect Prompt Injection, Sensitive Information Disclosure, rò rỉ quyền truy cập tài liệu trong RAG, Improper Output Handling.
- [ ] **`02_agentic_security.md`** *(Thể loại 2 — Bài học AppSec)*
  - *Trọng tâm:* `ASI01`–`ASI10`, Tool Misuse, Identity Privilege Abuse, Memory Poisoning, cô lập thực thi code, bảo mật MCP Server, Skill Supply Chain Vetting (`AST10`).
- [ ] **`03_ai_guardrails.md`** *(Thể loại 3 — Bài học DevSecOps)*
  - *Trọng tâm:* Cấu hình AWS Bedrock Guardrails, bảo vệ Bedrock AgentCore Gateway bằng [AWS WAF](../aws/output/waf/01_tong_quan.md), kiểm thử Red Teaming tự động bằng Promptfoo trong CI/CD, quản trị AI-generated code.
- [ ] **`04_labs.md`** *(Thể loại 4 — Thực hành chương)*
  - *Trọng tâm:* Chạy bài test Promptfoo cục bộ kiểm thử chống Prompt Injection, dùng `scripts/audit_skill_safety.py` kiểm tra an toàn third-party `SKILL.md`.

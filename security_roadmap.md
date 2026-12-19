# Lộ trình 36 chuyên đề Security trọng tâm thực chiến

> File này dùng để theo dõi tiến độ (`- [ ]` → `- [x]`) khi biên soạn bộ **4 file chuẩn hóa** trong `output/<ten_chuyen_de>/`, dựng bài thực hành trong `labs/<ten_lab>/` và áp dụng vòng lặp **Learn-by-Auditing** với 9 Skills trong `.agents/skills/`.

---

## Thứ tự ưu tiên học trước (Top 12 xương sống AppSec và DevSecOps)

1. `01_http_cookie_cors_csp` → 2. `02_auth_session_jwt_oauth2` → 3. `03_applied_cryptography_tls_secrets` → 4. `05_broken_access_control_idor_bfla` → 5. `06_ssrf_and_cloud_metadata` → 6. `07_injection_sqli_nosqli_cmdi` → 7. `08_xss_csrf_client_side` → 8. `15_threat_modeling_stride` → 9. `16_secure_code_review_asvs` → 10. `19_secret_scanning_gitleaks` → 11. `20_sast_semgrep_custom_rules` → 12. `21_sca_sbom_supply_chain_slsa`

---

## Tầng 1: Nền tảng Web, Xác thực, Mật mã và Hệ thống

- [ ] **01. `01_http_cookie_cors_csp` *(Mode A)* — HTTP, Cookie, SOP, CORS và CSP**
  - *Trọng tâm:* Cấu trúc HTTP/HTTPS, security headers (`CSP`, `HSTS`, `X-Frame-Options`, `Referrer-Policy`), thuộc tính Cookie (`HttpOnly`, `Secure`, `SameSite`), Same-Origin Policy và cấu hình CORS an toàn.
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `security_lab_sandbox`.
- [ ] **02. `02_auth_session_jwt_oauth2` *(Mode A)* — Session, JWT, OAuth 2.0 và OIDC**
  - *Trọng tâm:* Session fixation/hijacking, ký và xác minh JWT (algorithm confusion, `none`, weak secret, `kid`/`jku`), OAuth 2.0 Authorization Code + PKCE, OIDC, MFA/Passkeys và liên kết [Cognito](../aws/output/cognito/01_tong_quan.md).
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `security_mentor_drill`.
- [ ] **03. `03_applied_cryptography_tls_secrets` *(Mode A)* — Mật mã ứng dụng, TLS và Quản lý Secret**
  - *Trọng tâm:* Hashing mật khẩu (`Argon2id`, `bcrypt`), `AES-GCM`, chữ ký số `RSA`/`ECDSA`, `HMAC`, TLS 1.3, Envelope Encryption và liên kết [AWS KMS](../aws/output/kms/01_tong_quan.md) cùng [Secrets Manager](../aws/output/secrets_manager/01_tong_quan.md).
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `aws_cloudsec_audit`.
- [ ] **04. `04_linux_network_container_basics` *(Mode B)* — Nền tảng bảo mật Linux, Mạng và Container**
  - *Trọng tâm:* Quyền file/process Linux, capabilities, namespaces, cgroups, TCP/IP, DNS, reverse proxy và ranh giới mạng trong [Amazon VPC](../aws/output/vpc/01_tong_quan.md).
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `security_lab_sandbox`.

---

## Tầng 2: OWASP Top 10:2025 và OWASP API Security Top 10:2023

- [ ] **05. `05_broken_access_control_idor_bfla` *(Mode A)* — Broken Access Control, IDOR, BOLA và BFLA**
  - *Trọng tâm:* `OWASP A01:2025`, `API1:2023`, `API5:2023`, kiểm tra ownership cấp đối tượng, vượt quyền ngang và dọc, thiết kế RBAC/ABAC tập trung ở middleware và data layer.
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `security_lab_sandbox`, `security_mentor_drill`.
- [ ] **06. `06_ssrf_and_cloud_metadata` *(Mode A)* — Server-Side Request Forgery và Cloud Metadata**
  - *Trọng tâm:* `OWASP A01:2025`, `API7:2023`, SSRF kinh điển và Blind SSRF, DNS rebinding, bảo vệ AWS EC2 `IMDSv2`, egress filtering và allowlist domain/IP.
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `aws_cloudsec_audit`.
- [ ] **07. `07_injection_sqli_nosqli_cmdi` *(Mode A)* — SQL, NoSQL, Command và Template Injection**
  - *Trọng tâm:* `OWASP A05:2025`, Parameterized Queries, ORM an toàn, chặn operator injection trong MongoDB/NoSQL, loại bỏ shell interpolation trong Node.js (`execFile` thay `exec`) và phòng chống SSTI.
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `devsecops_toolchain` (viết Semgrep taint rule).
- [ ] **08. `08_xss_csrf_client_side` *(Mode A)* — XSS, CSRF, Clickjacking và Prototype Pollution**
  - *Trọng tâm:* Reflected/Stored/DOM XSS, context-aware output encoding, Trusted Types, CSP nonce, chống CSRF bằng `SameSite` kết hợp CSRF token, và Prototype Pollution đặc thù JavaScript/Node.js.
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `security_lab_sandbox`.
- [ ] **09. `09_auth_session_flaws` *(Mode A)* — Lỗ hổng xác thực, Brute-force và Account Takeover**
  - *Trọng tâm:* `OWASP A07:2025`, `API2:2023`, credential stuffing, password reset poisoning, MFA bypass, rate limiting và bảo vệ tài khoản bằng [AWS WAF](../aws/output/waf/01_tong_quan.md).
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `aws_cloudsec_audit`.
- [ ] **10. `10_api_bopla_business_logic` *(Mode A)* — Mass Assignment, Race Condition và Lỗi Logic nghiệp vụ**
  - *Trọng tâm:* `OWASP A06:2025`, `API3:2023`, `API4:2023`, `API6:2023`, schema validation (Zod/Joi), chống ghi đè field nhạy cảm, khóa chống Race Condition (coupon/thanh toán) và giới hạn tài nguyên API.
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `threat_modeling_stride`.
- [ ] **11. `11_file_upload_path_deserialization` *(Mode A)* — File Upload, Path Traversal và Deserialization**
  - *Trọng tâm:* `OWASP A08:2025`, kiểm tra magic bytes, tách lưu trữ sang [Amazon S3](../aws/output/s3/01_tong_quan.md) qua Presigned URL, canonical path validation, XXE và tránh deserialization dữ liệu không tin cậy.
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `security_lab_sandbox`.
- [ ] **12. `12_misconfiguration_exception_handling` *(Mode A)* — Security Misconfiguration và Xử lý Ngoại lệ**
  - *Trọng tâm:* `OWASP A02:2025`, `A10:2025`, `API8:2023`, `API9:2023`, phát hiện fail-open, insecure defaults, lộ stack trace, debug endpoint bỏ quên và quản lý API inventory.
  - *Skill tác chiến kèm theo:* `secure_code_audit` (mô hình `insecure-defaults` và `sharp-edges`).
- [ ] **13. `13_security_logging_alerting` *(Mode B)* — Security Logging, Audit Trail và Alerting**
  - *Trọng tâm:* `OWASP A09:2025`, structured logging không rò rỉ PII/token, chống log injection, correlation ID, theo dõi sự kiện bảo mật và liên kết [CloudWatch](../aws/output/cloudwatch/01_tong_quan.md) cùng [CloudTrail](../aws/output/cloudtrail/01_tong_quan.md).
  - *Skill tác chiến kèm theo:* `aws_cloudsec_audit`, `devsecops_toolchain`.
- [ ] **14. `14_web_proxy_burp_zap` *(Mode B)* — Kiểm thử Web và API thực chiến bằng Burp Suite và OWASP ZAP**
  - *Trọng tâm:* Cấu hình HTTP/HTTPS proxy cục bộ, Intercept, Repeater, Intruder/ffuf, phân tích API bằng mitmproxy và Spectral, quét tự động OWASP ZAP và luyện PortSwigger Academy.
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `security_lab_sandbox`.

---

## Tầng 3: Quy trình Secure SDLC, Threat Modeling và Secure Code Review

- [ ] **15. `15_threat_modeling_stride` *(Mode B)* — Threat Modeling thực chiến theo DFD và STRIDE-A**
  - *Trọng tâm:* Vẽ Data Flow Diagram, xác định Assets và Trust Boundaries, phân tích STRIDE-A, viết Abuse Cases, ưu tiên rủi ro và cập nhật Threat Model theo từng tính năng mới.
  - *Skill tác chiến kèm theo:* `threat_modeling_stride`.
- [ ] **16. `16_secure_code_review_asvs` *(Mode B)* — Secure Code Review, Differential Review và OWASP ASVS 5.0**
  - *Trọng tâm:* Lập bản đồ Entry Points, truy vết Source → Sink, review PR vi sai theo rủi ro, phân tích biến thể (Variant Analysis), phản biện loại False Positive và đối chiếu OWASP ASVS 5.0.
  - *Skill tác chiến kèm theo:* `secure_code_audit`, `security_mentor_drill`.
- [ ] **17. `17_nist_ssdf_owasp_samm` *(Mode B)* — Khung quản trị NIST SSDF và OWASP SAMM**
  - *Trọng tâm:* Đánh giá độ trưởng thành AppSec theo OWASP SAMM v2.2.0, áp dụng NIST SP 800-218 v1.1 cùng SP 800-218A và xây dựng chương trình Security Champions trong đội ngũ Dev.
  - *Skill tác chiến kèm theo:* `threat_modeling_stride`, `vuln_triage_aspm`.
- [ ] **18. `18_vuln_triage_cvss_remediation` *(Mode B)* — Vulnerability Triage, CVSS 4.0, EPSS và Remediation**
  - *Trọng tâm:* Xếp hạng ưu tiên theo CVSS 4.0 + EPSS + CISA KEV + Reachability, quản lý SLA vá lỗi, viết báo cáo lỗ hổng thuyết phục Dev và xác minh sau vá (post-patch validation).
  - *Skill tác chiến kèm theo:* `vuln_triage_aspm`, `secure_code_audit`.

---

## Tầng 4: DevSecOps, Bảo mật CI/CD và Chuỗi cung ứng phần mềm

- [ ] **19. `19_secret_scanning_gitleaks` *(Mode B)* — Chặn lộ Secret bằng Gitleaks và TruffleHog**
  - *Trọng tâm:* Chặn secret từ pre-commit local, push protection, quét lịch sử git, quy trình revoke và rotate khẩn cấp khi lộ AWS key hoặc token.
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `aws_cloudsec_audit`.
- [ ] **20. `20_sast_semgrep_custom_rules` *(Mode B)* — SAST, Taint Analysis và Viết Custom Rule Semgrep**
  - *Trọng tâm:* Cơ chế AST và Taint Mode của Semgrep và CodeQL, tích hợp SARIF vào PR, giảm False Positive và viết custom Semgrep rules chặn lặp lại lỗi đặc thù của công ty.
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `secure_code_audit`.
- [ ] **21. `21_sca_sbom_supply_chain_slsa` *(Mode B)* — SCA, Reachability, SBOM, Slopsquatting và SLSA v1.2**
  - *Trọng tâm:* `OWASP A03:2025`, quét dependency bằng Trivy/Grype, phân tích Reachability, chống Slopsquatting (package AI bịa ra), sinh SBOM CycloneDX/SPDX bằng Syft, ký artifact bằng Cosign theo SLSA v1.2.
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `vuln_triage_aspm`.
- [ ] **22. `22_cicd_github_actions_security` *(Mode B)* — Bảo mật CI/CD Pipeline và Agentic Workflows**
  - *Trọng tâm:* Chặn `pull_request_target` injection, pin action theo commit SHA, thay static AWS keys bằng OIDC Federation, bảo vệ runner và kiểm toán AI Agent workflows trong GitHub Actions (kết nối [CodeBuild](../aws/output/codebuild/01_tong_quan.md) và [CodePipeline](../aws/output/codepipeline/01_tong_quan.md)).
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `aws_cloudsec_audit`.
- [ ] **23. `23_dast_nuclei_zap_automation` *(Mode B)* — Tự động hóa DAST bằng OWASP ZAP, Nuclei và Spectral**
  - *Trọng tâm:* Linting OpenAPI bằng Spectral, chạy ZAP Baseline/API Scan và Nuclei templates trong staging pipeline, xử lý auth token tự động và giới hạn thời gian quét.
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`.
- [ ] **24. `24_aspm_defectdojo_metrics` *(Mode B)* — ASPM tập trung với DefectDojo và Đo lường AppSec**
  - *Trọng tâm:* Gom dữ liệu SARIF/JSON từ Gitleaks, Semgrep, Trivy, Checkov, ZAP về DefectDojo, khử trùng lặp, theo dõi MTTR và xây dựng lộ trình rollout Audit → Warn → Block.
  - *Skill tác chiến kèm theo:* `vuln_triage_aspm`, `devsecops_toolchain`.

---

## Tầng 5: Container, Kubernetes và AWS Cloud Security

- [ ] **25. `25_docker_container_hardening` *(Mode B)* — Hardening Dockerfile và Container Image**
  - *Trọng tâm:* Multi-stage build, Distroless/Wolfi base image, non-root user, read-only rootfs, drop capabilities, lint bằng Hadolint, quét image bằng Trivy và liên kết [Amazon ECS](../aws/output/ecs/01_tong_quan.md).
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`.
- [ ] **26. `26_iac_security_terraform_opa` *(Mode B)* — Bảo mật IaC bằng Checkov, Trivy và Policy-as-Code**
  - *Trọng tâm:* Quét Terraform, [CloudFormation](../aws/output/cloudformation/01_tong_quan.md) và Kubernetes YAML trước khi deploy; viết chính sách ngăn chặn bằng Open Policy Agent (Rego) và CloudFormation Guard.
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `aws_cloudsec_audit`.
- [ ] **27. `27_kubernetes_security_eks` *(Mode B)* — Bảo mật Kubernetes, RBAC, NetworkPolicy và Kyverno**
  - *Trọng tâm:* EKS Pod Identity / IRSA, Kubernetes RBAC tối thiểu, Pod Security Standards, Network Policies, Secrets encryption và Admission Controller với Kyverno/OPA Gatekeeper (hướng thi `CKS`).
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `aws_cloudsec_audit`.
- [ ] **28. `28_runtime_security_falco` *(Mode B)* — Giám sát Runtime Security với Falco và eBPF**
  - *Trọng tâm:* Phát hiện shell spawn trái phép, đọc file nhạy cảm, kết nối outbound bất thường trong container và liên kết GuardDuty Runtime Monitoring.
  - *Skill tác chiến kèm theo:* `devsecops_toolchain`, `aws_cloudsec_audit`.
- [ ] **29. `29_aws_iam_attack_paths_analyzer` *(Mode B)* — Kiểm toán AWS IAM, Privilege Escalation và Access Analyzer**
  - *Trọng tâm:* Liên kết [AWS IAM](../aws/output/iam/01_tong_quan.md); phân tích các đường leo thang đặc quyền IAM (`PassRole`, `AttachRolePolicy`, `CreatePolicyVersion`), Permissions Boundary và phát hiện quyền thừa bằng IAM Access Analyzer.
  - *Skill tác chiến kèm theo:* `aws_cloudsec_audit`.
- [ ] **30. `30_aws_multi_account_governance` *(Mode B)* — Kiến trúc AWS Multi-Account, SCP và Bảo vệ Dữ liệu**
  - *Trọng tâm:* Thiết kế AWS Organizations OU (Security/Log Archive/Workloads), Service Control Policies (SCP), Resource Control Policies (RCP), [VPC Endpoints](../aws/output/vpc_endpoint/01_tong_quan.md), [KMS](../aws/output/kms/01_tong_quan.md) và [S3](../aws/output/s3/01_tong_quan.md) chống rò rỉ dữ liệu.
  - *Skill tác chiến kèm theo:* `aws_cloudsec_audit`.
- [ ] **31. `31_aws_security_hub_guardduty_inspector` *(Mode B)* — AWS Security Hub, GuardDuty, Inspector và Macie**
  - *Trọng tâm:* Kiến trúc lớp tương quan rủi ro hợp nhất của AWS Security Hub và Security Hub CSPM, phát hiện mối đe dọa trên GuardDuty, quét lỗ hổng ECR/EC2/Lambda trên Inspector và tự động phản ứng bằng [EventBridge](../aws/output/eventbridge/01_tong_quan.md) cùng [Lambda](../aws/output/lambda/01_tong_quan.md).
  - *Skill tác chiến kèm theo:* `aws_cloudsec_audit`.
- [ ] **32. `32_aws_incident_response_scs_c03` *(Mode B)* — Ứng phó sự cố trên AWS và Tổng ôn SCS-C03**
  - *Trọng tâm:* Playbook cách ly EC2/IAM bị xâm nhập, phân tích CloudTrail/VPC Flow Logs, AWS Security Incident Response và hệ thống hóa kiến thức chuẩn đề thi **`AWS SCS-C03`**.
  - *Skill tác chiến kèm theo:* `aws_cloudsec_audit`, `security_mentor_drill`.

---

## Tầng 6: AI và Agentic Application Security

- [ ] **33. `33_owasp_llm_top_10` *(Mode A)* — Bảo mật ứng dụng LLM và Hệ thống RAG**
  - *Trọng tâm:* Direct và Indirect Prompt Injection, Sensitive Information Disclosure, RAG permission leakage, Improper Output Handling và Data Poisoning theo OWASP GenAI Security Project.
  - *Skill tác chiến kèm theo:* `ai_agentic_security`, `security_lab_sandbox`.
- [ ] **34. `34_owasp_agentic_top_10_2026` *(Mode A)* — Bảo mật AI Agent và MCP Server (`ASI01`–`ASI10`)**
  - *Trọng tâm:* Agent Goal Hijack, Tool Misuse, Identity and Privilege Abuse, Memory Poisoning, RCE từ code sandbox, Human-in-the-loop và kiểm soát bảo mật MCP server.
  - *Skill tác chiến kèm theo:* `ai_agentic_security`, `threat_modeling_stride`.
- [ ] **35. `35_ai_generated_code_skill_supply_chain` *(Mode B)* — Quản trị AI-Generated Code và Bảo mật Agent Skills (`AST10`)**
  - *Trọng tâm:* Kiểm soát rủi ro code do AI coding assistant sinh ra, chặn Slopsquatting, kiểm tra an toàn file `SKILL.md` bằng `audit_skill_safety.py`, Cisco Skill Scanner và Snyk Agent Scan.
  - *Skill tác chiến kèm theo:* `ai_agentic_security`, `devsecops_toolchain`.
- [ ] **36. `36_bedrock_guardrails_promptfoo` *(Mode B)* — Kiểm thử Red Teaming AI bằng Promptfoo và AWS Bedrock Guardrails**
  - *Trọng tâm:* Cấu hình AWS Bedrock Guardrails kết hợp [AWS WAF](../aws/output/waf/01_tong_quan.md) (Bedrock AgentCore Gateway) và chạy kiểm thử hồi quy Promptfoo tự động trong CI/CD.
  - *Skill tác chiến kèm theo:* `ai_agentic_security`, `aws_cloudsec_audit`.

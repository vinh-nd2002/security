# Danh mục tài nguyên Security

> Tổng hợp danh mục chuẩn hóa các khung chuẩn quốc tế chính thống, công cụ AppSec, công cụ DevSecOps, dịch vụ Cloud Security cùng chứng chỉ (đối chiếu cập nhật cuối năm 2026), phân chia theo **3 mức ưu tiên học tập**:
>
> - **Tier 1 — Core:** OWASP Top 10:2025, OWASP API Top 10:2023, OWASP ASVS `v5.0.0`, OWASP WSTG `v4.2`, OWASP Cheat Sheets, OWASP Proactive Controls 2024, STRIDE, Burp Suite Community, OWASP ZAP, Gitleaks, Semgrep, Trivy, Checkov, TLSRef, GitHub Actions / GitLab CI Security, AWS IAM / KMS / Secrets Manager / WAF / Security Hub / GuardDuty / Inspector.
> - **Tier 2 — Important:** OWASP LLM Top 10:2026 (`LLM01:2026`–`LLM10:2026`), OWASP Agentic Top 10 2026 (`ASI01`–`ASI10`), OWASP AST10, OpenAI Codex Security (`@openai/codex-security`), CVSS v4.0, EPSS v4/v5, CISA KEV, CISA Secure by Design, NIST SP 800-63-4, NIST SP 800-218 (SSDF v1.1 / Rev. 1 Draft / 218A), OWASP SAMM v2.2.0, SLSA v1.2, Syft/Grype, Sigstore Cosign, Nuclei, Spectral, DefectDojo, HashiCorp Vault, OPA/Kyverno, Falco, Promptfoo, AWS Bedrock Guardrails, `AWS SCS-C03`, `PortSwigger BSCP`.
> - **Tier 3 — Specialized:** CodeQL nâng cao, Wiz/Prisma Cloud CNAPP, AWS Security Incident Response, `CKS`, `IPA RISS (SC)`, `OSWE`, `CCSP`.

---

## Nhóm 1: Khung chuẩn chính thống

| # | Chuẩn | Phiên bản hiện hành (cuối 2026) | Mục đích áp dụng | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **OWASP Top 10** | **2025** ([owasp.org/Top10/2025](https://owasp.org/Top10/2025/)) | Lớp nâng cao nhận thức 10 nhóm rủi ro web hàng đầu (gộp SSRF vào `A01`, mở rộng Supply Chain `A03`, thêm Exception Handling `A10`) | Tier 1 |
| 2 | **OWASP API Security Top 10** | **2023** ([api-security.owasp.org](https://api-security.owasp.org/)) | 10 nhóm lỗ hổng đặc thù cho REST, GraphQL, gRPC API (`API1:2023` đến `API10:2023`) | Tier 1 |
| 3 | **OWASP ASVS** | **`v5.0.0`** (05/2025, [asvs.owasp.org](https://asvs.owasp.org/)) | Chuẩn yêu cầu kiểm chứng bảo mật 17 chương (`V1`–`V17`), 3 cấp độ L1–L3, trích dẫn dạng `v5.0.0-X.Y.Z` | Tier 1 |
| 4 | **OWASP WSTG** | **`v4.2`** ổn định ([WSTG v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/)) | Cẩm nang 12 nhóm bước kiểm thử và retest bảo mật ứng dụng web/API (`WSTG-v42-CAT-NN`); v5.0 đang phát triển | Tier 1 |
| 5 | **OWASP Cheat Sheet Series** | Liên tục ([Cheat Sheet Series](https://cheatsheetseries.owasp.org/)) | 140+ hướng dẫn khắc phục kỹ thuật cụ thể theo từng chủ đề, kèm [ASVS Index](https://cheatsheetseries.owasp.org/IndexASVS.html) | Tier 1 |
| 6 | **OWASP Proactive Controls** | **2024** ([top10proactive.owasp.org](https://top10proactive.owasp.org/)) | 10 kiểm soát chủ động (`C1`–`C10`) làm nền tảng cho Secure Coding Standards | Tier 1 |
| 7 | **CWE (MITRE)** | Hiện hành ([cwe.mitre.org](https://cwe.mitre.org/)) | Hệ thống mã định danh gốc từng điểm yếu phần mềm (`CWE-89`, `CWE-639`, `CWE-918`) | Tier 1 |
| 8 | **CVSS / EPSS (FIRST)** | **CVSS v4.0** / **EPSS v4–v5** ([CVSS v4.0](https://www.first.org/cvss/v4.0/specification-document) / [EPSS](https://www.first.org/epss/)) | Chấm điểm mức độ nghiêm trọng (`CVSS-B/BT/BE/BTE`) kết hợp xác suất khai thác thực tế trong 30 ngày | Tier 2 |
| 9 | **NIST SP 800-63-4** | **Rev. 4** (07/2025, [NIST Digital Identity](https://pages.nist.gov/800-63-4/)) | Chuẩn xác thực định danh số mới nhất (Passkeys, chống deepfake/injection, breach blocklist) | Tier 2 |
| 10 | **NIST SSDF** | **`SP 800-218 v1.1`** / **Rev. 1 (`v1.2 Draft`)** / **`218A`** ([NIST SSDF](https://csrc.nist.gov/projects/ssdf)) | Khung quy trình phát triển phần mềm an toàn 4 nhóm (PO, PS, PW, RV) kèm hồ sơ GenAI | Tier 2 |
| 11 | **OWASP SAMM** | **`v2.2.0`** ([owaspsamm.org](https://owaspsamm.org/)) | Mô hình đo lường trưởng thành chương trình AppSec qua 5 trụ cột, 15 thực hành | Tier 2 |
| 12 | **SLSA** | **`v1.2`** (11/2025, [slsa.dev](https://slsa.dev/)) | Khung bảo vệ chuỗi cung ứng phần mềm gồm **Source Track** chính thức song song **Build Track** | Tier 2 |
| 13 | **OWASP GenAI** | **LLM 2026 (`LLM01`–`LLM10`)** / **Agentic 2026 (`ASI01`–`ASI10`)** / **`AST10`** ([genai.owasp.org](https://genai.owasp.org/)) | Chuẩn nhận diện và phòng thủ rủi ro ứng dụng LLM, RAG, MCP Server, AI Agent (Minimum Agency) và Agent Skills | Tier 2 |
| 14 | **CISA Secure by Design** | Hiện hành ([cisa.gov/securebydesign](https://www.cisa.gov/securebydesign)) | Bộ nguyên tắc thiết kế phần mềm an toàn mặc định và danh mục **CISA KEV** | Tier 2 |
| 15 | **TLSRef (kế thừa Mozilla TLS)** | Hiện hành ([configurator.tlsref.org](https://configurator.tlsref.org/)) | Cấu hình TLS máy chủ chuẩn Modern/Intermediate và tài liệu [docs.tlsref.org](https://docs.tlsref.org/) | Tier 1 |
| 16 | **MITRE ATT&CK / CIS Benchmarks** | Hiện hành | Mô hình hóa kỹ thuật tấn công cùng cấu hình hardening cho OS, Docker, Kubernetes, Cloud | Tier 2 |

---

## Nhóm 2: Công cụ AppSec

| # | Công cụ | Phân loại | Vai trò chính | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 17 | **Semgrep** | SAST ([Semgrep Docs](https://semgrep.dev/docs/)) | Quét mã nguồn nhanh theo AST cùng Taint Mode, viết custom rules bằng YAML có test `ruleid:`/`ok:` | Tier 1 |
| 18 | **OpenAI Codex Security** | AI Security Agent (`@openai/codex-security`) | Chu trình Threat Model → Scan → Validate → Patch → Revalidate qua CLI, app và PR scan có con người kiểm duyệt | Tier 2 |
| 19 | **Gitleaks** | Secret Scanning | Quét chặn API key, mật khẩu, private key ở pre-commit local cùng CI pipeline | Tier 1 |
| 20 | **TruffleHog** | Secret Scanning | Quét sâu lịch sử Git, S3, Docker image kèm xác minh secret còn sống | Tier 1 |
| 21 | **Burp Suite** | Web Proxy ([Burp Docs](https://portswigger.net/burp/documentation/desktop/getting-started)) | Chặn, sửa, phát lại HTTP/HTTPS/WebSocket request (Proxy, Repeater, Intruder, Decoder, Comparer) | Tier 1 |
| 22 | **OWASP ZAP** | DAST ([ZAP Docs](https://www.zaproxy.org/docs/)) | Passive/Active scan, Authenticated DAST cùng API OpenAPI scan tích hợp CI/CD | Tier 1 |
| 23 | **testssl.sh / OpenSSL** | TLS Audit | Kiểm tra phiên bản TLS, cipher suites, chuỗi chứng chỉ PKI, OCSP stapling trên môi trường hợp pháp | Tier 1 |
| 24 | **CodeQL** | Semantic SAST | Phân tích luồng dữ liệu sâu liên hàm tích hợp trong GitHub Advanced Security | Tier 2 |
| 25 | **Nuclei** | Template DAST | Quét lỗ hổng, cấu hình sai, CVE nhanh bằng thư viện template YAML | Tier 2 |
| 26 | **Spectral** | API Spec Linting | Kiểm tra file OpenAPI/AsyncAPI phát hiện endpoint thiếu auth hoặc schema lỏng lẻo | Tier 2 |

---

## Nhóm 3: Công cụ DevSecOps

| # | Công cụ | Phân loại | Vai trò chính | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 27 | **Trivy** | All-in-One Scanner ([Trivy Docs](https://trivy.dev/)) | Quét SCA, container image, IaC (Terraform/K8s), secret, sinh SBOM trong một binary | Tier 1 |
| 28 | **Checkov** | IaC Security | Quét sai cấu hình Terraform, CloudFormation, Kubernetes YAML, Helm, Dockerfile | Tier 1 |
| 29 | **Hadolint** | Container Linter | Kiểm tra best practices bảo mật trong `Dockerfile` | Tier 1 |
| 30 | **Syft / Grype** | SBOM / SCA | Sinh SBOM chuẩn CycloneDX/SPDX kèm đối chiếu CVE ưu tiên theo EPSS/KEV | Tier 2 |
| 31 | **Sigstore Cosign** | Artifact Signing | Ký số container image, xác minh provenance keyless qua OIDC theo SLSA v1.2 | Tier 2 |
| 32 | **HashiCorp Vault** | Secrets Management ([Vault Docs](https://developer.hashicorp.com/vault/docs)) | Quản lý bí mật động, xoay vòng credential và xác thực Workload Identity độc lập cloud | Tier 2 |
| 33 | **OPA / Kyverno** | Policy-as-Code | Áp đặt chính sách bắt buộc cho Kubernetes, Terraform, CI/CD pipeline | Tier 2 |
| 34 | **DefectDojo** | Open-Source ASPM | Tổng hợp, khử trùng lặp, theo dõi SLA vá lỗi từ nhiều scanner SAST/SCA/DAST/IaC | Tier 2 |
| 35 | **Falco** | Runtime Security | Phát hiện hành vi bất thường trong container theo thời gian thực qua eBPF | Tier 2 |
| 36 | **Promptfoo** | AI Red Teaming | Kiểm thử tự động prompt injection, rò rỉ dữ liệu, tool misuse trong CI | Tier 2 |
| 37 | **Snyk Agent Scan / Cisco Skill Scanner** | Skill Security | Quét bảo mật AI Agent, MCP server, file `SKILL.md` bên thứ ba theo `OWASP AST10` | Tier 2 |
| 38 | **Wiz / Prisma Cloud** | Commercial CNAPP | Nền tảng thương mại hợp nhất Code-to-Cloud phổ biến tại doanh nghiệp lớn | Tier 3 |

---

## Nhóm 4: Dịch vụ AWS Security

| # | Dịch vụ AWS | Vai trò bảo mật | Tài liệu liên kết nội bộ | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 39 | **AWS IAM / IAM Access Analyzer** | Phân quyền Least Privilege, OIDC cho CI/CD, phát hiện quyền thừa | [IAM](../aws/output/iam/01_tong_quan.md) | Tier 1 |
| 40 | **AWS KMS / Secrets Manager** | Mã hóa Envelope Encryption, quản lý CMK, tự động xoay vòng mật khẩu | [KMS](../aws/output/kms/01_tong_quan.md) / [Secrets Manager](../aws/output/secrets_manager/01_tong_quan.md) | Tier 1 |
| 41 | **AWS WAF / AWS Shield** | Lọc tấn công Layer 7, chống DDoS, Bot Control, Bedrock AgentCore Gateway | [WAF](../aws/output/waf/01_tong_quan.md) | Tier 1 |
| 42 | **AWS CloudTrail / AWS Config** | Audit trail mọi lệnh API kèm tự động kiểm tra khắc phục cấu hình sai | [CloudTrail](../aws/output/cloudtrail/01_tong_quan.md) / [AWS Config](../aws/output/aws_config/01_tong_quan.md) | Tier 1 |
| 43 | **AWS Security Hub** | Lớp tương quan rủi ro hợp nhất cùng Security Hub CSPM ([AWS Security Hub Docs](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html)) | Tuần 6 `S26_cloud_iac_secrets/01_cloud_iam_iac.md` | Tier 1 |
| 44 | **Amazon GuardDuty** | Phát hiện mối đe dọa trên CloudTrail, DNS, VPC Flow Logs, S3, RDS, Runtime | Tuần 6 `S26_cloud_iac_secrets/01_cloud_iam_iac.md` | Tier 1 |
| 45 | **Amazon Inspector** | Quét lỗ hổng CVE liên tục cho EC2, ECR container images, AWS Lambda | Tuần 6 `S26_cloud_iac_secrets/01_cloud_iam_iac.md` | Tier 1 |
| 46 | **Amazon Cognito / AWS ACM** | Xác thực người dùng OIDC/OAuth2 cùng quản lý chứng chỉ TLS tự động | [Cognito](../aws/output/cognito/01_tong_quan.md) / [ACM](../aws/output/acm/01_tong_quan.md) | Tier 1 |
| 47 | **AWS Organizations** | Cô lập Multi-Account bằng OU, chặn cứng bằng SCP/RCP | [Organizations](../aws/output/organizations/01_tong_quan.md) | Tier 2 |
| 48 | **Amazon Macie** | Phát hiện dữ liệu nhạy cảm (PII, credential) lưu trong Amazon S3 | Tuần 6 `S26_cloud_iac_secrets/01_cloud_iam_iac.md` | Tier 2 |
| 49 | **Amazon Bedrock Guardrails** | Lọc nội dung độc hại, ẩn PII, chặn prompt injection cho ứng dụng GenAI | Tuần 3 `S12_llm_security/01_owasp_llm_top10.md` | Tier 2 |
| 50 | **AWS Security Incident Response** | Điều phối triage ứng cứu sự cố bảo mật cùng đội chuyên trách AWS | Tuần 6 `S26_cloud_iac_secrets/01_cloud_iam_iac.md` | Tier 3 |

---

## Nhóm 5: Chứng chỉ nghề nghiệp

| # | Chứng chỉ | Trọng tâm | Trạng thái 2026 | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 51 | **AWS Certified Security – Specialty (`SCS-C03`)** | Bảo mật AWS chuyên sâu kèm bảo mật GenAI/ML | Phiên bản hiện hành từ 02/12/2025 (`SCS-C02` ngừng thi 01/12/2025, [AWS SCS-C03](https://aws.amazon.com/certification/certified-security-specialty/)) | Tier 1 |
| 52 | **PortSwigger BSCP** | Thi thực hành tìm khai thác chuỗi lỗ hổng Web trực tiếp | Tài liệu miễn phí tại [PortSwigger Web Security Academy](https://portswigger.net/web-security) | Tier 1 |
| 53 | **CompTIA Security+ (`SY0-701`)** | Nền tảng tổng quát Security, chuẩn hóa thuật ngữ | Phiên bản hiện hành | Tier 2 |
| 54 | **CKS (Certified Kubernetes Security Specialist)** | Hardening Kubernetes, supply chain, runtime security | Chuẩn vàng Cloud-Native DevSecOps (yêu cầu CKA) | Tier 2 |
| 55 | **IPA 情報処理安全確保支援士 (`RISS / SC`)** | Chứng chỉ quốc gia Nhật Bản về an toàn thông tin | Giá trị cao tại doanh nghiệp Nhật ([IPA SC Exam](https://www.ipa.go.jp/shiken/kubun/sc.html)) | Tier 2 |
| 56 | **OSWE / ISC2 CCSP** | Đọc code tìm lỗ hổng nâng cao (OSWE) hoặc kiến trúc Cloud (CCSP) | Mục tiêu dài hạn năm 2–3 | Tier 3 |

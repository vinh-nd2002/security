# Danh mục tài nguyên Security

> Tổng hợp danh mục chuẩn hóa các khung chuẩn quốc tế, công cụ AppSec, công cụ DevSecOps, dịch vụ AWS Security cùng chứng chỉ (cập nhật cuối năm 2026), phân chia theo **3 mức ưu tiên học tập**:
>
> - **Tier 1 — Core (Bắt buộc nắm vững trong 6 tháng đầu):** OWASP Top 10:2025, OWASP API Top 10:2023, OWASP ASVS 5.0, STRIDE, Gitleaks, Semgrep, Trivy, Burp Suite, OWASP ZAP, Checkov, GitHub Actions Security, AWS IAM / KMS / Secrets Manager / WAF / Security Hub / GuardDuty / Inspector.
> - **Tier 2 — Important (Nâng cao năng lực Mid-Senior trong 6–12 tháng):** SLSA v1.2, Syft, Grype, Sigstore Cosign, Nuclei, Spectral, DefectDojo, OPA, Kyverno, Falco, OWASP LLM, OWASP Agentic Top 10 (`ASI01`–`ASI10`), Promptfoo, AWS Bedrock Guardrails, `AWS SCS-C03`, `PortSwigger BSCP`.
> - **Tier 3 — Specialized (Mở rộng theo dự án hoặc lộ trình Lead/Architect):** CodeQL nâng cao, Wiz/Prisma Cloud CNAPP, AWS Security Incident Response, `CKS`, `IPA RISS (SC)`, `OSWE`, `CCSP`.

---

## Nhóm 1: Khung chuẩn

| # | Chuẩn | Phiên bản hiện hành (2026) | Mục đích áp dụng | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **OWASP Top 10** | **2025** ([owasp.org/Top10](https://owasp.org/Top10/)) | Danh mục 10 nhóm rủi ro bảo mật ứng dụng web quan trọng nhất (gộp SSRF vào A01, mở rộng Supply Chain A03, thêm Exception Handling A10) | Tier 1 |
| 2 | **OWASP API Security Top 10** | **2023** ([owasp.org/API-Security](https://owasp.org/API-Security/)) | 10 nhóm lỗ hổng đặc thù cho REST, GraphQL, gRPC API (`API1 BOLA` đến `API10`) | Tier 1 |
| 3 | **OWASP ASVS** | **5.0** (05/2025, [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)) | Bộ yêu cầu kiểm chứng kỹ thuật bảo mật ứng dụng chia 3 cấp độ Level 1–3 dùng khi thiết kế, code review, nghiệm thu | Tier 1 |
| 4 | **CWE (Common Weakness Enumeration)** | Hiện hành | Hệ thống mã định danh gốc cho từng điểm yếu phần mềm (`CWE-89` SQLi, `CWE-639` IDOR, `CWE-918` SSRF) | Tier 1 |
| 5 | **NIST SSDF** | **SP 800-218 v1.1** / **SP 800-218A** ([NIST SSDF](https://csrc.nist.gov/projects/ssdf)) | Khung quy trình phát triển phần mềm an toàn 4 nhóm (PO, PS, PW, RV) kèm hồ sơ mở rộng GenAI | Tier 1 |
| 6 | **OWASP SAMM** | **v2.2.0** ([owaspsamm.org](https://owaspsamm.org/)) | Mô hình đo lường độ trưởng thành chương trình AppSec qua 5 trụ cột | Tier 2 |
| 7 | **SLSA** | **v1.2** (11/2025, [slsa.dev](https://slsa.dev/)) | Khung bảo vệ tính toàn vẹn chuỗi cung ứng phần mềm gồm **Source Track** cùng **Build Track** | Tier 2 |
| 8 | **OWASP GenAI** | **LLM 2026** / **Agentic 2026 (`ASI01`–`ASI10`)** ([genai.owasp.org](https://genai.owasp.org/)) | Chuẩn nhận diện phòng thủ lỗ hổng cho ứng dụng LLM, RAG, MCP Server, AI Agent | Tier 2 |
| 9 | **MITRE ATT&CK / CIS Benchmarks** | Hiện hành | Mô hình hóa kỹ thuật kẻ tấn công cùng cấu hình hardening chuẩn cho OS, Docker, Kubernetes, AWS | Tier 2 |

---

## Nhóm 2: Công cụ AppSec

| # | Công cụ | Phân loại | Vai trò chính | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 10 | **Semgrep** | SAST ([Semgrep Docs](https://semgrep.dev/docs/)) | Quét mã nguồn nhanh theo AST cùng Taint Mode, mạnh về viết custom rules bằng YAML | Tier 1 |
| 11 | **Gitleaks** | Secret Scanning | Quét chặn API key, mật khẩu, private key ở pre-commit local cùng CI pipeline | Tier 1 |
| 12 | **TruffleHog** | Secret Scanning | Quét sâu lịch sử git, S3, Docker image kèm xác minh secret còn sống | Tier 1 |
| 13 | **Burp Suite** | Web Proxy | Chặn, sửa, phát lại HTTP/HTTPS/WebSocket request để xác minh lỗ hổng Web/API thực tế | Tier 1 |
| 14 | **OWASP ZAP** | DAST ([ZAP Docs](https://www.zaproxy.org/docs/)) | Quét động ứng dụng Web/API mã nguồn mở, dễ tích hợp chạy tự động trong CI/CD | Tier 1 |
| 15 | **CodeQL** | Semantic SAST | Phân tích luồng dữ liệu sâu liên hàm tích hợp trong GitHub Advanced Security | Tier 2 |
| 16 | **Nuclei** | Template DAST | Quét lỗ hổng, cấu hình sai, CVE nhanh bằng thư viện template YAML | Tier 2 |
| 17 | **Spectral** | API Spec Linting | Kiểm tra file OpenAPI/AsyncAPI để phát hiện endpoint thiếu auth hoặc schema lỏng lẻo | Tier 2 |
| 18 | **mitmproxy / ffuf** | API Proxy / Fuzzing | Kiểm thử API qua dòng lệnh cùng fuzzing đường dẫn trên môi trường lab hợp pháp | Tier 2 |

---

## Nhóm 3: Công cụ DevSecOps

| # | Công cụ | Phân loại | Vai trò chính | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 19 | **Trivy** | All-in-One Scanner ([Trivy Docs](https://trivy.dev/)) | Quét lỗ hổng thư viện (SCA), container image, IaC, secret, sinh SBOM trong một binary | Tier 1 |
| 20 | **Checkov** | IaC Security | Quét sai cấu hình Terraform, CloudFormation, Kubernetes YAML, Helm, Dockerfile | Tier 1 |
| 21 | **Hadolint** | Container Linter | Kiểm tra best practices bảo mật trong `Dockerfile` | Tier 1 |
| 22 | **Syft / Grype** | SBOM / SCA | Sinh SBOM chuẩn CycloneDX/SPDX kèm đối chiếu CVE ưu tiên theo EPSS/KEV | Tier 2 |
| 23 | **Sigstore Cosign** | Artifact Signing | Ký số container image, xác minh provenance keyless qua OIDC | Tier 2 |
| 24 | **OPA / Kyverno** | Policy-as-Code | Áp đặt chính sách bắt buộc cho Kubernetes, Terraform, CI/CD pipeline | Tier 2 |
| 25 | **DefectDojo** | Open-Source ASPM | Tổng hợp, khử trùng lặp, theo dõi SLA vá lỗi từ nhiều scanner SAST/SCA/DAST/IaC | Tier 2 |
| 26 | **Falco** | Runtime Security | Phát hiện hành vi bất thường trong container theo thời gian thực qua eBPF | Tier 2 |
| 27 | **Promptfoo** | AI Red Teaming | Chạy kiểm thử tự động prompt injection, rò rỉ dữ liệu, tool misuse trong CI | Tier 2 |
| 28 | **Snyk Agent Scan / Cisco Skill Scanner** | Skill Security | Quét bảo mật AI Agent, MCP server, file `SKILL.md` bên thứ ba trước khi cài | Tier 2 |
| 29 | **Wiz / Prisma Cloud** | Commercial CNAPP | Nền tảng thương mại hợp nhất Code-to-Cloud phổ biến tại doanh nghiệp lớn | Tier 3 |

---

## Nhóm 4: Dịch vụ AWS Security

| # | Dịch vụ AWS | Vai trò bảo mật | Tài liệu liên kết nội bộ | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 30 | **AWS IAM / IAM Access Analyzer** | Phân quyền Least Privilege, OIDC cho CI/CD, phát hiện quyền thừa | [IAM](../aws/output/iam/01_tong_quan.md) | Tier 1 |
| 31 | **AWS KMS / Secrets Manager** | Mã hóa Envelope Encryption, quản lý CMK, tự động xoay vòng mật khẩu | [KMS](../aws/output/kms/01_tong_quan.md) / [Secrets Manager](../aws/output/secrets_manager/01_tong_quan.md) | Tier 1 |
| 32 | **AWS WAF / AWS Shield** | Lọc tấn công Layer 7, chống DDoS, Bot Control, Bedrock AgentCore Gateway | [WAF](../aws/output/waf/01_tong_quan.md) | Tier 1 |
| 33 | **AWS CloudTrail / AWS Config** | Audit trail mọi lệnh API kèm tự động kiểm tra khắc phục cấu hình sai | [CloudTrail](../aws/output/cloudtrail/01_tong_quan.md) / [AWS Config](../aws/output/aws_config/01_tong_quan.md) | Tier 1 |
| 34 | **AWS Security Hub** | Lớp tương quan rủi ro hợp nhất mới cùng Security Hub CSPM ([AWS Security Hub Docs](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html)) | Chương `06_aws_security/03_threat_detection.md` | Tier 1 |
| 35 | **Amazon GuardDuty** | Phát hiện mối đe dọa trên CloudTrail, DNS, VPC Flow Logs, S3, RDS, Runtime | Chương `06_aws_security/03_threat_detection.md` | Tier 1 |
| 36 | **Amazon Inspector** | Quét lỗ hổng CVE liên tục cho EC2, ECR container images, AWS Lambda | Chương `06_aws_security/03_threat_detection.md` | Tier 1 |
| 37 | **Amazon Cognito / AWS ACM** | Xác thực người dùng OIDC/OAuth2 cùng quản lý chứng chỉ TLS tự động | [Cognito](../aws/output/cognito/01_tong_quan.md) / [ACM](../aws/output/acm/01_tong_quan.md) | Tier 1 |
| 38 | **AWS Organizations** | Cô lập Multi-Account bằng OU, chặn cứng bằng SCP/RCP | [Organizations](../aws/output/organizations/01_tong_quan.md) | Tier 2 |
| 39 | **Amazon Macie** | Phát hiện dữ liệu nhạy cảm (PII, credential) lưu trong Amazon S3 | Chương `06_aws_security/03_threat_detection.md` | Tier 2 |
| 40 | **Amazon Bedrock Guardrails** | Lọc nội dung độc hại, ẩn PII, chặn prompt injection cho ứng dụng GenAI | Chương `07_ai_security/03_ai_guardrails.md` | Tier 2 |
| 41 | **AWS Security Incident Response** | Điều phối triage ứng cứu sự cố bảo mật cùng đội chuyên trách AWS | Chương `06_aws_security/04_incident_response.md` | Tier 3 |

---

## Nhóm 5: Chứng chỉ

| # | Chứng chỉ | Trọng tâm | Trạng thái 2026 | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 42 | **AWS Certified Security – Specialty (`SCS-C03`)** | Bảo mật AWS chuyên sâu kèm bảo mật GenAI/ML | Phiên bản hiện hành từ 02/12/2025 (`SCS-C02` đã nghỉ hưu, [AWS SCS-C03](https://aws.amazon.com/certification/certified-security-specialty/)) | Tier 1 |
| 43 | **PortSwigger BSCP** | Thi thực hành 100% tìm khai thác lỗ hổng Web trực tiếp | Tài liệu miễn phí tại [PortSwigger Web Security Academy](https://portswigger.net/web-security) | Tier 1 |
| 44 | **CompTIA Security+ (`SY0-701`)** | Nền tảng tổng quát Security, vượt bộ lọc tuyển dụng | Phiên bản hiện hành | Tier 2 |
| 45 | **CKS (Certified Kubernetes Security Specialist)** | Thi thực hành 100% hardening Kubernetes, supply chain, runtime | Chuẩn vàng Cloud-Native DevSecOps (yêu cầu CKA) | Tier 2 |
| 46 | **IPA 情報処理安全確保支援士 (`RISS / SC`)** | Chứng chỉ quốc gia Nhật Bản về an toàn thông tin | Giá trị cao tại thị trường doanh nghiệp Nhật ([IPA SC Exam](https://www.ipa.go.jp/shiken/kubun/sc.html)) | Tier 2 |
| 47 | **OSWE / ISC2 CCSP** | Đọc code tìm lỗ hổng cấp chuyên gia (OSWE) hoặc kiến trúc Cloud (CCSP) | Mục tiêu dài hạn năm 2–3 | Tier 3 |

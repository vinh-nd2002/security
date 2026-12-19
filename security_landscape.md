# Master List Chuẩn, Lỗ hổng, Công cụ và Dịch vụ Security

> Tài liệu này tổng hợp danh mục chuẩn hóa các khung chuẩn quốc tế, lớp lỗ hổng trọng yếu, công cụ DevSecOps, dịch vụ AWS Security và chứng chỉ (cập nhật cuối năm 2026), phân chia theo **3 mức ưu tiên học tập**:
>
> - **Tier 1 — Core (Bắt buộc nắm vững trong 6 tháng đầu):** OWASP Top 10:2025, OWASP API Top 10:2023, OWASP ASVS 5.0, STRIDE, Gitleaks, Semgrep, Trivy, Burp Suite / OWASP ZAP, Checkov, GitHub Actions Security, AWS IAM / KMS / Secrets Manager / WAF / Security Hub / GuardDuty / Inspector.
> - **Tier 2 — Important (Nâng cao năng lực Mid-Senior trong 6–12 tháng):** SLSA v1.2, Syft/Grype, Sigstore Cosign, Nuclei, Spectral, DefectDojo, OPA / Kyverno, Falco, OWASP LLM & Agentic Top 10 (`ASI01`–`ASI10`), Promptfoo, AWS Bedrock Guardrails, `AWS SCS-C03`, `PortSwigger BSCP`.
> - **Tier 3 — Specialized (Mở rộng theo dự án hoặc lộ trình Lead/Architect):** CodeQL nâng cao, Wiz/Prisma Cloud CNAPP, AWS Security Incident Response, `CKS`, `IPA RISS (SC)`, `OSWE`, `CCSP`.

---

## Nhóm 1: Khung chuẩn và Tiêu chuẩn chính thức

| # | Chuẩn / Khung | Phiên bản hiện hành (2026) | Mục đích áp dụng | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **OWASP Top 10** | **2025** ([owasp.org/Top10](https://owasp.org/Top10/)) | Danh mục 10 nhóm rủi ro bảo mật ứng dụng web quan trọng nhất (gộp SSRF vào A01, mở rộng Supply Chain A03, thêm Exception Handling A10) | Tier 1 |
| 2 | **OWASP API Security Top 10** | **2023** ([owasp.org/API-Security](https://owasp.org/API-Security/)) | 10 nhóm lỗ hổng đặc thù cho REST, GraphQL và gRPC API (`API1 BOLA` đến `API10`) | Tier 1 |
| 3 | **OWASP ASVS** | **5.0** (05/2025, [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)) | Bộ yêu cầu kiểm chứng kỹ thuật bảo mật ứng dụng chia 3 cấp độ Level 1–3 dùng khi thiết kế, code review và nghiệm thu | Tier 1 |
| 4 | **CWE (Common Weakness Enumeration)** | Hiện hành | Hệ thống mã định danh gốc cho từng loại điểm yếu phần mềm (ví dụ `CWE-89` SQLi, `CWE-639` IDOR, `CWE-918` SSRF) | Tier 1 |
| 5 | **NIST SSDF** | **SP 800-218 v1.1** và **SP 800-218A** ([NIST SSDF](https://csrc.nist.gov/projects/ssdf)) | Khung quy trình phát triển phần mềm an toàn 4 nhóm (PO, PS, PW, RV) kèm hồ sơ mở rộng cho GenAI | Tier 1 |
| 6 | **OWASP SAMM** | **v2.2.0** ([owaspsamm.org](https://owaspsamm.org/)) | Mô hình đo lường và nâng cấp độ trưởng thành chương trình AppSec qua 5 trụ cột | Tier 2 |
| 7 | **SLSA** | **v1.2** (11/2025, [slsa.dev](https://slsa.dev/)) | Khung bảo vệ tính toàn vẹn chuỗi cung ứng phần mềm gồm cả **Source Track** và **Build Track** | Tier 2 |
| 8 | **OWASP GenAI và Agentic Top 10** | **LLM 2026** và **Agentic 2026 (`ASI01`–`ASI10`)** ([genai.owasp.org](https://genai.owasp.org/)) | Chuẩn nhận diện và phòng thủ lỗ hổng cho ứng dụng LLM, RAG, MCP Server và AI Agent tự chủ | Tier 2 |
| 9 | **MITRE ATT&CK và CIS Benchmarks** | Hiện hành | Mô hình hóa kỹ thuật kẻ tấn công (Cloud/Container/Enterprise) và cấu hình hardening chuẩn cho OS, Docker, Kubernetes, AWS | Tier 2 |

---

## Nhóm 2: Công cụ AppSec và Kiểm thử bảo mật

| # | Công cụ | Phân loại | Vai trò chính | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 10 | **Semgrep** | SAST ([Semgrep Docs](https://semgrep.dev/docs/)) | Quét mã nguồn nhanh theo AST và Taint Mode, cực mạnh để viết custom rules bằng YAML | Tier 1 |
| 11 | **Gitleaks** | Secret Scanning | Quét và chặn API key, mật khẩu, private key ở pre-commit local và CI pipeline | Tier 1 |
| 12 | **TruffleHog** | Secret Scanning | Quét sâu lịch sử git, S3, Docker image và xác minh xem secret còn sống hay không | Tier 1 |
| 13 | **Burp Suite (Community / Pro)** | Web Proxy và Manual Testing | Chặn, sửa, phát lại HTTP/HTTPS/WebSocket request để xác minh lỗ hổng Web/API thực tế | Tier 1 |
| 14 | **OWASP ZAP** | DAST và Proxy ([ZAP Docs](https://www.zaproxy.org/docs/)) | Quét động ứng dụng Web/API mã nguồn mở, dễ tích hợp chạy tự động trong CI/CD | Tier 1 |
| 15 | **CodeQL** | Semantic SAST | Phân tích luồng dữ liệu sâu liên hàm tích hợp trong GitHub Advanced Security (miễn phí cho repo public) | Tier 2 |
| 16 | **Nuclei** | Template DAST | Quét lỗ hổng, cấu hình sai và CVE nhanh bằng thư viện template YAML | Tier 2 |
| 17 | **Spectral** | API Spec Linting | Kiểm tra file OpenAPI/AsyncAPI để phát hiện endpoint thiếu auth, schema lỏng lẻo ngay từ bước thiết kế | Tier 2 |
| 18 | **mitmproxy và ffuf** | API Proxy và Fuzzing | Kiểm thử API qua dòng lệnh và fuzzing đường dẫn, tham số trên môi trường lab hợp pháp | Tier 2 |

---

## Nhóm 3: Công cụ DevSecOps, Supply Chain, Container và ASPM

| # | Công cụ | Phân loại | Vai trò chính | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 19 | **Trivy** | All-in-One Scanner ([Trivy Docs](https://trivy.dev/)) | Quét lỗ hổng thư viện (SCA), container image, IaC, secret và sinh SBOM chỉ trong một binary | Tier 1 |
| 20 | **Checkov** | IaC Security | Quét sai cấu hình Terraform, CloudFormation, Kubernetes YAML, Helm và Dockerfile | Tier 1 |
| 21 | **Hadolint** | Container Linter | Kiểm tra best practices và lỗi bảo mật trong `Dockerfile` | Tier 1 |
| 22 | **Syft và Grype** | SBOM và Vulnerability Scan | Sinh SBOM chuẩn CycloneDX/SPDX và đối chiếu CVE ưu tiên theo EPSS/KEV | Tier 2 |
| 23 | **Sigstore Cosign** | Artifact Signing | Ký số container image và xác minh provenance không cần quản lý private key tĩnh (keyless OIDC) | Tier 2 |
| 24 | **OPA và Kyverno** | Policy-as-Code | Áp đặt chính sách bắt buộc cho Kubernetes, Terraform và CI/CD pipeline | Tier 2 |
| 25 | **DefectDojo** | Open-Source ASPM | Tổng hợp, khử trùng lặp, theo dõi SLA vá lỗi từ hàng chục scanner SAST/SCA/DAST/IaC | Tier 2 |
| 26 | **Falco** | Runtime Security | Phát hiện hành vi bất thường trong container và Linux host theo thời gian thực qua eBPF | Tier 2 |
| 27 | **Promptfoo** | AI Red Teaming | Chạy kiểm thử tự động prompt injection, rò rỉ dữ liệu và tool misuse cho ứng dụng LLM/Agent trong CI | Tier 2 |
| 28 | **Snyk Agent Scan và Cisco Skill Scanner** | Skill và MCP Security | Quét bảo mật AI Agent, MCP server và file `SKILL.md` bên thứ ba trước khi cài đặt | Tier 2 |
| 29 | **Wiz / Prisma Cloud / Snyk Enterprise** | Commercial CNAPP và AppSec | Nền tảng thương mại hợp nhất Code-to-Cloud phổ biến tại doanh nghiệp lớn | Tier 3 |

---

## Nhóm 4: Dịch vụ AWS Native Security (Cập nhật 2025–2026)

| # | Dịch vụ AWS | Vai trò bảo mật | Tài liệu liên kết nội bộ | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 30 | **AWS IAM, STS và IAM Access Analyzer** | Phân quyền Least Privilege, OIDC cho CI/CD, phát hiện quyền thừa và chia sẻ ngoài tổ chức | [IAM](../aws/output/iam/01_tong_quan.md) | Tier 1 |
| 31 | **AWS KMS và AWS Secrets Manager** | Mã hóa Envelope Encryption, quản lý CMK và tự động xoay vòng mật khẩu database/API | [KMS](../aws/output/kms/01_tong_quan.md) / [Secrets Manager](../aws/output/secrets_manager/01_tong_quan.md) | Tier 1 |
| 32 | **AWS WAF và AWS Shield** | Lọc tấn công Layer 7, chống DDoS, Bot Control và bảo vệ Bedrock AgentCore Gateway | [WAF](../aws/output/waf/01_tong_quan.md) | Tier 1 |
| 33 | **AWS CloudTrail và AWS Config** | Audit trail mọi lệnh API và tự động kiểm tra, khắc phục cấu hình sai chuẩn | [CloudTrail](../aws/output/cloudtrail/01_tong_quan.md) | Tier 1 |
| 34 | **AWS Security Hub và Security Hub CSPM** | Lớp tương quan rủi ro hợp nhất mới và kiểm tra tuân thủ CSPM trên toàn tài khoản ([AWS Security Hub Docs](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html)) | Sẽ biên soạn ở Chuyên đề 31 | Tier 1 |
| 35 | **Amazon GuardDuty** | Phát hiện mối đe dọa bằng ML trên CloudTrail, DNS, VPC Flow Logs, S3, RDS và Runtime Monitoring | Sẽ biên soạn ở Chuyên đề 31 | Tier 1 |
| 36 | **Amazon Inspector** | Quét lỗ hổng CVE liên tục cho EC2, ECR container images và AWS Lambda functions | Sẽ biên soạn ở Chuyên đề 31 | Tier 1 |
| 37 | **Amazon Cognito và AWS ACM** | Xác thực người dùng OIDC/OAuth2 và quản lý chứng chỉ TLS tự động gia hạn | [Cognito](../aws/output/cognito/01_tong_quan.md) / [ACM](../aws/output/acm/01_tong_quan.md) | Tier 1 |
| 38 | **AWS Organizations và IAM Identity Center** | Cô lập Multi-Account bằng OU, chặn cứng bằng SCP/RCP và đăng nhập tập trung SSO | Sẽ biên soạn ở Chuyên đề 30 | Tier 2 |
| 39 | **Amazon Macie** | Phát hiện dữ liệu nhạy cảm (PII, thẻ thanh toán, credential) lưu trong Amazon S3 | Sẽ biên soạn ở Chuyên đề 31 | Tier 2 |
| 40 | **Amazon Bedrock Guardrails** | Lọc nội dung độc hại, che giấu PII và chặn prompt injection cho ứng dụng GenAI trên AWS | Sẽ biên soạn ở Chuyên đề 36 | Tier 2 |
| 41 | **AWS Security Incident Response** | Dịch vụ điều phối triage và ứng cứu sự cố bảo mật cùng đội kỹ sư chuyên trách của AWS | Sẽ biên soạn ở Chuyên đề 32 | Tier 3 |

---

## Nhóm 5: Chứng chỉ định hướng sự nghiệp

| # | Chứng chỉ | Trọng tâm | Trạng thái 2026 | Tier |
| :--- | :--- | :--- | :--- | :--- |
| 42 | **AWS Certified Security – Specialty (`SCS-C03`)** | Bảo mật AWS chuyên sâu kèm bảo mật GenAI/ML | Phiên bản hiện hành từ 02/12/2025 (`SCS-C02` đã nghỉ hưu, [AWS SCS-C03](https://aws.amazon.com/certification/certified-security-specialty/)) | Tier 1 |
| 43 | **PortSwigger BSCP** | Thi thực hành 100% tìm và khai thác lỗ hổng Web trực tiếp | Tài liệu miễn phí tại [PortSwigger Web Security Academy](https://portswigger.net/web-security) | Tier 1 |
| 44 | **CompTIA Security+ (`SY0-701`)** | Nền tảng tổng quát Security và vượt vòng lọc HR | Phiên bản hiện hành | Tier 2 |
| 45 | **CKS (Certified Kubernetes Security Specialist)** | Thi thực hành 100% hardening Kubernetes, supply chain và runtime | Chuẩn vàng Cloud-Native DevSecOps (yêu cầu CKA) | Tier 2 |
| 46 | **IPA 情報処理安全確保支援士 (RISS / SC)** | Chứng chỉ quốc gia Nhật Bản về an toàn thông tin | Giá trị cao tại thị trường doanh nghiệp Nhật ([IPA SC Exam](https://www.ipa.go.jp/shiken/kubun/sc.html)) | Tier 2 |
| 47 | **OSWE và ISC2 CCSP** | Đọc code tìm lỗ hổng cấp chuyên gia (OSWE) và kiến trúc quản trị Cloud (CCSP) | Mục tiêu dài hạn năm 2–3 | Tier 3 |

# Cấu trúc Chứng chỉ Security trọng tâm (Cập nhật 2026)

> [!NOTE]
> Tổng hợp phạm vi ôn thi cập nhật cuối năm 2026 dùng cho chế độ **Exam Prep** trong skill `security_mentor_drill`. Luôn đối chiếu lại Exam Guide chính thức mới nhất trước ngày đăng ký thi.

---

## 1. AWS Certified Security – Specialty (`SCS-C03`)

- **Trạng thái:** Phiên bản chính thức hiện hành từ **02/12/2025** (`SCS-C02` đã ngừng thi từ 01/12/2025).
- **Nguồn chính thức:** [AWS Certified Security - Specialty](https://aws.amazon.com/certification/certified-security-specialty/)
- **Điểm cập nhật trọng tâm của `SCS-C03`:**
  - Tăng mạnh tỷ trọng **Identity and Access Management (IAM)**, IAM Identity Center, Organizations SCP/RCP và IAM Access Analyzer.
  - Tách bạch rõ hơn mảng **Threat Detection** và **Incident Response** (Security Hub hợp nhất, Security Hub CSPM, GuardDuty Runtime Monitoring, Inspector, AWS Security Incident Response).
  - Bổ sung bảo mật **Generative AI và Machine Learning** trên AWS (Amazon Bedrock Guardrails, Amazon Q, Amazon SageMaker AI, bảo vệ dữ liệu huấn luyện và inference).
  - Bổ sung dạng câu hỏi mới như matching và sorting bên cạnh trắc nghiệm chọn 1 hoặc nhiều đáp án.

---

## 2. PortSwigger Burp Suite Certified Practitioner (`BSCP`)

- **Hình thức:** Thi thực hành 100% trực tiếp trên môi trường ứng dụng web giả lập, yêu cầu tìm và khai thác chuỗi lỗ hổng để lấy chứng cứ.
- **Nguồn luyện miễn phí:** [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- **Nhóm bài trọng tâm cho AppSec Engineer:**
  - Access Control (IDOR, Privilege Escalation), Authentication, JWT Attacks, OAuth 2.0 Vulnerabilities.
  - SQL Injection, XSS, CSRF, CORS, SSRF, Path Traversal, File Upload, Server-Side Template Injection (SSTI), Insecure Deserialization, Race Conditions và Web Cache Poisoning.

---

## 3. Certified Kubernetes Security Specialist (`CKS`)

- **Điều kiện tiên quyết:** Yêu cầu có chứng chỉ **CKA** (Certified Kubernetes Administrator) còn hiệu lực.
- **Hình thức:** Thi thực hành 100% trên dòng lệnh (`kubectl`, kube-bench, Trivy, Falco, AppArmor/Seccomp).
- **6 miền kiến thức chính:**
  - Cluster Setup (NetworkPolicy, Ingress TLS, CIS Benchmark).
  - Cluster Hardening (RBAC tối thiểu, ServiceAccount, API Server).
  - System Hardening (OS footprint, kernel hardening, least privilege).
  - Minimize Microservice Vulnerabilities (Pod Security Standards, Secrets, OPA/Kyverno, container sandboxing).
  - Supply Chain Security (Image signing, base image footprint, static analysis YAML/Dockerfile, Trivy scan).
  - Monitoring, Logging và Runtime Security (Falco, Kubernetes Audit Logs, Immutability).

---

## 4. CompTIA Security+ (`SY0-701`)

- **Vai trò:** Chuẩn hóa nền tảng thuật ngữ bảo mật tổng quát và vượt bộ lọc tuyển dụng quốc tế.
- **5 miền kiến thức:** General Security Concepts, Threats/Vulnerabilities/Mitigations, Security Architecture, Security Operations và Security Program Management/Oversight.

---

## 5. IPA 情報処理安全確保支援士 (`RISS / SC` — Thị trường Nhật Bản)

- **Nguồn chính thức:** [IPA Information Security Specialist Exam](https://www.ipa.go.jp/shiken/kubun/sc.html)
- **Vai trò:** Chứng chỉ quốc gia uy tín nhất tại Nhật Bản về an toàn thông tin, rất mạnh khi làm việc với doanh nghiệp Nhật, tài chính, SIer và tư vấn.
- **Đặc thù ôn thi:**
  - Kết hợp trắc nghiệm kiến thức nền (buổi sáng) và bài tự luận phân tích tình huống thực tế về kiến trúc mạng, Web AppSec, quản lý xác thực, nhật ký điều tra sự cố và quy trình phát triển an toàn (buổi chiều).
  - Kiến thức thực chiến từ lộ trình 36 chuyên đề (đặc biệt Tầng 1–5) hỗ trợ trực tiếp cho phần phân tích tình huống buổi chiều.

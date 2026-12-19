# Cấu trúc chứng chỉ Security 2026

> [!NOTE]
> Tổng hợp phạm vi ôn thi cập nhật cuối năm 2026 dùng cho chế độ **Exam Prep** trong skill `security_mentor_drill`. Luôn đối chiếu lại Exam Guide chính thức trước ngày đăng ký thi.

---

## 1. AWS Certified Security – Specialty (`SCS-C03`)

- **Trạng thái:** Phiên bản chính thức hiện hành từ **02/12/2025** (`SCS-C02` ngừng thi từ 01/12/2025).
- **Nguồn chính thức:** [AWS Certified Security - Specialty](https://aws.amazon.com/certification/certified-security-specialty/)
- **Điểm cập nhật trọng tâm của `SCS-C03`:**
  - Tăng tỷ trọng **IAM**, IAM Identity Center, Organizations SCP/RCP, IAM Access Analyzer.
  - Tách bạch rõ mảng **Threat Detection** với **Incident Response** (AWS Security Hub hợp nhất, Security Hub CSPM, GuardDuty Runtime Monitoring, Inspector, AWS Security Incident Response).
  - Bổ sung bảo mật **Generative AI** trên AWS (Amazon Bedrock Guardrails, Amazon Q, Amazon SageMaker AI).
  - Bổ sung dạng câu hỏi mới (matching, sorting) bên cạnh trắc nghiệm truyền thống.

---

## 2. PortSwigger Burp Suite Certified Practitioner (`BSCP`)

- **Hình thức:** Thi thực hành 100% tìm khai thác chuỗi lỗ hổng trực tiếp trên ứng dụng web giả lập.
- **Nguồn luyện miễn phí:** [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- **Nhóm bài trọng tâm:**
  - Access Control (IDOR, Privilege Escalation), Authentication, JWT, OAuth 2.0.
  - SQL Injection, XSS, CSRF, CORS, SSRF, Path Traversal, File Upload, SSTI, Deserialization, Race Conditions, Web Cache Poisoning.

---

## 3. Certified Kubernetes Security Specialist (`CKS`)

- **Điều kiện tiên quyết:** Có chứng chỉ **CKA** còn hiệu lực.
- **Hình thức:** Thi thực hành 100% trên dòng lệnh (`kubectl`, kube-bench, Trivy, Falco, AppArmor/Seccomp).
- **6 miền kiến thức:**
  - Cluster Setup (NetworkPolicy, Ingress TLS, CIS Benchmark).
  - Cluster Hardening (RBAC tối thiểu, ServiceAccount, API Server).
  - System Hardening (OS footprint, kernel hardening, least privilege).
  - Minimize Microservice Vulnerabilities (Pod Security Standards, Secrets, OPA/Kyverno).
  - Supply Chain Security (Image signing, base image footprint, static analysis YAML/Dockerfile, Trivy).
  - Runtime Security (Falco, Kubernetes Audit Logs, Immutability).

---

## 4. CompTIA Security+ (`SY0-701`)

- **Vai trò:** Chuẩn hóa thuật ngữ bảo mật nền tổng quát, vượt bộ lọc tuyển dụng quốc tế.
- **5 miền kiến thức:** General Security Concepts, Threats/Vulnerabilities/Mitigations, Security Architecture, Security Operations, Security Program Management.

---

## 5. IPA 情報処理安全確保支援士 (`RISS / SC`)

- **Nguồn chính thức:** [IPA Information Security Specialist Exam](https://www.ipa.go.jp/shiken/kubun/sc.html)
- **Vai trò:** Chứng chỉ quốc gia uy tín nhất tại Nhật Bản về an toàn thông tin, rất mạnh với doanh nghiệp Nhật, tài chính, SIer, tư vấn.
- **Đặc thù ôn thi:**
  - Trắc nghiệm kiến thức nền (buổi sáng) kết hợp tự luận phân tích tình huống kiến trúc, Web AppSec, xác thực, điều tra log, quy trình SDLC an toàn (buổi chiều).
  - Nội dung Chương 1 đến Chương 6 trong `security_roadmap.md` phục vụ trực tiếp cho phần phân tích tình huống buổi chiều.

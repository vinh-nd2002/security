# Bảng theo dõi Portfolio thực chiến và Tiến độ Reskill

> File này lưu lại toàn bộ bằng chứng thực hành cụ thể (Lab, Custom Rules, Threat Model, DevSecOps Pipeline, Pilot dự án và Chứng chỉ) để đo tiến bộ thực tế, báo cáo định kỳ cho sếp và xây dựng hồ sơ AppSec / DevSecOps Engineer.

---

## 1. Mục tiêu Reskill theo cột mốc

- **Mốc 1 (Tháng 1–2):**
  - Hoàn thành 30+ bài lab trên PortSwigger Web Security Academy (Access Control, SQLi, XSS, SSRF, Auth, JWT, CORS).
  - Hoàn thành tối thiểu 4 Local Docker Labs trong `labs/` kèm đối chiếu Vulnerable vs Secure Code.
  - Thực hiện xong 1 dự án pilot tích hợp Secret Scanning + SAST + SCA ở chế độ cảnh báo (`Warn`) trên 1 repository mẫu hoặc nội bộ.
- **Mốc 2 (Tháng 3–5):**
  - Tự viết và hoàn thiện 1 bản Threat Model (DFD + STRIDE-A + Mitigations) cho hệ thống Web/AWS thực tế.
  - Tự viết bộ tối thiểu 5 Custom Semgrep Rules (kèm testcase `ruleid:` / `ok:`) chặn các lỗi phổ biến trên Node.js/TypeScript.
  - Dựng hoàn chỉnh DevSecOps GitHub Actions Pipeline (Gitleaks + Semgrep + Trivy + Checkov + SBOM + OWASP ZAP + SARIF/DefectDojo).
- **Mốc 3 (Tháng 6–12):**
  - Đạt chứng chỉ **`AWS Certified Security – Specialty (SCS-C03)`**.
  - Hoàn thành kiểm toán bảo mật IAM, Multi-Account và Detection Pipeline (Security Hub + GuardDuty + Inspector) trên môi trường AWS mẫu.
  - Hoàn thành ít nhất 1 bài đánh giá và hardening ứng dụng AI/LLM (OWASP LLM + Agentic `ASI01`–`ASI10` + Promptfoo).

---

## 2. Theo dõi bài thực hành và Sandbox

| # | Nguồn / Tên Lab | Chuyên đề liên quan | Kỹ năng đã kiểm chứng | Trạng thái | Ghi chú / Link nội bộ |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Local Lab: Broken Access Control (IDOR / BOLA) | `05_broken_access_control_idor_bfla` | Exploit → Detect → Fix → Semgrep rule | Chưa làm | `labs/` |
| 2 | Local Lab: SSRF và Bảo vệ IMDSv2 | `06_ssrf_and_cloud_metadata` | Exploit → Allowlist → Cloud hardening | Chưa làm | `labs/` |
| 3 | Local Lab: SQLi / NoSQLi và Parameterized Query | `07_injection_sqli_nosqli_cmdi` | Exploit → Taint rule → Unit test | Chưa làm | `labs/` |
| 4 | Local Lab: JWT / OAuth2 Auth Flaws | `02_auth_session_jwt_oauth2` | Burp Suite → Token verification fix | Chưa làm | `labs/` |
| 5 | PortSwigger Web Security Academy (Access Control, Auth, SQLi, XSS, SSRF) | Tầng 1–2 | Manual testing bằng Burp Suite | 0 / 30 labs | `memo/` |
| 6 | OWASP Juice Shop / crAPI | Tầng 2 | API Security Top 10:2023 | Chưa làm | `memo/` |

---

## 3. Tài sản kỹ thuật tự xây dựng (Dùng làm bằng chứng cho sếp và CV)

| Hạng mục | Mô tả sản phẩm | Đường dẫn lưu trữ | Trạng thái |
| :--- | :--- | :--- | :--- |
| **Threat Model thực chiến #1** | DFD Mermaid + bảng STRIDE-A + ánh xạ ASVS 5.0 cho hệ thống Web/API trên AWS | `memo/threat-models/` | Chưa làm |
| **Bộ Custom Semgrep Rules** | 5+ rules phát hiện lỗ hổng Node.js/TypeScript kèm file test `ruleid:` / `ok:` | `labs/semgrep-rules/` | Chưa làm |
| **Template DevSecOps Pipeline** | GitHub Actions hoàn chỉnh: Gitleaks + Semgrep + Trivy + Checkov + SBOM + ZAP | `templates/devsecops_github_actions.yml` | Đã có bản mẫu |
| **Báo cáo Code Audit thực chiến** | Báo cáo review PR/Repo theo quy trình 5 pha có xác minh chống False Positive | `memo/audits/` | Chưa làm |
| **Dự án Pilot tại công ty** | Báo cáo trước và sau khi áp dụng DevSecOps scan ở chế độ `Warn` trên 1 repo nội bộ | `memo/company-pilot/` | Chưa làm |
| **AI AppSec Evaluation** | Cấu hình kiểm thử Promptfoo và đánh giá rủi ro `ASI01`–`ASI10` | `labs/ai-security/` | Chưa làm |

---

## 4. Theo dõi tiến độ Chứng chỉ

| Chứng chỉ | Mục tiêu thời gian | Tiến độ học và luyện đề | Trạng thái |
| :--- | :--- | :--- | :--- |
| **AWS Certified Security – Specialty (`SCS-C03`)** | Tháng 6–9 | Chưa bắt đầu (lưu ý dùng bộ đề chuẩn `SCS-C03`, không dùng `SCS-C02` đã nghỉ hưu) | Chưa thi |
| **PortSwigger BSCP** | Tháng 6–10 | 0% PortSwigger Academy Apprentice/Practitioner labs | Chưa thi |
| **CKS (Kubernetes Security)** | Tháng 10–15 | Phụ thuộc nhu cầu Kubernetes/EKS của dự án | Dự phòng |
| **IPA 情報処理安全確保支援士 (RISS / SC)** | Tùy thị trường Nhật | Đánh giá nhu cầu với công ty | Dự phòng |

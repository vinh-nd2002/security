# Bảng theo dõi Portfolio thực chiến

> Lưu lại toàn bộ bằng chứng thực hành cụ thể (Lab, Custom Semgrep Rules, Threat Model, DevSecOps Pipeline, Pilot công ty, Chứng chỉ) để đo tiến bộ thực tế, báo cáo định kỳ cho sếp cùng xây dựng hồ sơ AppSec / DevSecOps.

---

## 1. Mục tiêu Reskill theo cột mốc

- **Mốc 1 (Tháng 1–2):**
  - Hoàn thành Chương 1 (`01_web_foundation/`) cùng các bài cốt lõi Chương 2 (`02_app_vulnerabilities/`).
  - Hoàn thành 30+ bài lab trên PortSwigger Web Security Academy (Access Control, SQLi, XSS, SSRF, Auth, JWT, CORS).
  - Hoàn thành dự án pilot gắn Secret Scanning + SAST + SCA ở chế độ cảnh báo (`Warn`) trên 1 repository nội bộ.
- **Mốc 2 (Tháng 3–5):**
  - Hoàn thành Chương 3 (`03_appsec_process/`) cùng Chương 4 (`04_devsecops/`).
  - Tự viết 1 bản Threat Model (DFD + STRIDE-A) cho hệ thống Web/AWS thực tế.
  - Tự viết bộ tối thiểu 5 Custom Semgrep Rules (kèm file test `ruleid:` / `ok:`) cho Node.js/TypeScript.
- **Mốc 3 (Tháng 6–12):**
  - Hoàn thành Chương 5 (`05_container_security/`), Chương 6 (`06_aws_security/`) cùng Chương 7 (`07_ai_security/`).
  - Đạt chứng chỉ **`AWS Certified Security – Specialty (SCS-C03)`**.
  - Thực hiện 1 bài đánh giá bảo mật ứng dụng AI/LLM kèm kiểm thử Promptfoo.

---

## 2. Tiến độ bài thực hành

| # | Bài thực hành | Chương liên quan | Kỹ năng kiểm chứng | Trạng thái | Đường dẫn |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Local Lab: HTTP, Cookie, JWT, CORS | `01_web_foundation/05_labs.md` | Quan sát HTTP bằng Burp Suite | Chưa làm | `labs/` |
| 2 | Local Lab: Access Control (BOLA / IDOR) | `02_app_vulnerabilities/09_labs.md` | Exploit → Detect → Fix → Semgrep | Chưa làm | `labs/` |
| 3 | Local Lab: SSRF trên Node.js | `02_app_vulnerabilities/09_labs.md` | Exploit → Allowlist → IMDSv2 | Chưa làm | `labs/` |
| 4 | Local Lab: SQL Injection | `02_app_vulnerabilities/09_labs.md` | Exploit → Parameterized Query | Chưa làm | `labs/` |
| 5 | PortSwigger Web Security Academy | Chương 1–2 | Manual testing bằng Burp Suite | 0 / 30 labs | `memo/portswigger/` |
| 6 | DevSecOps Pipeline mẫu | `04_devsecops/07_labs.md` | Gitleaks + Semgrep + Trivy Pass/Fail | Chưa làm | `templates/devsecops_github_actions.yml` |

---

## 3. Tài sản kỹ thuật tự xây dựng

| Hạng mục | Mô tả sản phẩm | Đường dẫn lưu trữ | Trạng thái |
| :--- | :--- | :--- | :--- |
| **Threat Model thực chiến #1** | DFD Mermaid + bảng STRIDE-A + ánh xạ ASVS 5.0 cho hệ thống Web/AWS | `memo/threat-models/` | Chưa làm |
| **Bộ Custom Semgrep Rules** | 5+ rules phát hiện lỗ hổng Node.js/TypeScript kèm file test `ruleid:` / `ok:` | `labs/semgrep-rules/` | Chưa làm |
| **Template DevSecOps Pipeline** | GitHub Actions hoàn chỉnh: Gitleaks + Semgrep + Trivy + SBOM | `templates/devsecops_github_actions.yml` | Đã có bản mẫu |
| **Báo cáo Code Audit thực chiến** | Báo cáo review PR/Repo theo quy trình 5 pha lọc False Positive | `memo/audits/` | Chưa làm |
| **Dự án Pilot tại công ty** | Báo cáo áp dụng DevSecOps scan chế độ `Warn` trên 1 repo nội bộ | `memo/company-pilot/` | Chưa làm |
| **Bộ test Promptfoo** | Kiểm thử chống Prompt Injection cho ứng dụng LLM mẫu | `labs/ai-security/` | Chưa làm |

---

## 4. Tiến độ Chứng chỉ

| Chứng chỉ | Mục tiêu thời gian | Ghi chú chuẩn bị | Trạng thái |
| :--- | :--- | :--- | :--- |
| **AWS Certified Security – Specialty (`SCS-C03`)** | Tháng 6–9 | Dùng đúng khung đề `SCS-C03` hiện hành (không dùng `SCS-C02`) | Chưa thi |
| **PortSwigger BSCP** | Tháng 6–10 | Luyện trọn bộ Apprentice/Practitioner trên PortSwigger Academy | Chưa thi |
| **CKS (Kubernetes Security)** | Tháng 10–15 | Phụ thuộc nhu cầu Kubernetes/EKS thực tế | Dự phòng |
| **IPA 情報処理安全確保支援士 (`RISS / SC`)** | Tùy thị trường Nhật | Trao đổi chế độ hỗ trợ chứng chỉ với công ty | Dự phòng |

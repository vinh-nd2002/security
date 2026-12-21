# Bảng theo dõi tiến độ học AppSec

> Theo dõi tiến độ hoàn thiện toàn bộ **7 tuần tài liệu học tập kèm bài tập thực hành thiết kế mới (24 session / 53 file Markdown)** trong `output/` cùng các tài sản kỹ thuật tự xây dựng và lộ trình chứng chỉ nghề nghiệp.

---

## 1. Tiến độ tài liệu lý thuyết 7 tuần (`output/`)

| Tuần | Thư mục `output/` | Session lý thuyết | Số file mục tiêu | Trạng thái |
| :--- | :--- | :--- | :--- | :--- |
| **Tuần 1** | `output/week_01_foundations/` | `S01` Secure Design, `S02` Web Basics, `S03` Cryptography, `S04` Injection | 19 file | Đã hoàn thành (19/19 file) |
| **Tuần 2** | `output/week_02_web_vulnerabilities/` | `S06` Browser-Side, `S07` Server-Side, `S08` Authorization, `S09` Authentication | 12 file | Chưa viết lại |
| **Tuần 3** | `output/week_03_api_ai_threat_modeling/` | `S11` API Security, `S12` LLM Security, `S13` Agentic AI, `S14` Threat Modeling | 7 file | Chưa viết |
| **Tuần 4** | `output/week_04_code_review_pentest/` | `S16` Secure Code Review (4 ngôn ngữ), `S17` SAST/Codex Security, `S18` Pentest Method | 6 file | Chưa viết |
| **Tuần 5** | `output/week_05_devsecops/` | `S21` DevSecOps CI/CD, `S22` Pipeline Scanners, `S23` Supply Chain, `S24` Containers/K8s | 6 file | Chưa viết |
| **Tuần 6** | `output/week_06_cloud_vuln_management/` | `S26` Cloud/IaC/Vault/OIDC, `S27` Vuln Mgmt, `S28` Triage, `S29` Communication | 6 file | Chưa viết |
| **Tuần 7** | `output/week_07_appsec_role/` | `S31` AppSec Engineer Role, Compliance/Privacy, AI Governance | 3 file | Chưa viết |

---

## 2. Tài sản kỹ thuật tự xây dựng

| Hạng mục | Mô tả sản phẩm | Đường dẫn lưu trữ | Trạng thái |
| :--- | :--- | :--- | :--- |
| **Hệ thống 11 Security Skills** | Phủ trọn 24 session lý thuyết AppSec Training cùng chuẩn chính thống cuối 2026 | `.agents/skills/` | Đã hoàn thiện |
| **Local Docker Labs (`127.0.0.1`)** | Chuỗi lab `app-vulnerable` đối chiếu `app-fixed` kèm automated security tests | `labs/` | Chưa làm |
| **Bộ Custom Semgrep Rules** | Custom rules cho Node.js/Java/Python/Go kèm file test `ruleid:` / `ok:` | `labs/semgrep-rules/` | Chưa làm |
| **Template DevSecOps Pipeline** | GitHub Actions / GitLab CI hoàn chỉnh: Gitleaks + Semgrep + Trivy + SBOM | `templates/devsecops_github_actions.yml` | Đã có bản mẫu |
| **Threat Model thực chiến** | DFD Mermaid + bảng STRIDE-A + ánh xạ ASVS `v5.0.0` | `memo/threat-models/` | Chưa làm |
| **Bộ test Promptfoo** | Kiểm thử chống Prompt Injection cho ứng dụng LLM mẫu | `labs/ai-security/` | Chưa làm |

---

## 3. Tiến độ Chứng chỉ nghề nghiệp

| Chứng chỉ | Mục tiêu thời gian | Ghi chú chuẩn bị | Trạng thái |
| :--- | :--- | :--- | :--- |
| **AWS Certified Security – Specialty (`SCS-C03`)** | Tháng 6–9 | Dùng đúng khung `SCS-C03` hiện hành (không dùng `SCS-C02`) | Chưa thi |
| **PortSwigger BSCP** | Tháng 6–10 | Luyện trọn bộ Apprentice/Practitioner trên PortSwigger Academy | Chưa thi |
| **CKS (Kubernetes Security)** | Tháng 10–15 | Phụ thuộc nhu cầu Kubernetes/EKS thực tế | Dự phòng |
| **IPA 情報処理安全確保支援士 (`RISS / SC`)** | Tùy thị trường Nhật | Trao đổi chế độ hỗ trợ chứng chỉ với công ty | Dự phòng |

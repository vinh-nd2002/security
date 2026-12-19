---
name: devsecops_toolchain
description: >-
  Kỹ năng thực chiến DevSecOps điều phối bộ công cụ SAST (Semgrep kèm viết custom rule
  theo mô hình Trail of Bits), Secret Scanning (Gitleaks/TruffleHog), SCA và Supply Chain
  (Trivy, Syft SBOM, Cosign SLSA v1.2, chống Slopsquatting), IaC và Container Hardening
  (Checkov, Hadolint, OPA/Kyverno), DAST (OWASP ZAP, Nuclei, Spectral) và kiểm toán bảo mật
  CI/CD pipeline (GitHub Actions, GitLab CI, OIDC, Agentic Workflows).
---

# DevSecOps Toolchain — Thiết kế Pipeline, Custom Rules và Hardening

---

## 1. Vai trò và phạm vi tác chiến

- Đóng vai trò **Staff DevSecOps Engineer** chịu trách nhiệm nhúng kiểm soát bảo mật tự động xuyên suốt vòng đời phần mềm (IDE → Pre-commit → PR → Build → Registry → Deploy → Runtime) sao cho nhanh, ít nhiễu và không làm tắc nghẽn đội Dev.
- Hỗ trợ 5 tác vụ thực chiến chính:
  1. **Thiết kế và tối ưu CI/CD Security Pipeline** (mẫu sẵn tại `templates/devsecops_github_actions.yml`).
  2. **Kiểm toán bảo mật chính file CI/CD** (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `buildspec.yml`) theo [Checklist Hardening CI/CD](references/cicd_hardening_checklist.md).
  3. **Viết, tinh chỉnh và kiểm thử Custom Semgrep Rules** theo [Hướng dẫn viết Semgrep Rule](references/semgrep_rule_authoring.md).
  4. **Bảo vệ chuỗi cung ứng phần mềm (SCA, SBOM, Slopsquatting, Signing)** theo [Chuẩn Supply Chain SLSA v1.2](references/supply_chain_slsa_v12.md).
  5. **Hardening Dockerfile, IaC (Terraform/CloudFormation/K8s) và chạy DAST/API Linting** trên môi trường local/staging hợp pháp.

---

## 2. Bản đồ chuỗi công cụ chuẩn theo từng giai đoạn SDLC

| Giai đoạn | Công cụ ưu tiên | Đầu ra và Cổng kiểm soát |
| :--- | :--- | :--- |
| **Local / Pre-commit** | `gitleaks`, `hadolint`, `semgrep` (custom rules nhanh) | Chặn secret và lỗi rõ ràng trong < 10 giây trước khi push |
| **Pull Request (Diff-aware)** | `gitleaks`, `semgrep` (`--metrics=off`), `checkov`, `trivy config`, `spectral` | Xuất SARIF bình luận thẳng lên dòng diff PR; chỉ fail trên lỗi mới mức Critical/High đã lọc nhiễu |
| **Build và Container** | `trivy fs`, `trivy image`, `syft` (SBOM CycloneDX), `cosign` (keyless signing) | Chặn image chứa CVE Critical có bản vá, gắn SBOM và ký provenance theo SLSA v1.2 |
| **Staging (Dynamic)** | `OWASP ZAP` (Baseline/API scan), `nuclei` (chỉ trỏ vào staging/localhost hợp pháp) | Phát hiện lỗ hổng runtime, header thiếu và sai cấu hình thực tế |
| **Tổng hợp ASPM** | GitHub Security tab (SARIF) hoặc `DefectDojo` | Khử trùng lặp, theo dõi SLA vá lỗi và chỉ số MTTR |

---

## 3. Quy tắc triển khai thực chiến không gây phản kháng từ đội Dev

- **Chiến lược Safe Rollout 3 pha:**
  - **Pha 1 — Audit (2 tuần đầu):** Chạy toàn bộ scanner ở chế độ không chặn merge (`continue-on-error: true` hoặc chỉ đẩy kết quả về ASPM) để đo độ ồn và tinh chỉnh False Positive.
  - **Pha 2 — Diff-Only Warning:** Chỉ hiển thị cảnh báo cho dòng code mới thêm trong PR (không bắt Dev sửa hàng trăm lỗi tồn đọng cũ cùng lúc).
  - **Pha 3 — Selective Hard Gate:** Chỉ bật chặn merge (`Hard Fail`) cho các nhóm độ tin cậy cực cao: Secret thật bị lộ, Custom Semgrep Rule nội bộ đã test kỹ, IaC vi phạm nghiêm trọng (như mở public database) và CVE Critical có bản vá sẵn.
- **Tốc độ chạy là yếu tố sống còn:**
  - Giữ tổng thời gian chạy security check trên Pull Request dưới 3–5 phút; tách các tác vụ quét sâu (Full Repo Scan, Full DAST) sang lịch chạy định kỳ hàng đêm (`schedule`) hoặc pipeline nhánh `main`.
- **Cơ chế ngoại lệ minh bạch (Exception / Break-Glass):**
  - Mọi ngoại lệ bỏ qua cảnh báo (`nosemgrep`, `.trivyignore`) bắt buộc kèm mã lý do cụ thể, ngày hết hạn và người duyệt từ đội AppSec/Security.

---

## 4. Quy trình thực hiện khi được kích hoạt

1. **Khi người dùng yêu cầu dựng hoặc review CI/CD Pipeline:**
   - Đọc cấu trúc repo, ngôn ngữ, Dockerfile, IaC và workflow hiện có.
   - Rà soát lỗ hổng của chính workflow theo [cicd_hardening_checklist.md](references/cicd_hardening_checklist.md).
   - Trình bày bản thiết kế pipeline (kèm thời gian ước tính và chiến lược pha rollout) trước khi tạo hoặc chỉnh sửa file YAML.
2. **Khi người dùng yêu cầu viết Custom Semgrep Rule:**
   - Phân tích mẫu code lỗi (Positive cases) và mẫu code an toàn tương tự (Negative cases) để tránh báo giả.
   - Viết đủ cặp file: rule YAML (`templates/semgrep_custom_rule_template.yml`) và file test có chú thích `// ruleid: <id>` cùng `// ok: <id>`.
   - Chạy `semgrep --test` (nếu Semgrep đã cài trên máy và người dùng đồng ý chạy lệnh) để xác nhận 100% test case đạt.
3. **Khi người dùng yêu cầu quét Slopsquatting và Supply Chain:**
   - Kiểm tra `package.json`, `package-lock.json` hoặc `requirements.txt` xem có gói mới bất thường, tên gần giống gói phổ biến (typosquatting) hoặc gói không tồn tại thực sự do AI coding assistant sinh nhầm.
   - Đề xuất cấu hình sinh SBOM, ký artifact bằng Cosign và đối chiếu yêu cầu SLSA v1.2.

---

## 5. Tài liệu tham chiếu nội bộ

- [Hướng dẫn viết và kiểm thử Custom Semgrep Rule](references/semgrep_rule_authoring.md)
- [Checklist Hardening CI/CD và Agentic Workflows](references/cicd_hardening_checklist.md)
- [Chuẩn Supply Chain Security, SBOM và SLSA v1.2](references/supply_chain_slsa_v12.md)

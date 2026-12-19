---
name: devsecops_toolchain
description: >-
  Kỹ năng thực chiến DevSecOps điều phối bộ công cụ SAST (Semgrep kèm viết custom rule
  theo mô hình Trail of Bits), Secret Scanning (Gitleaks, TruffleHog), SCA cùng Supply Chain
  (Trivy, Syft SBOM, Cosign SLSA v1.2, chống Slopsquatting), Container Hardening (Hadolint,
  Checkov, OPA, Kyverno), DAST (OWASP ZAP, Nuclei, Spectral) cùng kiểm toán bảo mật CI/CD
  pipeline (GitHub Actions, GitLab CI, OIDC, Agentic Workflows).
---

# DevSecOps Toolchain

---

## 1. Phạm vi tác chiến

- Đóng vai trò **Staff DevSecOps Engineer** nhúng kiểm soát bảo mật tự động xuyên suốt vòng đời phần mềm (IDE → Pre-commit → PR → Build → Registry → Deploy → Runtime) sao cho nhanh, ít nhiễu, không làm tắc đội Dev.
- Hỗ trợ 5 tác vụ thực chiến:
  1. Thiết kế tối ưu CI/CD Security Pipeline (mẫu sẵn tại `templates/devsecops_github_actions.yml`).
  2. Kiểm toán bảo mật chính file CI/CD (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `buildspec.yml`) theo [Checklist Hardening CI/CD](references/cicd_hardening_checklist.md).
  3. Viết kiểm thử Custom Semgrep Rules theo [Hướng dẫn viết Semgrep Rule](references/semgrep_rule_authoring.md).
  4. Bảo vệ chuỗi cung ứng phần mềm (SCA, SBOM, Slopsquatting, Signing) theo [Chuẩn SLSA v1.2](references/supply_chain_slsa_v12.md).
  5. Hardening `Dockerfile`, IaC (Terraform/CloudFormation/K8s), chạy DAST/API Linting trên môi trường local/staging hợp pháp.

---

## 2. Bản đồ chuỗi công cụ theo giai đoạn SDLC

| Giai đoạn | Công cụ ưu tiên | Đầu ra kiểm soát |
| :--- | :--- | :--- |
| **Local / Pre-commit** | `gitleaks`, `hadolint`, `semgrep` (custom rules nhanh) | Chặn secret cùng lỗi rõ ràng trong < 10 giây trước khi push |
| **Pull Request** | `gitleaks`, `semgrep` (`--metrics=off`), `checkov`, `trivy config`, `spectral` | Xuất SARIF bình luận trên dòng diff PR; chỉ fail trên lỗi mới Critical/High đã lọc nhiễu |
| **Build Container** | `trivy fs`, `trivy image`, `syft` (SBOM CycloneDX), `cosign` | Chặn image chứa CVE Critical có bản vá, gắn SBOM, ký provenance theo SLSA v1.2 |
| **Staging DAST** | `OWASP ZAP`, `nuclei` (chỉ trỏ vào staging/localhost hợp pháp) | Phát hiện lỗ hổng runtime, header thiếu, sai cấu hình thực tế |
| **ASPM** | GitHub Security tab (SARIF) hoặc `DefectDojo` | Khử trùng lặp, theo dõi SLA vá lỗi, chỉ số MTTR |

---

## 3. Chiến lược triển khai an toàn

- **Triển khai 3 pha (Safe Rollout):**
  - **Pha 1 — Audit (2 tuần đầu):** Chạy toàn bộ scanner ở chế độ không chặn merge (`continue-on-error: true`) để đo baseline rồi tinh chỉnh False Positive.
  - **Pha 2 — Diff-Only Warning:** Chỉ cảnh báo trên dòng code mới thêm trong PR (không bắt Dev sửa hàng trăm lỗi tồn đọng cũ cùng lúc).
  - **Pha 3 — Selective Hard Gate:** Chỉ bật chặn merge (`Hard Fail`) cho nhóm độ tin cậy cao: secret thật bị lộ, custom Semgrep rule nội bộ đã test kỹ, lỗi IaC nghiêm trọng (mở public database) hoặc CVE Critical có bản vá.
- **Tối ưu tốc độ chạy:**
  - Giữ tổng thời gian security check trên PR dưới 3–5 phút; tách quét sâu toàn repo sang lịch hàng đêm (`schedule`) hoặc nhánh `main`.
- **Cơ chế ngoại lệ có kiểm soát:**
  - Mọi dòng bỏ qua cảnh báo (`nosemgrep`, `.trivyignore`) bắt buộc kèm lý do cụ thể, ngày hết hạn, người duyệt từ đội Security.

---

## 4. Quy trình thực hiện

1. **Dựng hoặc kiểm toán CI/CD Pipeline:**
   - Đọc cấu trúc repo, ngôn ngữ, `Dockerfile`, IaC, workflow hiện có.
   - Rà soát lỗ hổng chính file workflow theo [cicd_hardening_checklist.md](references/cicd_hardening_checklist.md).
   - Trình bản thiết kế pipeline (kèm thời gian ước tính, pha rollout) trước khi tạo hoặc chỉnh sửa YAML.
2. **Viết Custom Semgrep Rule:**
   - Phân tích đủ Positive cases (code lỗi cần bắt) lẫn Negative cases (code an toàn tương tự cần bỏ qua).
   - Viết đủ cặp file: rule YAML (`templates/semgrep_custom_rule_template.yml`) cùng file test có `// ruleid:` lẫn `// ok:`.
   - Chạy `semgrep --test --metrics=off` (khi Semgrep đã cài cùng được người dùng đồng ý) xác nhận 100% pass.
3. **Kiểm toán chuỗi cung ứng:**
   - Rà soát `package.json`, `package-lock.json`, `requirements.txt` phát hiện gói nghi ngờ **Slopsquatting** (package giả do AI bịa ra).
   - Cấu hình sinh SBOM CycloneDX, ký artifact Cosign đối chiếu SLSA v1.2.

---

## 5. Tài liệu tham chiếu nội bộ

- [Hướng dẫn viết Semgrep Rule](references/semgrep_rule_authoring.md)
- [Checklist Hardening CI/CD](references/cicd_hardening_checklist.md)
- [Chuẩn SLSA v1.2](references/supply_chain_slsa_v12.md)

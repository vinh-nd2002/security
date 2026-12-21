---
name: devsecops_toolchain
description: >-
  Kỹ năng thực chiến DevSecOps bao phủ trọn vẹn Session 21 đến Session 24: điều phối SAST
  (Semgrep kèm viết custom rule, CodeQL), AI PR Scan (Codex Security), Secret Scanning (Gitleaks,
  TruffleHog), SCA cùng Supply Chain (Trivy, Syft SBOM, Cosign, chống Dependency Confusion cùng
  Slopsquatting, SLSA v1.2), Container Hardening cùng Kubernetes Manifest Scanning (Hadolint,
  Checkov, OPA, Kyverno, Falco), DAST (OWASP ZAP gồm Authenticated cùng API OpenAPI scan, Nuclei,
  Spectral) và hardening CI/CD trên GitHub Actions, GitLab CI, Azure DevOps kèm OIDC.
---

# DevSecOps Toolchain

---

## 1. Phạm vi tác chiến

- Đóng vai trò **Staff DevSecOps Engineer** nhúng kiểm soát bảo mật tự động xuyên suốt vòng đời phần mềm (IDE → Pre-commit → PR → Build → Registry → Deploy → Runtime) sao cho nhanh, ít nhiễu, không làm tắc đội Dev.
- Hỗ trợ 5 tác vụ thực chiến bao phủ Session 21–24:
  1. Thiết kế tối ưu CI/CD Security Pipeline cho **GitHub Actions** (mẫu sẵn tại `templates/devsecops_github_actions.yml`), **GitLab CI** (`.gitlab-ci.yml`) và **Azure DevOps** (`azure-pipelines.yml`).
  2. Kiểm toán bảo mật chính file CI/CD theo [Checklist Hardening CI/CD](references/cicd_hardening_checklist.md), bao gồm pin third-party actions theo Commit SHA, OIDC không dùng static key và bảo mật AI PR scan (`Codex Security`).
  3. Viết kiểm thử Custom Semgrep Rules theo [Hướng dẫn viết Semgrep Rule](references/semgrep_rule_authoring.md).
  4. Bảo vệ chuỗi cung ứng phần mềm (SCA, **Dependency Confusion**, **Slopsquatting**, SBOM CycloneDX/SPDX, Cosign Signing) theo [Chuẩn SLSA v1.2](references/supply_chain_slsa_v12.md).
  5. Hardening `Dockerfile`, quét container image + **Kubernetes manifests** (Hadolint, Trivy, Checkov, OPA, Kyverno), chạy **Authenticated DAST** cùng **API OpenAPI scan** (OWASP ZAP, Nuclei, Spectral) trên môi trường local/staging hợp pháp.

---

## 2. Bản đồ chuỗi công cụ theo giai đoạn SDLC

| Giai đoạn | Công cụ ưu tiên | Đầu ra kiểm soát |
| :--- | :--- | :--- |
| **Local / Pre-commit** | `gitleaks`, `hadolint`, `semgrep` (custom rules nhanh) | Chặn secret cùng lỗi rõ ràng trong < 10 giây trước khi push |
| **Pull Request** | `gitleaks`, `semgrep` (`--metrics=off`), `Codex Security` PR scan, `checkov`, `trivy config`, `spectral` | Xuất SARIF bình luận trên dòng diff PR; xác minh bằng con người với đề xuất bản vá AI; kiểm chứng gate bằng seeded vulnerability |
| **Build Container** | `trivy fs`, `trivy image`, `syft` (SBOM CycloneDX), `cosign` | Chặn image chứa CVE Critical có bản vá, gắn SBOM, ký provenance keyless theo SLSA v1.2 |
| **Staging DAST** | `OWASP ZAP` (baseline, authenticated scan, OpenAPI scan), `nuclei` (chỉ trỏ vào localhost/staging hợp pháp) | Phát hiện lỗ hổng runtime sau đăng nhập, thiếu header, lỗi API thực tế |
| **Kubernetes / Runtime** | `trivy config`, `checkov`, `kyverno` / `opa`, `falco` | Chặn pod chạy `root`/privileged ở Admission Control, giám sát hành vi bất thường eBPF |
| **ASPM** | GitHub Security tab (SARIF) / GitLab Security Dashboard / `DefectDojo` | Khử trùng lặp, theo dõi SLA vá lỗi, chỉ số MTTR |

---

## 3. Chiến lược triển khai an toàn

- **Triển khai 3 pha (Safe Rollout):**
  - **Pha 1 — Audit (2 tuần đầu):** Chạy toàn bộ scanner ở chế độ không chặn merge (`continue-on-error: true` / `allow_failure: true`) để đo baseline rồi tinh chỉnh False Positive.
  - **Pha 2 — Diff-Only Warning:** Chỉ cảnh báo trên dòng code mới thêm trong PR (không bắt Dev sửa hàng trăm lỗi tồn đọng cũ cùng lúc).
  - **Pha 3 — Selective Hard Gate:** Chỉ bật chặn merge (`Hard Fail`) cho nhóm độ tin cậy cao: secret thật bị lộ, custom Semgrep rule nội bộ đã test kỹ, lỗi IaC nghiêm trọng (mở public database) hoặc CVE Critical có bản vá.
- **Kiểm chứng Quality Gate bằng Seeded Vulnerability:**
  - Trước khi tin tưởng một cổng CI mới, luôn thử tạo một nhánh thử nghiệm chứa 1 lỗ hổng cố ý (seeded vulnerability) xác nhận pipeline thật sự fail đúng bước và xuất đúng cảnh báo, rồi gỡ bỏ nhánh thử.
- **Tối ưu tốc độ chạy:**
  - Giữ tổng thời gian security check trên PR dưới 3–5 phút; tách quét sâu toàn repo (Active DAST, full scan) sang lịch hàng đêm (`schedule`) hoặc nhánh `main`.
- **Cơ chế ngoại lệ có kiểm soát:**
  - Mọi dòng bỏ qua cảnh báo (`nosemgrep`, `.trivyignore`) bắt buộc kèm lý do cụ thể, ngày hết hạn, người duyệt từ đội Security.

---

## 4. Quy trình thực hiện

1. **Dựng hoặc kiểm toán CI/CD Pipeline:**
   - Đọc cấu trúc repo, ngôn ngữ, `Dockerfile`, IaC, K8s manifest và file workflow hiện có.
   - Rà soát lỗ hổng chính file workflow theo [cicd_hardening_checklist.md](references/cicd_hardening_checklist.md).
   - Trình bản thiết kế pipeline (kèm thời gian ước tính, pha rollout) trước khi tạo hoặc chỉnh sửa YAML.
2. **Viết Custom Semgrep Rule:**
   - Phân tích đủ Positive cases (`// ruleid:`) lẫn Negative cases (`// ok:`).
   - Viết đủ cặp file: rule YAML (`templates/semgrep_custom_rule_template.yml`) cùng file test rồi chạy `semgrep --test --metrics=off` xác nhận 100% pass.
3. **Kiểm toán chuỗi cung ứng:**
   - Rà soát lockfile, `.npmrc`/private registry config chống **Dependency Confusion** và rà soát gói mới chống **Slopsquatting**.
   - Cấu hình sinh SBOM CycloneDX, ký artifact Cosign đối chiếu SLSA v1.2.
4. **Thiết lập Authenticated cùng API DAST:**
   - Cung cấp tài khoản test chuyên biệt cùng file OpenAPI spec (chỉ chạy trên `127.0.0.1` hoặc staging cô lập); xác minh phiên đăng nhập vẫn duy trì suốt quá trình ZAP quét để không quét nhầm mỗi trang login.

---

## 5. Tài liệu tham chiếu nội bộ

- [Hướng dẫn viết Semgrep Rule](references/semgrep_rule_authoring.md)
- [Checklist Hardening CI/CD](references/cicd_hardening_checklist.md)
- [Chuẩn SLSA v1.2](references/supply_chain_slsa_v12.md)

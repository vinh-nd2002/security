# Chuẩn Supply Chain Security, SBOM và SLSA v1.2

> [!NOTE]
> Đối chiếu theo `OWASP A03:2025 – Software Supply Chain Failures` và [SLSA v1.2](https://slsa.dev/) (phát hành 11/2025, bổ sung **Source Track** song song với **Build Track**).

---

## 1. Hai nhánh kiểm soát của SLSA v1.2

- **Source Track (Bảo vệ mã nguồn trước khi build):**
  - Kiểm soát lịch sử phiên bản bất biến trên Git, yêu cầu xác thực danh tính người commit, khóa nhánh chính và bắt buộc cơ chế hai người kiểm duyệt (two-party review) cho mọi thay đổi mã nguồn.
- **Build Track (Bảo vệ quá trình build và chứng minh nguồn gốc artifact):**
  - **Level 1:** Quá trình build tạo ra chứng từ nguồn gốc (Provenance) mô tả artifact được build từ đâu và thế nào.
  - **Level 2:** Build chạy trên nền tảng dịch vụ có quản lý (như GitHub Actions, AWS CodeBuild) và Provenance được ký xác thực.
  - **Level 3:** Nền tảng build cô lập, không thể bị giả mạo từ bên trong step build, đảm bảo Provenance không bị can thiệp.

---

## 2. Quy trình thực chiến SCA, SBOM và Artifact Signing

- **Khóa phiên bản và chống Slopsquatting:**
  - Bắt buộc commit lockfile (`package-lock.json`, `pnpm-lock.yaml`) và cài bằng `npm ci --ignore-scripts` trong môi trường kiểm tra ban đầu để chặn lifecycle script độc hại.
  - Khi duyệt PR có thêm dependency mới (đặc biệt code sinh từ AI coding assistant), kiểm tra kỹ tuổi đời package, lượt tải, kho mã nguồn chính chủ và chính tả tên gói để loại trừ **Slopsquatting** và **Typosquatting**.
- **Quét SCA kết hợp Reachability:**
  - Chạy `trivy fs` và `trivy image` với tùy chọn ưu tiên lỗ hổng có bản vá (`--ignore-unfixed` ở cổng PR, giữ đầy đủ ở báo cáo ASPM).
  - Khi có nhiều CVE, kết hợp đối chiếu **EPSS**, **CISA KEV** và kiểm tra xem ứng dụng có thực sự gọi tới hàm chứa lỗ hổng trong thư viện đó không (Reachability).
- **Sinh SBOM và Ký Image:**
  - Sinh **SBOM** chuẩn `CycloneDX` hoặc `SPDX` bằng `syft` hoặc `trivy image --format cyclonedx` cho mỗi bản release và lưu kèm artifact/registry.
  - Ký container image trên ECR/GHCR bằng **Sigstore Cosign** (keyless qua OIDC) và xác minh chữ ký tại Admission Controller (Kyverno/OPA) trước khi Kubernetes cho phép kéo image chạy.

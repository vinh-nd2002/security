# Chuẩn SLSA v1.2

> [!NOTE]
> Đối chiếu theo `OWASP A03:2025 – Software Supply Chain Failures` cùng [SLSA v1.2](https://slsa.dev/) (phát hành 11/2025, bổ sung **Source Track** song song **Build Track**).

---

## 1. Hai nhánh kiểm soát của SLSA v1.2

- **Source Track (Bảo vệ mã nguồn trước khi build):**
  - Lịch sử phiên bản bất biến trên Git, xác thực danh tính người commit, khóa nhánh chính, bắt buộc kiểm duyệt hai người (two-party review) cho mọi thay đổi mã nguồn.
- **Build Track (Bảo vệ quá trình build):**
  - **Level 1:** Quá trình build xuất chứng từ nguồn gốc (Provenance) mô tả artifact được build từ nguồn nào.
  - **Level 2:** Build chạy trên hạ tầng quản lý (GitHub Actions, AWS CodeBuild) kèm chữ ký xác thực cho Provenance.
  - **Level 3:** Hạ tầng build cô lập không thể bị giả mạo từ bên trong step build, bảo toàn Provenance trước can thiệp.

---

## 2. Quy trình thực chiến Supply Chain

- **Khóa phiên bản chống Slopsquatting:**
  - Commit đầy đủ lockfile (`package-lock.json`, `pnpm-lock.yaml`), ưu tiên chạy `npm ci --ignore-scripts` ở bước kiểm tra ban đầu để chặn lifecycle script độc hại.
  - Khi review PR có thêm package mới (đặc biệt code sinh từ AI coding assistant), kiểm tra tuổi đời package, lượt tải, repo chính chủ, chính tả tên gói để chặn **Slopsquatting** hoặc **Typosquatting**.
- **Quét SCA kết hợp Reachability:**
  - Chạy `trivy fs` cùng `trivy image` với `--ignore-unfixed` tại cổng PR (giữ đầy đủ ở báo cáo ASPM).
  - Ưu tiên xử lý CVE theo **CISA KEV**, **EPSS** kết hợp kiểm tra ứng dụng có thực sự gọi tới hàm bị lỗi trong thư viện hay không (Reachability).
- **Sinh SBOM:**
  - Tạo **SBOM** chuẩn `CycloneDX` hoặc `SPDX` bằng `syft` hoặc `trivy image --format cyclonedx` cho mỗi bản release rồi lưu kèm registry.
- **Ký số Artifact:**
  - Ký container image trên ECR/GHCR bằng **Sigstore Cosign** (keyless OIDC) rồi xác minh chữ ký tại Admission Controller (Kyverno/OPA) trước khi Kubernetes cho chạy.

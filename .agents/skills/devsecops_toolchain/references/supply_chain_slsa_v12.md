# Chuẩn SLSA v1.2

> [!NOTE]
> Đối chiếu theo `OWASP A03:2025 – Software Supply Chain Failures` cùng [SLSA v1.2](https://slsa.dev/) (phê duyệt 12/11/2025, chuẩn hóa **Source Track** song song **Build Track**).

---

## 1. Hai nhánh kiểm soát của SLSA v1.2

- **Source Track (Bảo vệ mã nguồn trước khi build):**
  - Chặn các rủi ro thượng nguồn như commit trái phép, force-push sửa lịch sử Git hoặc chiếm quyền maintainer đơn lẻ.
  - Từ Source L1 lên các mức cao hơn: quản lý lịch sử phiên bản bất biến, xác thực định danh commit (signed commits), khóa nhánh chính, bắt buộc kiểm duyệt hai người (two-party review) cho mọi thay đổi.
- **Build Track (Bảo vệ quá trình build):**
  - **Level 1:** Quá trình build xuất chứng từ nguồn gốc (Provenance) mô tả artifact được build từ nguồn nào.
  - **Level 2:** Build chạy trên hạ tầng quản lý (GitHub Actions, GitLab CI, AWS CodeBuild) kèm chữ ký xác thực cho Provenance.
  - **Level 3:** Hạ tầng build cô lập không thể bị giả mạo từ bên trong step build, bảo toàn Provenance trước can thiệp.

---

## 2. Chống tấn công chuỗi phụ thuộc

- **Chống Dependency Confusion:**
  - **Cơ chế tấn công:** Ứng dụng nội bộ dùng tên gói riêng (ví dụ `docshare-auth-utils`) không đăng ký trên public npm/PyPI; kẻ tấn công đăng ký cùng tên gói với số phiên bản cao hơn (`99.0.0`) lên public registry khiến trình quản lý gói tải nhầm bản độc hại khi build.
  - **Phòng thủ:** Dùng scoped package riêng của tổ chức (`@docshare/auth-utils`) đăng ký sở hữu scope trên public registry, cấu hình chặt `.npmrc` / `pip.conf` ánh xạ scope trực tiếp về private registry nội bộ, chỉ dùng 1 nguồn registry duy nhất hoặc proxy registry có chính sách ưu tiên gói nội bộ, và khóa chặt integrity hash trong lockfile.
- **Khóa phiên bản chống Slopsquatting:**
  - Commit đầy đủ lockfile (`package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`), ưu tiên chạy `npm ci --ignore-scripts` ở bước kiểm tra ban đầu để chặn lifecycle script độc hại.
  - Khi review PR có thêm package mới (đặc biệt mã sinh từ AI coding assistant), kiểm tra tuổi đời package, lượt tải, repo chính chủ, chính tả tên gói để chặn **Slopsquatting** cùng **Typosquatting**.

---

## 3. Quét SCA — Sinh SBOM — Ký số Artifact

- **Quét SCA kết hợp Reachability:**
  - Chạy `trivy fs` cùng `trivy image` với `--ignore-unfixed` tại cổng PR (giữ đầy đủ ở báo cáo ASPM).
  - Ưu tiên xử lý CVE theo **CISA KEV**, **EPSS v4/v5** kết hợp kiểm tra ứng dụng có thực sự gọi tới hàm bị lỗi trong thư viện hay không (Reachability).
- **Sinh SBOM:**
  - Tạo **SBOM** chuẩn `CycloneDX` hoặc `SPDX` bằng `syft` hoặc `trivy image --format cyclonedx` cho mỗi bản release rồi lưu kèm registry để truy vết nhanh khi nổ ra CVE 0-day mới.
- **Ký số Artifact:**
  - Ký container image trên ECR/GHCR bằng **Sigstore Cosign** (keyless OIDC) rồi xác minh chữ ký tại Admission Controller (Kyverno/OPA) trước khi Kubernetes cho phép pod khởi chạy.

# Checklist Hardening CI/CD và Agentic Workflows

> [!NOTE]
> Tổng hợp từ kinh nghiệm thực chiến DevSecOps và plugin `agentic-actions-auditor` của `trailofbits/skills`. Dùng để kiểm toán `.github/workflows/*.yml`, `.gitlab-ci.yml` và AWS CodeBuild `buildspec.yml`.

---

## 1. Kiểm toán GitHub Actions Workflow

- **Nguy hiểm số 1 — `pull_request_target` kết hợp checkout mã PR:**
  - Trigger `pull_request_target` chạy trong ngữ cảnh nhánh đích với quyền ghi và truy cập được repository secrets.
  - Nếu workflow dùng `actions/checkout` với `ref: ${{ github.event.pull_request.head.sha }}` rồi chạy `npm install`, `npm test` hoặc script từ PR, kẻ tấn công từ fork có thể thực thi mã tùy ý và đánh cắp toàn bộ secrets.
  - Biện pháp: dùng `pull_request` thông thường cho build/test; chỉ tách bước ghi comment sang workflow thứ hai không chạy code từ PR.
- **Nguy hiểm số 2 — Script Injection trong khối `run:`:**
  - Cấm nội suy trực tiếp các trường do người ngoài điều khiển (`${{ github.event.issue.title }}`, `pull_request.title`, `pull_request.body`, `comment.body`, `head_ref`) vào shell script `run:`.
  - Biện pháp: gán vào biến môi trường `env:` rồi tham chiếu bằng `"$VAR_NAME"` có dấu ngoặc kép trong bash.
- **Nguy hiểm số 3 — Không pin Action theo Commit SHA:**
  - Dùng tag ngắn (`uses: some-org/action@v2`) có nguy cơ bị ghi đè tag nếu kho upstream bị chiếm quyền (supply chain attack).
  - Biện pháp: pin toàn bộ third-party actions theo full 40-char commit SHA kèm comment phiên bản ở cuối dòng.
- **Nguy hiểm số 4 — Quyền `GITHUB_TOKEN` quá rộng và dùng Static AWS Keys:**
  - Khai báo `permissions: contents: read` ở top-level workflow và chỉ cấp thêm quyền tối thiểu cho đúng job cần thiết (ví dụ `security-events: write` cho job upload SARIF, `id-token: write` cho OIDC).
  - Tuyệt đối thay thế cặp `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` tĩnh bằng **GitHub OIDC Federation** tới AWS IAM Role có giới hạn `sub` theo đúng repo và branch.

---

## 2. Kiểm toán AI Agentic CI/CD Workflows (Mới 2025–2026)

- **Bối cảnh rủi ro:** Nhiều repo gắn AI Coding Agent vào GitHub Actions để tự động đọc Issue/PR rồi tạo comment hoặc mở PR vá lỗi.
- **Các điểm bắt buộc kiểm tra:**
  - Không kích hoạt AI Agent tự động trên Issue/PR mở từ tài khoản bên ngoài chưa qua kiểm duyệt (`author_association` phải thuộc `OWNER`, `MEMBER`, `COLLABORATOR` hoặc yêu cầu maintainer gán nhãn thủ công).
  - Tách biệt nội dung Issue/PR không tin cậy khỏi system prompt; không cấp cho AI Agent runner quyền đẩy thẳng vào nhánh `main`, quyền phê duyệt PR hoặc truy cập secrets production.
  - Bật egress firewall hoặc giới hạn outbound network của runner để chặn prompt injection tuồn biến môi trường ra máy chủ ngoài.
- **Branch Protection và Environment Rules:**
  - Bắt buộc tối thiểu 1 người review độc lập, khóa force-push, yêu cầu status checks (Gitleaks, Semgrep, Trivy) vượt qua và đặt môi trường `production` yêu cầu duyệt thủ công trước khi deploy.

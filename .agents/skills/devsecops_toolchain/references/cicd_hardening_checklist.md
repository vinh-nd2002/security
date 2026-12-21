# Checklist Hardening CI/CD

> [!NOTE]
> Tổng hợp từ thực chiến DevSecOps cùng `trailofbits/skills` (`agentic-actions-auditor`). Dùng kiểm toán `.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml` cùng AWS CodeBuild `buildspec.yml`.

---

## 1. Kiểm toán GitHub Actions

- **Nguy hiểm 1 — `pull_request_target` kết hợp checkout mã PR:**
  - Trigger `pull_request_target` chạy trong ngữ cảnh nhánh đích có quyền ghi kèm truy cập được repository secrets.
  - Nếu workflow dùng `actions/checkout` với `ref: ${{ github.event.pull_request.head.sha }}` rồi chạy `npm install` hoặc script từ PR, kẻ tấn công từ fork có thể thực thi mã tùy ý để đánh cắp secrets.
  - Biện pháp: dùng `pull_request` thông thường cho build/test; tách riêng bước ghi comment sang workflow độc lập không thực thi code từ PR.
- **Nguy hiểm 2 — Script Injection trong khối `run:`:**
  - Cấm nội suy trực tiếp trường do người ngoài điều khiển (`${{ github.event.issue.title }}`, `pull_request.title`, `pull_request.body`, `comment.body`, `head_ref`) vào shell `run:`.
  - Biện pháp: gán vào `env:` rồi đọc qua `"$VAR_NAME"` có ngoặc kép trong bash.
- **Nguy hiểm 3 — Không pin Action theo Commit SHA:**
  - Dùng tag ngắn (`uses: some-org/action@v2`) dễ bị ghi đè tag nếu kho upstream bị chiếm quyền.
  - Biện pháp: pin toàn bộ third-party actions theo full 40-char commit SHA kèm comment phiên bản.
- **Nguy hiểm 4 — Quyền `GITHUB_TOKEN` quá rộng:**
  - Khai báo `permissions: contents: read` ở top-level workflow rồi chỉ cấp thêm quyền tối thiểu cho đúng job cần thiết (`security-events: write`, `id-token: write`).
  - Thay hoàn toàn cặp `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` tĩnh bằng **OIDC Federation** khóa chặt điều kiện `sub` theo đúng repo cùng branch.

---

## 2. Kiểm toán GitLab CI — Azure DevOps

- **GitLab CI (`.gitlab-ci.yml`):**
  - Đánh dấu biến bí mật CI/CD là **Protected** (chỉ nạp trên protected branch/tag) và **Masked** (che khỏi job log).
  - Không dùng `include:` trỏ tới file ngoài chưa pin commit SHA; pin container image theo digest `@sha256:...`.
  - Dùng **GitLab ID Tokens (`id_tokens:`)** để lấy thông tin xác thực ngắn hạn qua OIDC sang AWS/GCP/Vault thay vì lưu static credential.
- **Azure DevOps (`azure-pipelines.yml`):**
  - Giới hạn phạm vi `Service Connections` chỉ cấp cho pipeline/môi trường cần thiết, bật phê duyệt thủ công cho môi trường production.
  - Dùng **Workload Identity Federation** thay vì Service Principal secret tĩnh; pin phiên bản task cụ thể và tắt tự động chạy PR từ fork ngoài không kiểm duyệt.

---

## 3. Kiểm toán AI PR Workflows (`Codex Security` — Agentic Workflows)

- **Ngữ cảnh rủi ro:** Workflow CI/CD gắn AI Security Agent hoặc AI Coding Agent tự đọc Issue/PR rồi quét hoặc đề xuất patch là mục tiêu hàng đầu của Indirect Prompt Injection.
- **Điểm kiểm tra bắt buộc:**
  - Không kích hoạt AI Agent tự động trên Issue/PR mở từ tài khoản ngoài chưa qua kiểm duyệt (`author_association` phải thuộc `OWNER`, `MEMBER`, `COLLABORATOR` hoặc yêu cầu maintainer gắn nhãn thủ công).
  - Không cấp cho AI Agent runner quyền push thẳng vào `main`, quyền tự approve PR hoặc truy cập secrets production.
  - Mọi phát hiện và bản vá từ `Codex Security` PR scan bắt buộc đi qua con người kiểm duyệt trước khi merge.
  - Giới hạn outbound network của runner để chặn prompt injection gửi biến môi trường ra ngoài.
- **Branch Protection:**
  - Bắt buộc tối thiểu 1 reviewer độc lập, khóa force-push, bắt buộc các status checks (Gitleaks, Semgrep, Trivy) đạt, đặt duyệt thủ công trước khi deploy `production`.

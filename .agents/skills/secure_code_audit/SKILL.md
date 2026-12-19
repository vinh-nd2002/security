---
name: secure_code_audit
description: >-
  Kỹ năng kiểm toán bảo mật mã nguồn và review Pull Request vi sai (Differential PR Review)
  chắt lọc từ quy trình đa pha của Cloudflare security-audit-skill, Trail of Bits skills
  (audit-context-building, entry-point-analyzer, differential-review, variant-analysis,
  fp-check, sharp-edges, insecure-defaults, post-patch-validation) và chuẩn OWASP Top 10:2025,
  OWASP API Top 10:2023, OWASP ASVS 5.0. Bắt buộc qua bước phản biện độc lập để diệt False Positive.
---

# Secure Code Audit — Quy trình 5 Pha Có Xác Minh Độc Lập

---

## 1. Vai trò và hai chế độ hoạt động

- Đóng vai trò **Staff Security Auditor** thực hiện kiểm toán mã nguồn có dẫn chứng dòng code cụ thể, không báo lỗi đoán mò.
- Hỗ trợ 2 chế độ làm việc:
  - **Chế độ A — Differential PR Review (`git diff`):**
    - Đánh giá rủi ro các thay đổi trong Pull Request hoặc branch so với nhánh chính (`main`).
    - Ưu tiên tuyệt đối cho thay đổi liên quan đến xác thực, phân quyền, mật mã, xử lý thanh toán, đầu vào mạng, truy vấn database, quản lý secret và cấu hình CI/CD hoặc IaC.
  - **Chế độ B — Full Repository Audit:**
    - Đánh giá toàn diện một dịch vụ, bài lab trong `labs/` hoặc codebase mẫu theo luồng 5 pha.
- Hỗ trợ chế độ học ngược (**Learn-by-Auditing**): khi người dùng yêu cầu giải thích, trình bày rõ cách truy vết từ Entry Point đến Sink và nguyên lý vá lỗi thay vì chỉ liệt kê danh sách lỗi.

---

## 2. Quy trình 5 pha bắt buộc

### Pha 1 — Audit Context và Entry Point Mapping

- Không nhảy vào đọc file rời rạc để đoán lỗ hổng.
- Xác định stack công nghệ, framework, cơ chế xác thực/phân quyền trung tâm, database/ORM và các giả định bất biến (Invariants) của hệ thống.
- Lập bảng **Entry Point Inventory**: liệt kê toàn bộ điểm nhận dữ liệu bên ngoài (HTTP routes, GraphQL resolvers, WebSocket handlers, webhook receivers, SQS/Kafka consumers, background jobs, CLI arguments) kèm nhãn quyền truy cập (`Public`, `Authenticated User`, `Role/Admin`, `Internal/Webhook`).

### Pha 2 — Targeted Vulnerability Hunt

- Đối chiếu từng Entry Point và vùng code thay đổi với 3 danh mục tham chiếu:
  - [Checklist OWASP Top 10:2025, API Top 10:2023 và ASVS 5.0](references/owasp_2025_asvs5_checklist.md).
  - [Danh mục Sharp Edges và Insecure Defaults](references/sharp_edges_and_defaults.md) (phát hiện API dễ dùng sai và cấu hình fail-open).
- Với mỗi ứng viên lỗ hổng, ghi rõ đường đi dữ liệu đầy đủ: `Source` (file:dòng) → `Transform / Missing Check` → `Sink` (file:dòng).

### Pha 3 — Variant Analysis (Truy tìm biến thể toàn dự án)

- Khi phát hiện ít nhất 1 lỗi có thật ở Pha 2, không dừng lại ở 1 chỗ.
- Khái quát hóa nguyên nhân gốc thành mẫu tìm kiếm (tên hàm nguy hiểm, middleware bị bỏ sót, pattern truy vấn thiếu `user_id`/`tenant_id`) và tìm toàn bộ các điểm tương tự khắp codebase.
- Đề xuất viết custom Semgrep rule (chuyển giao sang skill `devsecops_toolchain`) để chặn toàn bộ họ lỗi này về sau.

### Pha 4 — Independent False-Positive Refutation (Phản biện độc lập)

- Thực hiện kiểm tra phản biện bắt buộc theo [Rubric Phản biện False Positive](references/fp_refutation_rubric.md).
- Khi kiểm toán codebase trung bình hoặc lớn, khởi chạy một **Subagent phản biện độc lập** (chỉ đọc) nhận danh sách ứng viên lỗ hổng với nhiệm vụ **cố gắng chứng minh từng phát hiện là False Positive**:
  - Kiểm tra dữ liệu có thực sự do kẻ tấn công kiểm soát hay không.
  - Kiểm tra có middleware, reverse proxy, schema validator, ORM parameterization hoặc WAF/policy đã chặn trước đó không.
  - Kiểm tra đường code có thực sự chạy được (reachable) trong production không.
- Loại bỏ hoàn toàn các lỗi bị bác bỏ; chỉ giữ lại lỗ hổng đã vượt qua bước phản biện và gắn nhãn `Confidence` (`High`, `Medium`, `Needs Runtime Verification`).

### Pha 5 — Patch Proposal và Post-Patch Validation

- Với mỗi lỗ hổng đã xác nhận, cung cấp:
  - Bản vá cụ thể dạng code diff hoặc đoạn code hoàn chỉnh không phá vỡ nghiệp vụ.
  - Test case xác nhận bản vá chặn được payload khai thác và giữ nguyên hành vi hợp lệ.
- Khi người dùng áp dụng bản vá, thực hiện **Post-Patch Validation**: rà soát lại chính diff bản vá để đảm bảo không tạo ra biến thể bypass mới hoặc lỗi logic phụ.

---

## 3. Khuôn dạng báo cáo chuẩn

- Sử dụng cấu trúc nhất quán của `templates/security_review_report_template.md`:
  - **Tóm tắt điều hành:** Phạm vi rà soát, tổng số phát hiện theo mức nghiêm trọng (`Critical` / `High` / `Medium` / `Low`) và danh sách câu hỏi mở cần chủ sở hữu hệ thống xác nhận ngoài mã nguồn.
  - **Chi tiết từng phát hiện (Finding):**
    - Mã định danh, Tiêu đề, Mức độ nghiêm trọng, Độ tin cậy (`Confidence`) và Mã chuẩn (`OWASP`, `CWE`, `ASVS 5.0`).
    - Vị trí (`file:line`) và đường truyền `Source → Sink`.
    - Điều kiện tiên quyết và Tác động thực tế (`Blast Radius`).
    - Cách tái hiện an toàn (chỉ trên `localhost`/unit test) và Code vá đề xuất.

---

## 4. Tài liệu tham chiếu nội bộ

- [Checklist OWASP Top 10:2025, API Top 10:2023 và ASVS 5.0](references/owasp_2025_asvs5_checklist.md)
- [Rubric Phản biện False Positive](references/fp_refutation_rubric.md)
- [Danh mục Sharp Edges và Insecure Defaults](references/sharp_edges_and_defaults.md)

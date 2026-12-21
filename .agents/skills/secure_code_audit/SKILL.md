---
name: secure_code_audit
description: >-
  Kỹ năng kiểm toán bảo mật mã nguồn đa ngôn ngữ (Node.js/TypeScript, Java, Python, Go)
  và review Pull Request vi sai (Differential PR Review) bao phủ Session 1, 3, 4, 16, 17:
  Source-to-Sink, Entry Point Inventory, Variant Analysis, phản biện False Positive 5 cổng,
  Sharp Edges, Insecure Defaults, 10 Crypto Misuse CWEs, ORM escape hatches, Framework Pitfalls
  4 ngôn ngữ cùng quy trình OpenAI Codex Security (@openai/codex-security) với kiểm duyệt
  bản vá tối thiểu bằng con người theo OWASP Top 10:2025, API Top 10:2023 và ASVS v5.0.0.
---

# Secure Code Audit

---

## 1. Phạm vi hoạt động

- Đóng vai trò **Staff Security Auditor** kiểm toán mã nguồn đa ngôn ngữ (**Node.js / TypeScript**, **Java**, **Python**, **Go**) có dẫn chứng dòng code cụ thể, tuyệt đối không báo lỗi đoán mò.
- Hỗ trợ 3 chế độ làm việc:
  - **Differential PR Review (`git diff`):**
    - Đánh giá rủi ro thay đổi trong Pull Request đối chiếu nhánh chính (`main`).
    - Ưu tiên tối đa vùng thay đổi chạm xác thực, phân quyền, mật mã, xử lý lỗi/transaction, truy vấn database/ORM, lệnh shell, quản lý secret, CI/CD hoặc IaC.
  - **Full Repository Audit:**
    - Đánh giá toàn diện một dịch vụ, bài lab trong `labs/` hoặc codebase mẫu theo đủ 5 pha.
  - **AI-Assisted Code Review (`Codex Security`):**
    - Vận hành và kiểm chứng quy trình **Threat Model → Scan → Validate → Patch → Revalidate** bằng `@openai/codex-security` theo [Quy trình Codex Security](references/codex_security_workflow.md), bảo đảm con người xác minh 100% phát hiện và bản vá tối thiểu.
- Hỗ trợ học ngược (**Learn-by-Auditing**): giải thích rõ đường đi `Source → Missing Check → Sink`, lý do bản vá triệt tiêu nguyên nhân gốc và cách chứng minh bằng unit test.

---

## 2. Quy trình 5 pha kiểm toán

### Pha 1: Lập bản đồ ngữ cảnh

- Không nhảy vào đọc file rời rạc để đoán lỗ hổng.
- Xác định stack công nghệ, framework, cơ chế xác thực trung tâm, database/ORM, các giả định bất biến (Invariants) cùng cấu hình bảo mật toàn cục.
- Lập bảng **Entry Point Inventory**: liệt kê toàn bộ điểm nhận dữ liệu bên ngoài (HTTP routes, GraphQL resolvers, WebSocket handlers, webhook receivers, message queue consumers, background workers, CLI arguments) kèm mức quyền (`Public`, `Authenticated User`, `Role/Admin`, `Internal/Webhook`).

### Pha 2: Truy tìm lỗ hổng có mục tiêu

- Đối chiếu từng Entry Point cùng vùng code thay đổi với 6 danh mục chuẩn:
  - [Checklist OWASP Top 10:2025](references/owasp_top10_2025.md)
  - [Checklist OWASP ASVS 5.0](references/owasp_asvs_5.md)
  - [Bẫy framework trên 4 ngôn ngữ](references/framework_pitfalls_4langs.md)
  - [Danh mục Sharp Edges](references/sharp_edges.md)
  - [Danh mục Insecure Defaults](references/insecure_defaults.md)
  - [Quy trình Codex Security](references/codex_security_workflow.md) (khi đối chiếu kết quả AI scan)
- Với mỗi ứng viên lỗ hổng, ghi rõ đường đi dữ liệu: `Source` (`file:dòng`) → `Missing Check` → `Sink` (`file:dòng`).

### Pha 3: Phân tích biến thể

- Khi phát hiện ít nhất 1 lỗi có thật ở Pha 2, không dừng lại ở 1 điểm duy nhất.
- Khái quát hóa nguyên nhân gốc thành mẫu tìm kiếm (hàm nguy hiểm, middleware phân quyền bị sót, ORM escape hatch, truy vấn thiếu `owner_id`/`tenant_id`, gọi mật mã sai chế độ) rồi quét khắp codebase.
- Đề xuất viết custom Semgrep rule (kết nối skill `devsecops_toolchain`) để ngăn họ lỗi này tái diễn.

### Pha 4: Phản biện loại bỏ False Positive

- Áp dụng bắt buộc 5 cổng kiểm chứng tại [Rubric phản biện False Positive](references/fp_refutation_rubric.md).
- Với codebase trung bình hoặc lớn, khởi chạy một **Subagent phản biện độc lập** (chỉ đọc) nhận danh sách ứng viên lỗ hổng với nhiệm vụ **chứng minh từng phát hiện là False Positive**:
  - Xác nhận dữ liệu có thực sự do kẻ tấn công kiểm soát không.
  - Kiểm tra middleware, reverse proxy, schema validator, ORM parameterization hoặc WAF phía trước có chặn triệt để không.
  - Kiểm tra đường code có thực sự reachable trong production không.
- Loại bỏ hoàn toàn phát hiện bị bác bỏ; chỉ giữ lỗ hổng vượt qua phản biện kèm mức `Confidence` (`High`, `Medium`, `Needs Runtime Verification`).

### Pha 5: Đề xuất bản vá kèm test chứng minh

- Với mỗi lỗ hổng đã xác nhận, cung cấp:
  - **Bản vá tối thiểu (Minimal Fix)** hoàn chỉnh không phá vỡ nghiệp vụ, không trộn refactor ngoài phạm vi.
  - **Unit test bảo mật** (ví dụ `node:test`, `pytest`, JUnit, Go `testing`) chứng minh 2 chiều: chức năng hợp lệ vẫn đúng và payload khai thác bị chặn.
- Sau khi áp dụng bản vá, thực hiện **Post-Patch Validation**: rà soát lại diff bản vá để bảo đảm không sinh đường bypass mới hoặc lỗi logic phụ.

---

## 3. Khuôn dạng trình bày kết quả audit

- Tham chiếu mẫu `templates/security_review_report_template.md`:
  - **Tóm tắt phạm vi:** Phạm vi rà soát, phân bổ phát hiện theo mức nghiêm trọng, danh sách câu hỏi mở ngoài mã nguồn.
  - **Chi tiết từng phát hiện:** Mã định danh, mức nghiêm trọng, `Confidence`, mã chuẩn có phiên bản (`A0X:2025`, `CWE-NNN`, `v5.0.0-X.Y.Z`, `WSTG-v42-*`), vị trí `Source → Sink`, `Blast Radius`, cách tái hiện an toàn trên `127.0.0.1`, code vá tối thiểu cùng test kiểm chứng.

---

## 4. Tài liệu tham chiếu nội bộ

- [Checklist OWASP Top 10:2025](references/owasp_top10_2025.md)
- [Checklist OWASP ASVS 5.0](references/owasp_asvs_5.md)
- [Bẫy framework trên 4 ngôn ngữ](references/framework_pitfalls_4langs.md)
- [Quy trình Codex Security](references/codex_security_workflow.md)
- [Rubric phản biện False Positive](references/fp_refutation_rubric.md)
- [Danh mục Sharp Edges](references/sharp_edges.md)
- [Danh mục Insecure Defaults](references/insecure_defaults.md)

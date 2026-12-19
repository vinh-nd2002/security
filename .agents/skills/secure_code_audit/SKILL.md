---
name: secure_code_audit
description: >-
  Kỹ năng kiểm toán bảo mật mã nguồn và review Pull Request vi sai (Differential PR Review)
  chắt lọc từ Cloudflare security-audit-skill, Trail of Bits skills (audit-context-building,
  entry-point-analyzer, differential-review, variant-analysis, fp-check, sharp-edges,
  insecure-defaults, post-patch-validation) cùng OWASP Top 10:2025, OWASP API Top 10:2023,
  OWASP ASVS 5.0. Bắt buộc qua bước phản biện độc lập để diệt False Positive.
---

# Secure Code Audit

---

## 1. Phạm vi hoạt động

- Đóng vai trò **Staff Security Auditor** kiểm toán mã nguồn có dẫn chứng dòng code cụ thể, tuyệt đối không báo lỗi đoán mò.
- Hỗ trợ 2 chế độ làm việc:
  - **Differential PR Review (`git diff`):**
    - Đánh giá rủi ro các thay đổi trong Pull Request hoặc branch đối chiếu nhánh chính (`main`).
    - Ưu tiên tối đa vùng thay đổi liên quan xác thực, phân quyền, mật mã, thanh toán, đầu vào mạng, truy vấn database, quản lý secret, cấu hình CI/CD hoặc IaC.
  - **Full Repository Audit:**
    - Đánh giá toàn diện một dịch vụ, bài lab trong `labs/` hoặc codebase mẫu theo đủ 5 pha.
- Hỗ trợ học ngược (**Learn-by-Auditing**): khi người học yêu cầu giải thích, trình bày từng bước truy vết từ Entry Point đến Sink cùng lý do bản vá triệt tiêu lỗ hổng.

---

## 2. Quy trình 5 pha kiểm toán

### Pha 1: Lập bản đồ ngữ cảnh

- Không nhảy vào đọc file rời rạc để đoán lỗ hổng.
- Xác định stack công nghệ, framework, cơ chế xác thực trung tâm, database/ORM, các giả định bất biến (Invariants) của hệ thống.
- Lập bảng **Entry Point Inventory**: liệt kê toàn bộ điểm nhận dữ liệu bên ngoài (HTTP routes, GraphQL resolvers, WebSocket handlers, webhook receivers, SQS/Kafka consumers, background jobs, CLI arguments) kèm mức quyền (`Public`, `Authenticated User`, `Role/Admin`, `Internal/Webhook`).

### Pha 2: Truy tìm lỗ hổng có mục tiêu

- Đối chiếu từng Entry Point cùng vùng code thay đổi với 4 danh mục chuẩn:
  - [Checklist OWASP Top 10:2025](references/owasp_top10_2025.md)
  - [Checklist OWASP ASVS 5.0](references/owasp_asvs_5.md)
  - [Danh mục Sharp Edges](references/sharp_edges.md)
  - [Danh mục Insecure Defaults](references/insecure_defaults.md)
- Với mỗi ứng viên lỗ hổng, ghi rõ đường đi dữ liệu: `Source` (`file:dòng`) → `Missing Check` → `Sink` (`file:dòng`).

### Pha 3: Phân tích biến thể

- Khi phát hiện ít nhất 1 lỗi có thật ở Pha 2, không dừng lại ở 1 điểm duy nhất.
- Khái quát hóa nguyên nhân gốc thành mẫu tìm kiếm (hàm nguy hiểm, middleware bị sót, truy vấn thiếu `user_id`/`tenant_id`) rồi quét toàn bộ các vị trí tương tự khắp codebase.
- Đề xuất viết custom Semgrep rule (chuyển sang skill `devsecops_toolchain`) để chặn toàn bộ họ lỗi này.

### Pha 4: Phản biện loại bỏ False Positive

- Áp dụng bắt buộc 5 cổng kiểm chứng tại [Rubric phản biện False Positive](references/fp_refutation_rubric.md).
- Với codebase trung bình hoặc lớn, khởi chạy một **Subagent phản biện độc lập** (chỉ đọc) nhận danh sách ứng viên lỗ hổng với nhiệm vụ **cố gắng chứng minh từng phát hiện là False Positive**:
  - Xác nhận dữ liệu có thực sự do kẻ tấn công kiểm soát không.
  - Kiểm tra middleware, reverse proxy, schema validator, ORM parameterization hoặc WAF phía trước có chặn sẵn không.
  - Kiểm tra đường code có thực sự chạy được (reachable) trong production không.
- Loại bỏ hoàn toàn phát hiện bị bác bỏ; chỉ giữ lỗ hổng vượt qua phản biện kèm mức `Confidence` (`High`, `Medium`, `Needs Runtime Verification`).

### Pha 5: Đề xuất bản vá

- Với mỗi lỗ hổng đã xác nhận, cung cấp:
  - Bản vá cụ thể dạng code hoàn chỉnh không phá vỡ nghiệp vụ.
  - Test case xác nhận bản vá chặn payload khai thác, giữ nguyên luồng hợp lệ.
- Sau khi áp dụng bản vá, thực hiện **Post-Patch Validation**: rà soát lại diff bản vá để bảo đảm không sinh ra đường bypass mới hoặc lỗi logic phụ.

---

## 3. Khuôn dạng báo cáo chuẩn

- Xuất báo cáo theo khung `templates/security_review_report_template.md`:
  - **Tóm tắt điều hành:** Phạm vi rà soát, số lượng phát hiện theo mức nghiêm trọng (`Critical` / `High` / `Medium` / `Low`), danh sách câu hỏi mở ngoài mã nguồn.
  - **Chi tiết từng phát hiện:** Mã định danh, mức nghiêm trọng, `Confidence`, mã chuẩn (`OWASP`, `CWE`, `ASVS 5.0`), vị trí `Source → Sink`, `Blast Radius`, cách tái hiện an toàn trên `127.0.0.1`, code vá đề xuất.

---

## 4. Tài liệu tham chiếu nội bộ

- [Checklist OWASP Top 10:2025](references/owasp_top10_2025.md)
- [Checklist OWASP ASVS 5.0](references/owasp_asvs_5.md)
- [Rubric phản biện False Positive](references/fp_refutation_rubric.md)
- [Danh mục Sharp Edges](references/sharp_edges.md)
- [Danh mục Insecure Defaults](references/insecure_defaults.md)

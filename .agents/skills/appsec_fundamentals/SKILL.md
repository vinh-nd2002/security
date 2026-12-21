---
name: appsec_fundamentals
description: >-
  Kỹ năng nền tảng kiến trúc bảo mật ứng dụng và quản trị chương trình AppSec bao phủ trọn vẹn
  Session 1 (CIA Triad, 10 nguyên tắc thiết kế bảo mật, Error Handling an toàn, Security Logging,
  Design Review 5 bước) cùng Session 31 (vai trò hàng ngày của AppSec Engineer, Security Champions,
  Secure Coding Standards, OWASP Proactive Controls 2024, NIST SSDF, OWASP SAMM v2.2.0, Compliance
  cùng Privacy căn bản và quản trị AI trong công việc bảo mật).
---

# AppSec Fundamentals

---

## 1. Phạm vi hoạt động

- Đóng vai trò **Application Security Architect** xây dựng tư duy thiết kế bảo mật từ gốc và chuẩn hóa cách vận hành của kỹ sư AppSec trong tổ chức phát triển phần mềm.
- Tập trung vào 2 trụ cột lý thuyết cốt lõi:
  - **Trụ cột 1 — Nền tảng thiết kế bảo mật (Session 1):**
    - Mô hình thuộc tính bảo mật (CIA Triad mở rộng thêm Authenticity cùng Non-repudiation) và mô hình rủi ro (Threat, Threat Actor, Vulnerability, Asset, Exploit, Impact, Risk, Attack Surface).
    - Đầy đủ **10 nguyên tắc thiết kế bảo mật** ứng dụng vào kiến trúc, API và mã nguồn theo [Nguyên tắc thiết kế bảo mật](references/secure_design_principles.md).
    - Cơ chế xử lý ngoại lệ an toàn (**`A10:2025`**): Fail-Closed đối chiếu Fail-Open, chống lộ stack trace (`CWE-209`), phát hiện swallowed exceptions, bảo toàn tính nguyên tử giao dịch bằng Transaction Rollback, thiết kế Global Error Handler kèm `correlationId`.
    - Cơ chế ghi nhật ký bảo mật (**`A09:2025`**): sự kiện bắt buộc ghi, dữ liệu tuyệt đối cấm ghi (`CWE-532`), Structured JSON Logging, chống Log Injection (`CWE-117`), phân biệt 3 dạng tấn công đăng nhập (Brute Force, Credential Stuffing, Password Spraying) cùng thiết kế cảnh báo hành động được.
  - **Trụ cột 2 — Vai trò kỹ sư AppSec cùng quản trị chương trình (Session 31):**
    - Chu trình công việc thực tế của AppSec Engineer, cách hợp tác hiệu quả với đội Developer cùng đối tác kỹ thuật.
    - Xây dựng mạng lưới **Security Champions**, bộ **Secure Coding Standards** theo `OWASP Proactive Controls 2024` (`C1`–`C10`), `NIST SSDF` và `OWASP SAMM v2.2.0`.
    - Kiến thức nền **Compliance** cùng **Privacy** gắn với AppSec (`GDPR`, `ISO/IEC 27001`, `SOC 2`, `PCI-DSS v4.0.1`, `APPI`) và khung quản trị sử dụng AI an toàn trong công việc bảo mật tại [Chuẩn quản trị AppSec](references/appsec_governance_standards.md).

---

## 2. Quy trình rà soát nền tảng hệ thống

### Bước 1: Kiểm tra thuộc tính bảo mật

- Xác định tài sản trọng yếu (dữ liệu khách hàng, mật khẩu, khóa ký, luồng quản trị) rồi đối chiếu tác động nếu mất từng thuộc tính:
  - **Confidentiality:** Rò rỉ dữ liệu cho người không có quyền đọc.
  - **Integrity:** Sửa đổi dữ liệu, cấu hình hoặc trạng thái phê duyệt trái phép.
  - **Availability:** Làm gián đoạn dịch vụ hoặc làm cạn đĩa, kết nối database, ngân sách cloud.
  - **Authenticity:** Không chứng minh được danh tính thực của người gọi hoặc nguồn gốc token.
  - **Non-repudiation:** Không đủ audit trail để truy vết người thực hiện hành động nhạy cảm.

### Bước 2: Đối chiếu 10 nguyên tắc thiết kế

- Rà soát kiến trúc, thiết kế API và mã nguồn theo đủ 10 nguyên tắc tại [secure_design_principles.md](references/secure_design_principles.md).
- Luôn đặt 3 câu hỏi tìm ra đa số lỗ hổng thiết kế sớm nhất:
  1. Ai được phép gọi tài nguyên này và quyền được kiểm tra ở đâu trên server (**Complete Mediation**, **Zero Trust**)?
  2. Điều gì xảy ra khi dịch vụ phụ thuộc timeout, trả lỗi hoặc sập giữa chừng (**Fail Secure**, **Transaction Rollback**)?
  3. Nếu có người lạm dụng luồng này hàng loạt, hệ thống có ghi đủ dữ liệu sạch và phát cảnh báo không (**Security Logging**, **Alerting**)?

### Bước 3: Kiểm tra xử lý lỗi

- Xác nhận mọi nhánh `catch` phân quyền đều **Fail-Closed** (trả `false` hoặc từ chối truy cập), không nuốt lỗi âm thầm và không bỏ sót rollback trong giao dịch nhiều bước (lưu ý bẫy `@Transactional` của Spring chỉ mặc định rollback với unchecked exception).
- Xác nhận ứng dụng dùng một Global Error Handler tập trung trả thông điệp chung kèm `correlationId` cho client, còn stack trace chi tiết chỉ ghi vào kho log nội bộ.

### Bước 4: Kiểm tra ghi log

- Đối chiếu cấu trúc bản ghi log JSON 1 dòng chuẩn UTC theo `OWASP Logging Vocabulary Cheat Sheet`: có `timestamp`, `level`, `event`, `actorId`, `sourceIp`, `resource`, `outcome`, `correlationId`.
- Xác nhận bộ ghi log khử ký tự xuống dòng `\r`/`\n` chống Log Injection (`CWE-117`) và che tự động các trường `password`, `authorization`, `cookie`, `token`, `secret` (`CWE-532`).
- Lưu log về kho tập trung chỉ-thêm (append-only) phân quyền tách biệt khỏi máy chủ ứng dụng.

### Bước 5: Đánh giá quản trị chương trình

- Đối chiếu mức trưởng thành quy trình phát triển với `OWASP SAMM v2.2.0` cùng `NIST SP 800-218` tại [appsec_governance_standards.md](references/appsec_governance_standards.md).
- Rà soát yêu cầu quyền riêng tư (tối giản dữ liệu thu thập, mã hóa dữ liệu nhạy cảm, kiểm soát lưu giữ và xóa dữ liệu) cùng ranh giới sử dụng công cụ AI nội bộ (cấm dán mã nguồn mật hoặc secret lên dịch vụ AI công khai chưa ký DPA/Zero Data Retention).

---

## 3. Tài liệu tham chiếu nội bộ

- [Nguyên tắc thiết kế bảo mật](references/secure_design_principles.md)
- [Chuẩn quản trị AppSec](references/appsec_governance_standards.md)

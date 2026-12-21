# Chuẩn quản trị AppSec

> [!NOTE]
> Tổng hợp lý thuyết Session 31 đối chiếu [OWASP Top 10 Proactive Controls](https://top10proactive.owasp.org/), [OWASP SAMM](https://owaspsamm.org/) cùng [NIST SSDF](https://csrc.nist.gov/projects/ssdf).

---

## 1. Mười kiểm soát chủ động (`OWASP Proactive Controls 2024`)

| Mã | Kiểm soát | Ý nghĩa triển khai cho đội phát triển |
| :--- | :--- | :--- |
| **`C1`** | Implement Access Control | Áp dụng Deny-by-Default, kiểm tra quyền mức đối tượng lẫn chức năng tại server |
| **`C2`** | Use Cryptography to Protect Data | Dùng thuật toán chuẩn hiện hành (TLS 1.3, AES-GCM, Argon2id), tách khóa khỏi code |
| **`C3`** | Validate all Input | Xác thực đầu vào theo allowlist, parameterized query, xử lý ngoại lệ an toàn |
| **`C4`** | Address Security from the Start | Thực hiện Threat Modeling, Design Review, xác định yêu cầu ASVS trước khi viết code |
| **`C5`** | Secure By Default Configurations | Vận hành bằng cấu hình mặc định an toàn, tắt debug cùng thành phần dư thừa |
| **`C6`** | Keep your Components Secure | Quản lý lockfile, SBOM, quét SCA liên tục, vá thành phần lỗi thời |
| **`C7`** | Secure Digital Identities | Quản lý mật khẩu theo `NIST SP 800-63-4`, MFA/Passkeys, bảo vệ session cùng OAuth/OIDC |
| **`C8`** | Leverage Browser Security Features | Cấu hình đúng CSP, HSTS, `X-Content-Type-Options`, `frame-ancestors`, cookie flags |
| **`C9`** | Implement Security Logging | Ghi Structured JSON log cho sự kiện bảo mật, chống Log Injection, thiết lập cảnh báo |
| **`C10`** | Stop Server Side Request Forgery | Kiểm soát chặt outbound URL theo allowlist domain, chặn dải IP nội bộ cùng IMDS |

---

## 2. Khung trưởng thành chương trình AppSec

- **NIST SSDF (`SP 800-218 v1.1` Final, `SP 800-218 Rev. 1 / v1.2 Draft` 12/2025 cùng `SP 800-218A` cho GenAI):**
  - Tổ chức thực hành phát triển phần mềm an toàn thành 4 nhóm: **PO** (Prepare the Organization), **PS** (Protect the Software), **PW** (Produce Well-Secured Software), **RV** (Respond to Vulnerabilities).
- **OWASP SAMM (`v2.2.0`):**
  - Đo lường và lập lộ trình nâng cấp chương trình AppSec theo 5 trụ cột nghiệp vụ: **Governance**, **Design**, **Implementation**, **Verification**, **Operations** (15 thực hành, 30 nhánh).
- **Chương trình Security Champions:**
  - Chọn kỹ sư giàu ảnh hưởng từ từng nhóm sản phẩm đóng vai trò cầu nối giữa AppSec với Developer: thực hiện review sớm các thay đổi rủi ro cao, lan tỏa Secure Coding Standards, lọc phản hồi công cụ CI/CD để AppSec không trở thành nút thắt cổ chai.

---

## 3. Compliance căn bản cho AppSec

| Khung chuẩn | Phạm vi áp dụng | Tác động trực tiếp lên thiết kế ứng dụng |
| :--- | :--- | :--- |
| **`GDPR`** | Dữ liệu cá nhân cư dân EU/EEA | Tối giản dữ liệu thu thập (Data Minimization), mã hóa, quyền xóa dữ liệu, báo sự cố rò rỉ trong 72 giờ |
| **`APPI`** | Đạo luật bảo vệ thông tin cá nhân Nhật Bản | Minh bạch mục đích sử dụng dữ liệu, kiểm soát chuyển giao cho bên thứ ba, biện pháp kiểm soát truy cập kỹ thuật |
| **`ISO/IEC 27001`** | Hệ thống quản lý an toàn thông tin (ISMS) | Đòi hỏi quy trình quản lý rủi ro, kiểm soát truy cập, quản lý thay đổi SDLC, audit log và đánh giá định kỳ |
| **`SOC 2`** | Dịch vụ SaaS / Cloud (5 Trust Services Criteria) | Yêu cầu bằng chứng vận hành liên tục về Security, Availability, Processing Integrity, Confidentiality, Privacy |
| **`PCI-DSS v4.0.1`** | Xử lý, lưu trữ hoặc truyền dữ liệu thẻ thanh toán | Tách vùng dữ liệu thẻ (ưu tiên tokenization qua cổng thanh toán), yêu cầu quét lỗ hổng, WAF, kiểm soát script client-side |

---

## 4. Quản trị AI trong công việc bảo mật

- **Phân loại dữ liệu trước khi đưa vào công cụ AI:**
  - Tuyệt đối không đưa secret thật, token sống, dữ liệu khách hàng (PII) hay mã nguồn mật của khách hàng vào dịch vụ AI không có thỏa thuận Zero Data Retention và phê duyệt ISMS.
- **Nguyên tắc Human-in-the-Loop bắt buộc:**
  - Mọi phát hiện lỗ hổng, điểm CVSS, mã chuẩn OWASP hoặc bản vá do AI (như Codex Security hay AI coding assistant) sinh ra đều phải được kỹ sư AppSec kiểm chứng độc lập bằng bằng chứng thực tế trước khi duyệt.
- **Kiểm soát chuỗi cung ứng AI:**
  - Mọi gói thư viện AI đề xuất phải kiểm tra chống Slopsquatting; mọi MCP server hoặc third-party Agent Skill phải qua quy trình kiểm toán theo `OWASP AST10`.

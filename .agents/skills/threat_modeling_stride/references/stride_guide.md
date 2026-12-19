# Hướng dẫn áp dụng STRIDE-A

> [!NOTE]
> Dùng cho Bước 2 của skill `threat_modeling_stride` để phân tích mối đe dọa có hệ thống tại mọi điểm giao cắt Trust Boundary.

---

## 1. Bảng ánh xạ STRIDE-A

| Hạng mục | Trọng tâm cần kiểm tra | Biện pháp giảm thiểu tiêu biểu |
| :--- | :--- | :--- |
| **Spoofing (Giả mạo)** | Giả mạo JWT/session, chiếm OAuth redirect, giả mạo webhook, lộ IAM access key | Xác minh chặt JWT (`RS256`/JWKS), OAuth PKCE + `state`, xác minh HMAC webhook bằng `timingSafeEqual`, dùng IAM Role/OIDC thay static key |
| **Tampering (Sửa đổi)** | SQL/NoSQL injection, Mass Assignment sửa `role`/`price`, sửa dữ liệu trên đường truyền, thay đổi artifact CI/CD | Parameterized query, schema allowlist (Zod), TLS 1.3 + mTLS nội bộ, ký artifact Cosign theo SLSA v1.2, S3 Object Lock |
| **Repudiation (Chối bỏ)** | Không truy vết được ai xóa dữ liệu, đổi quyền IAM hoặc gọi API thanh toán | Structured audit log có `actorId`/`requestId`/`timestamp`, bật AWS CloudTrail Organization Trail kèm Log File Validation lưu về Log Archive account |
| **Information Disclosure (Rò rỉ)** | BOLA/IDOR đọc dữ liệu người khác, SSRF đọc IMDS, lộ stack trace, S3 public, log chứa token/PII, RAG rò dữ liệu liên phòng ban | Ép ownership tại DB query, chặn IP nội bộ + IMDSv2, tắt chi tiết lỗi production, S3 Block Public Access + SSE-KMS, redaction log, lọc quyền RAG |
| **Denial of Service (Từ chối dịch vụ)** | HTTP flood, query không phân trang (`limit=999999`), ReDoS regex, cạn `max_connections` DB, vắt kiệt token LLM | AWS WAF Rate-Based Rules, giới hạn kích thước payload cùng phân trang cứng, timeout chặt, SQS đệm tải + RDS Proxy, budget cap cho LLM |
| **Elevation of Privilege (Leo thang quyền)** | BFLA gọi endpoint admin, Prototype Pollution, container chạy `root`, IAM policy có `*` hoặc đường `iam:PassRole` | Middleware phân quyền tập trung Deny-by-Default, chặn `__proto__`/`constructor`, container non-root + drop capabilities, IAM Least Privilege + SCP |
| **Abuse Cases (Lạm dụng nghiệp vụ)** | Race condition lặp coupon/rút tiền, bot gom vé, spam tạo tài khoản ảo, ép AI Agent gọi tool phá hủy | Transaction locking / Idempotency key, AWS WAF Bot Control/Challenge, xác minh bước nhạy cảm, Least Privilege tool AI + Human-in-the-loop |

---

## 2. Nguyên tắc giữ Threat Model gọn thực tế

- Tập trung vào các điểm đi qua **Trust Boundary**, không sa đà vào từng hàm tiện ích nội bộ nhỏ lẻ.
- Mỗi mối đe dọa phải mô tả bằng một **kịch bản tấn công cụ thể** (Ai làm gì → qua endpoint nào → gây hậu quả gì).
- Gộp các trường hợp cùng nguyên nhân gốc cùng cách sửa thành 1 mục rủi ro để danh sách hành động cho đội Dev luôn tập trung (thường 6–12 mối đe dọa cốt lõi cho mỗi dịch vụ hoặc tính năng lớn).

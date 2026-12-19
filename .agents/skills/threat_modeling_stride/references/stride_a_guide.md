# Hướng dẫn áp dụng STRIDE-A theo từng thành phần hệ thống

> [!NOTE]
> Dùng cho Bước 2 của skill `threat_modeling_stride` để phân tích có hệ thống thay vì liệt kê cảm tính.

---

## 1. Bảng ánh xạ STRIDE-A cho thành phần Web, API và Cloud

| Hạng mục STRIDE-A | Trọng tâm cần kiểm tra | Biện pháp giảm thiểu tiêu biểu |
| :--- | :--- | :--- |
| **Spoofing (Giả mạo)** | Giả mạo JWT/session, chiếm đoạt OAuth redirect, giả mạo webhook bên thứ ba, lộ IAM access key | Xác minh chặt chữ ký JWT (`RS256`/JWKS), OAuth PKCE + `state`, xác minh HMAC webhook bằng `timingSafeEqual`, dùng IAM Role + OIDC thay static key |
| **Tampering (Sửa đổi)** | SQL/NoSQL injection, Mass Assignment sửa `role`/`price`, sửa dữ liệu trên đường truyền, thay đổi artifact trong CI/CD | Parameterized query, schema allowlist (Zod), TLS 1.3 + mTLS nội bộ, ký artifact bằng Cosign theo SLSA v1.2, S3 Object Lock |
| **Repudiation (Chối bỏ)** | Không truy vết được ai đã xóa dữ liệu, đổi quyền IAM hoặc gọi API thanh toán | Structured audit log có `actorId`/`requestId`/`timestamp`, bật AWS CloudTrail Organization Trail kèm Log File Validation và lưu về Log Archive account |
| **Information Disclosure (Rò rỉ)** | BOLA/IDOR đọc dữ liệu người khác, SSRF đọc IMDS, lộ stack trace, S3 bucket public, log chứa token/PII, RAG rò dữ liệu phòng ban khác | Kiểm tra ownership tại DB query, chặn IP nội bộ + IMDSv2, tắt chi tiết lỗi production, S3 Block Public Access + SSE-KMS, redaction log, lọc quyền trước khi nạp RAG |
| **Denial of Service (Từ chối dịch vụ)** | HTTP flood, query nặng không phân trang (`limit=999999`), ReDoS regex, đánh sập `max_connections` DB, vắt kiệt chi phí Lambda hoặc token LLM | AWS WAF Rate-Based Rules, giới hạn kích thước payload và phân trang cứng, timeout chặt, SQS đệm tải + RDS Proxy, đặt budget/token quota cho LLM |
| **Elevation of Privilege (Leo thang quyền)** | BFLA gọi endpoint admin, Prototype Pollution, container chạy `root`, IAM policy có `*` hoặc đường `iam:PassRole` | Middleware phân quyền tập trung Deny-by-Default, chặn `__proto__`/`constructor`, container non-root + drop capabilities, IAM Least Privilege + Permissions Boundary + SCP |
| **Abuse Cases (Lạm dụng nghiệp vụ)** | Race condition dùng lặp coupon/rút tiền, bot gom vé, spam đăng ký tài khoản ảo, ép AI Agent gọi tool ngoài ý muốn | Transaction locking / Idempotency key, AWS WAF Bot Control/Challenge, xác minh bước nhạy cảm, phân quyền tối thiểu cho tool AI và Human-in-the-loop |

---

## 2. Quy tắc giữ Threat Model thực tế và không bị phình to

- Tập trung vào các điểm giao cắt **Trust Boundary** thay vì phân tích từng hàm nội bộ nhỏ lẻ.
- Mỗi mối đe dọa phải gắn với một **kịch bản tấn công cụ thể** (Ai làm gì → qua endpoint/luồng nào → gây hậu quả gì).
- Gộp các lỗi có cùng nguyên nhân gốc và cùng cách xử lý thành 1 mục rủi ro chính để danh sách hành động cho đội Dev luôn tập trung (thường từ 6 đến 12 mối đe dọa cốt lõi cho một dịch vụ hoặc tính năng lớn).

# Danh mục OWASP LLM và Agentic Applications 2026

> [!NOTE]
> Đối chiếu theo [OWASP GenAI Security Project](https://genai.owasp.org/) cập nhật 2025–2026, dùng cho Bước 2 của skill `ai_agentic_security`.

---

## 1. OWASP Top 10 for Agentic Applications 2026 (`ASI01`–`ASI10`)

| Mã | Nhóm rủi ro Agentic | Mô tả ngắn gọn | Kiểm soát cốt lõi |
| :--- | :--- | :--- | :--- |
| **`ASI01`** | **Agent Goal Hijack** | Kẻ tấn công điều hướng lại mục tiêu của AI Agent thông qua Direct hoặc Indirect Prompt Injection | Tách dữ liệu không tin cậy khỏi chỉ thị hệ thống, kiểm tra mục tiêu và giới hạn hành động ngoài phạm vi |
| **`ASI02`** | **Tool Misuse and Exploitation** | Agent bị lừa gọi tool với tham số độc hại (ví dụ xóa dữ liệu, gửi email lừa đảo, SSRF qua tool fetch) | Validate chặt tham số tool bằng schema allowlist, giới hạn phạm vi hành động và yêu cầu xác nhận con người |
| **`ASI03`** | **Identity and Privilege Abuse** | Agent thừa kế quyền quá rộng của người dùng hoặc dùng chung một service account quyền admin | Cấp danh tính và token ngắn hạn riêng cho Agent theo Least Privilege, không dùng shared admin key |
| **`ASI04`** | **Agentic Supply Chain Vulnerabilities** | Lỗ hổng từ MCP server, plugin, third-party `SKILL.md`, model hoặc bộ dữ liệu bị nhiễm độc | Vetting bắt buộc bằng `audit_skill_safety.py`, Cisco Skill Scanner hoặc Snyk Agent Scan; pin phiên bản rõ ràng |
| **`ASI05`** | **Unexpected Code Execution (RCE)** | Agent có khả năng sinh và chạy code phá vỡ sandbox thực thi lệnh trên máy chủ host | Cô lập tuyệt đối trong container/microVM không mạng, filesystem chỉ đọc, drop toàn bộ capabilities và timeout ngắn |
| **`ASI06`** | **Memory and Context Poisoning** | Kẻ tấn công chèn dữ liệu độc vào bộ nhớ dài hạn (long-term memory) hoặc kho RAG để đầu độc các phiên chạy về sau | Đánh dấu nguồn gốc dữ liệu, kiểm soát quyền ghi vào memory và lọc/xác thực trước khi lưu trữ lâu dài |
| **`ASI07`** | **Insecure Inter-Agent Communication** | Tin nhắn trao đổi giữa nhiều Agent không được xác thực, mã hóa hoặc kiểm tra toàn vẹn dẫn tới giả mạo chỉ thị | Xác thực định danh giữa các Agent, ký hoặc giới hạn hợp đồng dữ liệu (typed schema) thay vì chuỗi tự do |
| **`ASI08`** | **Cascading Failures** | Một lỗi ảo giác hoặc vòng lặp sai ở một Agent lan truyền theo dây chuyền làm sập hệ thống hoặc đốt cạn chi phí API | Giới hạn số bước lặp tối đa (max iterations), đặt circuit breaker, budget cap và cơ chế rollback |
| **`ASI09`** | **Human-Agent Trust Exploitation** | Agent trình bày sai lệch hoặc bị thao túng để lừa con người bấm duyệt hành động nguy hiểm | Hiển thị rõ diff thực tế, tài nguyên đích và tác động của lệnh trước khi yêu cầu người dùng xác nhận |
| **`ASI10`** | **Rogue Agents** | Agent hoạt động vượt khỏi tầm kiểm soát, bỏ qua cơ chế giám sát hoặc tự sinh tác nhân phụ trái phép | Ghi audit log bất biến mọi lượt gọi tool, bật cơ chế kill-switch tập trung và giới hạn nghiêm ngặt việc spawn subagent |

---

## 2. Trọng tâm bổ sung cho ứng dụng LLM và RAG truyền thống

- **Sensitive Information Disclosure:** Chặn lộ PII, bí mật hệ thống hoặc system prompt nhạy cảm qua output filter và AWS Bedrock Guardrails.
- **RAG Authorization Enforcement:** Áp dụng bộ lọc metadata quyền truy cập (`tenant_id`, `role`, `acl`) trực tiếp trong câu truy vấn Vector Database trước khi trả chunk về cho LLM.
- **Improper Output Handling:** Xử lý output của LLM như mọi dữ liệu đầu vào không tin cậy khác (encode khi render HTML, dùng parameterized query khi thao tác DB, không truyền thẳng vào `eval` hoặc shell).
- **Unbounded Consumption:** Áp đặt rate limit theo người dùng, giới hạn độ dài input/output token và cảnh báo bất thường chi phí inference.

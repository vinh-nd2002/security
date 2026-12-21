# Danh mục OWASP Agentic 2026

> [!NOTE]
> Đối chiếu trực tiếp chuẩn **OWASP Top 10 for Agentic Applications 2026 (`ASI01`–`ASI10`)** thuộc [OWASP GenAI Security Project](https://genai.owasp.org/) dùng cho Bước 2 của skill `ai_security_audit`.

---

## 1. Nguyên tắc nền tảng Minimum Agency

- Bên cạnh **Least Privilege** (cấp quyền truy cập tối thiểu), chuẩn OWASP Agentic 2026 nhấn mạnh **Minimum Agency (Least Agency)**: chỉ trao cho AI Agent mức độ tự chủ tối thiểu cần thiết để hoàn thành đúng tác vụ hẹp đã định nghĩa, tách rạch ròi bước đọc thông tin với bước thay đổi trạng thái có con người phê duyệt.

---

## 2. Mười nhóm rủi ro Agentic (`ASI01`–`ASI10`)

| Mã | Nhóm rủi ro Agentic | Mô tả ngắn gọn | Kiểm soát cốt lõi |
| :--- | :--- | :--- | :--- |
| **`ASI01`** | **Agent Goal Hijack** | Kẻ tấn công điều hướng lại mục tiêu của AI Agent qua Direct hoặc Indirect Prompt Injection | Tách dữ liệu không tin cậy khỏi chỉ thị hệ thống, giới hạn hành động ngoài phạm vi mục tiêu |
| **`ASI02`** | **Tool Misuse and Exploitation** | Agent bị lừa gọi tool với tham số độc hại (xóa dữ liệu, gửi email lừa đảo, SSRF qua tool fetch) | Validate chặt tham số tool bằng schema allowlist, yêu cầu xác nhận con người cho hành động thay đổi trạng thái |
| **`ASI03`** | **Identity and Privilege Abuse** | Agent thừa kế quyền quá rộng của người dùng hoặc dùng chung service account quyền admin | Cấp danh tính kèm token ngắn hạn riêng cho Agent theo Least Privilege, cấm dùng shared admin key |
| **`ASI04`** | **Agentic Supply Chain Vulnerabilities** | Lỗ hổng từ MCP server, plugin, third-party `SKILL.md`, model hoặc bộ dữ liệu nhiễm độc | Vetting bắt buộc bằng `audit_skill_safety.py`, Cisco Skill Scanner hoặc Snyk Agent Scan; pin phiên bản rõ |
| **`ASI05`** | **Unexpected Code Execution (RCE)** | Agent có khả năng sinh chạy code phá vỡ sandbox thực thi lệnh trên máy chủ host | Cô lập tuyệt đối trong container/microVM không mạng, filesystem chỉ đọc, drop toàn bộ capabilities, timeout ngắn |
| **`ASI06`** | **Memory and Context Poisoning** | Kẻ tấn công chèn dữ liệu độc vào bộ nhớ dài hạn hoặc kho RAG để đầu độc các phiên chạy sau | Đánh dấu nguồn gốc dữ liệu, kiểm soát quyền ghi memory, xác thực trước khi lưu trữ lâu dài |
| **`ASI07`** | **Insecure Inter-Agent Communication** | Tin nhắn trao đổi giữa nhiều Agent thiếu xác thực, mã hóa hoặc kiểm tra toàn vẹn gây giả mạo chỉ thị | Xác thực định danh giữa các Agent, dùng hợp đồng dữ liệu chặt (typed schema) thay chuỗi tự do |
| **`ASI08`** | **Cascading Failures** | Lỗi ảo giác hoặc vòng lặp sai ở một Agent lan truyền theo dây chuyền làm sập hệ thống hoặc đốt chi phí | Đặt giới hạn số bước lặp (max iterations), circuit breaker, budget cap, cơ chế rollback |
| **`ASI09`** | **Human-Agent Trust Exploitation** | Agent trình bày sai lệch để lừa con người bấm duyệt hành động nguy hiểm | Hiển thị rõ diff thực tế, tài nguyên đích, tác động của lệnh trước khi xin xác nhận |
| **`ASI10`** | **Rogue Agents** | Agent vượt tầm kiểm soát, bỏ qua giám sát hoặc tự sinh tác nhân phụ trái phép | Ghi audit log bất biến mọi lượt gọi tool, bật kill-switch tập trung, giới hạn quyền spawn subagent |

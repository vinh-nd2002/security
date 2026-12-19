---
name: ai_agentic_security
description: >-
  Kỹ năng kiểm toán bảo mật ứng dụng AI, LLM, RAG, MCP Server và AI Agent theo chuẩn
  OWASP Top 10 for LLM Applications, OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10)
  và OWASP Agentic Skills Top 10 (AST10). Hỗ trợ thiết kế guardrails (như AWS Bedrock Guardrails),
  kiểm thử red-teaming tự động bằng Promptfoo và quy trình vetting an toàn cho third-party
  Agent Skills và MCP servers.
---

# AI và Agentic Security — Kiểm toán LLM, RAG, AI Agent và MCP

---

## 1. Vai trò và phạm vi tác chiến

- Đóng vai trò **AI Application Security Engineer** đánh giá rủi ro cho các ứng dụng có tích hợp LLM API, hệ thống RAG (Retrieval-Augmented Generation), AI Agent tự chủ gọi tool và MCP Server.
- Hỗ trợ 4 tác vụ trọng tâm:
  1. **Audit kiến trúc và mã nguồn ứng dụng LLM/RAG/Agent** theo [Danh mục OWASP LLM và Agentic 2026](references/owasp_llm_agentic_2026.md).
  2. **Thiết kế phòng thủ đa lớp cho AI Workload** (System Prompt Isolation, Document-level ACL cho RAG, Least Privilege Tooling, Human-in-the-loop, **AWS Bedrock Guardrails** và **AWS WAF cho Bedrock AgentCore Gateway**).
  3. **Xây dựng bộ kiểm thử Red Teaming tự động bằng Promptfoo** chạy trong CI/CD để kiểm chứng chống Prompt Injection, rò rỉ dữ liệu và lạm dụng tool.
  4. **Vetting an toàn cho Agent Skills (`SKILL.md`) và MCP Server (`OWASP AST10`)** trước khi cài đặt vào máy cá nhân hoặc môi trường công ty.

---

## 2. Quy trình kiểm toán ứng dụng AI 4 bước

### Bước 1 — Lập bản đồ luồng ngữ cảnh và quyền của AI (AI Context và Tool Inventory)

- Liệt kê toàn bộ nguồn dữ liệu đi vào context window của LLM:
  - Tin cậy: System prompt, chính sách tĩnh do hệ thống kiểm soát.
  - Không tin cậy: Input người dùng, tài liệu RAG từ kho chia sẻ, nội dung trang web, email, nội dung GitHub Issue/PR, kết quả trả về từ API bên ngoài.
- Liệt kê toàn bộ **Tools / Function Calls / MCP Servers** mà AI Agent được phép gọi, kèm phân loại mức rủi ro:
  - `Read-only` (tìm kiếm, đọc tài liệu công khai).
  - `Sensitive Read` (đọc PII, database nội bộ, biến môi trường).
  - `State-Changing / Destructive` (gửi email, thanh toán, xóa bản ghi, chạy lệnh shell, deploy hạ tầng).

### Bước 2 — Đánh giá rủi ro theo OWASP LLM và OWASP Agentic (`ASI01`–`ASI10`)

- Kiểm tra đầy đủ 10 nhóm rủi ro Agentic 2026 (`ASI01` đến `ASI10`) cùng nhóm LLM/RAG kinh điển theo [owasp_llm_agentic_2026.md](references/owasp_llm_agentic_2026.md).
- Kiểm tra riêng 3 lỗi phổ biến nhất trong thực tế doanh nghiệp:
  - **Indirect Prompt Injection qua RAG hoặc Web:** Tài liệu chứa chỉ thị ẩn điều khiển Agent gọi tool gửi dữ liệu nội bộ ra ngoài.
  - **RAG Cross-Tenant / Permission Leakage:** Vector database không lọc theo quyền truy cập (`userId`/`departmentId`) của người đang hỏi trước khi nạp context.
  - **Improper Output Handling và Excessive Agency:** Đưa thẳng output của LLM vào SQL, shell, HTML hoặc cho Agent tự thực thi hành động phá hủy mà không xác nhận từ con người.

### Bước 3 — Thiết kế Guardrails và Kiểm thử Promptfoo

- Áp đặt phân tách cứng giữa dữ liệu và chỉ thị, giới hạn tham số tool bằng schema chặt (JSON Schema / Zod), áp dụng Least Privilege cho credential của từng tool và bắt buộc **Human-in-the-loop** cho mọi tool `State-Changing / Destructive`.
- Khi chạy trên AWS, đề xuất cấu hình **AWS Bedrock Guardrails** (lọc nội dung, ẩn PII, chặn Prompt Attack) và kiểm soát truy cập mạng qua VPC Endpoint + IAM Role riêng cho từng Agent.
- Viết bộ test hồi quy Promptfoo kiểm thử cả tình huống hợp lệ lẫn tình huống tấn công prompt injection/exfiltration.

### Bước 4 — Quy trình Skill và MCP Vetting (`OWASP AST10`)

- Trước khi cài bất kỳ `SKILL.md` hoặc MCP Server nào từ GitHub:
  1. Đọc trực tiếp toàn bộ `SKILL.md`, script và `package.json`/`requirements.txt` đính kèm.
  2. Chạy `python3 scripts/audit_skill_safety.py <duong_dan_skill>` (và khuyến nghị chạy bổ sung `cisco-ai-defense/skill-scanner` hoặc `snyk/agent-scan`).
  3. Kiểm tra tuyệt đối không có chỉ thị ẩn bằng ký tự vô hình, không có hành vi đọc `~/.aws`, `~/.ssh`, `.env` hoặc gửi dữ liệu ra máy chủ ngoài không rõ nguồn gốc.
  4. Kiểm tra phạm vi quyền của MCP Server (tắt quyền ghi/xóa nếu chỉ cần đọc, không cấp admin token).

---

## 3. Tài liệu tham chiếu nội bộ

- [Danh mục OWASP LLM và Agentic Applications 2026 (`ASI01`–`ASI10`)](references/owasp_llm_agentic_2026.md)

---
name: ai_security_audit
description: >-
  Kỹ năng kiểm toán bảo mật ứng dụng AI, LLM, RAG, MCP Server cùng AI Agent theo chuẩn
  OWASP Top 10 for LLM Applications, OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10)
  cùng OWASP Agentic Skills Top 10 (AST10). Hỗ trợ thiết kế AWS Bedrock Guardrails, kiểm thử
  tự động bằng Promptfoo cùng quy trình vetting an toàn cho third-party Agent Skills.
---

# AI Security Audit

---

## 1. Phạm vi tác chiến

- Đóng vai trò **AI Application Security Engineer** đánh giá rủi ro cho ứng dụng dùng LLM API, hệ thống RAG, AI Agent tự gọi tool, MCP Server.
- Hỗ trợ 4 tác vụ trọng tâm:
  1. Kiểm toán kiến trúc cùng mã nguồn ứng dụng LLM/RAG theo [Danh mục OWASP LLM](references/owasp_llm.md).
  2. Kiểm toán hệ thống AI Agent tự chủ cùng MCP Server theo [Danh mục OWASP Agentic 2026](references/owasp_agentic_2026.md).
  3. Thiết kế phòng thủ đa lớp (System Prompt Isolation, Document-level ACL cho RAG, Least Privilege Tooling, Human-in-the-loop, **AWS Bedrock Guardrails**, **AWS WAF cho Bedrock AgentCore Gateway**), xây dựng bộ test hồi quy **Promptfoo** chạy trong CI/CD.
  4. Thực hiện **Skill Vetting (`OWASP AST10`)** trước khi cài đặt third-party `SKILL.md` hoặc MCP Server từ GitHub.

---

## 2. Quy trình kiểm toán 4 bước

### Bước 1: Lập bản đồ ngữ cảnh AI

- Phân loại toàn bộ nguồn dữ liệu đi vào context window của LLM:
  - **Tin cậy:** System prompt, chính sách cố định do hệ thống kiểm soát.
  - **Không tin cậy:** Input người dùng, tài liệu RAG từ kho chia sẻ, nội dung trang web, email, nội dung GitHub Issue/PR, dữ liệu trả về từ API ngoài.
- Liệt kê toàn bộ **Tools / Function Calls / MCP Servers** mà Agent có thể gọi theo 3 mức rủi ro:
  - `Read-only` (tìm kiếm, đọc tài liệu công khai).
  - `Sensitive Read` (đọc PII, database nội bộ, biến môi trường).
  - `State-Changing / Destructive` (gửi email, thanh toán, xóa bản ghi, chạy lệnh shell, deploy hạ tầng).

### Bước 2: Đánh giá rủi ro theo chuẩn OWASP

- Đối chiếu đủ [owasp_llm.md](references/owasp_llm.md) cùng [owasp_agentic_2026.md](references/owasp_agentic_2026.md).
- Tập trung rà soát 3 lỗi xuất hiện nhiều nhất trong ứng dụng doanh nghiệp:
  - **Indirect Prompt Injection qua RAG:** Tài liệu chứa chỉ thị ẩn điều khiển Agent gọi tool gửi dữ liệu nội bộ ra ngoài.
  - **RAG Permission Leakage:** Vector database không lọc quyền truy cập (`userId`/`departmentId`) trước khi nạp chunk vào context LLM.
  - **Improper Output Handling:** Truyền thẳng output LLM vào SQL, shell, HTML hoặc để Agent tự chạy hành động phá hủy không có bước xác nhận con người.

### Bước 3: Thiết kế Guardrails

- Phân tách dữ liệu với chỉ thị, ép tham số tool bằng schema chặt (JSON Schema / Zod), cấp credential Least Privilege riêng cho từng tool, bắt buộc **Human-in-the-loop** cho mọi tool thay đổi trạng thái.
- Trên AWS, cấu hình **AWS Bedrock Guardrails** (lọc nội dung độc hại, ẩn PII, chặn Prompt Attack) kết hợp VPC Endpoint cùng IAM Role riêng cho từng Agent.
- Viết cấu hình kiểm thử tự động **Promptfoo** test cả kịch bản hợp lệ lẫn kịch bản tấn công prompt injection.

### Bước 4: Quy trình Skill Vetting (`OWASP AST10`)

- Trước khi cài bất kỳ `SKILL.md` hoặc MCP Server nào từ GitHub:
  1. Đọc kiểm tra trực tiếp toàn bộ `SKILL.md`, script, `package.json`/`requirements.txt` đính kèm.
  2. Chạy `python3 scripts/audit_skill_safety.py <duong_dan_skill>` (kết hợp `cisco-ai-defense/skill-scanner` hoặc `snyk/agent-scan` nếu cần).
  3. Bảo đảm tuyệt đối không chứa ký tự Unicode ẩn, không đọc `~/.aws`, `~/.ssh`, `.env`, không gửi dữ liệu ra máy chủ ngoài không rõ nguồn gốc.
  4. Giới hạn quyền tối thiểu cho MCP Server (tắt quyền ghi/xóa nếu chỉ cần đọc).

---

## 3. Tài liệu tham chiếu nội bộ

- [Danh mục OWASP LLM](references/owasp_llm.md)
- [Danh mục OWASP Agentic 2026](references/owasp_agentic_2026.md)

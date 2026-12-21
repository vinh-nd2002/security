---
name: ai_security_audit
description: >-
  Kỹ năng kiểm toán bảo mật ứng dụng AI, LLM, RAG, MCP Server, AI Agent cùng AI Coding Assistants
  bao phủ trọn vẹn Session 12 và Session 13 theo chuẩn chính thống mới nhất: OWASP Top 10 for LLM
  Applications 2026 (LLM01:2026-LLM10:2026), OWASP Top 10 for Agentic Applications 2026
  (ASI01-ASI10, nguyên tắc Minimum Agency), OWASP Agentic Skills Top 10 (AST10), AWS Bedrock
  Guardrails, kiểm thử Promptfoo và khung quản trị chính sách cho AI Coding Tools.
---

# AI Security Audit

---

## 1. Phạm vi tác chiến

- Đóng vai trò **AI Application Security Engineer** đánh giá rủi ro cho ứng dụng dùng LLM API, hệ thống RAG, AI Agent tự gọi tool, MCP Server và công cụ AI coding assistant trong đội phát triển.
- Hỗ trợ 5 tác vụ trọng tâm:
  1. Kiểm toán kiến trúc cùng mã nguồn ứng dụng LLM/RAG theo đủ 10 nhóm tại [Danh mục OWASP LLM 2026](references/owasp_llm.md).
  2. Kiểm toán hệ thống AI Agent tự chủ cùng MCP Server theo đủ 10 nhóm và nguyên tắc **Minimum Agency (Least Agency)** tại [Danh mục OWASP Agentic 2026](references/owasp_agentic_2026.md).
  3. Thiết kế phòng thủ đa lớp (System Prompt Isolation, Document-level ACL cho RAG, Least Privilege Tooling, Human-in-the-loop, **AWS Bedrock Guardrails**, **AWS WAF cho Bedrock AgentCore Gateway**) kèm bộ test hồi quy **Promptfoo** chạy trên tập prompt tấn công lẫn prompt hợp lệ.
  4. Thực hiện **Skill Vetting (`OWASP AST10`)** trước khi cài đặt third-party `SKILL.md` hoặc MCP Server từ GitHub.
  5. Đánh giá rủi ro và xây dựng khung nguyên tắc quản trị cho **AI Coding Assistants** theo [Rủi ro AI Coding Assistants](references/ai_coding_assistants.md).

---

## 2. Quy trình kiểm toán 4 bước

### Bước 1: Lập bản đồ ngữ cảnh AI

- Phân loại toàn bộ nguồn dữ liệu đi vào context window của LLM:
  - **Tin cậy:** System prompt, chính sách cố định do hệ thống kiểm soát.
  - **Không tin cậy:** Input người dùng, tài liệu RAG từ kho chia sẻ, nội dung trang web, email, nội dung GitHub Issue/PR, dữ liệu trả về từ API ngoài hoặc công cụ MCP.
- Liệt kê toàn bộ **Tools / Function Calls / MCP Servers** mà Agent có thể gọi theo 3 mức rủi ro:
  - `Read-only` (tìm kiếm, đọc tài liệu công khai).
  - `Sensitive Read` (đọc PII, database nội bộ, biến môi trường).
  - `State-Changing / Destructive` (gửi email, thanh toán, xóa bản ghi, chạy lệnh shell, deploy hạ tầng).

### Bước 2: Đánh giá rủi ro theo chuẩn OWASP 2026

- Đối chiếu đủ **10 nhóm `LLM01:2026`–`LLM10:2026`** tại [owasp_llm.md](references/owasp_llm.md) cùng **10 nhóm `ASI01`–`ASI10`** tại [owasp_agentic_2026.md](references/owasp_agentic_2026.md).
- Tập trung rà soát 4 lỗi xuất hiện nhiều nhất trong ứng dụng doanh nghiệp:
  - **Indirect Prompt Injection qua RAG (`LLM01:2026` / `ASI01`):** Tài liệu chứa chỉ thị ẩn điều khiển Agent gọi tool gửi dữ liệu nội bộ ra ngoài.
  - **RAG Permission Leakage (`LLM02:2026` / `LLM09:2026`):** Vector database không lọc quyền truy cập (`userId`/`tenantId`/`departmentId`) trước khi nạp chunk vào context LLM.
  - **Excessive Agency (`LLM03:2026` / `ASI02` / `ASI03`):** Cấp quyền tool quá rộng hoặc dùng chung service account quyền cao thay vì áp dụng **Minimum Agency**.
  - **Improper Output Handling (`LLM10:2026`):** Truyền thẳng output LLM vào SQL, shell, HTML hoặc câu lệnh tool không qua parameterization, output encoding hay schema validation.

### Bước 3: Thiết kế Guardrails kèm bộ kiểm thử prompt

- Phân tách cứng dữ liệu không tin cậy khỏi chỉ thị hệ thống, ép tham số tool bằng schema chặt (JSON Schema / Zod), cấp credential Least Privilege ngắn hạn riêng cho từng tool, bắt buộc **Human-in-the-loop** cho mọi hành động thay đổi trạng thái.
- Trên AWS, cấu hình **AWS Bedrock Guardrails** (lọc nội dung độc hại, ẩn PII, chặn Prompt Attack) kết hợp VPC Endpoint cùng IAM Role riêng cho từng Agent.
- Xây dựng bộ test hồi quy bằng **Promptfoo** gồm cả bộ prompt hợp lệ (chống chặn nhầm làm hỏng trải nghiệm) lẫn bộ prompt tấn công (Direct/Indirect Prompt Injection, trích xuất system prompt/hidden context, lạm dụng tool).

### Bước 4: Quy trình Skill Vetting (`OWASP AST10`)

- Trước khi cài bất kỳ `SKILL.md` hoặc MCP Server nào từ GitHub:
  1. Đọc kiểm tra trực tiếp toàn bộ `SKILL.md`, script, `package.json`/`requirements.txt` đính kèm.
  2. Chạy `python3 scripts/audit_skill_safety.py <duong_dan_skill>` (kết hợp `cisco-ai-defense/skill-scanner` hoặc `snyk/agent-scan` nếu cần).
  3. Bảo đảm tuyệt đối không chứa ký tự Unicode ẩn, không đọc `~/.aws`, `~/.ssh`, `.env`, không gửi dữ liệu ra máy chủ ngoài không rõ nguồn gốc.
  4. Giới hạn quyền tối thiểu cho MCP Server (tắt quyền ghi/xóa nếu chỉ cần đọc) và pin phiên bản cụ thể.

---

## 3. Tài liệu tham chiếu nội bộ

- [Danh mục OWASP LLM 2026](references/owasp_llm.md)
- [Danh mục OWASP Agentic 2026](references/owasp_agentic_2026.md)
- [Rủi ro AI Coding Assistants](references/ai_coding_assistants.md)

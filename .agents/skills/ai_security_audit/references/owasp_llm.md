# Danh mục OWASP LLM

> [!NOTE]
> Đối chiếu theo [OWASP GenAI Security Project](https://genai.owasp.org/) dùng trong Bước 2 của skill `ai_security_audit` cho ứng dụng chatbot, RAG, LLM API.

---

## 1. Các nhóm rủi ro LLM trọng tâm

- **Prompt Injection (Direct / Indirect):**
  - Kẻ tấn công chèn chỉ thị vào input trực tiếp hoặc nhúng vào tài liệu RAG/trang web nhằm ghi đè system prompt, ép mô hình rò rỉ dữ liệu hoặc gọi hàm trái phép.
  - Kiểm soát: xem mọi dữ liệu ngoài là Untrusted Data, áp dụng cấu trúc phân tách cứng, lọc input/output bằng Guardrails, giới hạn chặt quyền hàm gọi ra ngoài.
- **Sensitive Information Disclosure:**
  - Mô hình làm lộ PII, thông tin mật doanh nghiệp, credential hoặc cấu trúc system prompt nhạy cảm trong câu trả lời.
  - Kiểm soát: làm sạch dữ liệu huấn luyện/RAG (PII scrubbing), bật bộ lọc PII trên **AWS Bedrock Guardrails**, không nhét API key hoặc mật khẩu vào system prompt.
- **RAG Authorization Leakage:**
  - Vector database trả về đoạn tài liệu thuộc phòng ban/tenant khác mà người dùng hiện tại không có quyền đọc.
  - Kiểm soát: lưu metadata phân quyền (`tenant_id`, `role`, `acl`) kèm từng vector chunk rồi ép bộ lọc quyền ngay trong câu truy vấn tìm kiếm trước khi đưa ngữ cảnh vào LLM.
- **Improper Output Handling:**
  - Ứng dụng tin tưởng tuyệt đối văn bản LLM trả về rồi ghép thẳng vào câu SQL, lệnh shell, `eval` hoặc DOM HTML gây XSS/SQLi/RCE.
  - Kiểm soát: xử lý đầu ra LLM nghiêm ngặt như input người dùng (parameterized query, output encoding, schema validation).
- **Supply Chain Poisoning:**
  - Dùng model weights, dataset, thư viện hoặc plugin từ nguồn không kiểm chứng chứa backdoor hoặc dữ liệu đầu độc.
  - Kiểm soát: chỉ dùng nguồn model tin cậy, xác minh checksum/provenance, duy trì AI-BOM.
- **Unbounded Consumption:**
  - Kẻ tấn công gửi prompt siêu dài hoặc lặp liên tục gây quá tải hệ thống, đốt cạn chi phí token API.
  - Kiểm soát: áp đặt rate limit theo người dùng, trần độ dài input/output token, đặt cảnh báo ngân sách.

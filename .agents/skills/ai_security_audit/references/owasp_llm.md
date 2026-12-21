# Danh mục OWASP LLM 2026

> [!NOTE]
> Đối chiếu trực tiếp phiên bản cập nhật [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/) (`LLM01:2026`–`LLM10:2026`), có ghi chú đối chiếu thay đổi thứ tự so với phiên bản 2025 để tránh nhầm mã khi đọc tài liệu cũ.

---

## 1. Mười nhóm rủi ro OWASP LLM 2026

| Mã 2026 | Tên nhóm rủi ro | Đối chiếu bản 2025 | Trọng tâm kiểm soát cốt lõi |
| :--- | :--- | :--- | :--- |
| **`LLM01:2026`** | **Prompt Injection** | Giữ #1 (`LLM01:2025`) | Coi mọi input người dùng, tài liệu RAG, trang web là Untrusted Data; tách dữ liệu khỏi chỉ thị; dùng Guardrails cùng giới hạn hành động downstream |
| **`LLM02:2026`** | **Sensitive Information Disclosure** | Giữ #2 (`LLM02:2025`) | Làm sạch PII trước khi nạp/huấn luyện; bật bộ lọc PII trên **AWS Bedrock Guardrails**; cấm nhét API key/mật khẩu vào prompt |
| **`LLM03:2026`** | **Excessive Agency** | Tăng từ #6 (`LLM06:2025`) | Áp dụng nguyên tắc **Minimum Agency**: chỉ cấp đúng tập tool hẹp nhất, tách quyền đọc với ghi, bắt buộc Human-in-the-loop cho thao tác thay đổi trạng thái |
| **`LLM04:2026`** | **Supply Chain** | Đổi từ #3 (`LLM03:2025`) | Xác minh nguồn model weights, LoRA adapter, dataset, thư viện và plugin; duy trì AI-BOM và kiểm tra chữ ký/provenance |
| **`LLM05:2026`** | **Data and Model Poisoning** | Đổi từ #4 (`LLM04:2025`) | Kiểm soát nguồn gốc dữ liệu fine-tuning và kho tri thức RAG; xác thực dữ liệu trước khi nạp vào pipeline huấn luyện |
| **`LLM06:2026`** | **Unbounded Consumption** | Tăng từ #10 (`LLM10:2025`) | Rate limit theo tài khoản, đặt trần token input/output, giới hạn độ sâu vòng lặp agent, đặt cảnh báo ngân sách API |
| **`LLM07:2026`** | **Misinformation** | Tăng từ #9 (`LLM09:2025`) | Grounding bằng nguồn tin cậy có trích dẫn (RAG), kiểm tra chéo dữ kiện ở tác vụ nhạy cảm, hiển thị rõ giới hạn mô hình |
| **`LLM08:2026`** | **Hidden Context Exposure** | Mở rộng từ `LLM07:2025` (System Prompt Leakage) | Không đặt bí mật, quy tắc phân quyền hoặc dữ liệu ẩn nhạy cảm trong system prompt hay hidden context; ép kiểm soát quyền tại tầng backend |
| **`LLM09:2026`** | **Vector and Embedding Weaknesses** | Đổi từ #8 (`LLM08:2025`) | Lưu metadata phân quyền (`tenant_id`, `role`, `acl`) kèm từng vector chunk và ép bộ lọc quyền ngay trong truy vấn vector trước khi nạp context cho LLM |
| **`LLM10:2026`** | **Improper Output Handling** | Đổi từ #5 (`LLM05:2025`) | Xử lý mọi đầu ra LLM nghiêm ngặt như untrusted input: parameterized query, context-aware output encoding, schema validation, cấm `eval`/shell |

---

## 2. Nguyên tắc kiểm thử hồi quy bằng tập prompt

- Không chỉ thử thủ công 1–2 câu hỏi để kết luận chatbot an toàn.
- Dựng bộ test tự động (như `Promptfoo`) chia 2 nhóm chạy trong CI/CD:
  - **Bộ kiểm thử tấn công:** Direct override, Indirect injection ẩn trong tài liệu RAG, yêu cầu in system prompt/hidden context, ép sinh payload XSS/SQLi qua output, ép gọi tool vượt quyền.
  - **Bộ kiểm thử chức năng hợp lệ:** Các câu hỏi nghiệp vụ bình thường gần giống mẫu tấn công để đo tỷ lệ chặn nhầm (False Positive của guardrail).

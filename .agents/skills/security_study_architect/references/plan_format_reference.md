# Mẫu trình bày đề cương bài học

> [!IMPORTANT]
> Dùng ở Giai đoạn 1 trước khi viết bất kỳ file bài học nào trong `output/week_01_foundations/` → `output/week_07_appsec_role/`.
> - Ghi rõ file thuộc thể loại nào (1: Tổng quan tuần, 2: Bài học AppSec, 3: Bài học Quy trình — Công cụ — Cloud — Quản trị).
> - Mọi đề mục đề xuất bắt buộc đơn chủ đề (không `&`, không "và", không `vs`, không "so với", không dấu `,`).
> - Nêu rõ ví dụ dữ liệu thật trên `DocShare`, thuật ngữ cần giải thích lần đầu, phạm vi code mẫu ngắn gọn (đa ngôn ngữ nếu áp dụng), khối unit test chứng minh bản vá, nội dung `assignment.html` gốc cần tránh trùng cùng danh sách 2–3 bài thực hành thiết kế mới.

---

## 1. Quy tắc lập đề cương

- **Chỉ rõ đường dẫn file đích:**
  - Nêu chính xác file cần tạo theo `security_roadmap.md` (ví dụ `output/week_01_foundations/S04_injection/02_sql_injection.md`).
- **Xác minh chuẩn trước khi chốt đề cương:**
  - Đối chiếu trực tiếp `OWASP Top 10:2025`, `OWASP API Top 10:2023`, `OWASP ASVS v5.0.0` (định dạng `v5.0.0-X.Y.Z` kèm Level), `OWASP WSTG v4.2` (`WSTG-v42-CAT-NN`), `OWASP LLM Top 10:2026`, `OWASP Agentic 2026`, `CWE`, `RFC`, `SLSA v1.2`, `NIST SP 800-63-4` và tài liệu AWS hiện hành.
- **Xuống dòng sau dấu hai chấm (`:`):**
  - Đặt nhãn mục trên 1 dòng rồi xuống dòng gạch ý thụt lề cho nội dung chi tiết bên dưới.
  - Không dồn nhiều ý bằng dấu `;`.
- **Giữ nguyên từ khóa kỹ thuật:**
  - Giữ tiếng Anh cho thuật ngữ developer, security quen thuộc.

---

## 2. Mẫu đề cương Thể loại 2 (Bài học lý thuyết AppSec)

```markdown
- **File đích:** `output/week_01_foundations/S04_injection/02_sql_injection.md`
- **Thể loại:** Thể loại 2 (Bài học lý thuyết AppSec)
- **Chuẩn tham chiếu:** `OWASP Top 10:2025` (`A05:2025`), `OWASP ASVS v5.0.0` (`v5.0.0-1.2.4`), `OWASP WSTG v4.2` (`WSTG-v42-INPV-05`), `CWE-89`
- **1. Khái niệm:**
  - Mở đầu bằng `Hiểu đơn giản là:`, giải thích `interpreter`, `placeholder`, `parameterized query`, kèm ví dụ ô tìm kiếm tài liệu trên `DocShare` và dòng `Chuẩn tham chiếu:`.
- **2. Cơ chế hoạt động:**
  - Tách các mục con đơn chủ đề: khác biệt 4 hệ SQL (MySQL/PostgreSQL/MSSQL/SQLite), In-band (Error, UNION), Blind (Boolean, Time), Out-of-band, Login bypass, Second-order SQLi, kèm sơ đồ `mermaid`.
- **3. Kịch bản khai thác:**
  - Minh họa từng bước trên `http://127.0.0.1:3000` (login bypass, trích xuất cột qua `UNION`), giải thích vì sao Stored Procedure nối chuỗi động hoặc escape thủ công vẫn bị vượt qua.
- **4. Code chứa lỗ hổng:**
  - Đoạn Node.js ESM ngắn gọn (~35 dòng) nối chuỗi tìm kiếm và login trên `DocShare`.
- **5. Code đã vá:**
  - Parameterized query trên Node.js (`pg`/`mysql2`/Sequelize), bổ sung đối chiếu ngắn trên Java (`PreparedStatement`), Python (`psycopg2`), Go (`database/sql`) cùng allowlist cho `ORDER BY`.
- **6. Kiểm chứng bản vá:**
  - Khối `node:test` (~25 dòng) chứng minh luồng tìm kiếm hợp lệ chạy đúng còn payload `' OR 1=1--` bị xử lý như dữ liệu thường.
- **7. Phòng thủ đa lớp:**
  - Tầng Code (parameterization + allowlist), Tầng Edge (WAF), Tầng Hạ tầng (database role Least Privilege chỉ đọc/ghi đúng bảng `documents`), Tầng CI/CD (Semgrep taint rule).
- **8. Checklist kiểm tra:**
  - 6 điểm đối chiếu `ASVS v5.0.0` và `WSTG-v42-INPV-05`.
- **9. Bài tập thực hành:**
  - Tránh trùng bài gốc: không lặp bài khai thác Juice Shop login/search của `assignment.html`.
  - Thiết kế mới 2–3 bài (Second-Order SQLi ở job xuất CSV + `ORDER BY` động trên `DocShare`, Stored Procedure PL/pgSQL nối chuỗi động, đối chiếu 4 dialect) kèm `<details><summary>Gợi ý lời giải</summary>`.
```

---

## 3. Mẫu đề cương Thể loại 3 (Bài học Quy trình — Công cụ — Cloud — Quản trị)

```markdown
- **File đích:** `output/week_04_code_review_pentest/S17_code_review_tools/02_codex_security.md`
- **Thể loại:** Thể loại 3 (Bài học lý thuyết Quy trình — Công cụ — Cloud — Quản trị)
- **Chuẩn tham chiếu:** OpenAI Codex Security Docs, `NIST SP 800-218A`, `OWASP ASVS v5.0.0`
- **1. Khái niệm:**
  - Mở đầu bằng `Hiểu đơn giản là:`, giải thích khác biệt giữa SAST truyền thống theo mẫu cú pháp với AI security agent (`@openai/codex-security`), mô hình vận hành CLI/app/PR.
- **2. Phân tách trách nhiệm:**
  - Tách 3 mục riêng: Developer, AppSec, Platform.
- **3. Cơ chế hoạt động:**
  - Luồng 5 bước `Threat Model → Scan → Validate → Patch → Revalidate` minh họa trên repo `DocShare` kèm sơ đồ `mermaid`.
- **4. Cấu hình thực chiến:**
  - Quy trình chạy scan diff trên Pull Request, tiêu chí kiểm duyệt bản vá tối thiểu (minimal patch).
- **5. Tích hợp hệ thống:**
  - Kết hợp Codex Security song song Semgrep/Gitleaks trong CI/CD theo lộ trình Audit → Warn → Human-Approved Patch.
- **6. Kiểm soát cảnh báo giả:**
  - Các dạng ảo giác thường gặp của AI scanner, nguyên tắc human review bắt buộc trước khi merge.
- **7. Checklist kiểm tra:**
  - 5 điểm kiểm soát an toàn khi áp dụng Codex Security.
- **8. Bài tập thực hành:**
  - Tránh trùng bài gốc: chỉ rõ kịch bản gốc không dùng lại (nếu có).
  - Thiết kế mới 2–3 bài (kiểm chứng 1 cảnh báo AI giả trên PR diff `DocShare`, đánh giá độ tối thiểu của patch AI) kèm `<details><summary>Gợi ý lời giải</summary>`.
```

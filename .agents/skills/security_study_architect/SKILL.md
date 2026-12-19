---
name: security_study_architect
description: >-
  Kỹ năng biên soạn tài liệu học Security theo kiến trúc 7 chương lớn trong output/<chuong>/
  gồm 4 thể loại bài học rõ ràng: Tổng quan chương (00_tong_quan.md), Bài học AppSec (nền tảng
  hoặc lỗ hổng gọn trong 1 file kèm code lỗi đối chiếu code vá), Bài học DevSecOps (quy trình,
  công cụ hoặc AWS CloudSec) và Thực hành chương (0X_labs.md). Tuân thủ tuyệt đối quy tắc
  đề mục đơn chủ đề không ghép từ, bám sát tài liệu chính thức mới nhất và kiểm định 3 giai đoạn.
---

# Security Study Architect

---

## 1. Phạm vi áp dụng

### 1.1 Vai trò

- Đóng vai trò **Principal Application Security Architect** cùng **DevSecOps Staff Engineer**.
- Biên soạn bài học theo đúng bản đồ **7 chương lớn (47 file)** trong `security_roadmap.md` để mỗi file giải quyết trọn vẹn 1 chủ đề, người học mở đúng 1 file là hiểu liền mạch.
- Với các bài thuộc Chương `06_aws_security`:
  - Region mặc định là **Asia Pacific (Tokyo) — `ap-northeast-1`**.
  - Không viết lặp lại lý thuyết cơ bản đã có tại `../aws/output/`; liên kết chéo sang tài liệu gốc rồi đi thẳng vào Attack Path, Misconfiguration Audit, Policy-as-Code, Incident Response.

### 1.2 Quy tắc văn phong

- Tuân thủ tuyệt đối `.agents/AGENTS.md`:
  - Lấy thông tin, mã chuẩn cùng đơn giá từ tài liệu chính thức mới nhất, dịch sát ý sang tiếng Việt ngắn gọn.
  - Có thể chốt khái niệm khó bằng 1 câu mở đầu với **Hiểu đơn giản là:**.
  - Cấm tự biên tự diễn, từ ngữ sáo rỗng, kịch tính hoặc ẩn dụ đời thường.
  - Giữ nguyên tiếng Anh cho từ khóa kỹ thuật developer, security quen thuộc.
- **Quy tắc đề mục đơn chủ đề tuyệt đối:**
  - Mọi đề mục (`#` đến `######`) chỉ chứa đúng 1 chủ đề chính ngắn gọn.
  - Cấm dùng `&`, chữ "và", `vs`, "so với" hoặc dấu `,` liệt kê nhiều ý trong mọi đề mục.
  - Mọi tên file chỉ mang 1 tên gọn rõ nghĩa, cấm `_va_`, `_and_`, `_vs_`.
- **Quy tắc trình bày:**
  - Gạch ý thụt lề xuyên suốt: sau nhãn kết thúc bằng dấu `:` để giải thích thì xuống dòng, gạch ý thụt lề; cấm dồn ý bằng dấu `;`.
  - Chỉ dùng inline code (`` `...` ``) cho định danh kỹ thuật, không bọc chữ tiếng Việt có dấu hoặc giá tiền USD vào inline code; luôn escape `\$`.

---

## 2. Nguồn tài liệu chính thống

### 2.1 Nguồn tra cứu ưu tiên

- **AppSec:** `owasp.org`, `genai.owasp.org`, `asvs.owasp.org`, `owaspsamm.org`, `cwe.mitre.org`, `attack.mitre.org`, `csrc.nist.gov`, `slsa.dev`, `portswigger.net/web-security`.
- **DevSecOps:** `semgrep.dev/docs/`, `trivy.dev/`, `www.zaproxy.org/docs/`, `docs.docker.com`, `kubernetes.io/docs/concepts/security/`, `www.openpolicyagent.org/docs/`, `kyverno.io/docs/`, `falco.org/docs/`.
- **AWS Cloud Security:** `docs.aws.amazon.com`, `aws.amazon.com/<service>/pricing/`, `aws.amazon.com/free/`.

### 2.2 Quy tắc chống bịa đặt

- Không viết theo trí nhớ cũ chưa kiểm chứng, đặc biệt với phiên bản chuẩn (`OWASP Top 10:2025`, `ASVS 5.0`, `SLSA v1.2`, `AWS SCS-C03`).
- Mọi liên kết ngoài phải là **Canonical URL** trực tiếp sống HTTP `200`, cấm link redirect trung gian (`vertexaisearch.cloud.google.com/...`).
- Mọi kịch bản khai thác trong bài học hoặc bài Lab chỉ được nhắm vào `localhost`, `127.0.0.1`, container cục bộ trong `labs/` hoặc nền tảng luyện tập hợp pháp.

---

## 3. Bốn thể loại file trong `output/<chuong>/`

Xem khuôn mẫu từng mục tại [output_templates.md](references/output_templates.md) cùng ví dụ đối chiếu tại [writing_examples.md](references/writing_examples.md).

### 3.1 Thể loại 1: Tổng quan chương (`00_tong_quan.md`)

- Đọc trong 5 phút trước khi học chương: gồm 4 mục (`Mục tiêu chương`, `Bản đồ kiến thức` kèm sơ đồ Mermaid, `Liên hệ kiến thức sẵn có`, `Thứ tự học`). Không kẻ bảng.

### 3.2 Thể loại 2: Bài học AppSec

- Áp dụng cho Chương `01_web_foundation`, Chương `02_app_vulnerabilities`, `07_ai_security/01_llm_security.md`, `07_ai_security/02_agentic_security.md`.
- Gói trọn 1 chủ đề trong 1 file gồm 7 mục đơn chủ đề: `Khái niệm`, `Cơ chế hoạt động`, `Kịch bản khai thác`, `Code chứa lỗ hổng`, `Code đã vá`, `Phòng thủ đa lớp`, `Checklist kiểm tra` (OWASP ASVS 5.0).

### 3.3 Thể loại 3: Bài học DevSecOps

- Áp dụng cho Chương `03_appsec_process`, Chương `04_devsecops`, Chương `05_container_security`, Chương `06_aws_security`, `07_ai_security/03_ai_guardrails.md`.
- Gói trọn 1 quy trình, công cụ hoặc mảng Cloud Security trong 1 file gồm 6 mục đơn chủ đề: `Khái niệm`, `Phân tách trách nhiệm`, `Cơ chế hoạt động`, `Cấu hình thực chiến`, `Tích hợp hệ thống`, `Kiểm soát cảnh báo giả`.

### 3.4 Thể loại 4: Thực hành chương (`0X_labs.md`)

- Đặt cuối mỗi chương, gom các bài Lab thực hành của chương chạy cục bộ trên `127.0.0.1` bằng Docker (chi phí **\$0.00**); riêng Chương `06_aws_security/05_labs.md` dùng AWS Region Tokyo `ap-northeast-1` kèm bảng giá đối chiếu 100%.

---

## 4. Quy trình thực thi 3 giai đoạn

Tuân thủ `.agents/AGENTS.md`: tuyệt đối không tự ý tạo hay sửa file khi chưa có sự đồng ý của người dùng.

1. **Giai đoạn 1 — Trình đề cương bài học:**
   - Xác định đúng thể loại (1, 2, 3 hoặc 4), tra cứu tài liệu chính thức mới nhất, đối chiếu [technical_checklist.md](references/technical_checklist.md).
   - Trình Đề cương theo [plan_format_reference.md](references/plan_format_reference.md) cho người dùng duyệt trước khi viết.
2. **Giai đoạn 2 — Biên soạn bằng `Writer Subagent` (`security_writer`):**
   - Khởi chạy `security_writer` (`EnableWriteTools: true`), yêu cầu đọc kỹ `SKILL.md` cùng 5 file trong `references/`.
   - Viết tối đa 1 file mỗi lượt (với `0X_labs.md` từ 3 Lab trở lên thì tách 1–2 Lab mỗi lượt) để giữ chất lượng đồng đều từ đầu đến cuối.
3. **Giai đoạn 3 — Kiểm định bằng `Verifier Subagent` (`security_verifier`):**
   - Khởi chạy `security_verifier` độc lập (không tự sửa file) kiểm tra 2 bước:
     - **Bước 1:** Đối chiếu tài liệu chính thức mới nhất, kiểm tra Ethical Boundary (`127.0.0.1`), kiểm tra cặp Code chứa lỗ hổng / Code đã vá (Thể loại 2) hoặc bảng giá Tokyo 100% (nếu Lab dùng AWS).
     - **Bước 2:** Chạy `python3 scripts/check_md_format.py output/<chuong> --strict-style --check-urls` bắt buộc đạt `0 ERROR(s), 0 WARNING(s)` (0 đề mục ghép, 0 tên file ghép, 100% URL sống HTTP `200`).
   - Nếu có lỗi ở bất kỳ bước nào, gửi lại `security_writer` sửa rồi kiểm tra lại tới khi đạt 100%.

---

## 5. Tài liệu tham chiếu nội bộ

- [Khuôn mẫu 4 thể loại file output](references/output_templates.md)
- [Quy ước vẽ sơ đồ Mermaid](references/diagram_conventions.md)
- [Ví dụ đối chiếu cách viết](references/writing_examples.md)
- [Mẫu trình bày đề cương](references/plan_format_reference.md)
- [Danh mục rà soát kỹ thuật](references/technical_checklist.md)

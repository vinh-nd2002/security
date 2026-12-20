---
name: security_study_architect
description: >-
  Kỹ năng biên soạn tài liệu học Security theo kiến trúc 7 chương lớn trong output/<chuong>/
  gồm 4 thể loại bài học rõ ràng: Tổng quan chương (00_tong_quan.md), Bài học AppSec (nền tảng
  hoặc lỗ hổng gọn trong 1 file kèm code lỗi đối chiếu code vá), Bài học DevSecOps (quy trình,
  công cụ hoặc AWS CloudSec) và Thực hành chương (0X_labs.md). Tuân thủ tuyệt đối quy tắc
  đề mục đơn chủ đề không ghép từ, giải thích chi tiết từ gốc kèm ví dụ dữ liệu thật, code mẫu
  bài học ngắn gọn không nhồi boilerplate, bám sát tài liệu chính thức mới nhất và kiểm định 3 giai đoạn.
---

# Security Study Architect

---

## 1. Phạm vi áp dụng

### 1.1 Vai trò

- Đóng vai trò **Principal Application Security Architect** cùng **DevSecOps Staff Engineer**.
- Biên soạn bài học theo đúng bản đồ **7 chương lớn (47 file)** trong `security_roadmap.md` để mỗi file giải quyết trọn vẹn 1 chủ đề, người học mở đúng 1 file là hiểu liền mạch từ gốc đến cách vá.
- Với các bài thuộc Chương `06_aws_security`:
  - Region mặc định là **Asia Pacific (Tokyo) — `ap-northeast-1`**.
  - Không viết lặp lại lý thuyết cơ bản đã có tại `../aws/output/`. Hãy liên kết chéo sang tài liệu gốc rồi đi thẳng vào Attack Path, Misconfiguration Audit, Policy-as-Code cùng Incident Response.

### 1.2 Quy tắc văn phong

- Tuân thủ tuyệt đối `.agents/AGENTS.md`:
  - Lấy thông tin, mã chuẩn cùng đơn giá từ tài liệu chính thức mới nhất, diễn đạt trực diện sang tiếng Việt dễ hiểu.
  - Cấm tự biên tự diễn, từ ngữ sáo rỗng, kịch tính hoặc ẩn dụ đời thường.
  - Giữ nguyên tiếng Anh cho từ khóa kỹ thuật developer cùng security quen thuộc.
- **Giải thích chi tiết từ gốc kèm ví dụ cụ thể:**
  - Viết cho người đang học hiểu được từ đầu đến cuối, không viết kiểu bảng tóm tắt hay báo cáo kiểm toán khô khan.
  - Mở đầu Mục 1 bằng `- **Hiểu đơn giản là:**` để chốt bản chất ngay từ dòng đầu tiên.
  - Mọi khái niệm hoặc cơ chế bảo mật mới bắt buộc giải thích rõ 3 điểm: cơ chế đó là gì, tồn tại để giải quyết vấn đề gì trong ứng dụng thật, cùng hậu quả cụ thể nếu thiếu hoặc cấu hình sai.
  - Mọi thuật ngữ kỹ thuật chuyên sâu khi xuất hiện lần đầu (như `stateless`, `idempotent`, `Forward Secrecy`, `AEAD`, `SNI`, `MIME sniffing`, `Same-Origin`, `Preflight`, `nonce`, `entropy`, `salt`, `CSPRNG`, `PEP`, `PDP`, `Confused Deputy`, `TOCTOU`, `Magic Bytes`, `Fail-Open`...) phải được giải thích ngay bằng câu tiếng Việt dễ hiểu, không thả thuật ngữ lửng lơ.
  - Mỗi cơ chế hoặc header quan trọng bắt buộc đi kèm **ít nhất 1 ví dụ cụ thể bằng dữ liệu thật** (HTTP request/response thô có chú thích từng dòng, chuỗi JWT giải mã ra JSON thật, câu SQL trước–sau khi ghép input, bản ghi log phẳng đối chiếu Structured JSON, tình huống 2 tab trình duyệt...).
  - Không nhồi một chuỗi dài mã chuẩn (`RFC`, `ASVS`, `CWE`, `OWASP`) ngay trong câu giải thích khái niệm hay giữa câu phân tích cơ chế. Gom toàn bộ mã chuẩn tham chiếu vào 1 mục `- **Chuẩn tham chiếu:**` ở cuối Mục 1 cùng mục `Checklist kiểm tra` và `Tài liệu tham khảo` để mạch đọc luôn liền mạch.
  - Giữ code mẫu trong bài học lý thuyết ngắn gọn (~30–80 dòng mỗi khối), tập trung trực tiếp vào dòng gây lỗi đối chiếu dòng đã vá (chú thích rõ `// Lỗi 1:` đối chiếu `// Vá 1:`). Dùng tiện ích chuẩn sẵn có (như `import { json } from "node:stream/consumers"`) hoặc viết hàm cốt lõi tập trung, còn toàn bộ đoạn boilerplate dựng server đầy đủ (`readJsonBody`, `parseCookies`, `Dockerfile`, `docker-compose.yml`) đặt trong file thực hành `0X_labs.md`.
- **Quy tắc đề mục đơn chủ đề tuyệt đối:**
  - Mọi đề mục (`#` đến `######`) chỉ chứa đúng 1 chủ đề chính ngắn gọn.
  - Cấm dùng `&`, chữ "và", `vs`, "so với" hoặc dấu `,` liệt kê nhiều ý trong mọi đề mục.
  - Mọi tên file chỉ mang 1 tên gọn rõ nghĩa, cấm `_va_`, `_and_`, `_vs_`.
- **Quy tắc trình bày:**
  - Gạch ý thụt lề xuyên suốt: sau nhãn kết thúc bằng dấu `:` để giải thích thì xuống dòng, gạch ý thụt lề, và cấm dồn nhiều ý trên 1 dòng bằng dấu `;`.
  - Chỉ dùng inline code (`` `...` ``) cho định danh kỹ thuật, không bọc chữ tiếng Việt có dấu hoặc giá tiền USD vào inline code. Luôn escape `\$` trong văn bản thường.

---

## 2. Nguồn tài liệu chính thống

### 2.1 Nguồn tra cứu ưu tiên

- **AppSec:** `owasp.org`, `genai.owasp.org`, `github.com/OWASP/ASVS` (tag chính thức `v5.0.0`), `owaspsamm.org`, `cwe.mitre.org`, `attack.mitre.org`, `csrc.nist.gov`, `rfc-editor.org`, `slsa.dev`, `portswigger.net/web-security`.
- **DevSecOps:** `semgrep.dev/docs/`, `trivy.dev/`, `www.zaproxy.org/docs/`, `docs.docker.com`, `kubernetes.io/docs/concepts/security/`, `www.openpolicyagent.org/docs/`, `kyverno.io/docs/`, `falco.org/docs/`.
- **AWS Cloud Security:** `docs.aws.amazon.com`, `aws.amazon.com/<service>/pricing/`, `aws.amazon.com/free/`.

### 2.2 Quy tắc chống bịa đặt

- Không viết theo trí nhớ cũ chưa kiểm chứng, đặc biệt với phiên bản chuẩn (`OWASP Top 10:2025`, `OWASP API Security Top 10:2023`, `OWASP ASVS v5.0.0`, `NIST SP 800-63-4`, `RFC 9700`, `RFC 10024`, `SLSA v1.2`, `AWS SCS-C03`).
- Mọi điều khoản `OWASP ASVS 5.0` (cả số mục lẫn `Level 1`/`2`/`3`) bắt buộc đối chiếu trực tiếp nguyên văn trên tag `v5.0.0` của repo `OWASP/ASVS`, tuyệt đối không đoán số hoặc lấy nhầm số chương của ASVS 4.0.
- Mọi liên kết ngoài phải là **Canonical URL** trực tiếp sống HTTP `200`, cấm link redirect trung gian (`vertexaisearch.cloud.google.com/...`).
- Mọi kịch bản khai thác trong bài học hoặc bài Lab chỉ được nhắm vào `localhost`, `127.0.0.1`, container cục bộ trong `labs/` hoặc nền tảng luyện tập hợp pháp.

---

## 3. Bốn thể loại file trong `output/<chuong>/`

Xem khuôn mẫu từng mục tại [output_templates.md](references/output_templates.md) cùng ví dụ đối chiếu tại [writing_examples.md](references/writing_examples.md).

### 3.1 Thể loại 1: Tổng quan chương (`00_tong_quan.md`)

- Đọc trong 5 phút trước khi học chương: gồm 4 mục (`Mục tiêu chương`, `Bản đồ kiến thức` kèm sơ đồ Mermaid, `Liên hệ kiến thức sẵn có`, `Thứ tự học`). Không kẻ bảng.

### 3.2 Thể loại 2: Bài học AppSec

- Áp dụng cho Chương `01_web_foundation`, Chương `02_app_vulnerabilities`, `07_ai_security/01_llm_security.md`, `07_ai_security/02_agentic_security.md`.
- Gói trọn 1 chủ đề trong 1 file (~450–580 dòng mạch lạc như chuẩn `01_http.md`) gồm 7 mục đơn chủ đề: `Khái niệm`, `Cơ chế hoạt động`, `Kịch bản khai thác`, `Code chứa lỗ hổng`, `Code đã vá`, `Phòng thủ đa lớp`, `Checklist kiểm tra` (OWASP ASVS 5.0) kèm `Tài liệu tham khảo`.

### 3.3 Thể loại 3: Bài học DevSecOps

- Áp dụng cho Chương `03_appsec_process`, Chương `04_devsecops`, Chương `05_container_security`, Chương `06_aws_security`, `07_ai_security/03_ai_guardrails.md`.
- Gói trọn 1 quy trình, công cụ hoặc mảng Cloud Security trong 1 file gồm 6 mục đơn chủ đề: `Khái niệm`, `Phân tách trách nhiệm`, `Cơ chế hoạt động`, `Cấu hình thực chiến`, `Tích hợp hệ thống`, `Kiểm soát cảnh báo giả`.

### 3.4 Thể loại 4: Thực hành chương (`0X_labs.md`)

- Đặt cuối mỗi chương, gom các bài Lab thực hành đầy đủ mã nguồn server, `Dockerfile` non-root cùng `docker-compose.yml` chạy cục bộ trên `127.0.0.1` (chi phí **\$0.00**). Riêng Chương `06_aws_security/05_labs.md` dùng AWS Region Tokyo `ap-northeast-1` kèm bảng giá đối chiếu 100%.

---

## 4. Quy trình thực thi 3 giai đoạn

Tuân thủ `.agents/AGENTS.md`: tuyệt đối không tự ý tạo hay sửa file khi chưa có sự đồng ý của người dùng.

1. **Giai đoạn 1 — Trình đề cương bài học:**
   - Xác định đúng thể loại (1, 2, 3 hoặc 4), tra cứu tài liệu chính thức mới nhất, đối chiếu [technical_checklist.md](references/technical_checklist.md).
   - Trình Đề cương theo [plan_format_reference.md](references/plan_format_reference.md) (nêu rõ ví dụ dữ liệu thật, thuật ngữ cần giải thích, phạm vi code mẫu gọn) cho người dùng duyệt trước khi viết.
2. **Giai đoạn 2 — Biên soạn bằng `Writer Subagent` (`security_writer`):**
   - Khởi chạy `security_writer` (`EnableWriteTools: true`), yêu cầu đọc kỹ `.agents/AGENTS.md`, `SKILL.md`, 5 file trong `references/` cùng bài chuẩn mẫu `output/01_web_foundation/01_http.md`.
   - Viết tối đa 1 file mỗi lượt để giữ chất lượng đồng đều từ đầu đến cuối. Với `0X_labs.md` từ 3 Lab trở lên thì tách 1–2 Lab mỗi lượt, còn với bài lý thuyết nhiều nhánh có thể chia 2–3 lượt ghi ngắn.
3. **Giai đoạn 3 — Kiểm định bằng `Verifier Subagent` (`security_verifier`):**
   - Khởi chạy `security_verifier` độc lập (không tự sửa file) kiểm tra 2 bước:
     - **Bước 1 (Chuyên môn, sư phạm, mã nguồn, đạo đức):**
       - Đối chiếu nguyên văn tài liệu chính thức mới nhất (gồm số điều khoản lẫn Level trên tag `v5.0.0` của `OWASP/ASVS`).
       - Kiểm tra tiêu chí dạy từ gốc của `AGENTS.md`: mở đầu bằng `Hiểu đơn giản là:`, đủ 3 điểm cho mọi cơ chế mới, giải thích thuật ngữ lần đầu xuất hiện, có ví dụ dữ liệu thật, không nhồi chuỗi mã chuẩn trong câu giải thích, và code mẫu bài học ngắn gọn không phình boilerplate.
       - Kiểm tra cú pháp mọi khối JavaScript ESM bằng `node --input-type=module --check`, kiểm tra logic cặp `Code chứa lỗ hổng` / `Code đã vá` không còn bypass hay bug runtime, kiểm tra Ethical Boundary (`127.0.0.1`), kiểm tra bảng giá Tokyo 100% (nếu Lab dùng AWS).
     - **Bước 2 (Kiểm định tự động):**
       - Chạy `python3 scripts/check_md_format.py output/<chuong> --strict-style --check-urls` bắt buộc đạt `0 ERROR(s), 0 WARNING(s)` (0 đề mục ghép, 0 tên file ghép, 100% URL sống HTTP `200`).
   - Nếu có lỗi ở bất kỳ bước nào, gửi lại `security_writer` sửa rồi kiểm tra lại tới khi đạt 100%.

---

## 5. Tài liệu tham chiếu nội bộ

- [Khuôn mẫu 4 thể loại file output](references/output_templates.md)
- [Quy ước vẽ sơ đồ Mermaid](references/diagram_conventions.md)
- [Ví dụ đối chiếu cách viết](references/writing_examples.md)
- [Mẫu trình bày đề cương](references/plan_format_reference.md)
- [Danh mục rà soát kỹ thuật](references/technical_checklist.md)

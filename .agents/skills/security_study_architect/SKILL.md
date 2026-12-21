---
name: security_study_architect
description: >-
  Kỹ năng biên soạn tài liệu học tập Security dạng Markdown trong output/ chia theo 7 tuần
  (24 session AppSec Training) gồm 3 thể loại bài học rõ ràng: Tổng quan tuần (00_tong_quan.md),
  Bài học AppSec (nền tảng hoặc lỗ hổng kèm ví dụ DocShare, code lỗi đối chiếu code vá đa ngôn
  ngữ, test chứng minh bản vá cùng mục Bài tập thực hành thiết kế mới độc lập với assignment gốc),
  Bài học Quy trình — Công cụ — Cloud — Quản trị (kèm mục Bài tập thực hành thiết kế mới).
  Tuân thủ đề mục đơn chủ đề, giải thích sâu từ gốc không dịch máy, bám sát chuẩn chính thống mới
  nhất (OWASP Top 10:2025, ASVS v5.0.0, WSTG v4.2, LLM Top 10:2026, Agentic Top 10 2026, SLSA v1.2,
  NIST SP 800-63-4) cùng quy trình kiểm định 3 giai đoạn.
---

# Security Study Architect

---

## 1. Phạm vi áp dụng

### 1.1 Vai trò

- Đóng vai trò **Principal Application Security Architect** cùng **DevSecOps Staff Engineer**.
- Biên soạn trọn bộ tài liệu lý thuyết học tập dạng Markdown theo đúng bản đồ **7 tuần (24 session lý thuyết / 53 file)** trong `security_roadmap.md`:
  - `output/week_01_foundations/` (`S01`–`S04`)
  - `output/week_02_web_vulnerabilities/` (`S06`–`S09`)
  - `output/week_03_api_ai_threat_modeling/` (`S11`–`S14`)
  - `output/week_04_code_review_pentest/` (`S16`–`S18`)
  - `output/week_05_devsecops/` (`S21`–`S24`)
  - `output/week_06_cloud_vuln_management/` (`S26`–`S29`)
  - `output/week_07_appsec_role/` (`S31`)
- **Phạm vi nội dung kèm thực hành củng cố:**
  - Mỗi bài học gồm đầy đủ kiến thức lý thuyết từ gốc, cơ chế kỹ thuật, ví dụ dữ liệu thật trên `DocShare`, code lỗi đối chiếu code vá, đoạn test chứng minh bản vá cùng mục **`Bài tập thực hành`** cuối bài gồm **2–3 bài Assignment hoặc Mini-Lab thiết kế mới hoàn toàn** để củng cố kiến thức.
  - **Quy tắc chống lộ bài gốc:** Tuyệt đối loại bỏ nội dung, kịch bản, đoạn code hay đáp án của các file `assignment.html` gốc cùng các buổi thi hoặc nộp bài (`S00`, `S05`, `S10`, `S15`, `S19`, `S20`, `S25`, `S30`, `S32`–`S35`) khỏi `output/` để người học tự giải riêng bộ bài gốc.
  - Phần gợi ý cùng đáp án của mỗi bài tập thực hành mới phải thu gọn trong thẻ `<details><summary>Gợi ý lời giải</summary>...</details>` để người học tự làm trước rồi mới mở đối chiếu; bài cần môi trường Docker nhiều container chạy thật tách riêng sang `labs/` theo skill `security_lab_sandbox`.
- Với nhóm bài Cloud (`week_06_cloud_vuln_management/S26_cloud_iac_secrets/`):
  - Region AWS mặc định là **Asia Pacific (Tokyo) — `ap-northeast-1`**.
  - Không viết lặp lại lý thuyết dịch vụ AWS cơ bản đã có tại `../aws/output/`. Hãy liên kết chéo sang tài liệu gốc rồi đi thẳng vào Shared Responsibility, Attack Path, IAM Privilege Escalation, Terraform IaC Scanning, Vault Secrets Management và OIDC.

### 1.2 Quy tắc văn phong

- Tuân thủ tuyệt đối `.agents/AGENTS.md`:
  - Lấy khung phạm vi từ chương trình AppSec Training, tra cứu trực tiếp tài liệu chính thức mới nhất, rồi tự biên soạn lại bằng tiếng Việt dễ hiểu (cấm dịch máy từng câu từ file nguồn `S01`–`S04`).
  - Cấm tự biên tự diễn, từ ngữ sáo rỗng, kịch tính hoặc ẩn dụ đời thường.
  - Giữ nguyên tiếng Anh cho toàn bộ từ khóa kỹ thuật developer cùng security quen thuộc.
- **Giải thích chi tiết từ gốc kèm ví dụ cụ thể:**
  - Viết cho người đang học hiểu được từ đầu đến cuối, không viết kiểu bảng tóm tắt hay báo cáo kiểm toán khô khan.
  - Mở đầu Mục 1 bằng `- **Hiểu đơn giản là:**` để chốt bản chất ngay từ dòng đầu tiên.
  - Dùng hệ ứng dụng mẫu xuyên suốt **`DocShare`** (ứng dụng tải lên, chia sẻ tài liệu gồm Web/API, Admin panel, Database, Object Storage, Thumbnail Worker) để người học gắn kết kiến thức qua các tuần.
  - Mọi khái niệm hoặc cơ chế bảo mật mới bắt buộc giải thích rõ 3 điểm: cơ chế đó là gì, tồn tại để giải quyết vấn đề gì trong ứng dụng thật, cùng hậu quả cụ thể nếu thiếu hoặc cấu hình sai.
  - Mọi thuật ngữ kỹ thuật chuyên sâu khi xuất hiện lần đầu (như `stateless`, `idempotent`, `Forward Secrecy`, `AEAD`, `SNI`, `MIME sniffing`, `Same-Origin`, `Preflight`, `nonce`, `entropy`, `salt`, `pepper`, `CSPRNG`, `PEP`, `PDP`, `Confused Deputy`, `TOCTOU`, `Magic Bytes`, `Fail-Open`, `Least Agency`...) phải được giải thích ngay bằng câu tiếng Việt dễ hiểu.
  - Mỗi cơ chế hoặc header quan trọng bắt buộc đi kèm **ít nhất 1 ví dụ cụ thể bằng dữ liệu thật** (HTTP request/response thô có chú thích từng dòng, chuỗi JWT giải mã ra JSON thật, câu SQL trước–sau khi ghép input, bản ghi log phẳng đối chiếu Structured JSON, tình huống 2 tab trình duyệt...).
  - Không nhồi một chuỗi dài mã chuẩn (`RFC`, `ASVS`, `WSTG`, `CWE`, `OWASP`) ngay trong câu giải thích khái niệm. Gom toàn bộ mã chuẩn tham chiếu vào 1 mục `- **Chuẩn tham chiếu:**` ở cuối Mục 1 cùng mục `Checklist kiểm tra` và `Tài liệu tham khảo`.
  - Giữ code mẫu ngắn gọn (~30–80 dòng mỗi khối), tập trung trực tiếp vào dòng gây lỗi đối chiếu dòng đã vá (`// Lỗi 1:` đối chiếu `// Vá 1:`), dùng Node.js ESM làm ngôn ngữ chính và bổ sung Java, Python, Go cho các chủ đề đa nền tảng (`S01`, `S03`, `S04`, `S16`), kèm 1 khối unit test bảo mật ngắn chứng minh bản vá. Khi cần dựng sandbox Docker đầy đủ, tách sang `labs/` bằng skill `security_lab_sandbox`.
- **Quy tắc đề mục đơn chủ đề tuyệt đối:**
  - Mọi đề mục (`#` đến `######`) chỉ chứa đúng 1 chủ đề chính ngắn gọn.
  - Cấm dùng `&`, chữ "và", `vs`, "so với" hoặc dấu `,` liệt kê nhiều ý trong mọi đề mục.
  - Mọi tên file và thư mục chỉ mang 1 tên gọn rõ nghĩa, cấm `_va_`, `_and_`, `_vs_`.
- **Quy tắc trình bày:**
  - Gạch ý thụt lề xuyên suốt: sau nhãn kết thúc bằng dấu `:` để giải thích thì xuống dòng, gạch ý thụt lề, cấm dồn nhiều ý trên 1 dòng bằng dấu `;`.
  - Chỉ dùng inline code (`` `...` ``) cho định danh kỹ thuật, không bọc chữ tiếng Việt có dấu hoặc giá tiền USD vào inline code. Luôn escape `\$` trong văn bản thường.

---

## 2. Nguồn tài liệu chính thống

### 2.1 Nguồn tra cứu ưu tiên

- **AppSec:** `owasp.org/Top10/2025/`, `asvs.owasp.org` + `github.com/OWASP/ASVS` (tag `v5.0.0`), `owasp.org/www-project-web-security-testing-guide/v42/` (`WSTG v4.2`), `cheatsheetseries.owasp.org` (cùng `IndexASVS.html`), `top10proactive.owasp.org` (`2024`), `api-security.owasp.org` (`2023`), `devguide.owasp.org`, `owaspsamm.org` (`v2.2.0`), `cwe.mitre.org`, `attack.mitre.org`, `first.org` (`CVSS v4.0`, `EPSS`), `cisa.gov/securebydesign`, `csrc.nist.gov` (`SP 800-63-4`, `SP 800-218`, `SP 800-57`, `SP 800-38D`, `SP 800-131A`), `rfc-editor.org` (`RFC 8446`, `RFC 9110–9114`, `RFC 9700`, `RFC 10024`), `configurator.tlsref.org` + `docs.tlsref.org` (kế thừa Mozilla Server Side TLS), `doc.libsodium.org`, `portswigger.net/web-security`.
- **AI Security:** `genai.owasp.org` (`OWASP Top 10 for LLM Applications 2026`, `OWASP Top 10 for Agentic Applications 2026 ASI01–ASI10`, `OWASP AST10`), `developers.openai.com` (`Codex Security`), `promptfoo.dev/docs/`.
- **DevSecOps:** `slsa.dev` (`v1.2`), `semgrep.dev/docs/`, `trivy.dev/`, `www.zaproxy.org/docs/`, `docs.docker.com`, `kubernetes.io/docs/concepts/security/`, `www.openpolicyagent.org/docs/`, `kyverno.io/docs/`, `falco.org/docs/`.
- **Cloud Security:** `docs.aws.amazon.com`, `aws.amazon.com/<service>/pricing/`, `developer.hashicorp.com/vault/docs`, `developer.hashicorp.com/terraform/docs`.

### 2.2 Quy tắc chống bịa đặt

- Không viết theo trí nhớ cũ chưa kiểm chứng, đặc biệt với phiên bản chuẩn cập nhật cuối 2026 (`OWASP Top 10:2025`, `OWASP API Top 10:2023`, `OWASP ASVS v5.0.0`, `OWASP WSTG v4.2`, `OWASP Proactive Controls 2024`, `OWASP LLM Top 10:2026`, `OWASP Agentic 2026 ASI01–ASI10`, `NIST SP 800-63-4`, `NIST SP 800-218 v1.1 / Rev. 1 Draft / 218A`, `RFC 9700`, `RFC 10024`, `SLSA v1.2`, `CVSS v4.0`, `EPSS`, `AWS SCS-C03`).
- Mọi điều khoản `OWASP ASVS 5.0` (định dạng `v5.0.0-X.Y.Z` kèm `Level 1`/`2`/`3`) bắt buộc đối chiếu nguyên văn trên tag `v5.0.0` của `OWASP/ASVS`, không dùng nhầm số chương của ASVS 4.0.3.
- Mọi mã kiểm thử `OWASP WSTG` viết đủ phiên bản (`WSTG-v42-CAT-NN`) và chỉ trích dẫn mã tồn tại thật trong v4.2.
- Mọi liên kết ngoài phải là **Canonical URL** trực tiếp sống HTTP `200`, cấm link redirect trung gian (`vertexaisearch.cloud.google.com/...`).
- Mọi kịch bản khai thác minh họa chỉ được nhắm vào `localhost`, `127.0.0.1` hoặc nền tảng luyện tập hợp pháp.

---

## 3. Ba thể loại file trong `output/`

Xem khuôn mẫu từng mục tại [output_templates.md](references/output_templates.md) cùng ví dụ đối chiếu tại [writing_examples.md](references/writing_examples.md).

### 3.1 Thể loại 1: Tổng quan tuần (`00_tong_quan.md`)

- Đặt tại đầu mỗi thư mục tuần (`output/week_01_foundations/00_tong_quan.md` → `output/week_07_appsec_role/00_tong_quan.md`).
- Đọc trong 5 phút trước khi học tuần: gồm 4 mục (`Mục tiêu tuần`, `Bản đồ kiến thức` kèm sơ đồ Mermaid, `Liên hệ kiến thức sẵn có`, `Thứ tự học`). Không kẻ bảng.

### 3.2 Thể loại 2: Bài học AppSec

- Áp dụng cho Week 1 (`S01`–`S04`), Week 2 (`S06`–`S09`), Week 3 (`S11`–`S13`), tách rõ 2 nhánh theo đúng bản chất nội dung để tuyệt đối không lệch trọng tâm:
  - **Nhánh 2A — Bài học nền tảng khái niệm hoặc khung chuẩn rộng (`S01/01`, `S01/02`, `S04/01`):**
    - Dành tối thiểu 75% dung lượng giải thích thật sâu từng khái niệm từ gốc, cơ chế, sai lầm hay gặp, câu hỏi áp dụng khi review thực tế và đặt các đoạn code hoặc cấu hình lỗi đối chiếu bản vá ngắn gọn (8–20 dòng) **ngay bên dưới từng khái niệm**.
    - Cấm ép vào khung `Kịch bản khai thác` hay viết khối code lan man ngoài chủ đề làm loãng phần giải thích khái niệm.
    - Bắt buộc có `Khái niệm` (`Hiểu đơn giản là:`), ví dụ thực tế `DocShare`, sơ đồ Mermaid, hướng dẫn vận dụng thực tế, `Checklist kiểm tra`, `Bài tập thực hành` mới hoàn toàn (kèm `<details>`) và `Tài liệu tham khảo`.
  - **Nhánh 2B — Bài học chuyên sâu một lỗ hổng hoặc cơ chế (`S01/03`, `S01/04`, `S02/01`–`02`, `S03/01`–`05`, `S04/02`–`04`, Week 2–3):**
    - Gói trọn 1 chủ đề trong 1 file (~550–750 dòng mạch lạc) gồm 9 mục đơn chủ đề: `Khái niệm`, `Cơ chế hoạt động` (giải thích sâu từ gốc trước khi vào code), `Kịch bản khai thác`, `Code chứa lỗ hổng`, `Code đã vá`, `Kiểm chứng bản vá`, `Phòng thủ đa lớp`, `Checklist kiểm tra` (`ASVS v5.0.0` + `WSTG v4.2`), **`Bài tập thực hành`** (2–3 Assignment / Mini-Lab thiết kế mới kèm `<details>`) và `Tài liệu tham khảo`.

### 3.3 Thể loại 3: Bài học Quy trình — Công cụ — Cloud — Quản trị

- Áp dụng cho `S01/05`, `S02/03`, `S02/04`, `S14` (Threat Modeling), Week 4 (`S16`–`S18`), Week 5 (`S21`–`S24`), Week 6 (`S26`–`S29`), Week 7 (`S31`).
- Gói trọn 1 phương pháp luận, công cụ hoặc mảng Cloud/Quản trị trong 1 file gồm 8 mục đơn chủ đề: `Khái niệm`, `Phân tách trách nhiệm`, `Cơ chế hoạt động`, `Cấu hình thực chiến` (hoặc `Phương pháp thực chiến`), `Tích hợp hệ thống` (hoặc `Áp dụng thực tế`), `Kiểm soát cảnh báo giả` (hoặc `Lỗi thường gặp`), `Checklist kiểm tra`, **`Bài tập thực hành`** (2–3 Assignment / Mini-Lab thiết kế mới kèm `<details>`) và `Tài liệu tham khảo`.

---

## 4. Quy trình thực thi 3 giai đoạn

Tuân thủ `.agents/AGENTS.md`: tuyệt đối không tự ý tạo hay sửa file khi chưa có sự đồng ý của người dùng.

1. **Giai đoạn 1 — Trình đề cương bài học:**
   - Xác định đúng tuần, session và thể loại (1, 2 hoặc 3), tra cứu tài liệu chính thức mới nhất, đối chiếu [technical_checklist.md](references/technical_checklist.md).
   - Trình Đề cương theo [plan_format_reference.md](references/plan_format_reference.md) (nêu rõ ví dụ dữ liệu thật trên `DocShare`, thuật ngữ cần giải thích, ngôn ngữ code, phạm vi test chứng minh, nội dung `assignment.html` gốc cần tránh trùng cùng danh sách 2–3 bài thực hành thiết kế mới) cho người dùng duyệt trước khi viết.
2. **Giai đoạn 2 — Biên soạn bằng `Writer Subagent` (`security_writer`):**
   - Khởi chạy `security_writer` (`EnableWriteTools: true`), yêu cầu đọc kỹ `.agents/AGENTS.md`, `SKILL.md`, 5 file trong `references/` cùng phạm vi `theory.html` nguồn (tuyệt đối không sao chép đề hay đáp án từ `assignment.html` gốc).
   - Viết tối đa 1 file mỗi lượt để giữ chất lượng đồng đều từ đầu đến cuối; bài nhiều nhánh có thể chia 2 lượt ghi ngắn.
3. **Giai đoạn 3 — Kiểm định bằng `Verifier Subagent` (`security_verifier`):**
   - Khởi chạy `security_verifier` độc lập (không tự sửa file) kiểm tra 2 bước:
     - **Bước 1 (Chuyên môn, sư phạm, mã nguồn, thực hành, đạo đức):**
       - Đối chiếu nguyên văn tài liệu chính thức mới nhất (gồm số điều khoản lẫn Level trên tag `v5.0.0` của `OWASP/ASVS`, mã `WSTG-v42-*`, mã `LLM01:2026`–`LLM10:2026`, `ASI01`–`ASI10`).
       - Kiểm tra tiêu chí dạy từ gốc của `AGENTS.md`: mở đầu bằng `Hiểu đơn giản là:`, đủ 3 điểm cho mọi cơ chế mới, giải thích thuật ngữ lần đầu xuất hiện, có ví dụ dữ liệu thật, không nhồi chuỗi mã chuẩn trong câu giải thích, không dịch máy từng câu, code mẫu ngắn gọn không phình boilerplate.
       - Kiểm tra mục `Bài tập thực hành`: xác nhận có đủ 2–3 bài thiết kế mới hoàn toàn không trùng đề hoặc làm lộ lời giải `assignment.html` gốc, có tiêu chí tự kiểm chứng rõ ràng và gợi ý lời giải đặt trong thẻ `<details>` đóng mở chuẩn.
       - Kiểm tra cú pháp mọi khối JavaScript ESM (cả trong bài học lẫn trong `<details>`) bằng `node --input-type=module --check`, kiểm tra logic cặp `Code chứa lỗ hổng` / `Code đã vá` / `Kiểm chứng bản vá` không còn bypass hay lỗi runtime, kiểm tra Ethical Boundary (`127.0.0.1`).
     - **Bước 2 (Kiểm định tự động):**
       - Chạy `python3 scripts/check_md_format.py output/<tuan> --strict-style --check-urls` bắt buộc đạt `0 ERROR(s), 0 WARNING(s)` (0 đề mục ghép, 0 tên file ghép, cân bằng `<details>`, 100% URL sống HTTP `200`).
   - Nếu có lỗi ở bất kỳ bước nào, gửi lại `security_writer` sửa rồi kiểm tra lại tới khi đạt 100%.

---

## 5. Tài liệu tham chiếu nội bộ

- [Khuôn mẫu 3 thể loại file output](references/output_templates.md)
- [Quy ước vẽ sơ đồ Mermaid](references/diagram_conventions.md)
- [Ví dụ đối chiếu cách viết](references/writing_examples.md)
- [Mẫu trình bày đề cương](references/plan_format_reference.md)
- [Danh mục rà soát kỹ thuật](references/technical_checklist.md)

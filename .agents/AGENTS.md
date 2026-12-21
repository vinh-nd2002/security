# Project Rules

- **Cấm tự ý hành động:** Tuyệt đối không tự ý thực hiện bất kỳ hành động nào (tạo file, chỉnh sửa file, xóa file, chạy lệnh, cài đặt skill bên thứ ba...) mà không thông qua sự đồng ý hoặc chỉ thị trực tiếp từ người dùng. Luôn trình bày kế hoạch hoặc hỏi ý kiến trước khi thực thi.

## Quy chuẩn đạo đức Security

- **Chỉ khai thác trên môi trường hợp pháp:**
  - Toàn bộ hướng dẫn khai thác (PoC, payload, fuzzing, kiểm thử Burp Suite, OWASP ZAP, Nuclei) chỉ được thực thi trên `localhost`, `127.0.0.1`, container Docker cục bộ trong `labs/` hoặc nền tảng luyện tập hợp pháp (PortSwigger Web Security Academy, OWASP Juice Shop, OWASP crAPI, tài khoản AWS cá nhân).
  - Tuyệt đối không tạo mã độc phá hoại, không hướng dẫn tấn công hoặc quét bất kỳ hệ thống bên ngoài nào không có ủy quyền bằng văn bản.
  - Mọi Docker Compose trong `labs/` bắt buộc bind cổng vào `127.0.0.1:<port>:<port>`, không mở cổng ra `0.0.0.0`.
- **Chống bịa đặt mã kiểm soát:**
  - Mọi mã chuẩn tham chiếu (`OWASP Top 10:2025`, `OWASP API Top 10:2023`, `OWASP ASVS v5.0.0`, `OWASP WSTG v4.2`, `OWASP Proactive Controls 2024`, `OWASP LLM Top 10:2026`, `OWASP Agentic 2026 ASI01`–`ASI10`, `OWASP AST10`, `CWE`, `CVSS v4.0`, `EPSS`, `NIST SP 800-218`, `NIST SP 800-63-4`, `SLSA v1.2`, `CIS Benchmarks`, `MITRE ATT&CK`) bắt buộc đối chiếu tài liệu chính thức mới nhất.
  - Ghi rõ phiên bản khi trích dẫn mã chuẩn kiểm chứng (`v5.0.0-X.Y.Z` cho ASVS 5.0, `WSTG-v42-CAT-NN` cho WSTG 4.2, `A01:2025`–`A10:2025` cho Top 10:2025, chọn CWE lá cụ thể nhất).
  - Tuyệt đối không bịa mã kiểm soát, không trích dẫn chuẩn lỗi thời mà không ghi chú phiên bản.
- **Bảo mật chuỗi cung ứng Agent Skills:**
  - Mọi skill hoặc script bên thứ ba từ GitHub bắt buộc phải đọc kiểm tra mã nguồn cùng chạy qua `python3 scripts/audit_skill_safety.py` trước khi cài đặt vào workspace hoặc `~/.gemini/config/skills/`.

## Quy chuẩn viết tài liệu

- **Bám sát tài liệu chính thức:**
  - Lấy thông tin, cấu trúc, mã chuẩn cùng đơn giá cloud trực tiếp từ tài liệu chính thức mới nhất (`owasp.org`, `genai.owasp.org`, `asvs.owasp.org`, `cheatsheetseries.owasp.org`, `top10proactive.owasp.org`, `cwe.mitre.org`, `first.org`, `cisa.gov`, `csrc.nist.gov`, `slsa.dev`, `configurator.tlsref.org`, `portswigger.net`, `semgrep.dev`, `trivy.dev`, `docs.aws.amazon.com`, `kubernetes.io`, `developers.openai.com`).
  - Nghiêm cấm tự biên tự diễn, dịch máy từng câu từ tài liệu khóa học, tự đặt tên khái niệm hay dùng từ ngữ sáo rỗng, kịch tính hoặc ẩn dụ đời thường.
- **Giải thích chi tiết từ gốc kèm ví dụ cụ thể:**
  - Viết cho người đang học hiểu được từ đầu đến cuối bằng tiếng Việt (giữ nguyên thuật ngữ kỹ thuật tiếng Anh), không viết kiểu bảng tóm tắt hay báo cáo kiểm toán khô khan.
  - Dùng hệ ứng dụng mẫu xuyên suốt **`DocShare`** (ứng dụng tải lên, chia sẻ tài liệu gồm API, Admin panel, Database, Object Storage, Thumbnail Worker) để gắn kết ví dụ lý thuyết xuyên suốt 7 tuần.
  - Mọi khái niệm hoặc cơ chế bảo mật mới bắt buộc giải thích rõ 3 điểm: cơ chế đó là gì, tồn tại để giải quyết vấn đề gì trong ứng dụng thật, cùng hậu quả cụ thể nếu thiếu hoặc cấu hình sai.
  - Mọi thuật ngữ kỹ thuật chuyên sâu khi xuất hiện lần đầu (như `stateless`, `idempotent`, `Forward Secrecy`, `AEAD`, `SNI`, `MIME sniffing`, `Same-Origin`, `Preflight`, `nonce`, `entropy`, `salt`, `CSPRNG`, `Least Agency`...) phải được giải thích ngay bằng câu tiếng Việt dễ hiểu, không thả thuật ngữ lửng lơ.
  - Mỗi cơ chế hoặc header quan trọng bắt buộc đi kèm **ít nhất 1 ví dụ cụ thể bằng dữ liệu thật** (HTTP request/response thô có chú thích từng dòng, chuỗi JWT giải mã ra JSON thật, tình huống 2 tab trình duyệt, cùng 1 chuỗi đầu vào chạy qua các thuật toán mật mã...) để người học nhìn thấy rõ chuyện gì diễn ra từng bước.
  - Không nhồi một chuỗi dài mã chuẩn (`RFC`, `ASVS`, `WSTG`, `CWE`, `OWASP`) ngay trong câu giải thích khái niệm. Gom mã chuẩn tham chiếu vào 1 dòng tra cứu riêng hoặc đặt tại mục Checklist và Tài liệu tham khảo để mạch đọc luôn liền mạch.
  - Giữ code mẫu trong bài học ngắn gọn, tập trung trực tiếp vào dòng gây lỗi đối chiếu dòng đã vá (chú thích rõ từng bước sửa), kèm 1 khối unit test bảo mật ngắn gọn chứng minh bản vá chặn payload tấn công và giữ luồng hợp lệ.
  - Cuối mỗi bài học trong `output/` bổ sung mục **Bài tập thực hành** gồm 2–3 bài Assignment hoặc Mini-Lab thiết kế mới hoàn toàn để củng cố kiến thức (loại trừ hoàn toàn đề, kịch bản cùng đáp án của các file `assignment.html` gốc), kèm gợi ý và đáp án thu gọn trong thẻ `<details>` cùng `<summary>`. Khi bài thực hành cần môi trường Docker nhiều container chạy thật, tách riêng sang thư mục `labs/` bằng skill `security_lab_sandbox`.
- **Giữ nguyên từ khóa kỹ thuật:**
  - Giữ nguyên tiếng Anh cho toàn bộ từ khóa chuyên ngành quen thuộc với developer và security engineer (backend, frontend, API, endpoint, payload, request, response, header, cookie, session, token, JWT, OAuth, OIDC, CORS, CSP, vulnerability, exploit, PoC, source, sink, sanitizer, validator, bypass, misconfiguration, privilege escalation, threat model, trust boundary, false positive, false negative, reachability, triage, remediation, SAST, DAST, SCA, SBOM, ASPM, CNAPP, CSPM, IaC, CI/CD, pipeline, runner, artifact, container, image, pod, secret, key, role, policy, log, alert, prompt injection, guardrail...).
  - Tuyệt đối không dịch cứng sang tiếng Việt gây gượng gạo hoặc tối nghĩa.
- **Đề mục đơn chủ đề tuyệt đối:**
  - Mỗi đề mục (`#` đến `######`) chỉ chứa đúng 1 chủ đề chính, ngắn gọn, trực diện.
  - Cấm tuyệt đối dùng `&`, chữ "và", `vs`, "so với" hoặc dấu `,` liệt kê nhiều ý trong mọi đề mục.
  - Nếu một mục có 2 nội dung riêng biệt, tách hẳn thành 2 đề mục con riêng.
  - Tiêu đề bài Lab chỉ nêu 1 công việc chính ngắn gọn, không lặp lại nội dung "Mục đích" vào tiêu đề bước thực hành.
- **Tên file đơn chủ đề:**
  - Cấm đặt tên file hoặc thư mục ghép `_va_`, `_and_`, `_vs_` hoặc nhồi nhiều từ khóa tách biệt vào cùng một tên.
  - Tổ chức `output/` thành **7 thư mục tuần** (`week_01_foundations/` đến `week_07_appsec_role/`) theo đúng `security_roadmap.md`, mỗi bài kết hợp lý thuyết từ gốc kèm mục **Bài tập thực hành** thiết kế mới (cấm đưa bài thi `S05`/`S10`/`S15`/`S19`/`S20`/`S25`/`S30`/`S32`–`S35` cùng nội dung hoặc đáp án `assignment.html` gốc vào `output/`), mỗi file bên trong là đúng 1 chủ đề rõ ràng thuộc 1 trong 3 thể loại (Tổng quan tuần, Bài học AppSec, Bài học Quy trình — Công cụ — Cloud — Quản trị).
- **Gạch ý thụt lề xuyên suốt:**
  - Khi một mục liệt kê kết thúc bằng dấu `:` để giải thích hoặc mô tả nội dung, đặt tên mục trên 1 dòng rồi xuống dòng, gạch ý thụt lề cho phần giải thích bên dưới (chỉ giữ cùng 1 dòng với giá trị đơn ngắn như đơn giá, mã CWE hoặc một đường dẫn đơn lẻ).
  - Tuyệt đối không viết đoạn văn dài dằng dặc hoặc gom nhiều ý trên cùng 1 dòng bằng dấu `;`.
  - Mỗi ý phải là câu hoàn chỉnh, đủ chủ ngữ, vị ngữ, nêu rõ hành động, nguyên nhân, mục đích hoặc kết quả cụ thể.
- **Ngôn ngữ code mặc định:**
  - Dùng **JavaScript / TypeScript (Node.js ESM)** làm ngôn ngữ chính cho ví dụ lý thuyết cùng bài Lab trong `labs/`.
  - Bổ sung ví dụ đa ngôn ngữ **Java (Spring Boot / JDBC)**, **Python (Django / Flask / FastAPI)** cùng **Go (`net/http`, `database/sql`)** cho các chủ đề đa nền tảng (Error Handling, Crypto Misuse, Injection, Framework Pitfalls).
  - Dùng **Python**, **Bash**, **YAML** (GitHub Actions, GitLab CI, Azure DevOps, Semgrep, Docker Compose, Kubernetes) cùng **HCL (Terraform)** cho các bài DevSecOps hoặc Cloud Security.
  - Khi bài Lab dùng tài nguyên AWS thật, Region mặc định là **Asia Pacific (Tokyo) — `ap-northeast-1`** kèm bảng chi phí đối chiếu 100% từ AWS Pricing.

## Nguyên tắc tự kiểm tra

- **Không rập khuôn ví dụ riêng thành chuẩn chung:** Mọi góp ý trên một bài cụ thể phải được khái quát thành quy chuẩn chung linh hoạt.
- **Ngôn từ trực diện ở mọi nơi:** Quy tắc cấm từ ngữ sáo rỗng, hoa mỹ (như "ma trận tra cứu", "cơ chế đặc thù", "nỗi đau vận hành", "điểm mù", "cực hình", "lá chắn thép") áp dụng cho toàn bộ `output/`, bộ Skill, bản kế hoạch cùng câu trả lời trực tiếp.
- **Liên kết chéo sang hệ thống AWS:** Các dịch vụ AWS đã có tài liệu gốc tại `../aws/output/` chỉ dẫn liên kết chéo để không học trùng, tập trung vào Attack Path, Misconfiguration Audit, Policy-as-Code cùng Incident Response.
- **Kiểm chứng bằng lệnh thực tế trước khi báo xong:** Luôn chạy `python3 scripts/check_md_format.py . --strict-style --check-urls` cùng `python3 scripts/audit_skill_safety.py .agents/skills` đạt `0 ERROR(s), 0 WARNING(s)` trước khi bàn giao.

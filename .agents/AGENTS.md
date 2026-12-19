# Project Rules

- **Cấm tự ý hành động:** Tuyệt đối không tự ý thực hiện bất kỳ hành động nào (tạo file, chỉnh sửa file, xóa file, chạy lệnh, cài đặt skill bên thứ ba...) mà không thông qua sự đồng ý hoặc chỉ thị trực tiếp từ người dùng. Luôn trình bày kế hoạch hoặc hỏi ý kiến trước khi thực thi.

## Quy chuẩn đạo đức và an toàn Security (Ethical Boundary)

- **Chỉ khai thác trên môi trường hợp pháp và cô lập:**
  - Toàn bộ hướng dẫn khai thác (PoC, payload, fuzzing, kiểm thử Burp Suite, OWASP ZAP, Nuclei) chỉ được thực thi trên `localhost`, `127.0.0.1`, container Docker cục bộ trong `labs/` hoặc nền tảng luyện tập hợp pháp (PortSwigger Web Security Academy, OWASP Juice Shop, OWASP crAPI, tài khoản AWS cá nhân).
  - Tuyệt đối không tạo mã độc phá hoại, không hướng dẫn tấn công hoặc quét bất kỳ hệ thống bên ngoài nào không có ủy quyền bằng văn bản.
  - Mọi Docker Compose trong `labs/` bắt buộc bind cổng vào `127.0.0.1:<port>:<port>`, không mở cổng ra `0.0.0.0`.
- **Chống bịa đặt mã kiểm soát và phiên bản chuẩn (Zero Hallucinated Controls):**
  - Mọi mã chuẩn tham chiếu (`OWASP A01:2025`–`A10:2025`, `API1:2023`–`API10:2023`, `OWASP ASVS 5.0`, `OWASP ASI01`–`ASI10`, `CWE`, `NIST SP 800-218`, `SLSA v1.2`, `CIS Benchmarks`, `MITRE ATT&CK`) bắt buộc đối chiếu tài liệu chính thức mới nhất.
  - Tuyệt đối không bịa mã kiểm soát, không trích dẫn chuẩn đã lỗi thời mà không ghi chú phiên bản.
- **Bảo mật chuỗi cung ứng Agent Skills (Skill Supply Chain Hygiene):**
  - Mọi skill hoặc script bên thứ ba từ GitHub bắt buộc phải đọc kiểm tra mã nguồn và chạy qua `python3 scripts/audit_skill_safety.py` (kèm công cụ như Cisco Skill Scanner hoặc Snyk Agent Scan nếu có) trước khi cài đặt vào workspace hoặc `~/.gemini/config/skills/`.

## Quy chuẩn viết tài liệu

- **Bám sát tài liệu chính thức:**
  - Lấy thông tin, cấu trúc, mã chuẩn và đơn giá cloud trực tiếp từ tài liệu chính thức mới nhất (`owasp.org`, `cwe.mitre.org`, `csrc.nist.gov`, `slsa.dev`, `portswigger.net`, `semgrep.dev`, `trivy.dev`, `docs.aws.amazon.com`, `kubernetes.io`).
  - Dịch sát ý sang tiếng Việt ngắn gọn, rõ ràng và chỉ giải thích thêm ở những điểm khó hiểu kèm ví dụ kỹ thuật cụ thể.
  - Nghiêm cấm tự biên tự diễn, tự đặt tên khái niệm hay dùng từ ngữ sáo rỗng, kịch tính hoặc ẩn dụ đời thường.
- **Giữ nguyên từ khóa kỹ thuật và thuật ngữ Security:**
  - Giữ nguyên tiếng Anh cho toàn bộ từ khóa chuyên ngành quen thuộc với developer và security engineer (như backend, frontend, API, endpoint, payload, request, response, header, cookie, session, token, JWT, OAuth, OIDC, CORS, CSP, vulnerability, exploit, PoC, source, sink, sanitizer, validator, bypass, misconfiguration, privilege escalation, threat model, trust boundary, false positive, false negative, reachability, triage, remediation, SAST, DAST, SCA, SBOM, ASPM, CNAPP, CSPM, IaC, CI/CD, pipeline, runner, artifact, container, image, pod, secret, key, role, policy, log, alert, prompt injection, guardrail...).
  - Tuyệt đối không dịch cứng sang tiếng Việt gây gượng gạo hoặc tối nghĩa (như hàng đợi, tệp tin, kho chứa ảnh, đường ống, phân tích tĩnh mã nguồn cứng nhắc khi đã quen dùng SAST, lỗ hổng đầu độc mẫu...).
  - Quy tắc này áp dụng xuyên suốt ở đề cương kế hoạch, bộ tài liệu `output/`, bộ Skill, `templates/` và câu trả lời trực tiếp.
- **Đề mục ngắn gọn:**
  - Mỗi đề mục chỉ chứa 1 chủ đề chính, trực diện.
  - Không dùng `&`, không ghép 2 việc tách biệt bằng chữ "và" và không nối từ 2 chữ "và" trở lên trong cùng một đề mục.
  - Tiêu đề bài Lab chỉ nêu công việc chính ngắn gọn, không nhồi danh sách công cụ hay cách làm vào tiêu đề.
  - Không lặp lại nội dung "Mục đích" vào tiêu đề bước thực hành.
- **Gạch ý và thụt lề xuyên suốt:**
  - Ở mọi file và mọi nội dung, chủ động gạch ý, thụt lề và xuống dòng sao cho gọn, dễ đọc.
  - Khi một mục liệt kê kết thúc bằng dấu `:` để giải thích hoặc mô tả nội dung, đặt tên mục trên 1 dòng rồi xuống dòng, gạch ý và thụt lề cho phần giải thích bên dưới (chỉ giữ cùng 1 dòng với giá trị đơn ngắn gọn như đơn giá, mã CWE hoặc một đường dẫn đơn lẻ).
  - Tuyệt đối không viết đoạn văn dài dằng dặc hoặc gom nhiều ý trên cùng 1 dòng bằng dấu `;`.
  - Mỗi ý phải là câu hoàn chỉnh, đủ chủ ngữ và vị ngữ, nêu rõ hành động, nguyên nhân, mục đích hoặc kết quả cụ thể.
- **Ngôn ngữ code và môi trường mặc định:**
  - Dùng **JavaScript / TypeScript (Node.js ESM)** làm ngôn ngữ mặc định cho ứng dụng web/API mẫu (cặp Vulnerable vs Secure Code) và các bài Lab AppSec.
  - Dùng **Python**, **Bash**, **YAML** (GitHub Actions, Semgrep, Docker Compose, Kubernetes) và **HCL (Terraform)** cho các bài thực hành DevSecOps và Cloud Security.
  - Khi bài Lab sử dụng tài nguyên AWS thật, Region mặc định là **Asia Pacific (Tokyo) — `ap-northeast-1`** kèm bảng chi phí đối chiếu 100% từ AWS Pricing.

## Nguyên tắc làm việc và tự kiểm tra

- **Không rập khuôn ví dụ riêng thành chuẩn chung:** Mọi ví dụ hoặc góp ý của người dùng trên một chuyên đề cụ thể chỉ là minh họa. Khi cập nhật quy chuẩn chung phải khái quát linh hoạt cho cả Mode A (AppSec) lẫn Mode B (DevSecOps và CloudSec).
- **Ngôn từ trực diện ở mọi nơi:** Quy tắc cấm từ ngữ sáo rỗng, hoa mỹ và tự bịa tên khái niệm (như "ma trận tra cứu", "cơ chế đặc thù", "nỗi đau vận hành", "điểm mù", "cực hình", "lá chắn thép") áp dụng cho toàn bộ `output/`, bộ Skill, bản kế hoạch và câu trả lời trực tiếp.
- **Liên kết chéo không học trùng với hệ thống AWS:** Các dịch vụ AWS đã có bộ tài liệu gốc tại `../aws/output/` chỉ dẫn liên kết chéo và tập trung phân tích góc nhìn tấn công, kiểm toán cấu hình sai, Policy-as-Code và ứng phó sự cố.
- **Đối chiếu số liệu thật và tự rà lỗi trước khi báo xong:** Luôn kiểm tra bằng lệnh thực tế (`python3 scripts/check_md_format.py` và `python3 scripts/audit_skill_safety.py`) đạt `0 ERROR(s), 0 WARNING(s)` trước khi bàn giao.

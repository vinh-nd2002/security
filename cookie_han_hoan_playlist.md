# Danh sách video Cookie Hân Hoan theo AppSec Training Syllabus

> Nguồn kênh: https://www.youtube.com/@CookieHanHoan (đối chiếu đủ 45/45 video công khai gồm 43 video thường cùng 2 buổi Live).
> Tài liệu tham chiếu thứ tự: [AppSec Training Syllabus.pdf](AppSec%20Training%20Syllabus.pdf) (7 tuần, `Session 0` đến `Session 35`).
> Kết quả lọc: Giữ lại **32 video** khớp trực tiếp nội dung trong file PDF (tổng thời lượng khoảng **37 giờ 17 phút**), loại bỏ hoàn toàn 13 video không liên quan.

---

## Tuần 1: Foundations

### Session 1: Secure design principles

- **Nội dung gốc trong PDF (trang 3):** `Secure design principles. Least privilege, defense in depth, fail secure, secure defaults, error handling, security logging, OWASP Top 10:2025`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | OWASP, CWE & CVE là gì | https://www.youtube.com/watch?v=9hkNhISA90k | 45m | Session 1 — OWASP Top 10 (làm nền cho Session 2 — OWASP standards) | Giải thích khái niệm tổ chức OWASP, hệ thống phân loại điểm yếu CWE và mã lỗ hổng công bố CVE cùng cách phân biệt ba chuẩn này |

### Session 2: Web basics

- **Nội dung gốc trong PDF (trang 3):** `Web basics and OWASP standards. HTTP, cookies, security headers, Burp Suite, ZAP, ASVS, WSTG, Cheat Sheets`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2 | Tại sao nhập domain lại vào được Web? Tìm hiểu qua việc tự cài đặt Web Apache & PHP của System Admin | https://www.youtube.com/watch?v=GIFC2f9PT0o | 1h 03m | Session 2 — Web basics | Giải thích cơ chế phân giải tên miền và cách máy chủ Web xử lý yêu cầu từ trình duyệt thông qua thực hành cài đặt Apache và PHP |
| 3 | Giải thích HTTP Protocol - Pentest Web | https://www.youtube.com/watch?v=DX887soNiHM | 1h 11m | Session 2 — HTTP, cookies, Burp Suite | Trình bày mô hình HTTP Request/Response, cấu trúc Header, HTTP Methods, Cookie, Session, Virtual Host và thực hành chặn gói tin với Burp Suite |
| 4 | Cookie Workshop: Hướng dẫn sử dụng Burp Suite - Trợ thủ tìm kiếm lỗ hổng Web đắc lực *(Live)* | https://www.youtube.com/watch?v=4mpszXedKeQ | 1h 54m | Session 2 — Burp Suite | Hướng dẫn cài đặt và sử dụng tổng quan Burp Suite Community để chặn, chỉnh sửa gói tin HTTP và tìm lỗ hổng ứng dụng Web |
| 5 | Cách sử dụng Intruder trong Burp Suite | https://www.youtube.com/watch?v=BhqhYLiS-QQ | 25m | Session 2 — Burp Suite | Hướng dẫn cấu hình tính năng Intruder trong Burp Suite để tự động hóa việc gửi nhiều payload kiểm thử tham số Web |
| 6 | Sử dụng Custom Interator trong BurpSuite Intruder để nghịch Basic Authentication | https://www.youtube.com/watch?v=bBGJAaGjkSE | 20m | Session 2 — Burp Suite (hỗ trợ Session 9 — Authentication) | Hướng dẫn dùng chế độ Custom Iterator trong Burp Suite Intruder để ghép chuỗi tài khoản kiểm thử cơ chế Basic Authentication |

### Session 4: Injection

- **Nội dung gốc trong PDF (trang 3):** `Injection. SQL, NoSQL, ORM and command injection: find, exploit, fix`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 7 | SQL Injection căn bản & SQL cho người mới \| Hiểu lỗ hổng từ gốc | https://www.youtube.com/watch?v=PPZ3iGO7oMQ | 1h 44m | Session 4 — SQL injection (nền tảng) | Nền tảng truy vấn SQL, giải thích nguyên nhân gốc phát sinh SQL Injection khi ghép chuỗi dữ liệu người dùng và phân loại In-band, Blind, Out-of-band |
| 8 | SQL Injection In-band (Union-based) - Hiểu tận gốc | https://www.youtube.com/watch?v=N9LXejz_S_Y | 1h 22m | Session 4 — SQL injection (In-band) | Thực hành khai thác SQL Injection UNION-based từng bước: đếm cột bằng `ORDER BY` / `UNION SELECT NULL`, dò kiểu dữ liệu và truy vấn `information_schema` trích xuất bảng dữ liệu |
| 9 | Tất Tần Tật Về SQL Injection Cho Người Mới – Không Cần Kiến Thức Chuyên Sâu | https://www.youtube.com/watch?v=Eg0jjrYr8GU | 1h 58m | Session 4 — SQL injection (thực hành mở rộng) | Bổ sung các kịch bản khai thác SQL Injection đa dạng gồm Login Bypass, lỗi trong mệnh đề `WHERE`, vượt bộ lọc SQLite và UNION-based |
| 10 | Giải Thích Blind SQL Injection Dễ Hiểu Cho Người Mới Bắt Đầu | https://www.youtube.com/watch?v=j9J17juXxi0 | 1h 40m | Session 4 — SQL injection (Blind) | Giải thích cơ chế và cách khai thác Blind SQL Injection theo hai kỹ thuật Boolean-based và Time-based khi ứng dụng không trả dữ liệu trực tiếp |
| 11 | Linux Cơ Bản - Nắm vững để khai thác tốt lỗ hổng OS Command Injection | https://www.youtube.com/watch?v=l6r3tWvQQPA | 43m | Session 4 — Command injection (nền tảng shell) | Hệ thống hóa lệnh Linux và cú pháp shell cần thiết làm nền tảng trực tiếp để hiểu và kiểm thử lỗ hổng OS Command Injection |
| 12 | Bí mật lỗ hổng OS Command Injection - Dùng lệnh OS trong mã nguồn không cần thẩn sẽ rất nguy hiểm | https://www.youtube.com/watch?v=v1jHmttSWtM | 1h 01m | Session 4 — Command injection | Giải thích nguyên nhân phát sinh lỗ hổng OS Command Injection khi mã nguồn thực thi lệnh hệ điều hành chứa đầu vào người dùng cùng cách khai thác và rủi ro |

---

## Tuần 2: Web vulnerabilities

### Session 6: Browser-side vulnerabilities

- **Nội dung gốc trong PDF (trang 4):** `Browser-side vulnerabilities. Same-origin policy, CORS, XSS, DOM XSS, CSRF, CSP, clickjacking`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 13 | Bản chất của hổng XSS (Reflected, Stored, Blind) - Hacker lợi dụng để đánh cắp thông tin như nào? | https://www.youtube.com/watch?v=XYd2vLV62lM | 1h 46m | Session 6 — XSS | Phân tích cơ chế gốc của Cross-Site Scripting ở ba dạng Reflected XSS, Stored XSS và Blind XSS cùng cách kẻ tấn công khai thác đánh cắp thông tin phía trình duyệt |

### Session 7: Server-side vulnerabilities

- **Nội dung gốc trong PDF (trang 4):** `Server-side vulnerabilities. SSRF, file upload, path traversal, XXE, SSTI, deserialization, prototype pollution`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 14 | Lỗ hổng SSRF Server Side Request Forgery | https://www.youtube.com/watch?v=TcGlGJkbhxY | 2h 05m | Session 7 — SSRF | Giải thích bản chất Server-Side Request Forgery, cách ép máy chủ gửi yêu cầu vào mạng nội bộ hoặc dịch vụ bên trong cùng hướng kiểm thử |
| 15 | Lỗ Hổng DNS Rebinding: Điều Mà Mọi Lập Trình Viên Cần Biết Khi Làm Việc Với URL | https://www.youtube.com/watch?v=Xu519u5B-dM | 40m | Session 7 — SSRF (bypass kiểm tra URL) | Phân tích kỹ thuật DNS Rebinding giúp vượt qua cơ chế kiểm tra địa chỉ IP khi ứng dụng nhận URL từ người dùng và cách phòng thủ |
| 16 | Cách Hacker khai thác chức năng Upload File để chiếm quyền Website | https://www.youtube.com/watch?v=dO0LJXRyGc4 | 1h 41m | Session 7 — File upload | Phân tích lỗi xác thực tệp trong chức năng tải tệp lên, các kỹ thuật vượt bộ lọc để tải mã thực thi và chiếm quyền kiểm soát máy chủ Web |
| 17 | Cẩn Thận Với Path Traversal – Lỗ Hổng Bảo Mật Dễ Gặp Khi Làm Việc Với File & Folder | https://www.youtube.com/watch?v=wtnIlI4UiVw | 2h 05m | Session 7 — Path traversal | Cơ chế phát sinh lỗ hổng Path Traversal khi xử lý đường dẫn tệp và thư mục từ dữ liệu đầu vào, cách đọc tệp nhạy cảm trên máy chủ cùng cách khắc phục |
| 18 | Cẩn trọng khi dùng hàm include, require trong PHP vì dễ bị hacker tấn công | https://www.youtube.com/watch?v=attW_7vOEzk | 1h 06m | Session 7 — Path traversal / File upload (File Inclusion) | Giải thích lỗ hổng Local/Remote File Inclusion khi dùng hàm `include`/`require` không an toàn trong PHP, cách khai thác kết hợp tệp trên máy chủ và cách viết mã an toàn |
| 19 | Lỗ hổng XML External Entity (XXE) Injection | https://www.youtube.com/watch?v=Uwop5LorZVU | 1h 42m | Session 7 — XXE | Giải thích cơ chế phân tích XML External Entity, cách khai thác XXE để đọc tệp hệ thống hoặc gửi truy vấn ra ngoài và phương pháp tắt thực thể ngoài |
| 20 | Server-side Template Injection (SSTI) - What & Why | https://www.youtube.com/watch?v=REp8XU9S-50 | 1h 54m | Session 7 — SSTI (căn bản) | Phân tích cơ chế hoạt động của Template Engine phía máy chủ, nguyên nhân gây lỗi SSTI, cách phát hiện và nguyên lý khai thác |
| 21 | Khai thác Server-side Template Injection trong Python bằng phương pháp MRO (Method Resolution Order) | https://www.youtube.com/watch?v=6yBPlo38IQ8 | 1h 11m | Session 7 — SSTI (nâng cao) | Kỹ thuật khai thác SSTI chuyên sâu trong Python thông qua chuỗi kế thừa MRO để truy cập lớp hệ thống và thực thi lệnh |

### Session 9: Authentication

- **Nội dung gốc trong PDF (trang 4):** `Authentication and identity. Passwords, MFA, password reset, sessions, OAuth 2.0 with PKCE, OIDC, JWT attacks, SAML basics`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 22 | Lỗ hổng Authentication Vulnerability theo OWASP & Phương pháp Sparying Attack (Part 1) | https://www.youtube.com/watch?v=MJ1Z8qUHX_k | 1h 17m | Session 9 — Passwords / Authentication | Phân tích các lỗ hổng xác thực theo OWASP và cơ chế tấn công Password Spraying nhắm vào nhiều tài khoản cùng lúc để tránh cơ chế khóa tài khoản |
| 23 | Cách Hacker tạo danh sách mật khẩu có nghĩa để dò đoán tài khoản của bạn | https://www.youtube.com/watch?v=PHnIqUe2hos | 5m 46s | Session 9 — Passwords | Trình bày cách tạo bộ từ điển mật khẩu theo ngữ cảnh mục tiêu để phục vụ dò đoán mật khẩu yếu |
| 24 | Những lỗ hổng của OTP và Hacker sẽ làm gì để vượt qua? | https://www.youtube.com/watch?v=sMPoUQM57k4 | 23m | Session 9 — MFA (OTP) | Phân tích các lỗi triển khai phổ biến của mã xác thực một lần (OTP) cùng cách kẻ tấn công vượt qua lớp kiểm tra này |
| 25 | Tại sao hacker truy cập vào tài khoản của bạn qua chức năng Reset Password? | https://www.youtube.com/watch?v=h4NCv_as5CI | 9m 43s | Session 9 — Password reset (tổng quan) | Tổng quan những điểm yếu logic trong chức năng đặt lại mật khẩu cho phép kẻ tấn công chiếm đoạt tài khoản |
| 26 | Password Reset Poisoning (Host Header Attack) | https://www.youtube.com/watch?v=aDvJYsdSefg | 34m | Session 9 — Password reset (Host Header) | Giải thích kỹ thuật đầu độc liên kết khôi phục mật khẩu qua HTTP `Host` header để đánh cắp token đặt lại mật khẩu của nạn nhân |

---

## Tuần 4: Code Review — Pentest

### Session 17: Code review with tools

- **Nội dung gốc trong PDF (trang 5):** `Code review with tools. SAST, custom rules, false positives, Codex Security: threat model, scan, validate, patch, revalidate`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 27 | Cách tìm lỗ hổng trong mã nguồn & Tìm kiếm CVE như thế nào? | https://www.youtube.com/watch?v=o41s9kbCSYI | 2h 10m | Session 17 — SAST, custom rules (hỗ trợ Session 16 — Secure code review) | Giới thiệu phương pháp phân tích mã nguồn tĩnh (Static Code Analysis), hướng dẫn cài đặt và viết rule với Semgrep cùng quy trình đăng ký mã CVE |

### Session 18: Pentest methodology

- **Nội dung gốc trong PDF (trang 5):** `Pentest method and reporting. Scope, rules of engagement, test method, CVSS, writing findings, re-testing`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 28 | Xây dựng Attack Surface để không bỏ sót chức năng và lỗ hổng | https://www.youtube.com/watch?v=hYu7dPXWebQ | 1h 48m | Session 18 — Test method (hỗ trợ Session 14 — Threat modeling) | Phương pháp lập bản đồ bề mặt tấn công (Attack Surface) để rà soát toàn bộ chức năng, đầu vào và không bỏ sót lỗ hổng khi kiểm thử Web |
| 29 | OWASP là gì & Cách chấm điểm rủi ro CVSS Risk | https://www.youtube.com/watch?v=IkSPY1NAQlE | 21m | Session 18 — CVSS (hỗ trợ Session 27 — Vulnerability management) | Giới thiệu tổng quan OWASP kết hợp cách đánh giá mức độ nghiêm trọng của lỗ hổng Web theo thang điểm CVSS (bản giảng 2023) |
| 30 | Cách chấm điểm CVSS Risk Scale | https://www.youtube.com/watch?v=AOkknC_tUec | 19m | Session 18 — CVSS (hỗ trợ Session 27 — Vulnerability management) | Hướng dẫn chi tiết cách tính điểm rủi ro theo thang CVSS Risk Scale để xếp hạng mức độ nghiêm trọng lỗ hổng (bản giảng 2024) |

---

## Tuần 5: DevSecOps

### Session 24: Containers

- **Nội dung gốc trong PDF (trang 6):** `Containers and Kubernetes. Docker, image hardening, image scanning, Kubernetes security basics`

| STT | Tên video | Link | Thời lượng | Mục trong PDF | Nội dung chính |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 31 | Tự học Docker cơ bản (Image, Container) - Cách viết Dockerfile | https://www.youtube.com/watch?v=wPJO-ASOgQM | 1h 06m | Session 24 — Docker | Giải thích khái niệm Docker Image, Container và cách viết `Dockerfile` làm nền tảng trước khi hardening và quét bảo mật image |
| 32 | Tự học Docker cơ bản - Volumes và Docker Composer | https://www.youtube.com/watch?v=u5K4MYZec_8 | 39m | Session 24 — Docker | Hướng dẫn quản lý dữ liệu với Docker Volumes và tổ chức nhiều container bằng Docker Compose |

---

## Các Session trong PDF chưa có video trên kênh

Các nội dung dưới đây nằm trong [AppSec Training Syllabus.pdf](AppSec%20Training%20Syllabus.pdf) nhưng kênh `@CookieHanHoan` hiện chưa có video tương ứng:

- **Tuần 1:** `Session 3` (Cryptography basics)
- **Tuần 2:** `Session 8` (Authorization and business logic)
- **Tuần 3:** `Session 11` (API security), `Session 12` (LLM application security), `Session 13` (Agentic AI security), `Session 14` (Threat modeling — trừ phần Attack Surface ở video #28)
- **Tuần 4:** `Session 16` (Secure code review đa ngôn ngữ Node.js/Java/Python/Go — trừ phần SAST ở video #27), `Session 19` (Pentest practice)
- **Tuần 5:** `Session 21` (DevOps — DevSecOps), `Session 22` (Security tools in the pipeline), `Session 23` (Software supply chain)
- **Tuần 6:** `Session 26` (Cloud, IaC, secrets), `Session 27` (Vulnerability management — ngoài phần CVSS ở video #29–#30), `Session 28` (Triage practice), `Session 29` (Reporting and client communication)
- **Tuần 7:** `Session 31` (What an AppSec engineer does), `Session 32`–`Session 35` (Final-term preparation và Final-term)

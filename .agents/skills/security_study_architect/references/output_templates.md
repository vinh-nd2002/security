# Khuôn mẫu 4 File Output Dual-Mode (`output/<ten_chuyen_de>/`)

> [!IMPORTANT]
> Áp dụng chung cho cả **Mode A** và **Mode B**:
> - Bám sát tài liệu chính thức mới nhất (`owasp.org`, `cwe.mitre.org`, `csrc.nist.gov`, `slsa.dev`, `portswigger.net`, `docs.aws.amazon.com`, `semgrep.dev`, `trivy.dev`).
> - Cấm tự biên tự diễn, từ ngữ sáo rỗng và ẩn dụ đời thường.
> - Đề mục ngắn gọn, đơn chủ đề, cấm dùng `&`, cấm ghép 2 việc tách biệt và cấm nối từ 2 chữ `và` trở lên.
> - Gạch ý, thụt lề và xuống dòng xuyên suốt: sau nhãn kết thúc bằng dấu `:` để giải thích thì xuống dòng, gạch ý và thụt lề (chỉ giữ cùng 1 dòng với giá trị đơn ngắn như mã CWE, đơn giá hoặc đường dẫn đơn lẻ).
> - Giữ nguyên tiếng Anh cho từ khóa kỹ thuật developer và security; riêng File 01 không kẻ bảng.
> - Toàn bộ ví dụ khai thác trong File 04 bắt buộc chạy trên `localhost` / `127.0.0.1` / Docker sandbox cục bộ hoặc nền tảng hợp pháp.

---

## PHẦN 1: KHUÔN MẪU MODE A — VULNERABILITY VÀ APPSEC

### File 1 (`01_tong_quan.md`)

- Không kẻ bảng; mọi mục đều dùng gạch ý thụt lề rõ ràng.

````markdown
# {Tên lỗ hổng hoặc chủ đề AppSec} — Tổng quan

---

## 1. Giới thiệu
- {Định nghĩa chính xác theo OWASP và CWE kèm mã định danh hiện hành (ví dụ `A01:2025`, `API1:2023`, `CWE-639`).}
- {Tầng kiến trúc bị ảnh hưởng và luồng hoạt động cơ bản bằng sơ đồ `mermaid` nếu cần.}

## 2. Mức độ rủi ro và tác động thực tế
- **Tác động kỹ thuật:**
  - {Kẻ tấn công có thể đọc, sửa, xóa dữ liệu hoặc chiếm quyền ở phạm vi nào.}
- **Tác động nghiệp vụ:**
  - {Hậu quả thực tế tới hệ thống SaaS, e-commerce, fintech hoặc hạ tầng cloud.}

## 3. Phân tách trách nhiệm phòng thủ
### 3.1 Trách nhiệm của Developer
- {Các việc kỹ sư phát triển cần thực hiện trực tiếp trong code và unit test.}
### 3.2 Trách nhiệm của AppSec và Platform
- {Các guardrails, rule SAST/DAST, WAF, IAM và quy trình review mà AppSec/Platform thiết lập.}

## 4. Vị trí thường xuất hiện trong ứng dụng hiện đại
- {Gạch ý từng loại chức năng, endpoint hoặc tích hợp thực tế hay phát sinh lỗi này.}

## 5. Lịch sử và thay đổi trong các chuẩn mới nhất
- {Gạch ý mốc cập nhật từ OWASP Top 10:2021 sang 2025, ASVS 5.0 hoặc các thay đổi quan trọng của ngành.}
````

### File 2 (`02_co_che_va_khai_thac.md`)

````markdown
# {Tên lỗ hổng hoặc chủ đề AppSec} — Cơ chế gốc và Kịch bản khai thác

---

## 1. Nguyên nhân gốc (Root Cause)
- **Source (Nguồn đầu vào không tin cậy):**
  - {Dữ liệu đi vào từ đâu: URL param, query, body JSON, header, cookie, file upload, webhook hay dữ liệu RAG.}
- **Thiếu kiểm soát trung gian:**
  - {Lớp kiểm tra ownership, validation, encoding hoặc allowlist nào bị thiếu hoặc cấu hình sai.}
- **Sink (Điểm thực thi nguy hiểm):**
  - {Hàm hoặc câu lệnh cụ thể chịu tác động: database query, HTTP client, DOM, shell, file system...}
- *(Sơ đồ `sequenceDiagram` hoặc `flowchart LR` minh họa luồng tấn công.)*

## 2. Các biến thể tấn công và kỹ thuật bypass
### 2.1 {Biến thể 1}
- **Điều kiện xảy ra:**
  - {Cấu hình hoặc mẫu code dẫn tới biến thể này.}
- **Cách kẻ tấn công khai thác:**
  - {Từng bước theo trình tự trên môi trường minh họa `http://127.0.0.1:...`.}
- **Kỹ thuật bypass bộ lọc yếu:**
  - {Lý do blacklist hoặc kiểm tra sơ sài dễ bị vượt qua.}

## 3. Dấu hiệu phát hiện
### 3.1 Phát hiện khi Secure Code Review
- {Các từ khóa, pattern code và đường dẫn Source → Sink cần rà soát.}
### 3.2 Phát hiện bằng công cụ tự động
- {Khả năng và giới hạn của SAST (Semgrep/CodeQL), DAST (ZAP/Burp) và SCA với loại lỗ hổng này.}
### 3.3 Dấu hiệu trên Log và Hệ thống giám sát
- {Mẫu log bất thường trên API server, WAF, CloudWatch hoặc CloudTrail.}
````

### File 3 (`03_phong_thu_va_kien_truc.md`)

````markdown
# {Tên lỗ hổng hoặc chủ đề AppSec} — Phòng thủ đa lớp và Secure Coding

---

## 1. Đối chiếu Vulnerable Code và Secure Code
### 1.1 Tình huống mẫu (Node.js ESM)
- **Vulnerable Code (Chứa lỗ hổng):**
  ```javascript
  // Minh họa rõ dòng gây lỗi
  ```
- **Giải thích nguyên nhân lỗi:**
  - {Chỉ rõ dòng code nào nhận input không tin cậy và thiếu bước kiểm soát gì.}
- **Secure Code (Đã khắc phục):**
  ```javascript
  // Code hoàn chỉnh, chạy được, không cắt "..."
  ```
- **Giải thích cơ chế bảo vệ:**
  - {Chỉ rõ từng thay đổi đã loại bỏ điều kiện khai thác như thế nào.}

## 2. Kiến trúc phòng thủ đa lớp (Defense-in-Depth)
- {Trình bày các lớp bảo vệ bổ trợ lẫn nhau kèm sơ đồ `mermaid`:}
  - **Tầng Code và Framework:** {Validation, middleware, parameterized query, output encoding...}
  - **Tầng API Gateway và Edge:** {WAF rules, rate limiting, schema validation...}
  - **Tầng Container và Cloud (AWS):** {Least Privilege IAM, IMDSv2, egress control, KMS...}
  - **Tầng CI/CD Guardrails:** {Custom Semgrep rule, unit/integration security test...}

## 3. Checklist kiểm chứng theo OWASP ASVS 5.0
- {Danh sách yêu cầu kiểm chứng cụ thể theo chuẩn OWASP ASVS 5.0 (ghi rõ cấp độ Level 1/2/3 và cách kiểm tra).}

## 4. Các sai lầm phổ biến khi vá lỗi
- {Các cách vá nửa vời dễ bị bypass hoặc gây lỗi chức năng thực tế.}
````

### File 4 (`04_thuc_hanh_labs.md`)

````markdown
# {Tên lỗ hổng hoặc chủ đề AppSec} — Thực hành Labs

---

## Chuẩn bị chung và Giới hạn an toàn
- **Giới hạn đạo đức và pháp lý:**
  - Toàn bộ thao tác khai thác chỉ chạy trên `127.0.0.1` (Docker sandbox cục bộ trong `labs/`) hoặc nền tảng hợp pháp (PortSwigger Web Security Academy, OWASP Juice Shop).
- **Công cụ cần có:**
  - Docker Desktop, Node.js 22+, `curl`, Burp Suite Community (hoặc OWASP ZAP) và `semgrep`.

## Danh sách bài Lab

| Bài Lab | Nội dung thực hành | Môi trường | Thời gian ước tính | Chi phí |
| :--- | :--- | :--- | :--- | :--- |
| **Lab 01** | {Tên công việc chính ngắn gọn} | Local Docker (`127.0.0.1`) | \~30 phút | \$0.00 |

---

## Lab {Số}: {Tên bài Lab ngắn gọn}

### 1. Giới thiệu bài Lab
- **Mô tả bài toán:**
  - {Bối cảnh, lỗ hổng cần tái hiện, mục tiêu phát hiện, cách vá và rule ngăn tái diễn.}
- **Tài liệu và nền tảng tham khảo:**
  - [{Tên tài liệu chính thức}]({Canonical URL sống HTTP 200})
- **Sơ đồ vòng lặp thực hành:**
  - *(Khối `mermaid`)*

### 2. Thứ tự thực hiện
1. Khởi chạy môi trường lab cô lập trên `127.0.0.1`
   - Lý do làm trước:
     - {Tạo đối tượng kiểm thử an toàn trên máy cục bộ.}
2. Tái hiện khai thác lỗ hổng (Exploit)
   - Lý do làm trước:
     - {Hiểu tận gốc luồng tấn công và xác nhận lỗi có tác động thật.}
3. Phát hiện lỗ hổng (Detect)
   - Lý do làm trước:
     - {Đối chiếu khả năng phát hiện của Burp/ZAP hoặc Semgrep.}
4. Vá code và viết guardrail chặn tái diễn (Fix và Prevent)
   - Lý do làm cuối:
     - {Chứng minh bản vá chặn được exploit cũ và không làm hỏng chức năng bình thường.}

### 3. Các bước thao tác
#### Bước 1: {Hành động ngắn gọn}
- **Mục đích:**
  - {1 câu ngắn gọn.}
- **Thao tác thực hiện:**
  1. {Lệnh hoặc thao tác chi tiết trên `127.0.0.1`.}

### 4. Kiểm tra kết quả
- **Test 1: Kịch bản chức năng hợp lệ vẫn hoạt động**
  - **Mục đích:** {Xác nhận bản vá không phá vỡ luồng người dùng thật.}
  - **Cách thực hiện:** {Lệnh `curl` hoặc request tới `127.0.0.1`.}
  - **Kết quả mong đợi:** {Mã trạng thái và phản hồi đúng.}
- **Test 2: Kịch bản khai thác cũ bị chặn hoàn toàn**
  - **Mục đích:** {Xác nhận payload từng khai thác thành công nay bị từ chối.}
  - **Cách thực hiện:** {Chạy lại đúng payload khai thác ở Bước 2.}
  - **Kết quả mong đợi:** {Mã `403`/`400` và không rò rỉ dữ liệu.}
- **Test 3: Kiểm tra guardrail tự động (Semgrep / Unit Test)**
  - **Mục đích:** {Xác nhận CI/CD phát hiện được nếu ai đó viết lại đoạn code lỗi.}

### 5. Dọn dẹp môi trường
1. Dừng và xóa container cùng volume tạm: `docker compose down -v`.
2. Nếu bài Lab có dùng tài nguyên AWS tại Tokyo (`ap-northeast-1`), liệt kê đầy đủ bước xóa từng tài nguyên và kiểm tra không còn tài nguyên phát sinh phí.
````

---

## PHẦN 2: KHUÔN MẪU MODE B — DEVSECOPS TOOLING, QUY TRÌNH VÀ CLOUD SECURITY

### File 1 (`01_tong_quan.md`)

- Không kẻ bảng; mọi mục dùng gạch ý thụt lề.

````markdown
# {Tên công cụ, quy trình hoặc chủ đề CloudSec} — Tổng quan

---

## 1. Giới thiệu
- {Công cụ hoặc quy trình này giải quyết bài toán gì và nằm ở giai đoạn nào của Secure SDLC.}
- {Liên kết tới chuẩn chính thức (`NIST SSDF`, `OWASP SAMM`, `SLSA v1.2`, `CIS` hoặc AWS Docs).}

## 2. Phân tách trách nhiệm vận hành
### 2.1 Trách nhiệm của AppSec và Platform
- {Cấu hình chính sách, duy trì rule/template, giảm cảnh báo giả và quản lý ngoại lệ.}
### 2.2 Trách nhiệm của Developer
- {Chạy kiểm tra sớm ở local/PR, hiểu cảnh báo và sửa mã nguồn hoặc cấu hình.}

## 3. Ứng dụng thực tế
- {Tách từng gạch ý bài toán cụ thể trong dự án doanh nghiệp.}

## 4. Mô hình chi phí và cấp phép
- {Phân biệt phiên bản mã nguồn mở (Open-source) và gói doanh nghiệp (Enterprise SaaS).}
- {Nếu là dịch vụ AWS Cloud Security, đối chiếu đơn giá chính thức tại **Region Tokyo (`ap-northeast-1`)** kèm Free Tier và phí ẩn (escape `\$`).}

## 5. Tiến hóa và xu hướng hiện hành
- {Bối cảnh trước khi có công cụ/quy trình này, hạn chế cũ và xu hướng mới nhất 2025–2026.}
````

### File 2 (`02_co_che_va_cau_hinh.md`)

````markdown
# {Tên công cụ, quy trình hoặc chủ đề CloudSec} — Cơ chế hoạt động và Cấu hình

---

## 1. Thành phần chính và cơ chế hoạt động
- {Giải thích rõ cơ chế bên dưới (ví dụ AST/Taint Analysis, SBOM/CVE matching + Reachability, Policy-as-Code, AWS Event-driven remediation) kèm sơ đồ `mermaid`.}

## 2. Cấu hình thực chiến
- {File cấu hình hoàn chỉnh (`yaml`, `json`, `hcl`, `rego`) không cắt `...`, giải thích rõ từng tham số quan trọng.}

## 3. Xử lý False Positive và Tối ưu độ chính xác
- {Cách tinh chỉnh rule, tạo baseline, loại trừ hợp lệ có kiểm soát và đánh giá Reachability.}

## 4. Giới hạn kỹ thuật và Lưu ý kiểm định
- {Những loại lỗi công cụ này KHÔNG phát hiện được và điểm hay nhầm khi thi chứng chỉ (`SCS-C03`, `CKS`, `Security+`) hoặc phỏng vấn.}
````

### File 3 (`03_kien_truc_va_tich_hop.md`)

````markdown
# {Tên công cụ, quy trình hoặc chủ đề CloudSec} — Kiến trúc tích hợp và Vận hành

---

## 1. Kiến trúc tích hợp vào SDLC và CI/CD
- {Sơ đồ `mermaid` luồng hoàn chỉnh từ IDE → Pre-commit → Pull Request → Build → Registry → Deploy → Runtime → ASPM.}

## 2. Chiến lược triển khai theo pha (Safe Rollout)
- **Pha 1 (Audit và Visibility):** {Chạy không chặn build để đo baseline và lọc nhiễu.}
- **Pha 2 (PR Feedback):** {Cảnh báo chỉ trên phần code thay đổi mới (diff-aware).}
- **Pha 3 (Soft Fail → Hard Gate):** {Chặn merge với lỗi Critical/High đã xác minh độ tin cậy cao, có quy trình break-glass/exception.}

## 3. Phân quyền và Bảo mật chính công cụ
- {Áp dụng Least Privilege, OIDC thay static key, bảo vệ token và bí mật trong CI/CD.}

## 4. Chỉ số đo lường và Quản trị
- {MTTR, tỷ lệ False Positive, tỷ lệ phủ repository và SLA vá lỗi theo mức nghiêm trọng.}
````

### File 4 (`04_thuc_hanh_labs.md`)

````markdown
# {Tên công cụ, quy trình hoặc chủ đề CloudSec} — Thực hành triển khai Labs

---

## Chuẩn bị chung
- {Môi trường local Docker/CLI (chi phí \$0.00). Nếu Lab dùng tài nguyên AWS thật tại Region **Tokyo (`ap-northeast-1`)**, bắt buộc có **bảng chi phí xác thực 100%** kèm link AWS Pricing và hướng dẫn xóa tài nguyên cuối bài.}

## Danh sách bài Lab

| Bài Lab | Nội dung thực hành | Môi trường | Thời gian ước tính | Chi phí |
| :--- | :--- | :--- | :--- | :--- |
| **Lab 01** | {Tên công việc chính ngắn gọn} | Local / GitHub Actions / AWS Tokyo | \~30 phút | \$0.00 |

---

## Lab {Số}: {Tên bài Lab ngắn gọn}
- Gồm đủ 5 mục: `1. Giới thiệu bài Lab` (có sơ đồ `mermaid`), `2. Thời gian và chi phí` (bảng chi phí Tokyo nếu dùng AWS), `3. Thứ tự thực hiện` (đánh số có lý do), `4. Các bước thao tác` (code/YAML/JSON hoàn chỉnh không `...`), `5. Kiểm tra kết quả` (có đủ Test Pass và Test Fail Gate bị chặn) và `6. Dọn dẹp tài nguyên`.
````

# Khuôn mẫu 4 thể loại file output

> [!IMPORTANT]
> Quy chuẩn bắt buộc cho cả 4 thể loại:
> - Mọi đề mục (`#` đến `######`) chỉ chứa đúng 1 chủ đề, tuyệt đối không dùng `&`, chữ "và", `vs`, "so với" hoặc dấu `,` liệt kê.
> - Bám sát tài liệu chính thức mới nhất, cấm ẩn dụ đời thường hoặc từ ngữ sáo rỗng.
> - Gạch ý thụt lề xuyên suốt sau dấu `:`, cấm gom nhiều ý bằng dấu `;`.
> - Giữ nguyên tiếng Anh cho từ khóa kỹ thuật developer cùng security.
> - Mọi ví dụ khai thác chỉ nhắm vào `127.0.0.1`, `localhost` hoặc nền tảng luyện tập hợp pháp.

---

## Thể loại 1: Tổng quan chương (`00_tong_quan.md`)

- Không kẻ bảng; mọi mục dùng gạch ý thụt lề rõ ràng.

````markdown
# Chương {Số}: {Tên chương}

---

## 1. Mục tiêu chương
- {Đọc xong chương này người học hiểu được điều gì, làm được việc gì thực tế.}

## 2. Bản đồ kiến thức
- {Giải thích ngắn gọn cách các bài trong chương liên kết với nhau.}
- *(1 sơ đồ `mermaid` tổng thể của chương.)*

## 3. Liên hệ kiến thức sẵn có
- {Chỉ rõ kiến thức chương này nối trực tiếp với phần nào của nghề Developer hoặc liên kết chéo tới tài liệu trong `../aws/output/`.}

## 4. Thứ tự học
1. `{01_ten_bai.md}`:
   - {Học gì trong bài này, lý do học trước.}
2. `{02_ten_bai.md}`:
   - {Học gì trong bài này, phụ thuộc gì vào bài trước.}
````

---

## Thể loại 2: Bài học AppSec

- Áp dụng cho Chương `01_web_foundation`, Chương `02_app_vulnerabilities`, `07_ai_security/01_llm_security.md`, `07_ai_security/02_agentic_security.md`.
- Mở 1 file là hiểu trọn vẹn từ khái niệm đến code lỗi, code vá, phòng thủ.

````markdown
# {Tên chủ đề AppSec}

---

## 1. Khái niệm
- {Định nghĩa chính xác theo OWASP/CWE kèm mã chuẩn hiện hành như `A01:2025`, `API1:2023`, `CWE-639`.}
- **Hiểu đơn giản là:** {1 câu chốt ngắn gọn gắn với ngữ cảnh backend/frontend thực tế.}
- **Tác động thực tế:**
  - {Hậu quả kỹ thuật cùng nghiệp vụ khi hệ thống bị khai thác.}

## 2. Cơ chế hoạt động
- {Giải thích rõ luồng xử lý bình thường hoặc luồng dữ liệu `Source → Sanitizer → Sink` kèm sơ đồ `mermaid`.}
- *(Nếu chủ đề có nhiều biến thể hoặc cơ chế con, tách mỗi nhánh thành 1 mục riêng `### 2.1 {Nhánh 1}`, `### 2.2 {Nhánh 2}`.)*

## 3. Kịch bản khai thác
*(Bỏ qua mục này với bài nền tảng thuần như `01_http.md` nếu chưa đi vào lỗ hổng.)*
- **Điều kiện xảy ra:**
  - {Cấu hình hoặc mẫu code dẫn tới lỗi.}
- **Trình tự khai thác minh họa:**
  1. {Bước 1 trên môi trường cục bộ `http://127.0.0.1:...`.}
  2. {Bước 2...}
- **Kỹ thuật vượt bộ lọc yếu:**
  - {Lý do cách chặn sơ sài hoặc blacklist dễ bị bypass.}

## 4. Code chứa lỗ hổng
- **Ví dụ minh họa (Node.js ESM):**
  ```javascript
  // Đoạn code hoàn chỉnh chỉ rõ dòng gây lỗi
  ```
- **Nguyên nhân gây lỗi:**
  - {Chỉ chính xác dòng nào nhận input không tin cậy, thiếu bước kiểm soát gì.}

## 5. Code đã vá
- **Phiên bản an toàn (Node.js ESM):**
  ```javascript
  // Đoạn code hoàn chỉnh đã khắc phục, không cắt "..."
  ```
- **Giải thích thay đổi:**
  - {Chỉ rõ từng dòng sửa đã triệt tiêu điều kiện khai thác thế nào.}

## 6. Phòng thủ đa lớp
- **Tầng Code:**
  - {Validation, parameterized query, output encoding, kiểm tra ownership...}
- **Tầng Edge:**
  - {API Gateway schema check, AWS WAF rules, rate limiting...}
- **Tầng Hạ tầng:**
  - {Least Privilege IAM, IMDSv2, container non-root, egress filtering...}
- **Tầng CI/CD:**
  - {Custom Semgrep rule, unit test kiểm chứng chống tái diễn...}

## 7. Checklist kiểm tra
- {5–8 đầu mục ngắn gọn đối chiếu **OWASP ASVS 5.0** dùng trực tiếp khi review Pull Request.}
````

---

## Thể loại 3: Bài học DevSecOps

- Áp dụng cho Chương `03_appsec_process`, Chương `04_devsecops`, Chương `05_container_security`, Chương `06_aws_security`, `07_ai_security/03_ai_guardrails.md`.

````markdown
# {Tên quy trình hoặc công cụ}

---

## 1. Khái niệm
- {Bài toán giải quyết, vị trí trong Secure SDLC cùng chuẩn chính thức (`NIST SSDF`, `OWASP SAMM`, `SLSA v1.2`, `CIS`, AWS Docs).}
- **Mô hình chi phí:**
  - {Phân biệt Open-source miễn phí với gói Enterprise; riêng dịch vụ AWS nêu đơn giá xác thực tại **Region Tokyo (`ap-northeast-1`)** kèm link Pricing.}

## 2. Phân tách trách nhiệm
### 2.1 Trách nhiệm Developer
- {Việc Developer thực hiện hàng ngày ở local hoặc trên Pull Request.}
### 2.2 Trách nhiệm AppSec
- {Việc AppSec cấu hình rule, lọc cảnh báo giả, thiết lập chính sách.}
### 2.3 Trách nhiệm Platform
- {Việc đội hạ tầng duy trì runner, phân quyền OIDC, IAM, mạng.}

## 3. Cơ chế hoạt động
- {Giải thích kiến trúc bên trong công cụ hoặc từng bước của quy trình kèm sơ đồ `mermaid`.}

## 4. Cấu hình thực chiến
- {File cấu hình hoàn chỉnh (`yaml`, `json`, `hcl`, `rego`) không cắt `...`, giải thích rõ từng tham số quan trọng.}

## 5. Tích hợp hệ thống
- {Cách gắn vào GitHub Actions, GitLab CI hoặc tài khoản AWS kèm lộ trình triển khai an toàn (Audit → Warn → Selective Hard Gate).}

## 6. Kiểm soát cảnh báo giả
- {Cách lọc False Positive, đánh giá Reachability, giới hạn kỹ thuật của công cụ cùng lỗi hay gặp khi vận hành.}
````

---

## Thể loại 4: Thực hành chương (`0X_labs.md`)

````markdown
# Chương {Số}: Bài tập thực hành

---

## Chuẩn bị môi trường
- **Giới hạn an toàn:**
  - Toàn bộ bài lab chạy trên `127.0.0.1` bằng Docker Compose (chi phí **\$0.00**) hoặc nền tảng luyện tập hợp pháp.
  - Nếu là chương AWS (`06_aws_security/05_labs.md`), thực hiện tại Region **Asia Pacific (Tokyo) `ap-northeast-1`** kèm bảng chi phí xác thực 100% cùng bước dọn dẹp tài nguyên cuối bài.
- **Công cụ cần có:**
  - Docker Desktop, Node.js 22+, `curl`, Burp Suite Community (hoặc OWASP ZAP), `gitleaks`, `semgrep`, `trivy`.

## Danh sách bài Lab

| Bài Lab | Công việc chính | Môi trường | Thời gian | Chi phí |
| :--- | :--- | :--- | :--- | :--- |
| **Lab 01** | {Tên ngắn gọn 1 việc chính} | Local Docker (`127.0.0.1`) | \~30 phút | \$0.00 |

---

## Lab {Số}: {Tên công việc chính ngắn gọn}

### 1. Bài toán
- **Mô tả:**
  - {Bối cảnh, mục tiêu thực hành, kết quả cần đạt được.}
- **Tài liệu tham khảo:**
  - [{Tên tài liệu chính thức}]({Canonical URL sống HTTP 200})
- **Sơ đồ thực hành:**
  - *(Khối `mermaid`)*

### 2. Thời gian thực hành
- **Thời gian ước tính:** **\~{X} phút**
- *(Nếu bài Lab dùng tài nguyên AWS tại Tokyo `ap-northeast-1`, bắt buộc đặt bảng chi phí xác thực kèm link AWS Pricing tại đây.)*

### 3. Thứ tự thực hiện
1. {Bước chuẩn bị tài nguyên hoặc container đầu tiên}
   - Lý do làm trước:
     - {Bước sau phụ thuộc gì vào bước này.}
2. {Bước thực thi chính}

### 4. Các bước thao tác
#### Bước 1: {Hành động ngắn gọn}
- **Mục đích:**
  - {1 câu ngắn gọn.}
- **Thao tác:**
  1. {Lệnh hoặc code copy-paste chạy được ngay trên `127.0.0.1`.}

### 5. Kiểm tra kết quả
- **Test 1: Kịch bản hợp lệ**
  - **Mục đích:** {Xác nhận tính năng bình thường chạy đúng.}
  - **Cách thực hiện:** {Lệnh `curl` hoặc thao tác kiểm tra.}
  - **Kết quả mong đợi:** {Mã trạng thái cùng dữ liệu trả về đúng.}
- **Test 2: Kịch bản bị chặn**
  - **Mục đích:** {Xác nhận lỗ hổng cũ đã bị chặn hoặc cổng CI/CD Fail Gate chặn đúng lỗi.}
  - **Cách thực hiện:** {Chạy lại payload lỗi hoặc mẫu vi phạm.}
  - **Kết quả mong đợi:** {Bị từ chối đúng kỳ vọng.}

### 6. Dọn dẹp
1. Dừng container cục bộ: `docker compose down -v --remove-orphans`.
2. Nếu bài Lab có tạo tài nguyên AWS, liệt kê đủ từng bước xóa tài nguyên để không phát sinh phí.
````

# Khuôn mẫu 4 thể loại file output

> [!IMPORTANT]
> Quy chuẩn bắt buộc cho cả 4 thể loại:
> - Mọi đề mục (`#` đến `######`) chỉ chứa đúng 1 chủ đề, tuyệt đối không dùng `&`, chữ "và", `vs`, "so với" hoặc dấu `,` liệt kê.
> - Viết cho người đang học hiểu từ gốc kèm ví dụ dữ liệu thật, đồng thời giải thích ngay thuật ngữ chuyên sâu bằng tiếng Việt dễ hiểu khi xuất hiện lần đầu.
> - Không nhồi chuỗi dài mã chuẩn (`OWASP`, `ASVS`, `CWE`, `RFC`) giữa câu giải thích khái niệm, mà gom vào `- **Chuẩn tham chiếu:**` ở cuối Mục 1 cùng mục Checklist và Tài liệu tham khảo.
> - Giữ code mẫu bài học lý thuyết ngắn gọn (~30–80 dòng), tập trung trực tiếp vào dòng gây lỗi đối chiếu dòng đã vá, còn boilerplate dựng server đầy đủ đặt trong `0X_labs.md`.
> - Bám sát tài liệu chính thức mới nhất, cấm ẩn dụ đời thường hoặc từ ngữ sáo rỗng.
> - Gạch ý thụt lề xuyên suốt sau dấu `:`, cấm gom nhiều ý bằng dấu `;`.
> - Giữ nguyên tiếng Anh cho từ khóa kỹ thuật developer cùng security.
> - Mọi ví dụ khai thác chỉ nhắm vào `127.0.0.1`, `localhost` hoặc nền tảng luyện tập hợp pháp.

---

## Thể loại 1: Tổng quan chương (`00_tong_quan.md`)

- Không kẻ bảng, mọi mục dùng gạch ý thụt lề rõ ràng.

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
- Mở 1 file là hiểu trọn vẹn từ gốc đến ví dụ dữ liệu thật, code lỗi, code vá, phòng thủ (mục tiêu độ dài mạch lạc ~450–580 dòng theo chuẩn `01_http.md`).

````markdown
# {Tên chủ đề AppSec}

---

## 1. Khái niệm

- **Hiểu đơn giản là:** {1 câu chốt trực diện gắn với tình huống backend/frontend thực tế, đặt ngay dòng đầu tiên.}
- {Giải thích khái niệm cốt lõi từ gốc, kèm giải thích tiếng Việt ngắn gọn ngay trong câu cho mọi thuật ngữ chuyên sâu xuất hiện lần đầu.}
- **Ví dụ thực tế nhanh:**
  - {1 tình huống cụ thể bằng dữ liệu thật để người học hình dung ngay vấn đề trước khi đi vào chi tiết.}
- **Tác động thực tế khi làm sai:**
  - {Hậu quả kỹ thuật cùng nghiệp vụ cụ thể nếu thiếu cơ chế bảo vệ hoặc cấu hình sai.}
- **Chuẩn tham chiếu:**
  - {Gom 1 dòng tra cứu gọn toàn bộ mã `OWASP Top 10:2025`, `OWASP API Top 10:2023`, `OWASP ASVS 5.0`, `CWE`, `RFC` để không làm đứt mạch đọc phía trên.}

## 2. Cơ chế hoạt động

### 2.1 {Cơ chế hoặc biến thể thứ nhất}

- **Vấn đề cần giải quyết:**
  - {Cơ chế này tồn tại để giải quyết bài toán nào trong ứng dụng thật và điều gì xảy ra nếu thiếu.}
- **Cách hoạt động từng bước:**
  - {Trình bày luồng `Source → Sanitizer → Sink` hoặc từng bước xử lý, giải thích ngay thuật ngữ mới lần đầu xuất hiện và không nhồi chuỗi mã chuẩn trong câu giải thích.}
- **Ví dụ minh họa cụ thể:**
  - {Bắt buộc ít nhất 1 ví dụ dữ liệu thật: gói HTTP Request/Response thô có chú thích từng dòng, chuỗi JWT giải mã JSON, câu SQL/NoSQL trước–sau, dòng log thô đối chiếu Structured JSON, hoặc bảng so sánh đầu vào–đầu ra thật.}

*(Tách mỗi cơ chế hoặc biến thể tiếp theo thành 1 mục con đơn chủ đề riêng `### 2.2`, `### 2.3`... kèm ít nhất 1 sơ đồ `mermaid` minh họa luồng tổng thể.)*

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - {Cấu hình hoặc mẫu code dẫn tới lỗ hổng trên môi trường cục bộ `http://127.0.0.1:...`.}
- **Trình tự khai thác minh họa từng bước:**
  1. {Bước 1 trên môi trường cục bộ `http://127.0.0.1:...`, có lệnh `curl` hoặc dữ liệu request/response cụ thể.}
  2. {Bước 2...}
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - {Phân tích cụ thể lý do blacklist hoặc điều kiện kiểm tra yếu bị bypass kèm chuỗi minh họa.}

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — ngắn gọn, tập trung trực tiếp vào dòng gây lỗi):**
  ```javascript
  // ~30-60 dòng, dùng node:stream/consumers hoặc hàm cốt lõi thay cho boilerplate dài
  // Chú thích rõ: // Lỗi 1: ...
  ```
- **Giải thích từng điểm gây lỗi:**
  - {Chỉ chính xác dòng nào nhận input không tin cậy, thiếu bước kiểm soát gì.}

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — ngắn gọn, đối chiếu trực tiếp từng điểm vá):**
  ```javascript
  // ~40-80 dòng, không cắt "...", tập trung trực tiếp vào logic vá lỗi
  // Chú thích rõ: // Vá 1: ...
  ```
- **Giải thích thay đổi:**
  - {Chỉ rõ từng bước sửa đã triệt tiêu điều kiện khai thác thế nào, kèm ghi chú các cấu hình vận hành production bổ sung nếu có.}

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - {Validation, parameterized query, output encoding, kiểm tra ownership...}
- **Tầng Edge:**
  - {API Gateway schema check, AWS WAF rules, rate limiting...}
- **Tầng Hạ tầng:**
  - {Least Privilege IAM, IMDSv2, container non-root, egress filtering, S3 Presigned POST, CloudWatch...}
- **Tầng CI/CD:**
  - {Custom Semgrep rule, unit test kiểm chứng chống tái diễn...}

## 7. Checklist kiểm tra

- {5–8 đầu mục ngắn gọn đối chiếu chính xác **OWASP ASVS 5.0 (`v5.0.0`)** dùng trực tiếp khi review Pull Request.}

### Tài liệu tham khảo

- [{Tên tài liệu chính thức}]({Canonical URL sống HTTP 200})
````

---

## Thể loại 3: Bài học DevSecOps

- Áp dụng cho Chương `03_appsec_process`, Chương `04_devsecops`, Chương `05_container_security`, Chương `06_aws_security`, `07_ai_security/03_ai_guardrails.md`.

````markdown
# {Tên quy trình hoặc công cụ}

---

## 1. Khái niệm

- **Hiểu đơn giản là:** {1 câu chốt trực diện về vai trò của quy trình hoặc công cụ trong đội kỹ thuật.}
- {Bài toán giải quyết trong thực tế, vị trí trong Secure SDLC cùng giải thích các thuật ngữ mới xuất hiện lần đầu.}
- **Mô hình chi phí:**
  - {Phân biệt Open-source miễn phí với gói Enterprise. Riêng dịch vụ AWS nêu đơn giá xác thực tại **Region Tokyo (`ap-northeast-1`)** kèm link Pricing.}
- **Chuẩn tham chiếu:**
  - {Gom mã chuẩn `NIST SSDF`, `OWASP SAMM`, `SLSA v1.2`, `CIS`, AWS Docs tại 1 mục riêng.}

## 2. Phân tách trách nhiệm

### 2.1 Trách nhiệm Developer
- {Việc Developer thực hiện hàng ngày ở local hoặc trên Pull Request.}
### 2.2 Trách nhiệm AppSec
- {Việc AppSec cấu hình rule, lọc cảnh báo giả, thiết lập chính sách.}
### 2.3 Trách nhiệm Platform
- {Việc đội hạ tầng duy trì runner, phân quyền OIDC, IAM, mạng.}

## 3. Cơ chế hoạt động

- {Giải thích kiến trúc bên trong công cụ hoặc từng bước của quy trình kèm ví dụ dữ liệu thật và sơ đồ `mermaid`.}

## 4. Cấu hình thực chiến

- {File cấu hình hoàn chỉnh (`yaml`, `json`, `hcl`, `rego`) không cắt `...`, giải thích rõ từng tham số quan trọng.}

## 5. Tích hợp hệ thống

- {Cách gắn vào GitHub Actions, GitLab CI hoặc tài khoản AWS kèm lộ trình triển khai an toàn (Audit → Warn → Selective Hard Gate).}

## 6. Kiểm soát cảnh báo giả

- {Cách lọc False Positive, đánh giá Reachability, giới hạn kỹ thuật của công cụ cùng lỗi hay gặp khi vận hành.}

### Tài liệu tham khảo

- [{Tên tài liệu chính thức}]({Canonical URL sống HTTP 200})
````

---

## Thể loại 4: Thực hành chương (`0X_labs.md`)

- Đây là nơi đặt toàn bộ boilerplate dựng server Node.js ESM đầy đủ (`readJsonBody`, `parseCookies`, `Dockerfile` non-root `USER node`, `docker-compose.yml` bind chặt `127.0.0.1:<port>:<port>`) để học viên copy-paste chạy thực tế.

````markdown
# Chương {Số}: Bài tập thực hành

---

## Chuẩn bị môi trường
- **Giới hạn an toàn:**
  - Toàn bộ bài lab chạy trên `127.0.0.1` bằng Docker Compose (chi phí **\$0.00**) hoặc nền tảng luyện tập hợp pháp.
  - Nếu là chương AWS (`06_aws_security/05_labs.md`), thực hiện tại Region **Asia Pacific (Tokyo) `ap-northeast-1`** kèm bảng chi phí xác thực 100% cùng bước dọn dẹp tài nguyên cuối bài.
- **Công cụ cần có:**
  - Docker Desktop, Node.js 24 LTS, `curl`, Burp Suite Community (hoặc OWASP ZAP), `gitleaks`, `semgrep`, `trivy`.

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

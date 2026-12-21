# Khuôn mẫu 3 thể loại file output

> [!IMPORTANT]
> Quy chuẩn bắt buộc cho cả 3 thể loại bài học trong `output/week_01_foundations/` → `output/week_07_appsec_role/`:
> - Mọi đề mục (`#` đến `######`) chỉ chứa đúng 1 chủ đề, tuyệt đối không dùng `&`, chữ "và", `vs`, "so với" hoặc dấu `,` liệt kê.
> - Viết cho người đang học hiểu từ gốc bằng tiếng Việt (giữ thuật ngữ kỹ thuật tiếng Anh), kèm ví dụ dữ liệu thật trên ứng dụng xuyên suốt `DocShare`, không dịch máy từ nguồn khóa học.
> - Không nhồi chuỗi dài mã chuẩn (`OWASP`, `ASVS`, `WSTG`, `CWE`, `RFC`) giữa câu giải thích khái niệm; gom vào `- **Chuẩn tham chiếu:**` ở cuối Mục 1 cùng mục Checklist và Tài liệu tham khảo.
> - Giữ code mẫu bài học ngắn gọn (~30–80 dòng), tập trung trực tiếp vào dòng gây lỗi đối chiếu dòng đã vá kèm 1 khối unit test ngắn chứng minh bản vá.
> - Cuối mỗi bài học (Thể loại 2 và Thể loại 3) bắt buộc có mục **`Bài tập thực hành`** gồm 2–3 Assignment / Mini-Lab thiết kế mới hoàn toàn (loại bỏ hoàn toàn nội dung cùng đáp án `assignment.html` gốc), gợi ý cùng đáp án thu gọn trong `<details><summary>Gợi ý lời giải</summary>...</details>`.
> - Gạch ý thụt lề xuyên suốt sau dấu `:`, cấm gom nhiều ý bằng dấu `;`.
> - Mọi ví dụ khai thác cùng lệnh thực hành chỉ nhắm vào `127.0.0.1`, `localhost` hoặc nền tảng luyện tập hợp pháp.

---

## Thể loại 1: Tổng quan tuần (`00_tong_quan.md`)

- Không kẻ bảng, mọi mục dùng gạch ý thụt lề rõ ràng.

````markdown
# Tuần {Số}: {Tên tuần}

---

## 1. Mục tiêu tuần
- {Học xong tuần này người học nắm chắc những cơ chế kỹ thuật nào, vận dụng được vào tình huống thực tế gì.}

## 2. Bản đồ kiến thức
- {Giải thích ngắn gọn cách các session trong tuần kết nối với nhau.}
- *(1 sơ đồ `mermaid` tổng thể của tuần.)*

## 3. Liên hệ kiến thức sẵn có
- {Chỉ rõ kiến thức tuần này nối với phần nào của tuần trước, nghề Developer hoặc liên kết chéo tới `../aws/output/`.}

## 4. Thứ tự học
1. `{SXX_ten_session/01_ten_bai.md}`:
   - {Học gì trong bài này, lý do học trước.}
2. `{SXX_ten_session/02_ten_bai.md}`:
   - {Học gì trong bài này, phụ thuộc gì vào bài trước.}
````

---

## Thể loại 2: Bài học AppSec

- Áp dụng cho Week 1 (`S01`–`S04`), Week 2 (`S06`–`S09`), Week 3 (`S11`–`S13`), chia rõ hai nhánh:
  - **Nhánh 2A (Bài học nền tảng khái niệm hoặc khung chuẩn rộng như `S01/01`, `S01/02`, `S04/01`):**
    - Đặt trọng tâm tuyệt đối (~75% dung lượng) vào việc giải thích sâu từng khái niệm, nguyên lý, ranh giới dễ nhầm lẫn, lý do tồn tại, ví dụ thực tế trên `DocShare`, đặt đoạn code/cấu hình đối chiếu ngắn (8–20 dòng) **ngay dưới từng khái niệm**, kèm mục vận dụng vào rà soát thực tế, `Checklist kiểm tra`, `Bài tập thực hành` mới (kèm `<details>`) và `Tài liệu tham khảo`.
    - Không ép viết mục khai thác hay khối code dài ngoài phạm vi làm co ngắn phần giải thích khái niệm.
  - **Nhánh 2B (Bài học chuyên sâu một lỗ hổng hoặc cơ chế):**
    - Mở 1 file là nắm trọn từ gốc đến ví dụ dữ liệu thật trên `DocShare`, code lỗi đối chiếu code vá (hỗ trợ đa ngôn ngữ khi cần), đoạn test chứng minh bản vá, phòng thủ đa lớp, ánh xạ chuẩn phiên bản cùng 2–3 bài tập thực hành thiết kế mới (mục tiêu độ dài ~550–750 dòng mạch lạc).

````markdown
# {Tên chủ đề AppSec}

---

## 1. Khái niệm

- **Hiểu đơn giản là:** {1 câu chốt trực diện gắn với tình huống backend/frontend thực tế, đặt ngay dòng đầu tiên.}
- {Giải thích khái niệm cốt lõi từ gốc, kèm giải thích tiếng Việt ngắn gọn ngay trong câu cho mọi thuật ngữ chuyên sâu xuất hiện lần đầu.}
- **Ví dụ thực tế trên DocShare:**
  - {1 tình huống cụ thể bằng dữ liệu thật trên ứng dụng `DocShare` để người học hình dung ngay vấn đề trước khi đi vào chi tiết.}
- **Tác động thực tế khi làm sai:**
  - {Hậu quả kỹ thuật cùng nghiệp vụ cụ thể nếu thiếu cơ chế bảo vệ hoặc cấu hình sai.}
- **Chuẩn tham chiếu:**
  - {Gom 1 dòng tra cứu gọn toàn bộ mã phiên bản: `OWASP Top 10:2025`, `OWASP API Top 10:2023`, `OWASP ASVS v5.0.0` (`v5.0.0-X.Y.Z`), `OWASP WSTG v4.2` (`WSTG-v42-CAT-NN`), `OWASP Proactive Controls 2024`, `CWE`, `RFC`.}

## 2. Cơ chế hoạt động

### 2.1 {Cơ chế hoặc biến thể thứ nhất}

- **Vấn đề cần giải quyết:**
  - {Cơ chế này tồn tại để giải quyết bài toán nào trong ứng dụng thật cùng điều gì xảy ra nếu thiếu.}
- **Cách hoạt động từng bước:**
  - {Trình bày luồng `Source → Sanitizer → Sink` hoặc từng bước xử lý, giải thích ngay thuật ngữ mới lần đầu xuất hiện.}
- **Ví dụ minh họa cụ thể:**
  - {Bắt buộc ít nhất 1 ví dụ dữ liệu thật: gói HTTP Request/Response thô có chú thích từng dòng, chuỗi JWT giải mã JSON, câu SQL/NoSQL trước–sau, dòng log thô đối chiếu Structured JSON hoặc bảng so sánh đầu vào–đầu ra thật.}

*(Tách mỗi cơ chế hoặc biến thể tiếp theo thành 1 mục con đơn chủ đề riêng `### 2.2`, `### 2.3`... kèm ít nhất 1 sơ đồ `mermaid` minh họa luồng tổng thể.)*

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - {Cấu hình hoặc mẫu code dẫn tới lỗ hổng trên môi trường cục bộ `http://127.0.0.1:...`.}
- **Trình tự khai thác minh họa từng bước:**
  1. {Bước 1 trên môi trường cục bộ `http://127.0.0.1:...`, có lệnh `curl` hoặc dữ liệu request/response cụ thể.}
  2. {Bước 2...}
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - {Phân tích cụ thể lý do blocklist hoặc điều kiện kiểm tra yếu bị bypass kèm chuỗi minh họa.}

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — ngắn gọn, tập trung trực tiếp vào dòng gây lỗi):**
  ```javascript
  // ~30-60 dòng, tập trung trực tiếp vào luồng gây lỗi
  // Chú thích rõ: // Lỗi 1: ...
  ```
- **Giải thích từng điểm gây lỗi:**
  - {Chỉ chính xác dòng nào nhận input không tin cậy, thiếu bước kiểm soát gì. Với bài đa ngôn ngữ S01/S03/S04, thêm đối chiếu ngắn trên Java, Python hoặc Go.}

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — đối chiếu trực tiếp từng điểm vá):**
  ```javascript
  // ~40-80 dòng, không cắt "...", tập trung trực tiếp vào logic vá lỗi
  // Chú thích rõ: // Vá 1: ...
  ```
- **Giải thích thay đổi:**
  - {Chỉ rõ từng bước sửa đã triệt tiêu điều kiện khai thác thế nào.}

## 6. Kiểm chứng bản vá

- **Unit test bảo mật (`node:test`):**
  ```javascript
  // 15-35 dòng test ngắn gọn chứng minh 2 chiều:
  // 1. Luồng hợp lệ vẫn chạy đúng
  // 2. Payload khai thác bị chặn hoàn toàn
  ```
- **Ý nghĩa hồi quy:**
  - {Giải thích vì sao cần gắn test này vào CI để ngăn lỗ hổng quay trở lại sau các đợt refactor.}

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - {Validation, parameterized query, output encoding, kiểm tra ownership...}
- **Tầng Edge:**
  - {API Gateway schema check, AWS WAF rules, rate limiting...}
- **Tầng Hạ tầng:**
  - {Least Privilege IAM, IMDSv2, container non-root, egress filtering, S3 Presigned POST, CloudWatch...}
- **Tầng CI/CD:**
  - {Custom Semgrep rule, unit test hồi quy, secret scanning...}

## 8. Checklist kiểm tra

- {5–8 đầu mục ngắn gọn đối chiếu chính xác **OWASP ASVS `v5.0.0`** kèm mã kiểm thử **OWASP WSTG `v4.2`** dùng trực tiếp khi thiết kế hoặc review Pull Request.}

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: {Tên ngắn gọn đơn chủ đề}

- **Mục tiêu:**
  - {Kỹ năng cụ thể rèn luyện được sau khi hoàn thành.}
- **Bối cảnh dữ liệu:**
  - {Đoạn code, log, gói HTTP, cấu hình hoặc kịch bản mới trên `DocShare`.}
- **Yêu cầu thực hiện:**
  1. {Yêu cầu cụ thể thứ nhất.}
  2. {Yêu cầu cụ thể thứ hai.}
- **Tiêu chí tự kiểm chứng:**
  - {Lệnh chạy test `node --test`, `curl` cục bộ hoặc điều kiện xác nhận hoàn thành đúng.}

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - {Tóm tắt các bước suy luận chính.}
- **Đáp án tham khảo:**
  ```javascript
  // Mã nguồn hoặc cấu hình chuẩn hoàn chỉnh
  ```

</details>

*(Lặp cấu trúc `### 9.2`, `### 9.3` cho đủ 2–3 bài thực hành thiết kế mới; nếu bài cần môi trường nhiều container chạy thật thì gắn liên kết sang `labs/<ten_lab>/`.)*

### Tài liệu tham khảo

- [{Tên tài liệu chính thức}]({Canonical URL sống HTTP 200})
````

---

## Thể loại 3: Bài học Quy trình — Công cụ — Cloud — Quản trị

- Áp dụng cho `S01/05`, `S02/03`, `S02/04`, `S14` (Threat Modeling), Week 4 (`S16`–`S18`), Week 5 (`S21`–`S24`), Week 6 (`S26`–`S29`), Week 7 (`S31`).

````markdown
# {Tên phương pháp hoặc công cụ}

---

## 1. Khái niệm

- **Hiểu đơn giản là:** {1 câu chốt trực diện về vai trò của quy trình, công cụ hoặc cơ chế trong vòng đời AppSec.}
- {Bài toán giải quyết trong thực tế, vị trí trong Secure SDLC cùng giải thích các thuật ngữ mới xuất hiện lần đầu.}
- **Mô hình chi phí:**
  - {Nếu là công cụ hoặc dịch vụ cloud: phân biệt Open-source miễn phí với gói thương mại; riêng dịch vụ AWS nêu đơn giá xác thực tại **Region Tokyo (`ap-northeast-1`)** kèm link Pricing. Nếu là bài phương pháp luận thuần túy thì bỏ mục này.}
- **Chuẩn tham chiếu:**
  - {Gom mã chuẩn `NIST SSDF`, `OWASP SAMM v2.2.0`, `OWASP WSTG v4.2`, `SLSA v1.2`, `CVSS v4.0`, `CIS`, AWS Docs tại 1 mục riêng.}

## 2. Phân tách trách nhiệm

### 2.1 Trách nhiệm Developer
- {Việc Developer thực hiện hàng ngày ở local hoặc trên Pull Request.}
### 2.2 Trách nhiệm AppSec
- {Việc AppSec cấu hình rule, lọc cảnh báo giả, thiết lập tiêu chuẩn.}
### 2.3 Trách nhiệm Platform
- {Việc đội hạ tầng duy trì runner, phân quyền OIDC, IAM, Vault, mạng.}

## 3. Cơ chế hoạt động

- {Giải thích kiến trúc bên trong công cụ hoặc từng bước của phương pháp luận kèm ví dụ dữ liệu thật trên `DocShare` và sơ đồ `mermaid`.}

## 4. Cấu hình thực chiến

- {File cấu hình hoàn chỉnh (`yaml`, `json`, `hcl`, `rego`) hoặc khuôn mẫu kỹ thuật cụ thể không cắt `...`, giải thích rõ từng tham số quan trọng.}

## 5. Tích hợp hệ thống

- {Cách gắn vào GitHub Actions, GitLab CI, Azure DevOps, tài khoản AWS hoặc quy trình vận hành nhóm kèm lộ trình triển khai an toàn (Audit → Warn → Selective Hard Gate).}

## 6. Kiểm soát cảnh báo giả

- {Cách lọc False Positive, đánh giá Reachability, kiểm tra ảo giác AI (khi dùng Codex Security), giới hạn kỹ thuật của công cụ cùng lỗi hay gặp khi vận hành.}

## 7. Checklist kiểm tra

- {5–7 điểm kiểm tra nhanh xác nhận quy trình hoặc cấu hình đạt chuẩn.}

## 8. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 8.1 Bài tập 1: {Tên ngắn gọn đơn chủ đề}

- **Mục tiêu:**
  - {Kỹ năng cụ thể rèn luyện được.}
- **Bối cảnh dữ liệu:**
  - {Đặc tả kiến trúc, báo cáo scanner, cấu hình hoặc log mới trên `DocShare`.}
- **Yêu cầu thực hiện:**
  1. {Yêu cầu cụ thể thứ nhất.}
  2. {Yêu cầu cụ thể thứ hai.}
- **Tiêu chí tự kiểm chứng:**
  - {Điều kiện hoặc lệnh xác nhận làm đúng.}

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - {Giải thích từng bước.}
- **Đáp án tham khảo:**
  - {Issue Card, cấu hình hoặc phân tích chuẩn hoàn chỉnh.}

</details>

*(Lặp `### 8.2`, `### 8.3` cho đủ 2–3 bài thực hành thiết kế mới.)*

### Tài liệu tham khảo

- [{Tên tài liệu chính thức}]({Canonical URL sống HTTP 200})
````

# Giao thức HTTP cùng Cookie

---

## 1. Khái niệm

- **Hiểu đơn giản là:** HTTP là giao thức văn bản không lưu trạng thái nơi mọi dòng dữ liệu gửi từ client đến máy chủ đều có thể bị người gửi tự ý sửa đổi, còn Cookie là cơ chế trình duyệt lưu và tự động gửi lại mã phiên qua các header `Set-Cookie` cùng `Cookie` nên bắt buộc phải khóa chặt bằng các thuộc tính bảo mật.
- **Vì sao kỹ sư AppSec đọc HTTP thô hằng ngày:**
  - Trong công việc lập trình thường ngày, lập trình viên tương tác với yêu cầu web qua lớp trừu tượng của framework như `req.body`, `req.cookies` hoặc `@RequestParam`.
  - Lớp trừu tượng này giúp viết tính năng nhanh nhưng đồng thời che khuất các chi tiết tầng giao thức như phương thức HTTP gốc, thứ tự header, cách mã hóa ký tự trên URL hay ranh giới giữa phần header với phần body.
  - Khi kiểm toán ứng dụng hoặc phân tích sự cố, kỹ sư bảo mật luôn đọc trực tiếp thông điệp HTTP thô vì mọi bất đồng cách hiểu giữa trình duyệt, Reverse Proxy và backend đều bắt nguồn từ chính những dòng văn bản này.
- **Bản chất `stateless` cùng phạm vi bảo vệ của HTTPS:**
  - HTTP là giao thức **stateless** *(không trạng thái — mỗi cặp request và response đứng độc lập hoàn toàn, máy chủ không tự nhớ người gửi vừa thực hiện thao tác gì ở yêu cầu trước đó)*.
  - Do tính không trạng thái, ứng dụng web phải đính kèm bằng chứng danh tính như Cookie hoặc Token vào từng yêu cầu kế tiếp sau khi người dùng đăng nhập.
  - Khi chạy dưới dạng HTTP thuần (plain HTTP), toàn bộ đường dẫn, header và body truyền đi dưới dạng văn bản đọc trực tiếp được. **HTTPS** giải quyết rủi ro đường truyền bằng cách bọc HTTP bên trong kênh mã hóa **TLS** *(Transport Layer Security)*.
  - **Những gì HTTPS bảo vệ:**
    - **Confidentiality (tính bí mật):**
      - Ngăn thiết bị trung gian trên đường mạng (Wi-Fi công cộng, bộ định tuyến bị xâm nhập) đọc trộm mật khẩu, cookie phiên hoặc nội dung tài liệu đang truyền (tầng mạng vẫn quan sát được tên miền đích qua truy vấn DNS hoặc phần mở rộng SNI).
    - **Integrity (tính toàn vẹn):**
      - Phát hiện và loại bỏ mọi hành vi sửa đổi hay chèn mã vào phản hồi HTTP khi đang di chuyển trên mạng.
    - **Server Authentication (xác thực máy chủ):**
      - Chứng minh bằng chứng chỉ số hợp lệ rằng trình duyệt đang kết nối đúng tới máy chủ đích chứ không phải điểm trung gian giả mạo.
  - **Những gì HTTPS KHÔNG bảo vệ:**
    - Không chặn được các lỗ hổng tầng ứng dụng như SQL Injection, Cross-Site Scripting (XSS), Broken Access Control (IDOR) hay giả mạo yêu cầu từ trang ngoài (CSRF) vì dữ liệu độc hại vẫn đi hợp lệ qua đúng kết nối mã hóa.
    - Không bảo vệ dữ liệu sau khi đã giải mã tại máy chủ ứng dụng (như ghi nhầm mật khẩu vào log, lộ cơ sở dữ liệu) và không ngăn mã JavaScript trên trình duyệt đọc cookie nếu thiếu cờ `HttpOnly`.
- **Các thuật ngữ cốt lõi xuất hiện xuyên suốt bài học:**
  - **Nhóm giao thức HTTP:**
    - **Safe method** *(phương thức an toàn chỉ dùng đọc thông tin như `GET`, `HEAD`, `OPTIONS`, cấm thay đổi trạng thái máy chủ)*, **Idempotent** *(tính lũy đẳng — gửi lặp lại nhiều lần tạo ra trạng thái cuối giống gửi một lần như `PUT`, `DELETE`)*, **CRLF** *(cặp byte `\r\n` ngắt từng dòng HTTP/1.1 và tạo dòng trống `\r\n\r\n` tách headers khỏi body)*, **multipart/form-data** *(định dạng thân gói chia thành nhiều phần bằng chuỗi `boundary` để tải tệp kèm siêu dữ liệu)* và **HTTP Request Smuggling** *(bất đồng cách cắt ranh giới gói tin giữa Reverse Proxy với Backend khiến phần đuôi gói trước bị hiểu nhầm là gói kế tiếp)*.
  - **Nhóm Cookie cùng quản lý phiên:**
    - **HttpOnly** *(cấm JavaScript đọc cookie qua `document.cookie`)*, **Secure** *(chỉ gửi cookie qua HTTPS)*, **SameSite** *(kiểm soát tự động đính kèm cookie trên yêu cầu từ trang khác)*, **Cookie Prefix** *(tiền tố `__Host-` hoặc `__Secure-` ép trình duyệt kiểm định cứng điều kiện bảo mật trước khi lưu)*, **Stateful Session** *(trình duyệt giữ mã tham chiếu ngẫu nhiên còn trạng thái lưu trong Redis/database trên máy chủ)* và **Stateless Token** *(chuỗi tự chứa dữ liệu có chữ ký mật mã như JWT giúp máy chủ tự xác minh bằng khóa ký)*.
- **Ví dụ thực tế trên DocShare:**
  - Khi người dùng đăng nhập vào `DocShare`, máy chủ trả `Set-Cookie: sid=user-42; Path=/; Domain=.docshare.local` mà không gắn `HttpOnly`, `Secure` hay `SameSite`, đồng thời cung cấp đường dẫn xóa tài liệu qua `GET /api/docs/delete?id=99`.
  - Chỉ một sai sót nhỏ ở subdomain cũ `help.docshare.local` hoặc một thẻ ảnh nhúng trên trang ngoài cũng đủ khiến phiên làm việc bị lộ hoặc tài liệu của người dùng bị xóa ngoài ý muốn.
- **Tác động thực tế khi làm sai:**
  - Phiên đăng nhập bị đọc trực tiếp bởi mã kịch bản phía trình duyệt hoặc bị nghe lén khi vô tình chuyển về liên kết HTTP thường.
  - Các hành động nhạy cảm bị kích hoạt trái phép qua điều hướng tự động của trình duyệt, công cụ tải trước liên kết hoặc yêu cầu chéo trang.
  - Phản hồi mã trạng thái thiếu nhất quán tiết lộ danh sách mã tài liệu đang tồn tại trong kho dữ liệu khách hàng.
  - Sai lệch cách cắt ranh giới gói tin giữa tầng Proxy và Backend gây nhiễu luồng xử lý chung và vượt qua cơ chế kiểm soát truy cập tại biên mạng.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A02:2025` — Security Misconfiguration, `A07:2025` — Authentication Failures), `OWASP ASVS v5.0.0` (`v5.0.0-3.3.1` đến `v5.0.0-3.3.4`, `v5.0.0-3.5.3`, `v5.0.0-4.1.1`, `v5.0.0-4.1.3`, `v5.0.0-4.2.1`, `v5.0.0-7.2.3`, `v5.0.0-7.2.4`), `OWASP WSTG v4.2` (`WSTG-v42-SESS-02`, `WSTG-v42-INFO-02`), `RFC 9110`, `RFC 9112`, `RFC 9113`, `RFC 9114`, `CWE-444`, `CWE-614`, `CWE-1004`, `CWE-1275`.

## 2. Cơ chế hoạt động

### 2.1 Giải phẫu URL

- **Vấn đề cần giải quyết:**
  - Mọi yêu cầu HTTP đều bắt đầu từ một URL dùng để xác định giao thức, máy chủ đích, đường dẫn tài nguyên và tham số truy vấn.
  - Mọi thành phần của URL đi tới máy chủ đều do client toàn quyền nhập vào, vì vậy không có tham số nào trên thanh địa chỉ (như `?admin=false`) được coi là dữ liệu tin cậy.
- **Bảy thành phần chuẩn của một URL:**
  - Xét URL đầy đủ trên môi trường thử nghiệm `DocShare`: `https://alice:temp@app.docshare.local:8443/api/docs/search?q=contract%202026&page=2#summary`.
  - **`scheme` (`https`):**
    - Quy định giao thức truyền tải cùng cổng mặc định (`443` cho `https` đã mã hóa, `80` cho `http` văn bản rõ).
  - **`userinfo` (`alice:temp@`):**
    - Thành phần định danh tùy chọn trước ký tự `@`, bị khuyến cáo loại bỏ vì dễ ghi nhầm mật khẩu vào nhật ký truy cập và gây sai lệch khi phân tích tên miền.
  - **`host` (`app.docshare.local`):**
    - Tên miền phân giải qua DNS hoặc địa chỉ IP máy chủ đích, được trình duyệt gửi lại trong header `Host`.
  - **`port` (`8443`):**
    - Số cổng TCP lắng nghe của dịch vụ (ẩn đi khi dùng cổng chuẩn của `scheme`).
  - **`path` (`/api/docs/search`):**
    - Đường dẫn phân cấp xác định tài nguyên hoặc tuyến API trên máy chủ.
  - **`query` (`q=contract%202026&page=2`):**
    - Chuỗi cặp `key=value` đặt sau dấu `?` nối bằng `&`. Ký tự cú pháp đặc biệt như khoảng trắng, `&`, `=`, `'` phải trải qua **URL-encoding** *(mã hóa phần trăm biến byte ký tự thành `%HH` như khoảng trắng thành `%20` hoặc `+`, `&` thành `%26`, `'` thành `%27`)* để truyền như dữ liệu thuần.
  - **`fragment` (`#summary`):**
    - Điểm neo cục bộ trong tài liệu HTML hoặc tuyến giao diện trên ứng dụng đơn trang (SPA).
- **Khái niệm Origin cùng hai rủi ro phân tích URL:**
  - **Origin** là bộ ba `scheme`, `host` và `port` (ví dụ `https://app.docshare.local:8443`), được trình duyệt dùng làm ranh giới cô lập dữ liệu giữa các ứng dụng web.
  - **Vì sao `fragment` (`#summary`) không bao giờ đi tới máy chủ:**
    - Trình duyệt cắt bỏ hoàn toàn phần sau `#` khi dựng dòng yêu cầu (`GET /api/docs/search?q=contract%202026&page=2 HTTP/1.1`), nên bộ lọc phía máy chủ hoặc WAF không nhìn thấy nội dung sau `#` trong khi mã JavaScript trên trang vẫn đọc trực tiếp qua `window.location.hash`.
  - **Rủi ro nhầm lẫn từ thành phần `userinfo`:**
    - Xét chuỗi URL giả định `https://docshare.local@attacker.example.com/login`. Nếu người dùng đọc lướt hoặc mã kiểm tra dùng `url.startsWith("https://docshare.local")`, hệ thống sẽ hiểu nhầm đích đến là `docshare.local`.
    - Thực tế trình phân tích URL chuẩn coi `docshare.local` trước dấu `@` chỉ là `userinfo`, còn `host` đích thực sự nhận yêu cầu là `attacker.example.com`. Mọi kiểm tra tên miền bắt buộc phải phân tích qua `new URL(input)` và đối chiếu chính xác thuộc tính `hostname`.

### 2.2 Cấu trúc thông điệp HTTP

- **Vấn đề cần giải quyết:**
  - Thông điệp HTTP/1.1 gồm cả Request lẫn Response đều tuân theo cùng một bố cục bốn phần: dòng mở đầu, tập hợp headers, đúng một dòng trống (`CRLF`) và phần thân gói tùy chọn.
  - Hiểu rõ từng phần giúp nhận diện chính xác đâu là siêu dữ liệu điều khiển luồng, đâu là dữ liệu nghiệp vụ và ngăn các lỗi về phương thức, mã trạng thái hoặc kiểu nội dung.
- **Ví dụ cặp HTTP Request cùng HTTP Response thô hoàn chỉnh trên DocShare:**

```http
# === HTTP REQUEST ===
POST /api/docs/share?notify=true HTTP/1.1          # Request-line: Method, Path + Query, Version
Host: app.docshare.local                           # Tên máy chủ đích (bắt buộc trong HTTP/1.1)
Content-Type: application/json                     # Định dạng cấu trúc của phần Body bên dưới
Content-Length: 51                                 # Tổng độ dài chính xác của Body tính theo byte
Cookie: __Host-docshare_sid=9f3a7b2e1c4d8a0f       # Cookie phiên trình duyệt tự động đính kèm
Origin: https://app.docshare.local                 # Origin khởi phát yêu cầu (dùng cho CORS/CSRF)
                                                   # Dòng trống (CRLF): chấm dứt danh sách Headers
{"docId":"doc-1042","targetEmail":"bob@acme.local"}

# === HTTP RESPONSE ===
HTTP/1.1 200 OK                                    # Status-line: Version, Status Code, Reason Phrase
Content-Type: application/json; charset=utf-8      # Kiểu dữ liệu kèm bảng mã khớp nội dung Body
Cache-Control: no-store                            # Cấm trình duyệt và proxy lưu bản sao nhạy cảm
Content-Length: 38                                 # Độ dài chính xác của chuỗi JSON phản hồi (38 byte)
                                                   # Dòng trống (CRLF): chấm dứt danh sách Headers
{"status":"shared","docId":"doc-1042"}
```

- **Phân loại HTTP Methods theo ngữ nghĩa bảo mật:**
  - **Nhóm Safe methods (`GET`, `HEAD`, `OPTIONS`):**
    - Chỉ được dùng để đọc tài nguyên hoặc kiểm tra năng lực hỗ trợ của máy chủ, tuyệt đối không làm thay đổi dữ liệu trong cơ sở dữ liệu hay kho lưu trữ.
    - Nếu `DocShare` thiết kế chức năng xóa tài liệu bằng `GET /api/docs/delete?id=99`, chỉ cần một trang web bên thứ ba hoặc nội dung HTML nhúng thẻ `<img src="https://app.docshare.local/api/docs/delete?id=99">` thì trình duyệt của người dùng sẽ tự động phát yêu cầu `GET` ngay khi tải trang. Bên cạnh đó, tính năng tải trước liên kết (prefetch) của trình duyệt hoặc máy chủ cache trung gian cũng có thể vô tình gọi lại đường dẫn `GET`.
  - **Nhóm Idempotent methods (`PUT`, `DELETE`, cùng nhóm Safe):**
    - Gửi lặp lại yêu cầu nhiều lần cho ra trạng thái cuối cùng tương đương gửi một lần (ví dụ xóa tài liệu mã `99` hai lần vẫn kết thúc ở trạng thái tài liệu `99` không còn tồn tại). Tính chất này giúp client và tầng trung gian biết phương thức nào có thể thử lại an toàn khi kết nối bị ngắt giữa chừng.
  - **Nhóm Non-idempotent methods (`POST`, thường gồm cả `PATCH`):**
    - Mỗi lần gửi có thể tạo thêm một bản ghi mới hoặc thực hiện phép biến đổi cộng dồn như tải lên phiên bản mới hoặc tạo thêm liên kết chia sẻ.
  - **Nguyên tắc kiểm tra phương thức:**
    - Method trên Request-line chỉ là một chuỗi văn bản thuần do client tự điền. Dù biểu mẫu HTML chỉ gửi `GET` hoặc `POST`, các công cụ như `curl` có thể gửi thẳng `DELETE`, `PUT` hay `PATCH` tới bất kỳ URL nào, nên backend bắt buộc kiểm tra phân quyền trên cả đường dẫn lẫn phương thức.
- **Phân biệt sâu nhóm Status Codes cùng rò rỉ thông tin:**

| Nhóm / Mã | Ý nghĩa kỹ thuật | Ý nghĩa khi kiểm toán bảo mật |
| :--- | :--- | :--- |
| `2xx` (`200`, `201`, `204`) | Thao tác thành công hoặc tạo mới bản ghi | Lưu ý SPA thường trả `200 OK` kèm `index.html` cho mọi đường dẫn sai nên luôn đọc cả phần body |
| `3xx` (`301`, `302`, `304`, `307`) | Chuyển hướng qua `Location` hoặc dùng lại cache | Cần tắt tự động theo chuyển hướng khi kiểm tra xem phản hồi `302` có lộ dữ liệu trong body hay không |
| `401 Unauthorized` | Chưa xác định được danh tính client | Thiếu cookie phiên, token sai định dạng hoặc phiên đã hết hạn |
| `403 Forbidden` | Đã biết danh tính nhưng không đủ quyền | Tài khoản hợp lệ bị từ chối truy cập tài nguyên hoặc hành động đặc quyền |
| `404 Not Found` | Không tìm thấy tài nguyên yêu cầu | Dùng để ẩn cả sự tồn tại của tài nguyên riêng tư thuộc chủ sở hữu khác |
| `405 Method Not Allowed` | Đường dẫn tồn tại nhưng sai phương thức | Xác nhận endpoint đã chặn phương thức không phù hợp như gửi `GET` vào tuyến xóa |
| `5xx` (`500`, `502`, `503`) | Lỗi máy chủ hoặc cổng trung gian | Tín hiệu đầu vào đã rơi vào nhánh chưa lường trước và có nguy cơ rò rỉ chi tiết nội bộ |

  - **Rò rỉ thông tin qua khác biệt giữa `403` và `404`:**
    - Giả sử trên `DocShare`, khi tài khoản thường gửi `GET /api/docs/1043` (tài liệu mật của doanh nghiệp khác) máy chủ trả `403 Forbidden`, còn `GET /api/docs/9999` (chưa tạo) trả `404 Not Found`.
    - Khác biệt này cho phép người gửi dò lần lượt các mã số để lập danh sách chính xác những tài liệu nào đang tồn tại trong cơ sở dữ liệu (tương tự trang đăng nhập trả `404` cho email lạ khác `401` cho sai mật khẩu).
    - Với tài nguyên riêng tư theo chủ sở hữu hoặc tenant, máy chủ phải trả đồng nhất `404 Not Found` cùng thông điệp giống hệt nhau cho cả hai trường hợp không tồn tại lẫn khác chủ sở hữu.
- **Request Headers không tin cậy cùng ba định dạng `Content-Type` thực tế:**
  - Mọi Request Header (`Host`, `Accept`, `Origin`, `Referer`, `Cookie`, `Authorization`, `X-Forwarded-For`, `X-Forwarded-Proto`) đều đến từ client nên không bao giờ được dùng trực tiếp cho quyết định bảo mật như kiểm tra IP nội bộ, trừ khi Reverse Proxy tin cậy đã xóa sạch giá trị từ client và tự ghi lại.
  - Các Response Header nhận diện máy chủ như `Server: Express/4.19.2` hay `X-Powered-By` nên được ẩn đi để hạn chế việc thu thập dấu vết phiên bản phần mềm. Đồng thời mọi phản hồi có body bắt buộc gắn `Content-Type` khớp chính xác loại dữ liệu kèm `charset=utf-8` (ví dụ `application/json; charset=utf-8`).
  - **`application/x-www-form-urlencoded`:**
    - Định dạng mặc định của thẻ HTML `<form>`, mã hóa thân gói thành `email=alice%40docshare.local&action=archive` nơi mọi trường đều được đọc thành chuỗi văn bản.
  - **`application/json`:**
    - Định dạng chuẩn cho API hiện đại, hỗ trợ trực tiếp kiểu số, boolean, mảng và đối tượng lồng nhau. Chính khả năng nhận kiểu đối tượng thay vì chuỗi là lý do backend phải kiểm tra chặt kiểu dữ liệu đầu vào trước khi truyền xuống truy vấn cơ sở dữ liệu.
  - **`multipart/form-data`:**
    - Dùng khi người dùng tải tệp PDF hoặc hình ảnh lên `DocShare`, phân tách các trường dữ liệu và nội dung nhị phân của tệp bằng chuỗi `boundary` đặt trên header `Content-Type`:

```http
POST /api/docs/upload HTTP/1.1
Host: app.docshare.local
Content-Type: multipart/form-data; boundary=----DocShareBoundary7x9
Content-Length: 253

------DocShareBoundary7x9
Content-Disposition: form-data; name="title"

Q4 Report
------DocShareBoundary7x9
Content-Disposition: form-data; name="file"; filename="report.pdf"
Content-Type: application/pdf

%PDF-1.7
------DocShareBoundary7x9--
```

  - Lưu ý rằng cả thuộc tính `filename="report.pdf"` lẫn dòng `Content-Type: application/pdf` nằm trong từng phần `multipart` đều do phía client tự viết, nên máy chủ tuyệt đối không dựa vào hai trường này để kết luận tệp an toàn mà phải kiểm tra chữ ký nhị phân (Magic Bytes) và lưu tệp dưới tên UUID tách biệt.

### 2.3 Tiến hóa giao thức HTTP

- **Vấn đề cần giải quyết:**
  - Các thế hệ HTTP/1.1, HTTP/2 và HTTP/3 giữ nguyên hoàn toàn ngữ nghĩa về method, header và status code, nhưng thay đổi sâu sắc cách đóng gói và phân tách thông điệp trên tầng vận chuyển.
  - Trong kiến trúc thực tế, trình duyệt thường kết nối tới CDN hoặc Reverse Proxy bằng HTTP/2 hoặc HTTP/3, trong khi tầng Proxy đôi khi vẫn chuyển tiếp xuống Backend nội bộ bằng HTTP/1.1, tạo ra bề mặt phát sinh lỗi hiểu lệch ranh giới gói tin.
- **Đối chiếu ba phiên bản giao thức HTTP:**

| Tiêu chí | HTTP/1.1 (`RFC 9112`) | HTTP/2 (`RFC 9113`) | HTTP/3 (`RFC 9114`) |
| :--- | :--- | :--- | :--- |
| **Định dạng truyền** | Văn bản thuần (plain text) ngắt dòng bằng `CRLF` | Khung nhị phân (Binary Frame) có trường độ dài riêng | Khung nhị phân trên luồng độc lập |
| **Giao thức vận chuyển** | TCP (TLS tùy chọn) | TCP bắt buộc kèm TLS trong thực tế trình duyệt | QUIC trên nền UDP tích hợp sẵn TLS 1.3 |
| **Ghép kênh (Multiplexing)** | Không (xử lý tuần tự trên một kết nối Keep-Alive) | Có (nhiều luồng đồng thời trên 1 kết nối TCP) | Có (mất gói ở 1 luồng không làm treo luồng khác) |
| **Xác định độ dài body** | Dùng `Content-Length` hoặc `Transfer-Encoding: chunked` | Xác định rõ bằng độ dài khung `DATA` và cờ `END_STREAM` | Xác định rõ bằng khung dữ liệu trên từng QUIC stream |
| **Rủi ro ranh giới gói tin** | Rất dễ phát sinh `CL.TE` hoặc `TE.CL` nếu parser nới lỏng | Phát sinh `H2.CL` hoặc `H2.TE` khi Proxy hạ cấp xuống HTTP/1.1 | Tương tự HTTP/2 nếu tầng biên hạ cấp sai sang HTTP/1.1 |

- **Hai cơ chế xác định độ dài thân gói trong HTTP/1.1:**
  - **`Content-Length`:**
    - Khai báo chính xác tổng số byte phần body (ví dụ `Content-Length: 51`) để bên nhận đếm đúng số byte sau dòng trống rồi kết thúc gói tin.
  - **`Transfer-Encoding: chunked`:**
    - Dùng khi chưa biết trước tổng kích thước body, chia dữ liệu thành từng khúc mang độ dài hệ thập lục phân (hex) và kết thúc bằng khúc độ dài `0` kèm dòng trống (`0\r\n\r\n`).
- **Cơ chế HTTP Request Smuggling (`CL.TE` cùng `H2.CL`):**
  - Để giảm chi phí thiết lập bắt tay TCP, Reverse Proxy duy trì một kết nối TCP dùng chung tới Backend và lần lượt đẩy yêu cầu của nhiều người dùng nối đuôi nhau trên cùng kết nối đó.
  - **Biến thể `CL.TE` (Front-end đọc `Content-Length`, Back-end đọc `Transfer-Encoding`):**
    - Gói tin đầu vào cố ý mang đồng thời cả `Content-Length` lẫn `Transfer-Encoding: chunked`.
    - Reverse Proxy ưu tiên `Content-Length` nên đọc hết toàn bộ chiều dài khai báo và đẩy nguyên gói xuống kết nối nội bộ.
    - Backend ưu tiên `Transfer-Encoding: chunked` nên kết thúc Request 1 ngay khi chạm chuỗi `0\r\n\r\n`. Phần byte dư nằm phía sau `0\r\n\r\n` vẫn còn nguyên trong bộ đệm TCP và bị Backend tách ra xử lý như phần đầu của một Request 2 hoàn toàn mới, bỏ qua các quy tắc kiểm tra đường dẫn hoặc tường lửa ở tầng Proxy.
  - **Biến thể `H2.CL` (Front-end nhận HTTP/2 rồi hạ cấp sang HTTP/1.1 có `Content-Length` sai lệch):**
    - Tầng Proxy nhận gói HTTP/2 hợp lệ theo độ dài khung nhị phân `DATA` nhưng không tính lại kích thước thực tế mà sao chép nguyên header `content-length` giả mạo có giá trị nhỏ hơn vào gói HTTP/1.1 gửi xuống Backend.
    - Khi Backend chỉ đọc đúng số byte ít ỏi theo `Content-Length`, phần đuôi còn lại của khung HTTP/2 bị tách thành một yêu cầu riêng lẻ trên kết nối dùng chung.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Client["Client gửi 1 gói HTTP/1.1<br/>(Mang cả CL lẫn TE: chunked)"]
    end
    subgraph Edge["Trust Boundary 1: Edge Proxy"]
        Proxy["Reverse Proxy<br/>(Đọc theo Content-Length)<br/>Chuyển toàn bộ 65 byte body"]
    end
    subgraph AppZone["Trust Boundary 2: Private App"]
        Backend["DocShare Backend<br/>(Đọc theo TE: chunked)"]
        Req1["Request 1 kết thúc tại 0 CRLF CRLF"]
        Req2["Byte dư trở thành Request 2 ẩn<br/>(Vượt qua lớp lọc đường dẫn ở Edge)"]
    end
    Client -->|"1. 1 gói tin mờ ranh giới"| Proxy
    Proxy -->|"2. Đẩy nguyên luồng qua TCP dùng chung"| Backend
    Backend -->|"3a. Cắt gói đầu tại chunk 0"| Req1
    Backend -->|"3b. Giữ byte dư làm gói kế tiếp"| Req2
    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Proxy fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Backend fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Req1 fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Req2 fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.4 Cơ chế Cookie

- **Vấn đề cần giải quyết:**
  - Vì HTTP không tự nhớ danh tính giữa các yêu cầu, máy chủ cần một cơ chế phát hành định danh phiên sau khi đăng nhập để trình duyệt lưu trữ cục bộ và tự động đính kèm trên các yêu cầu tiếp theo.
- **Vòng đời trao đổi Cookie trên `DocShare`:**
  - Khi người dùng đăng nhập thành công tại `POST /api/login`, `DocShare` tạo phiên làm việc mới trên máy chủ và đính kèm header phản hồi `Set-Cookie`.
  - Trình duyệt kiểm tra hợp lệ của tên cookie (đặc biệt là tiền tố bảo vệ) cùng các thuộc tính đi kèm rồi lưu bản ghi vào **Cookie Jar** *(kho quản lý cookie nội bộ của trình duyệt phân tách theo host, path và hạn dùng)*.
  - Trên mọi yêu cầu sau khớp điều kiện phạm vi (`GET /api/docs`), trình duyệt tự động chèn header `Cookie` vào request gửi lên máy chủ. Đặc tính tự động đính kèm bất kể trang nào khởi phát yêu cầu là nguyên nhân gốc dẫn đến rủi ro Cross-Site Request Forgery nếu thiếu thuộc tính `SameSite`.

```mermaid
sequenceDiagram
    participant Browser as Browser (Cookie Jar)
    participant DocShare as DocShare API (HTTPS)
    participant OtherSite as External Page (Cross-Site)

    Browser->>DocShare: POST /api/login (email, password)
    DocShare-->>Browser: 200 OK + Set-Cookie __Host-docshare_sid (HttpOnly, Secure, SameSite=Lax, Path=/)
    Note over Browser: Kiểm tra đủ 4 quy tắc __Host- rồi lưu vào Cookie Jar
    Browser->>DocShare: GET /api/docs + Cookie __Host-docshare_sid (Tự động đính kèm)
    DocShare-->>Browser: 200 OK (Danh sách tài liệu của chủ phiên)
    OtherSite->>Browser: Kích hoạt POST chéo trang tới /api/docs/99/delete
    Browser->>DocShare: POST /api/docs/99/delete (KHÔNG gửi Cookie nhờ SameSite=Lax)
    DocShare-->>Browser: 401 Unauthorized
```

- **Phân tích chuyên sâu từng thuộc tính Cookie:**
  - **`HttpOnly`:**
    - Đánh dấu cookie chỉ phục vụ tầng vận chuyển HTTP và chặn mọi truy xuất qua `document.cookie`, giảm thiểu trực tiếp nguy cơ lộ mã phiên khi trang gặp lỗi XSS (cookie nhạy cảm chỉ được phát hành từ máy chủ qua `Set-Cookie`, không tạo bằng JavaScript).
    - Nếu thiếu cờ này, chỉ một dòng lệnh `document.cookie` chạy trong ngữ cảnh trang đã trích xuất trọn vẹn mã phiên để tái sử dụng trên thiết bị khác.
  - **`Secure`:**
    - Buộc trình duyệt chỉ đính kèm cookie trên các kết nối HTTPS đã mã hóa TLS, ngăn rò rỉ phiên khi người dùng truy cập nhầm liên kết `http://` hoặc bị hạ cấp kết nối.
    - Nếu thiếu cờ này, thiết bị trung gian trên mạng công cộng có thể đọc trực tiếp mã phiên ngay khi trình duyệt gửi một yêu cầu HTTP thường tới cùng tên miền.
  - **`SameSite` (`Strict` / `Lax` / `None`):**
    - Kiểm soát trình duyệt có tự động gửi cookie theo các yêu cầu xuất phát từ một site khác hay không, qua đó khóa bề mặt tấn công CSRF.
    - Giá trị `SameSite=Strict` không bao giờ gửi cookie cho mọi yêu cầu từ trang ngoài (phù hợp với khu vực đặc quyền như `Admin Panel`, nhưng người dùng nhấp liên kết `DocShare` từ email hay ứng dụng chat sẽ chưa mang theo phiên ở lần mở đầu).
    - Giá trị `SameSite=Lax` chặn gửi cookie trên mọi yêu cầu chéo trang ngầm (`POST` form, `fetch`, `<img>`, `<iframe>`) nhưng vẫn gửi khi người dùng nhấp điều hướng cấp cao nhất bằng phương thức an toàn `GET` (lựa chọn cân bằng tiêu chuẩn cho phiên web).
    - Giá trị `SameSite=None` cho phép gửi trên mọi ngữ cảnh chéo trang (như iframe đối tác) nhưng bắt buộc phải đi kèm cờ `Secure`, nếu thiếu `Secure` trình duyệt sẽ từ chối lưu.
    - Luôn khai báo tường minh `SameSite` vì hành vi mặc định khi bỏ trống không đồng nhất giữa tất cả các trình duyệt.
  - **`Domain`:**
    - Khi **không khai báo** `Domain` (Host-Only cookie), trình duyệt chỉ gửi cookie cho đúng máy chủ thiết lập (`app.docshare.local`).
    - Nếu đặt rộng `Domain=.docshare.local`, mọi subdomain kém bảo trì như `promo.docshare.local` đều đọc được cookie và có thể thực hiện **Cookie Tossing** *(ghi đè cookie trùng tên từ subdomain sang ứng dụng chính cùng tên miền cha)*.
  - **`Path`:**
    - Giới hạn tiền tố đường dẫn URL nhận cookie (với tiền tố `__Host-` bắt buộc đặt chính xác `Path=/`), nhưng không được xem `Path` là ranh giới cô lập chống XSS giữa hai đường dẫn cùng Origin vì chúng vẫn truy cập DOM của nhau qua `<iframe>`.
  - **`Max-Age` cùng `Expires`:**
    - Xác định thời hạn lưu trữ trên trình duyệt (`Max-Age` tính bằng giây và được ưu tiên nếu đi cùng `Expires`). Nếu bỏ trống cả hai, cookie tạm thời vẫn có thể tồn tại lâu hơn dự kiến do tính năng khôi phục tab trình duyệt nên luôn phải kết hợp timeout phía máy chủ.
- **Quy tắc cứng của hai tiền tố `__Host-` cùng `__Secure-`:**
  - **`__Secure-`:**
    - Trình duyệt chỉ chấp nhận lưu cookie bắt đầu bằng `__Secure-` khi phản hồi đến qua HTTPS và có gắn cờ `Secure`, phù hợp khi kiến trúc chủ đích chia sẻ cookie giữa các host tin cậy.
  - **`__Host-`:**
    - Là cơ chế khóa phạm vi chặt nhất được trình duyệt cưỡng chế ở tầng giao thức, yêu cầu đồng thời 4 điều kiện: tên bắt đầu chính xác bằng `__Host-` (phân biệt hoa thường), có cờ `Secure` từ kết nối HTTPS, đặt chính xác `Path=/` và **tuyệt đối không chứa** thuộc tính `Domain`.
  - **Vì sao `__Host-` chặn đứng Cookie Tossing từ subdomain:**
    - Nếu subdomain phụ `help.docshare.local` gửi `Set-Cookie: __Host-docshare_sid=forged_token; Path=/; Domain=.docshare.local; Secure`, trình duyệt lập tức hủy bỏ vì vi phạm quy tắc cấm thuộc tính `Domain`. Nhờ vậy cookie `__Host-docshare_sid` của `app.docshare.local` không bao giờ bị subdomain khác ghi đè.

### 2.5 Sessions đối chiếu Tokens

- **Vấn đề cần giải quyết:**
  - Sau khi người dùng vượt qua bước kiểm tra mật khẩu hoặc MFA, hệ thống phải lựa chọn giữa việc lưu trạng thái phiên trên máy chủ (**Stateful Session**) hay đóng gói dữ liệu xác thực thành chuỗi có chữ ký (**Stateless Token / JWT**).
- **Stateful Session (Phiên lưu trạng thái máy chủ):**
  - Khi đăng nhập thành công, máy chủ sinh một mã tham chiếu ngẫu nhiên khó đoán từ **CSPRNG** *(Cryptographically Secure Pseudorandom Number Generator — bộ sinh số ngẫu nhiên an toàn mật mã)* có độ ngẫu nhiên tối thiểu 128 bit (khuyến nghị 256 bit với `crypto.randomBytes(32)`).
  - Máy chủ lưu đối tượng `{ userId, tenantId, role, createdAt, lastActivityAt }` trong Redis hoặc PostgreSQL gắn với mã tham chiếu đó, đồng thời hủy bỏ mọi mã phiên cũ (chống **Session Fixation** — ngăn việc giữ nguyên mã phiên có sẵn trước khi đăng nhập).
  - Ưu điểm nổi bật là khả năng **thu hồi tức thì**: khi người dùng bấm đăng xuất, đổi mật khẩu hoặc quản trị viên khóa tài khoản, chỉ cần xóa bản ghi trong Redis là mã cookie cũ vô hiệu ngay lập tức trên mọi yêu cầu kế tiếp.
  - Đánh đổi kỹ thuật là mỗi yêu cầu đều cần một thao tác tra cứu tới kho phiên tập trung, đòi hỏi vận hành cụm Redis sẵn sàng cao.
- **Stateless Token (JWT — JSON Web Token):**
  - Máy chủ đóng gói các khai báo danh tính thành chuỗi JSON, mã hóa theo chuẩn Base64URL và gắn chữ ký mật mã ở phần cuối (`header.payload.signature`).
  - Cần phân biệt rõ rằng Base64URL chỉ là phép biểu diễn văn bản hai chiều chứ **không phải mã hóa bí mật**, nên bất kỳ ai cầm chuỗi JWT đều giải mã đọc được trọn vẹn phần payload JSON như ví dụ thực tế dưới đây của `DocShare`:

```json
{"sub":"usr-704","tenant":"acme","role":"editor","iat":1763150000,"exp":1763150900}
```

  - Ưu điểm là các dịch vụ microservice phía sau có thể tự xác minh chữ ký bằng khóa công khai mà không cần truy vấn cơ sở dữ liệu phiên trên từng request.
  - Điểm đánh đổi lớn nhất là **khó thu hồi ngay lập tức trước thời hạn `exp`**: nếu token bị lộ trước khi hết hạn, máy chủ buộc phải xây dựng thêm danh sách thu hồi (blocklist) trong Redis — điều này làm mất chính ưu điểm không trạng thái ban đầu. Ngoài ra, nhiều ứng dụng frontend lưu JWT trong `localStorage`, khiến mọi lỗ hổng XSS đều có thể đọc trực tiếp token bằng `localStorage.getItem(...)`.
- **Đối chiếu trực diện hai mô hình:**

| Tiêu chí | Stateful Session | Stateless Token (JWT) |
| :--- | :--- | :--- |
| **Dữ liệu trình duyệt nắm giữ** | Chỉ một mã tham chiếu ngẫu nhiên không mang thông tin nghiệp vụ | Dữ liệu danh tính có chữ ký (đọc được trực tiếp sau giải mã Base64URL) |
| **Cách truyền trên HTTP** | Tự động qua header `Cookie` | Thường gắn thủ công bằng JS qua `Authorization: Bearer <token>` |
| **Thu hồi phiên khi đăng xuất** | Tức thì bằng cách xóa bản ghi trong Redis hoặc DB | Còn hiệu lực tới hết `exp` trừ khi dựng thêm blocklist phía server |
| **Khả năng khóa bằng `HttpOnly`** | Khóa trực tiếp bằng cookie `__Host-` kèm `HttpOnly` | Thường bị đặt sai vào `localStorage` (nếu dùng web nên đặt vào cookie `HttpOnly`) |
| **Chi phí hạ tầng mỗi request** | Cần 1 lượt tra cứu nhanh vào Redis hoặc kho phiên | Xác minh chữ ký tại chỗ bằng CPU mà không cần tra cứu kho phiên |

- **Lựa chọn kiến trúc trên `DocShare`:**
  - Với ứng dụng Web cùng `Admin Panel`, `DocShare` sử dụng **Stateful Session** đặt trong cookie `__Host-docshare_sid` (`HttpOnly`, `Secure`, `SameSite=Lax`, lưu trạng thái trên Redis) để bảo đảm chống đọc token từ JavaScript và cho phép thu hồi phiên ngay lập tức khi có sự cố tài khoản.
  - Với ứng dụng di động hoặc tích hợp dịch vụ nội bộ không dùng trình duyệt, `DocShare` chỉ cấp **Stateless Access Token** có thời hạn rất ngắn (5 đến 15 phút) kết hợp cơ chế Refresh Token xoay vòng có lưu trạng thái thu hồi trên máy chủ.

### 2.6 Quan sát lưu lượng bằng curl cùng DevTools

- **Vấn đề cần giải quyết:**
  - Để kiểm chứng xem máy chủ thực sự trả về những header nào, xử lý ra sao với từng phương thức HTTP hay có thiếu cờ cookie nào không, kỹ sư bảo mật cần công cụ đọc trực tiếp thông điệp thô mà không bị giao diện web che khuất.
- **Các cờ `curl` thiết yếu trên môi trường cục bộ `http://127.0.0.1:3000`:**

| Cờ `curl` | Tác dụng kỹ thuật | Lưu ý thực chiến khi kiểm toán |
| :--- | :--- | :--- |
| `-i` | In Status-line cùng toàn bộ Response Headers phía trên body | Kiểm tra nhanh `Set-Cookie`, `Content-Type`, `Cache-Control`, `Server` |
| `-v` | Hiển thị chi tiết request gửi (`>`) lẫn response nhận (`<`) | Theo dõi chính xác từng header trao đổi và phiên bản HTTP thực tế |
| `-X <METHOD>` | Gửi phương thức tùy ý (`DELETE`, `PUT`, `OPTIONS`) | Thử các phương thức mà biểu mẫu HTML trên trình duyệt không cung cấp |
| `-H "Name: val"` | Thêm hoặc thay thế một request header | Kiểm thử `Content-Type`, `Origin` hoặc thử phát hiện lỗi tin `X-Forwarded-For` |
| `-d '...'` | Gửi thân gói dữ liệu bằng phương thức `POST` | Mặc định gán `application/x-www-form-urlencoded` nên gửi JSON phải kèm `-H` |
| `-c` / `-b` | Lưu cookie ra tệp (`-c`) và đính kèm cookie gửi lên (`-b`) | Tái lập chuỗi phiên đăng nhập mà không cần sao chép thủ công chuỗi cookie |
| `-L` | Tự động đi theo chuỗi chuyển hướng `3xx` qua `Location` | Nên chạy không có `-L` trước để xem phản hồi gốc `302` có rò rỉ dữ liệu hay không |
| `-x http://127.0.0.1:8080` | Định tuyến lưu lượng qua Intercepting Proxy cục bộ | Đưa yêu cầu vào lịch sử Burp Suite hoặc OWASP ZAP để phân tích chuyên sâu |

```bash
# 1. Đăng nhập cục bộ, in đủ Response Headers (-i) và lưu cookie vào tệp (-c)
curl -i -c /tmp/docshare_cookies.txt \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@docshare.local","password":"LocalDevPassword!2026"}' \
  http://127.0.0.1:3000/api/login

# 2. Gửi yêu cầu DELETE kèm cookie đã lưu (-b) và theo dõi chi tiết trao đổi (-v)
curl -v -X DELETE -b /tmp/docshare_cookies.txt \
  http://127.0.0.1:3000/api/docs/1042

# 3. Định tuyến yêu cầu qua Intercepting Proxy cục bộ ở cổng 8080 (-x)
curl -i -x http://127.0.0.1:8080 -b /tmp/docshare_cookies.txt \
  http://127.0.0.1:3000/api/docs
```

- **Quan sát bằng Browser DevTools trên `http://127.0.0.1:3000`:**
  - **Tab Network:**
    - Bật tùy chọn `Preserve log` để giữ nguyên danh sách yêu cầu qua các lần chuyển hướng đăng nhập và bật bộ lọc `Fetch/XHR` để quan sát riêng các lời gọi API.
    - Nhấp vào từng dòng để kiểm tra ba thẻ `Headers`, `Payload` và `Response`, đồng thời dùng lệnh chuột phải `Copy -> Copy as cURL (bash)` để sao chép nguyên vẹn gói tin mang ra terminal kiểm chứng lặp lại.
  - **Tab Application (trên Firefox là Storage):**
    - Mở mục `Cookies -> http://127.0.0.1:3000` để kiểm tra từng cột `HttpOnly`, `Secure`, `SameSite`, `Domain`, `Path` cùng hạn dùng `Expires/Max-Age`.
    - Kiểm tra thêm hai mục `Local Storage` cùng `Session Storage` để bảo đảm ứng dụng không lưu nhầm token xác thực hoặc dữ liệu nhạy cảm ở vùng mà JavaScript truy cập tự do.
  - **Tab Console:**
    - Nhập trực tiếp biểu thức `document.cookie`. Nếu tên cookie phiên xuất hiện trong chuỗi kết quả, cookie đó chắc chắn đang thiếu cờ `HttpOnly`.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Phiên bản thử nghiệm `DocShare` chạy trên sandbox cục bộ `http://127.0.0.1:3000` phát hành cookie phiên `sid` không gắn cờ `HttpOnly`, `Secure`, `SameSite`, đặt phạm vi `Domain=.docshare.local`, cho phép xóa tài liệu bằng `GET /api/docs/delete?id=...` và trả mã `403` khác `404` cho mã tài liệu thuộc người dùng khác.
  - Phía trước ứng dụng có một Reverse Proxy thử nghiệm tại `127.0.0.1:8080` xử lý gói HTTP/1.1 theo `Content-Length` trong khi backend nội bộ đọc theo `Transfer-Encoding: chunked`.
- **Trình tự kiểm chứng minh họa từng bước trên môi trường cục bộ:**
  1. **Kiểm tra rò rỉ cookie phiên thiếu `HttpOnly` cùng thiếu `Secure`:**
     - Gửi yêu cầu đăng nhập cục bộ để quan sát chính xác header `Set-Cookie` máy chủ trả về:

     ```bash
     curl -i -H "Content-Type: application/json" \
       -d '{"email":"alice@docshare.local","password":"LocalDevPassword!2026"}' \
       http://127.0.0.1:3000/api/login
     ```

     - Phản hồi trả `Set-Cookie: sid=user-42-1763150000; Path=/; Domain=.docshare.local` thiếu cả `HttpOnly`, `Secure` lẫn `SameSite`.
     - Khi mở Console của DevTools trên trang cục bộ và gõ `document.cookie`, giá trị `sid=user-42-1763150000` hiện ra đầy đủ (chứng minh bất kỳ mã JavaScript nào chạy trong trang đều đọc được). Đồng thời do thiếu `Secure`, trình duyệt vẫn đính kèm `Cookie: sid=...` ngay cả khi truyền qua kết nối `http://` không mã hóa.
  2. **Kiểm tra thao tác thay đổi trạng thái qua `GET` cùng chênh lệch mã `403` và `404`:**
     - Gọi thử đường dẫn xóa bằng phương thức `GET` kèm cookie phiên trên sandbox cục bộ:

     ```bash
     curl -i -b "sid=user-42-1763150000" \
       "http://127.0.0.1:3000/api/docs/delete?id=99"
     ```

     - Máy chủ thực thi xóa bản ghi và trả `200 OK`, chứng tỏ bất kỳ thẻ HTML nào như `<img src="http://127.0.0.1:3000/api/docs/delete?id=99">` hoặc cơ chế tải trước liên kết đều có thể kích hoạt xóa dữ liệu ngoài ý muốn.
     - Tiếp theo, kiểm tra hai mã tài liệu khác nhau bằng cùng một tài khoản thường:

     ```bash
     curl -i -b "sid=user-42-1763150000" http://127.0.0.1:3000/api/docs/1043
     curl -i -b "sid=user-42-1763150000" http://127.0.0.1:3000/api/docs/9999
     ```

     - Tài liệu `1043` thuộc tổ chức khác trả `403 Forbidden`, trong khi mã `9999` chưa tồn tại trả `404 Not Found`. Khác biệt này làm lộ chính xác danh sách mã tài liệu có thật trong cơ sở dữ liệu.
  3. **Phân tích lệch ranh giới gói tin `CL.TE` giữa Proxy và Backend:**
     - Khi một gói HTTP/1.1 gửi qua Proxy cục bộ `127.0.0.1:8080` chứa đồng thời `Content-Length: 65` và `Transfer-Encoding: chunked` với phần thân bắt đầu bằng `0\r\n\r\n` theo sau là một dòng yêu cầu mới dài 60 byte:

     ```http
     POST /api/docs/sync HTTP/1.1
     Host: app.docshare.local
     Content-Length: 65
     Transfer-Encoding: chunked

     0

     GET /internal/metrics HTTP/1.1
     Host: app.docshare.local
     ```

     - Reverse Proxy tin vào `Content-Length: 65` nên xem toàn bộ 65 byte là phần thân của đúng 1 yêu cầu `POST /api/docs/sync` và đẩy trọn vẹn qua kết nối TCP nội bộ sang Backend `127.0.0.1:3000`.
     - Backend ưu tiên `Transfer-Encoding: chunked` nên dừng đọc gói `POST` ngay sau 5 byte đầu (`0\r\n\r\n`). Toàn bộ 60 byte còn lại (`GET /internal/metrics HTTP/1.1...`) nằm lại trong bộ đệm kết nối và bị Backend xử lý thành một yêu cầu thứ hai tách biệt, vượt qua luật chặn đường dẫn `/internal/*` đặt ở tầng Proxy.
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - Nếu lập trình viên chỉ giới hạn cookie bằng `Path=/admin` mà bỏ qua `HttpOnly` hoặc tiền tố `__Host-`, mã JavaScript trên một đường dẫn cùng Origin vẫn đọc được cookie qua iframe và subdomain khác vẫn ghi đè được cookie nếu còn khai báo `Domain`.
  - Nếu bộ lọc kiểm tra header theo so khớp chuỗi phân biệt chữ hoa chữ thường (chỉ chặn chính xác `Transfer-Encoding: chunked`), biến thể viết thường `transfer-encoding: chunked` hoặc khoảng trắng mờ trong header vẫn vượt qua bộ lọc sơ sài.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên DocShare (Node.js ESM):**

```javascript
// Phiên bản chứa 5 lỗi thiết kế HTTP và Cookie trên DocShare (Node.js ESM)
export function createInsecureDocShareHandlers({ sessions, docs, authenticate }) {
  function handleLoginInsecure(req, res) {
    const user = authenticate(req.body.email, req.body.password);
    if (!user) return res.status(401).json({ error: "Invalid credentials" });
    // Lỗi 1: Token phiên dự đoán được từ userId cùng dấu thời gian và không hủy phiên cũ
    const sid = `user-${user.id}-${Date.now()}`;
    sessions.set(sid, { userId: user.id, role: user.role });
    // Lỗi 2: Thiếu tiền tố __Host-, thiếu HttpOnly/Secure/SameSite và mở rộng Domain
    res.setHeader("Set-Cookie", `sid=${sid}; Path=/; Domain=.docshare.local`);
    res.setHeader("Server", "DocShare-Express/4.19.2");
    return res.status(200).json({ status: "authenticated" });
  }

  function handleDocumentInsecure(req, res) {
    // Lỗi 3: Không từ chối gói chứa đồng thời Content-Length lẫn Transfer-Encoding
    const session = sessions.get(req.cookies?.sid);
    if (!session) return res.status(401).json({ error: "Unauthorized" });
    // Lỗi 4: Cho phép xóa dữ liệu thông qua phương thức an toàn GET
    if (req.method === "GET" && req.path === "/api/docs/delete") {
      docs.delete(req.query.id);
      return res.status(200).json({ status: "deleted", docId: req.query.id });
    }
    const doc = docs.get(req.params.id);
    if (!doc) return res.status(404).json({ error: "Document not found" });
    // Lỗi 5: Trả 403 khác 404 làm lộ mã tài liệu tồn tại và tin thẳng X-Forwarded-For từ client
    const isInternalAdmin = req.headers["x-forwarded-for"] === "10.0.0.5";
    if (doc.ownerId !== session.userId && !isInternalAdmin) {
      return res.status(403).json({ error: "You do not own this document" });
    }
    return res.status(200).json({ document: doc });
  }
  return { handleLoginInsecure, handleDocumentInsecure };
}
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (Mã phiên dễ đoán và không xoay vòng phiên):**
    - Chuỗi `user-${user.id}-${Date.now()}` có độ ngẫu nhiên rất thấp nên dễ bị đoán ra từ thông tin công khai và mốc thời gian đăng nhập, đồng thời không xóa mã phiên cũ khi người dùng đăng nhập lại.
  - **Lỗi 2 (Cookie thiếu toàn bộ thuộc tính bảo mật cùng `Domain` mở rộng):**
    - Thiếu `HttpOnly` cho phép JavaScript đọc trực tiếp qua `document.cookie`, thiếu `Secure` cho phép truyền qua HTTP thường, thiếu `SameSite` mở đường cho CSRF và `Domain=.docshare.local` cho phép mọi subdomain đọc hoặc ghi đè cookie.
  - **Lỗi 3 (Bỏ qua kiểm tra ranh giới thông điệp HTTP):**
    - Không kiểm tra sự mâu thuẫn giữa `Content-Length` và `Transfer-Encoding` khiến ứng dụng mất chốt phòng vệ bổ sung ở tầng mã nguồn khi Reverse Proxy phía trước bị sai lệch cấu hình.
  - **Lỗi 4 (Thay đổi trạng thái trên phương thức `GET`):**
    - Route `GET /api/docs/delete` vi phạm ngữ nghĩa phương thức an toàn, khiến thao tác xóa dễ bị kích hoạt tự động bởi liên kết, thẻ ảnh hoặc bộ đệm trung gian.
  - **Lỗi 5 (Rò rỉ tồn tại tài liệu qua `403` đối chiếu `404` và tin header `X-Forwarded-For`):**
    - Tách biệt `403` với `404` giúp client phân biệt được mã tài liệu có thật với mã rỗng, trong khi tin trực tiếp `req.headers["x-forwarded-for"]` cho phép bất kỳ client nào tự gắn header `X-Forwarded-For: 10.0.0.5` để vượt qua kiểm tra quyền sở hữu.

## 5. Code đã vá

- **Phiên bản an toàn cho DocShare (Node.js ESM):**

```javascript
import crypto from "node:crypto";

const COOKIE_NAME = "__Host-docshare_sid";

export function buildSessionCookie(token, maxAgeSeconds = 1800) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{22,}$/.test(token)) throw new TypeError("Weak session token");
  if (!Number.isInteger(maxAgeSeconds) || maxAgeSeconds <= 0 || maxAgeSeconds > 86400) throw new RangeError("Invalid Max-Age");
  // Vá 2: Tiền tố __Host- kèm Path=/, HttpOnly, Secure, SameSite=Lax và tuyệt đối không đặt Domain
  return `${COOKIE_NAME}=${token}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=Lax`;
}

export function validateHttpFraming(rawHeaders = {}) {
  const cl = [];
  let hasTE = false;
  for (const [k, v] of Object.entries(rawHeaders)) {
    const key = k.toLowerCase();
    const list = Array.isArray(v) ? v : [v];
    if (key === "transfer-encoding" && list.some((x) => String(x).trim() !== "")) hasTE = true;
    if (key === "content-length") cl.push(...list.map((x) => String(x).trim()));
  }
  // Vá 3: Từ chối gói chứa đồng thời Content-Length lẫn Transfer-Encoding hoặc nhiều Content-Length mâu thuẫn
  if (hasTE && cl.length > 0) return { ok: false, reason: "ambiguous_cl_te" };
  if (cl.some((v) => !/^\d+$/.test(v)) || new Set(cl).size > 1) return { ok: false, reason: "invalid_content_length" };
  return { ok: true };
}

function sendJson(res, statusCode, payload) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  return res.status(statusCode).json(payload);
}

export function createSecureDocShareHandlers({ sessions, docs, authenticate }) {
  function handleLoginSafe(req, res) {
    if (!validateHttpFraming(req.headers).ok) return sendJson(res, 400, { error: "Bad Request" });
    const user = authenticate(req.body?.email, req.body?.password);
    if (!user) return sendJson(res, 401, { error: "Invalid email or password" });
    // Vá 1: Hủy phiên cũ chống Session Fixation và sinh token 256-bit bằng CSPRNG
    if (req.cookies?.[COOKIE_NAME]) sessions.delete(req.cookies[COOKIE_NAME]);
    const newSid = crypto.randomBytes(32).toString("base64url");
    sessions.set(newSid, { userId: user.id, role: user.role, createdAt: Date.now() });
    res.setHeader("Set-Cookie", buildSessionCookie(newSid, 1800));
    return sendJson(res, 200, { status: "authenticated" });
  }

  function handleDocumentSafe(req, res) {
    if (!validateHttpFraming(req.headers).ok) return sendJson(res, 400, { error: "Bad Request" });
    const session = sessions.get(req.cookies?.[COOKIE_NAME]);
    if (!session) return sendJson(res, 401, { error: "Unauthorized" });
    // Vá 4: Cấm thay đổi trạng thái qua GET/HEAD/OPTIONS, chỉ chấp nhận DELETE trên /api/docs/:id
    if (req.path === "/api/docs/delete" || !["GET", "DELETE"].includes(req.method)) {
      res.setHeader("Allow", "GET, DELETE");
      return sendJson(res, 405, { error: "Method Not Allowed" });
    }
    // Vá 5: Bỏ tin cậy X-Forwarded-For và trả thống nhất 404 cho cả ID không tồn tại lẫn khác chủ sở hữu
    const doc = docs.get(req.params?.id);
    if (!doc || doc.ownerId !== session.userId) return sendJson(res, 404, { error: "Document not found" });
    if (req.method === "DELETE") { docs.delete(doc.id); return sendJson(res, 200, { status: "deleted", docId: doc.id }); }
    return sendJson(res, 200, { document: doc });
  }
  return { handleLoginSafe, handleDocumentSafe };
}
```

- **Giải thích thay đổi:**
  - **Vá 1 (Sinh token bằng CSPRNG cùng xoay vòng phiên):**
    - `crypto.randomBytes(32).toString("base64url")` tạo mã tham chiếu 256 bit độ ngẫu nhiên (vượt xa ngưỡng tối thiểu 128 bit) và lệnh `sessions.delete(previousSid)` hủy ngay mã phiên cũ trước khi cấp phiên mới.
  - **Vá 2 (Khóa cứng cookie bằng tiền tố `__Host-`):**
    - `buildSessionCookie` bắt buộc sử dụng `__Host-docshare_sid`, gắn đủ `Path=/`, `Max-Age=1800`, `HttpOnly`, `Secure`, `SameSite=Lax` và không bao giờ xuất thuộc tính `Domain`, ngăn đồng thời XSS đọc cookie, nghe lén qua HTTP thường, CSRF và Cookie Tossing từ subdomain.
  - **Vá 3 (Chặn ranh giới gói tin mờ):**
    - `validateHttpFraming` chuẩn hóa tên header không phân biệt chữ hoa chữ thường và lập tức trả `400 Bad Request` nếu yêu cầu mang đồng thời `Content-Length` lẫn `Transfer-Encoding` hoặc có hai giá trị `Content-Length` khác nhau.
  - **Vá 4 (Tách bạch phương thức đọc với phương thức xóa):**
    - Mọi yêu cầu `GET` gửi vào tuyến xóa cũ `/api/docs/delete` đều nhận `405 Method Not Allowed`, còn thao tác xóa chỉ thực thi khi nhận đúng phương thức `DELETE` trên `/api/docs/:id`.
  - **Vá 5 (Trả `404` nhất quán và bỏ tin cậy `X-Forwarded-For`):**
    - Loại bỏ hoàn toàn nhánh kiểm tra `x-forwarded-for`, kiểm tra chặt `doc.ownerId === session.userId`, đồng nhất phản hồi `404 Not Found` kèm header `Content-Type: application/json; charset=utf-8` và `Cache-Control: no-store`.

## 6. Kiểm chứng bản vá

- **Unit test bảo mật (`node:test` — tự chứa, chạy trực tiếp bằng `node --test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

const COOKIE_NAME = "__Host-docshare_sid";
const buildSessionCookie = (tok, maxAge = 1800) => {
  if (typeof tok !== "string" || !/^[A-Za-z0-9_-]{22,}$/.test(tok)) throw new TypeError("Weak token");
  return `${COOKIE_NAME}=${tok}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
};
const validateHttpFraming = (raw = {}) => {
  const cl = [];
  let hasTE = false;
  for (const [k, v] of Object.entries(raw)) {
    const key = k.toLowerCase();
    const list = Array.isArray(v) ? v : [v];
    if (key === "transfer-encoding" && list.some((x) => String(x).trim() !== "")) hasTE = true;
    if (key === "content-length") cl.push(...list.map((x) => String(x).trim()));
  }
  return !(hasTE && cl.length > 0) && !cl.some((v) => !/^\d+$/.test(v)) && new Set(cl).size <= 1;
};
const createHandlers = (sessions, docs) => {
  const send = (res, code, body) => Object.assign(res, { statusCode: code, body, headers: { ...res.headers, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });
  return {
    login(req, res) {
      if (!validateHttpFraming(req.headers)) return send(res, 400, { error: "Bad Request" });
      if (req.cookies?.[COOKIE_NAME]) sessions.delete(req.cookies[COOKIE_NAME]);
      const sid = crypto.randomBytes(32).toString("base64url");
      sessions.set(sid, { userId: req.body.userId });
      res.headers["Set-Cookie"] = buildSessionCookie(sid, 1800);
      return send(res, 200, { status: "authenticated", sidLength: sid.length });
    },
    docsRoute(req, res) {
      if (!validateHttpFraming(req.headers)) return send(res, 400, { error: "Bad Request" });
      const session = sessions.get(req.cookies?.[COOKIE_NAME]);
      if (!session) return send(res, 401, { error: "Unauthorized" });
      if (req.path === "/api/docs/delete" || !["GET", "DELETE"].includes(req.method)) return send(res, 405, { error: "Method Not Allowed" });
      const doc = docs.get(req.params?.id);
      if (!doc || doc.ownerId !== session.userId) return send(res, 404, { error: "Document not found" });
      if (req.method === "DELETE") { docs.delete(doc.id); return send(res, 200, { status: "deleted" }); }
      return send(res, 200, { document: doc });
    },
  };
};
const mockRes = () => ({ statusCode: 0, headers: {}, body: null });

describe("DocShare HTTP và Cookie Security Regression", () => {
  it("cấp cookie __Host- đủ 4 điều kiện, đủ cờ bảo mật và hủy phiên cũ khi đăng nhập", () => {
    const sessions = new Map([["old-fixed-sid", { userId: "u-1" }]]);
    const h = createHandlers(sessions, new Map());
    const res = h.login({ headers: { "Content-Length": "18" }, cookies: { [COOKIE_NAME]: "old-fixed-sid" }, body: { userId: "u-1" } }, mockRes());
    const sc = res.headers["Set-Cookie"];
    assert.deepEqual([res.statusCode, sessions.has("old-fixed-sid"), res.body.sidLength], [200, false, 43]);
    assert.match(sc, /^__Host-docshare_sid=[A-Za-z0-9_-]{43};/);
    assert.deepEqual([/;\s*Path=\/(?:;|$)/.test(sc), /;\s*Secure(?:;|$)/.test(sc), /;\s*HttpOnly(?:;|$)/.test(sc), /;\s*SameSite=Lax(?:;|$)/.test(sc), /;\s*Domain=/i.test(sc)], [true, true, true, true, false]);
  });

  it("chặn GET xóa tài liệu, thống nhất 404 chống dò ID và từ chối gói CL.TE", () => {
    const sessions = new Map([["valid-sid", { userId: "u-1" }]]);
    const docs = new Map([["99", { id: "99", ownerId: "u-1" }], ["1043", { id: "1043", ownerId: "u-2" }]]);
    const h = createHandlers(sessions, docs);
    const rGetDel = h.docsRoute({ method: "GET", path: "/api/docs/delete", headers: {}, cookies: { [COOKIE_NAME]: "valid-sid" } }, mockRes());
    const rOther = h.docsRoute({ method: "GET", path: "/api/docs/1043", params: { id: "1043" }, headers: { "x-forwarded-for": "10.0.0.5" }, cookies: { [COOKIE_NAME]: "valid-sid" } }, mockRes());
    const rMissing = h.docsRoute({ method: "GET", path: "/api/docs/9999", params: { id: "9999" }, headers: {}, cookies: { [COOKIE_NAME]: "valid-sid" } }, mockRes());
    const rDelOk = h.docsRoute({ method: "DELETE", path: "/api/docs/99", params: { id: "99" }, headers: {}, cookies: { [COOKIE_NAME]: "valid-sid" } }, mockRes());
    const rSmuggle = h.docsRoute({ method: "GET", path: "/api/docs/99", params: { id: "99" }, headers: { "Content-Length": "65", "Transfer-Encoding": "chunked" }, cookies: { [COOKIE_NAME]: "valid-sid" } }, mockRes());
    assert.deepEqual([rGetDel.statusCode, rOther.statusCode, rMissing.statusCode, rDelOk.statusCode, rSmuggle.statusCode, docs.has("99")], [405, 404, 404, 200, 400, false]);
    assert.deepEqual([rOther.body.error, rOther.headers["Content-Type"]], [rMissing.body.error, "application/json; charset=utf-8"]);
  });
});
```

- **Ý nghĩa hồi quy:**
  - Lỗi cookie thường xuất hiện âm thầm khi lập trình viên tắt tạm `Secure` để thử trên HTTP cục bộ hoặc bổ sung `Domain` để chia sẻ tính năng với subdomain mới rồi quên gỡ trước khi phát hành.
  - Gắn trực tiếp bộ test này vào CI giúp ngăn ngay từ bước Pull Request mọi thay đổi làm mất cờ `__Host-`, mở lại endpoint xóa bằng `GET` hoặc nới lỏng kiểm tra ranh giới `Content-Length` cùng `Transfer-Encoding`.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Tập trung toàn bộ logic cấp phát cookie phiên vào duy nhất một helper chuẩn hóa (`buildSessionCookie`) ép dùng tiền tố `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/` và cấm thuộc tính `Domain`.
  - Áp dụng nghiêm ngữ nghĩa phương thức HTTP (chỉ dùng `POST`/`PUT`/`PATCH`/`DELETE` cho thao tác thay đổi trạng thái), trả đồng nhất `404` cho tài nguyên riêng tư thuộc chủ sở hữu khác và gắn đầy đủ `Content-Type` kèm `charset=utf-8`.
  - Tắt các header nhận diện công nghệ máy chủ (`app.disable("x-powered-by")` trên Express) và sử dụng bộ phân tích URL chuẩn thay vì so khớp chuỗi thủ công.
- **Tầng Edge:**
  - Thiết lập Reverse Proxy (Nginx, Envoy, ALB hoặc Cloudflare) sử dụng giao tiếp HTTP/2 từ đầu đến cuối (end-to-end) tới Backend thay vì hạ cấp sang HTTP/1.1 nhằm triệt tiêu nhóm lỗ hổng `H2.CL` cùng `CL.TE`.
  - Cấu hình tầng biên từ chối thẳng mọi yêu cầu HTTP/1.1 mang đồng thời `Content-Length` và `Transfer-Encoding`, đồng thời xóa bỏ toàn bộ header `X-Forwarded-*` do client tự gửi trước khi ghi giá trị đáng tin cậy.
  - Tự động chuyển hướng toàn bộ lưu lượng HTTP cổng `80` sang HTTPS cổng `443` kết hợp HSTS (trình bày chi tiết ở bài `02_security_headers.md`).
- **Tầng Hạ tầng:**
  - Lưu trữ Stateful Session trên cụm Redis đặt trong phân mạng riêng tư (private subnet), bật mã hóa TLS nội bộ và cấu hình TTL hết hạn (idle timeout cùng absolute timeout) đồng bộ với `Max-Age` của cookie.
  - Thu thập nhật ký truy cập tại Reverse Proxy để cảnh báo sớm khi xuất hiện đột biến các mã `400 Bad Request` (dấu hiệu dò ranh giới framing), `404` hoặc `405` từ cùng một địa chỉ nguồn.
- **Tầng CI/CD:**
  - Chạy bộ test bảo mật `node:test` trên mọi Pull Request để khóa cứng các thuộc tính cookie và ngữ nghĩa phương thức.
  - Bổ sung custom rule Semgrep kiểm tra tự động mọi lời gọi `res.cookie(...)` thiếu `httpOnly: true`, thiếu `secure: true` hoặc có khai báo thuộc tính `domain`:

```yaml
rules:
  - id: docshare-cookie-missing-security-flags
    languages: [javascript, typescript]
    severity: ERROR
    message: Cookie phien bat buoc khai bao httpOnly true, secure true va khong dat domain rong.
    patterns:
      - pattern: '$RES.cookie($NAME, $VAL, $OPTS)'
      - pattern-not: '$RES.cookie($NAME, $VAL, {..., httpOnly: true, secure: true, ...})'
  - id: docshare-cookie-wildcard-domain
    languages: [javascript, typescript]
    severity: WARNING
    message: Khong dat thuoc tinh domain tren cookie phien de bao toan quy tac tien to __Host-.
    pattern: '$RES.cookie($NAME, $VAL, {..., domain: $DOM, ...})'
```

## 8. Checklist kiểm tra

- **Cờ `Secure` cùng tiền tố bảo vệ cookie (`OWASP ASVS v5.0.0-3.3.1` — Level 1, `WSTG-v42-SESS-02`):**
  - Mọi cookie phiên và cookie nhạy cảm đều đặt thuộc tính `Secure` và sử dụng tiền tố `__Host-` hoặc `__Secure-` để trình duyệt cưỡng chế truyền qua HTTPS.
- **Cờ `SameSite` phù hợp ngữ cảnh chống CSRF (`OWASP ASVS v5.0.0-3.3.2` — Level 2, `WSTG-v42-SESS-02`):**
  - Mọi cookie xác thực đều khai báo tường minh `SameSite=Lax` (hoặc `SameSite=Strict` cho `Admin Panel`) thay vì để trống phụ thuộc mặc định từng trình duyệt.
- **Khóa phạm vi bằng tiền tố `__Host-` (`OWASP ASVS v5.0.0-3.3.3` — Level 2, `WSTG-v42-SESS-02`):**
  - Cookie phiên không có nhu cầu chia sẻ giữa các host đều dùng tiền tố `__Host-`, đặt `Path=/` và tuyệt đối không chứa thuộc tính `Domain`.
- **Cờ `HttpOnly` cùng nguồn cấp cookie chuẩn (`OWASP ASVS v5.0.0-3.3.4` — Level 2, `WSTG-v42-SESS-02`):**
  - Mọi cookie không phục vụ trực tiếp cho mã JavaScript đều gắn cờ `HttpOnly` và chỉ được máy chủ thiết lập thông qua header `Set-Cookie`.
- **Cấm thay đổi trạng thái bằng phương thức an toàn (`OWASP ASVS v5.0.0-3.5.3` — Level 1):**
  - Toàn bộ thao tác tạo, sửa, chia sẻ hoặc xóa dữ liệu trên `DocShare` chỉ chấp nhận `POST`, `PUT`, `PATCH` hoặc `DELETE`, tuyệt đối không chạy trên `GET`, `HEAD` hay `OPTIONS`.
- **Khai báo `Content-Type` chuẩn cùng ẩn dấu vết máy chủ (`OWASP ASVS v5.0.0-4.1.1` — Level 1, `WSTG-v42-INFO-02`):**
  - Mọi HTTP response có phần body đều trả header `Content-Type` khớp chính xác định dạng nội dung kèm `charset=utf-8`, đồng thời gỡ bỏ `X-Powered-By` cùng thông tin phiên bản trong `Server`.
- **Bảo vệ proxy header cùng ranh giới gói tin HTTP (`OWASP ASVS v5.0.0-4.1.3` — Level 2, `OWASP ASVS v5.0.0-4.2.1` — Level 2):**
  - Tầng Proxy xóa sạch và ghi đè `X-Forwarded-*` để client không thể giả mạo, đồng thời cả Proxy lẫn Backend tuân thủ nghiêm ranh giới gói tin theo đúng phiên bản HTTP và từ chối yêu cầu chứa đồng thời `Content-Length` với `Transfer-Encoding`.
- **Độ ngẫu nhiên mã phiên cùng xoay vòng khi đăng nhập (`OWASP ASVS v5.0.0-7.2.3` — Level 1, `OWASP ASVS v5.0.0-7.2.4` — Level 1):**
  - Mã tham chiếu phiên được sinh từ CSPRNG đạt tối thiểu 128 bit entropy (khuyến nghị 256 bit), luôn tạo mới và hủy mã phiên cũ sau mỗi lần đăng nhập thành công.

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: Kiểm toán ba gói HTTP lỗi trên DocShare

- **Mục tiêu:**
  - Rèn luyện kỹ năng đọc thông điệp HTTP thô, phát hiện nhanh sai sót ở phương thức HTTP, mã trạng thái gây rò rỉ tồn tại tài nguyên và các cờ bảo vệ Cookie, sau đó viết lại gói tin đạt chuẩn.
- **Bối cảnh dữ liệu:**
  - Trong quá trình kiểm toán `DocShare` trên môi trường thử nghiệm `127.0.0.1:3000`, bạn ghi nhận ba cặp Request và Response thô dưới đây:

```http
# --- Cặp A: Request xóa bằng GET và Response thiếu Content-Type cùng Cache-Control ---
GET /api/docs/delete?id=99 HTTP/1.1
Host: app.docshare.local
Cookie: sid=12345

HTTP/1.1 200 OK
Content-Length: 33

{"status":"deleted","docId":"99"}

# --- Cặp B: Hai phản hồi cho cùng tài khoản thường u-1 ---
GET /api/docs/405 HTTP/1.1  ->  HTTP/1.1 403 Forbidden   | {"error":"Owned by another tenant"}
GET /api/docs/9999 HTTP/1.1 ->  HTTP/1.1 404 Not Found   | {"error":"Document not found"}

# --- Cặp C: Phản hồi sau đăng nhập thành công ---
HTTP/1.1 200 OK
Server: Express/4.19.2
Content-Type: application/json
Set-Cookie: sid=12345; Path=/; Domain=.docshare.local
Content-Length: 26

{"status":"authenticated"}
```

- **Yêu cầu thực hiện:**
  1. Liệt kê đầy đủ từng lỗi bảo mật ở Cặp A, Cặp B và Cặp C kèm lý do kỹ thuật gây rủi ro trên `DocShare`.
  2. Viết lại trọn vẹn ba cặp gói tin chuẩn theo quy tắc phương thức an toàn, mã trạng thái đồng nhất, `Content-Type` kèm `charset=utf-8`, `Cache-Control: no-store`, ẩn `Server` và cookie tiền tố `__Host-`.
- **Tiêu chí tự kiểm chứng:**
  - Cặp A đổi sang `DELETE /api/docs/99`, phản hồi có `Content-Type: application/json; charset=utf-8` và `Cache-Control: no-store`.
  - Cặp B trả mã `404 Not Found` kèm nội dung lỗi giống hệt nhau cho cả tài liệu `405` lẫn `9999`.
  - Cặp C loại bỏ header `Server`, dùng mã phiên ngẫu nhiên tối thiểu 128 bit, tên cookie bắt đầu bằng `__Host-`, có đủ `Path=/`, `Max-Age`, `HttpOnly`, `Secure`, `SameSite=Lax` và không có `Domain=`.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - **Cặp A:**
    - Dùng `GET` xóa tài liệu khiến thẻ `<img>`, liên kết hoặc bộ đệm có thể kích hoạt xóa ngoài ý muốn, đồng thời phản hồi thiếu `Content-Type` kèm `charset=utf-8` và thiếu `Cache-Control: no-store`.
  - **Cặp B:**
    - Khác biệt giữa `403 Forbidden` với `404 Not Found` tiết lộ trực tiếp mã `405` có tồn tại trong kho dữ liệu khách hàng khác và cả hai phản hồi đều thiếu `charset=utf-8`.
  - **Cặp C:**
    - Lộ phiên bản qua `Server: Express/4.19.2`, mã phiên `12345` quá yếu, cookie thiếu tiền tố `__Host-`, thiếu `HttpOnly`, `Secure`, `SameSite`, `Max-Age` và đặt rộng `Domain=.docshare.local` mở nguy cơ Cookie Tossing.
- **Đáp án tham khảo (Ba cặp gói HTTP chuẩn):**

```http
# --- Cặp A chuẩn ---
DELETE /api/docs/99 HTTP/1.1
Host: app.docshare.local
Cookie: __Host-docshare_sid=9f3a7b2e1c4d8a0f6e2b4c8d1a3f5e7b9c0d2e4f6a8

HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
Content-Length: 33

{"status":"deleted","docId":"99"}

# --- Cặp B chuẩn (áp dụng đồng nhất cho cả /api/docs/405 lẫn /api/docs/9999) ---
HTTP/1.1 404 Not Found
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
Content-Length: 30

{"error":"Document not found"}

# --- Cặp C chuẩn ---
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
Set-Cookie: __Host-docshare_sid=9f3a7b2e1c4d8a0f6e2b4c8d1a3f5e7b9c0d2e4f6a8; Path=/; Max-Age=1800; HttpOnly; Secure; SameSite=Lax
Content-Length: 26

{"status":"authenticated"}
```

</details>

### 9.2 Bài tập 2: Kiểm chứng cờ tiền tố __Host- trên máy cục bộ

- **Mục tiêu:**
  - Tự xây dựng hàm kiểm định tự động header `Set-Cookie` bằng Node.js ESM kèm bộ kiểm thử `node:test` để phát hiện mọi cấu hình sai trước khi đưa mã nguồn vào sản xuất.
- **Bối cảnh dữ liệu:**
  - Nhóm phát triển `DocShare` muốn tích hợp một hàm kiểm tra vào bài test tích hợp cục bộ nhằm quét toàn bộ chuỗi `Set-Cookie` phát hành từ API đăng nhập.
  - Chuỗi hợp lệ phải đáp ứng 7 tiêu chí bắt buộc: tên bắt đầu bằng `__Host-`, giá trị token đạt tối thiểu 22 ký tự `base64url` (tương đương tối thiểu 128 bit độ ngẫu nhiên), có cờ `Secure`, có cờ `HttpOnly`, có `SameSite=Lax` hoặc `SameSite=Strict`, đặt chính xác `Path=/` và tuyệt đối không khai báo `Domain=`.
- **Yêu cầu thực hiện:**
  1. Viết hàm `auditHostCookieHeader(rawSetCookie)` phân tích chuỗi `Set-Cookie` (không phân biệt chữ hoa chữ thường với tên thuộc tính, nhưng giữ nguyên phân biệt chữ hoa chữ thường với tiền tố `__Host-`) và trả về `{ ok: boolean, violations: string[] }`.
  2. Viết bộ kiểm thử `node:test` tự chứa chứng minh hàm chấp nhận một cookie `__Host-docshare_sid` hợp lệ và trả `ok: false` cùng đúng mã vi phạm cho đủ 7 trường hợp sai (thiếu tiền tố `__Host-`, token quá ngắn, thiếu `Secure`, thiếu `HttpOnly`, đặt `Path=/api`, chứa `Domain=.docshare.local` và thiếu `SameSite`).
- **Tiêu chí tự kiểm chứng:**
  - Lưu đoạn mã vào tệp `.test.mjs` cục bộ và chạy `node --test` đạt 100% test xanh cho cả nhánh hợp lệ lẫn toàn bộ 7 nhánh vi phạm.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Tách chuỗi theo dấu `;`, phần tử đầu tiên là cặp `name=value` (cần cắt ở dấu `=` đầu tiên để không làm hỏng giá trị chứa ký tự đặc biệt), còn các phần tử sau chuyển về khóa viết thường để kiểm tra từng thuộc tính.
  - Kiểm tra riêng tiền tố `__Host-` theo đúng chữ hoa chữ thường vì trình duyệt chỉ công nhận tiền tố đúng chuẩn `__Host-` chứ không nhận `__host-`.
- **Đáp án tham khảo:**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

export function auditHostCookieHeader(rawHeader) {
  if (typeof rawHeader !== "string" || rawHeader.trim() === "") return { ok: false, violations: ["empty_header"] };
  const violations = [];
  const parts = rawHeader.split(";").map((p) => p.trim()).filter(Boolean);
  const firstEq = parts[0].indexOf("=");
  const name = firstEq > 0 ? parts[0].slice(0, firstEq).trim() : "";
  const value = firstEq > 0 ? parts[0].slice(firstEq + 1).trim() : "";
  if (!name.startsWith("__Host-")) violations.push("missing_host_prefix");
  if (!/^[A-Za-z0-9_-]{22,}$/.test(value)) violations.push("weak_token_entropy");

  const attrs = new Map();
  for (const attr of parts.slice(1)) {
    const eq = attr.indexOf("=");
    attrs.set((eq === -1 ? attr : attr.slice(0, eq)).trim().toLowerCase(), eq === -1 ? true : attr.slice(eq + 1).trim());
  }
  if (attrs.get("secure") !== true) violations.push("missing_secure");
  if (attrs.get("httponly") !== true) violations.push("missing_httponly");
  if (attrs.get("path") !== "/") violations.push("invalid_path");
  if (attrs.has("domain")) violations.push("forbidden_domain_attr");
  const ss = typeof attrs.get("samesite") === "string" ? attrs.get("samesite").toLowerCase() : "";
  if (!["lax", "strict"].includes(ss)) violations.push("invalid_samesite");
  return { ok: violations.length === 0, violations };
}

describe("auditHostCookieHeader", () => {
  const tok = crypto.randomBytes(32).toString("base64url");
  it("chấp nhận cookie __Host- chuẩn và từ chối đủ 7 nhóm cấu hình sai", () => {
    assert.deepEqual(auditHostCookieHeader(`__Host-docshare_sid=${tok}; Path=/; Max-Age=1800; HttpOnly; Secure; SameSite=Lax`), { ok: true, violations: [] });
    const badCases = [
      [`sid=${tok}; Path=/; HttpOnly; Secure; SameSite=Lax`, "missing_host_prefix"],
      ["__Host-docshare_sid=12345; Path=/; HttpOnly; Secure; SameSite=Lax", "weak_token_entropy"],
      [`__Host-docshare_sid=${tok}; Path=/; HttpOnly; SameSite=Lax`, "missing_secure"],
      [`__Host-docshare_sid=${tok}; Path=/; Secure; SameSite=Lax`, "missing_httponly"],
      [`__Host-docshare_sid=${tok}; Path=/api; HttpOnly; Secure; SameSite=Lax`, "invalid_path"],
      [`__Host-docshare_sid=${tok}; Path=/; Domain=.docshare.local; HttpOnly; Secure; SameSite=Lax`, "forbidden_domain_attr"],
      [`__Host-docshare_sid=${tok}; Path=/; HttpOnly; Secure`, "invalid_samesite"],
    ];
    for (const [hdr, expected] of badCases) {
      const res = auditHostCookieHeader(hdr);
      assert.deepEqual([res.ok, res.violations.includes(expected)], [false, true]);
    }
  });
});
```

</details>

### 9.3 Bài tập 3: Phân tích ranh giới gói tin CL.TE

- **Mục tiêu:**
  - Hiểu sâu cơ chế sai lệch phân tách thông điệp HTTP/1.1 giữa Reverse Proxy với Backend trong tình huống `CL.TE` và biết cấu hình hai chốt chặn cụ thể ngay tại tầng Proxy.
- **Bối cảnh dữ liệu:**
  - Một gói HTTP/1.1 thô đi vào Reverse Proxy cục bộ tại `127.0.0.1:8080` (đọc chiều dài thân gói theo `Content-Length`) rồi được chuyển tiếp qua kết nối TCP Keep-Alive dùng chung tới Backend `DocShare` ở `127.0.0.1:3000` (đọc chiều dài thân gói theo `Transfer-Encoding: chunked`).
  - Biết mỗi dấu ngắt dòng là đúng 2 byte `CRLF` (`\r\n`), tổng chiều dài thân gói dưới đây tính từ ký tự `0` đến hết dòng trống cuối cùng là đúng 88 byte:

```http
POST /api/docs/reindex HTTP/1.1
Host: app.docshare.local
Content-Length: 88
Transfer-Encoding: chunked

0

POST /api/docs/99/archive HTTP/1.1
Host: app.docshare.local
Content-Length: 0
```

- **Yêu cầu thực hiện:**
  1. Mô tả chính xác vị trí cắt gói tin của Proxy (số byte đọc được cho Request 1) đối chiếu với vị trí cắt gói tin của Backend (số byte đọc được cho Request 1 cùng phần byte dư còn lại trong bộ đệm TCP), đồng thời giải thích vì sao tầng Proxy không áp dụng được luật kiểm soát truy cập lên tuyến `/api/docs/99/archive`.
  2. Viết hai cấu hình phòng thủ thực tế ở tầng Reverse Proxy (một cấu hình trên **HAProxy** và một cấu hình trên **Nginx**) để loại trừ hoàn toàn ranh giới mơ hồ `CL.TE` cùng nguy cơ giả mạo `X-Forwarded-*`.
- **Tiêu chí tự kiểm chứng:**
  - Phân tích chỉ rõ chính xác Proxy đọc đủ 88 byte còn Backend dừng sau 5 byte (`0\r\n\r\n`), để lại đúng 83 byte của yêu cầu thứ hai (`POST /api/docs/99/archive HTTP/1.1...`).
  - Hai cấu hình chặn rõ ràng yêu cầu chứa đồng thời `Content-Length` và `Transfer-Encoding`, sử dụng giao tiếp HTTP/2 end-to-end khi hỗ trợ (HAProxy `proto h2`) hoặc chuẩn hóa nghiêm header (`ignore_invalid_headers on; underscores_in_headers off;`) kèm ghi đè `X-Forwarded-For`.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - **Cách Reverse Proxy cắt gói tin (ưu tiên `Content-Length: 88`):**
    - Proxy chỉ thấy duy nhất một yêu cầu `POST /api/docs/reindex HTTP/1.1` kèm phần thân dài 88 byte. Mọi quy tắc bảo vệ ở tầng Proxy chỉ kiểm tra đường dẫn `/api/docs/reindex` rồi chuyển toàn bộ 88 byte body xuống kết nối TCP dùng chung với Backend.
  - **Cách Backend cắt gói tin (ưu tiên `Transfer-Encoding: chunked`):**
    - Backend đọc 5 byte đầu tiên (`0\r\n\r\n`) và kết luận yêu cầu `POST /api/docs/reindex` đã kết thúc với thân gói rỗng.
    - Toàn bộ 83 byte nằm sau đó (`POST /api/docs/99/archive HTTP/1.1\r\nHost: app.docshare.local\r\nContent-Length: 0\r\n\r\n`) lập tức được Backend diễn giải thành một yêu cầu HTTP độc lập thứ hai mà tầng Proxy không hề biết sự tồn tại.
- **Đáp án tham khảo 1 — Cấu hình chặn trên HAProxy (chặn đồng thời CL+TE và bật HTTP/2 end-to-end tới Backend):**

```haproxy
frontend docshare_https
    bind 127.0.0.1:8443 ssl crt /etc/haproxy/certs/docshare.pem alpn h2,http/1.1
    # Từ chối mọi yêu cầu mang đồng thời Content-Length lẫn Transfer-Encoding hoặc trùng Content-Length
    http-request deny deny_status 400 if { req.hdr_cnt(content-length) gt 0 } { req.hdr_cnt(transfer-encoding) gt 0 }
    http-request deny deny_status 400 if { req.hdr_cnt(content-length) gt 1 }
    # Xóa header X-Forwarded-For từ client trước khi ghi lại địa chỉ kết nối thực
    http-request del-header X-Forwarded-For
    http-request set-header X-Forwarded-For %[src]
    default_backend docshare_api

backend docshare_api
    # Dùng HTTP/2 end-to-end tới Backend thay vì hạ cấp sang HTTP/1.1
    server api1 127.0.0.1:3000 ssl verify required ca-file /etc/haproxy/certs/internal-ca.crt proto h2
```

- **Đáp án tham khảo 2 — Cấu hình cứng hóa trên Nginx (chuẩn hóa header nghiêm ngặt và chặn cặp CL+TE):**

```nginx
http {
    ignore_invalid_headers on;
    underscores_in_headers off;
    server_tokens off;
    map "$http_transfer_encoding:$http_content_length" $ambiguous_framing {
        default 0;
        "~^.+:.+$" 1;
    }
    server {
        listen 127.0.0.1:8443 ssl;
        http2 on;
        server_name app.docshare.local;
        if ($ambiguous_framing) { return 400; }
        location / {
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_pass http://127.0.0.1:3000;
        }
    }
}
```

</details>

### Tài liệu tham khảo

- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)

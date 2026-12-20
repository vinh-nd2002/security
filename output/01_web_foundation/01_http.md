# Giao thức HTTP

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Trình duyệt trao đổi dữ liệu với backend theo một định dạng chuẩn gọi là **HTTP**, còn **HTTPS** bọc thêm lớp mã hóa **TLS 1.3** bên ngoài để mạng trung gian không thể đọc trộm hay sửa nội dung gói tin.
- **HTTP** *(Hypertext Transfer Protocol)* hoạt động theo cặp hỏi–đáp: client gửi **Request** lên, server xử lý rồi trả **Response** về.
- HTTP có tính **stateless** *(không lưu trạng thái)*: mỗi request đi tới server hoàn toàn độc lập, server không tự nhớ request trước đó là của ai. Chính vì vậy, ở bài tiếp theo ứng dụng phải gửi kèm Cookie hoặc Token trong từng request để server nhận diện người dùng đã đăng nhập.
- **HTTPS** chạy trọn bộ HTTP bên trong kênh mã hóa **TLS 1.3**, bảo đảm 3 thuộc tính cùng lúc:
  - **Confidentiality *(tính bí mật)*:**
    - Thiết bị mạng trung gian chỉ thấy chuỗi byte mã hóa, không đọc được nội dung request hay response.
  - **Integrity *(tính toàn vẹn)*:**
    - Nếu ai đó sửa lén dù chỉ 1 byte trên đường truyền, phía nhận phát hiện sai ngay lập tức.
  - **Server Authentication *(xác thực máy chủ)*:**
    - Trình duyệt kiểm tra chứng chỉ số để chắc chắn mình đang kết nối đúng máy chủ thật, không phải máy chủ giả mạo.
- **Ví dụ thực tế nhanh:**
  - Khi bạn bấm nút "Đặt hàng" trên web, trình duyệt đóng gói thông tin thành 1 HTTP Request (ghi đường dẫn `/api/orders`, mã sản phẩm trong body, Cookie phiên trong header) rồi bọc lớp HTTPS gửi lên backend.
  - Backend xử lý xong trả về 1 HTTP Response mang mã `201 Created`, dữ liệu đơn hàng mới cùng các header bảo mật hướng dẫn trình duyệt bảo vệ trang.
- **Tác động thực tế khi làm sai:**
  - Dùng HTTP không mã hóa khiến bộ phát Wi-Fi công cộng hoặc thiết bị trung gian đọc trực tiếp mật khẩu, session token hay chèn mã độc vào trang web trả về.
  - Thiếu Security Headers hoặc tin tưởng header do client gửi khiến kẻ tấn công đầu độc liên kết đặt lại mật khẩu, ép trình duyệt thực thi mã từ tệp văn bản tải lên, hoặc làm lệch cách hiểu ranh giới gói tin giữa Reverse Proxy với Backend.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A02:2025` — Security Misconfiguration), `OWASP ASVS 5.0` (`V3.4`, `V4.1`, `V12`, `V14.3.2`), `RFC 9110–9114` (HTTP), `RFC 8446` (TLS 1.3), `RFC 10024` (khóa lai hậu lượng tử TLS 1.3), `CWE-319`, `CWE-444`, `CWE-693`.

## 2. Cơ chế hoạt động

### 2.1 Cấu trúc HTTP Message

- **Vấn đề cần giải quyết:**
  - Trình duyệt cùng server viết bằng nhiều ngôn ngữ lập trình khác nhau vẫn cần hiểu chính xác đâu là hành động yêu cầu, đâu là thông tin bổ sung, đâu là điểm bắt đầu dữ liệu thực.
- **Cách hoạt động từng bước:**
  - Cả **Request** lẫn **Response** đều gồm đúng 4 phần theo thứ tự: dòng mở đầu (`Request-line` hoặc `Status-line`), danh sách `Headers`, đúng **1 dòng trống** (`CRLF` — ký tự xuống dòng `\r\n`) để ngăn cách, và phần `Body` (có thể bỏ trống).
  - Tên header không phân biệt chữ hoa chữ thường (`Host` tương đương `host`), nhưng giá trị header cùng đường dẫn URL có thể phân biệt hoa thường tùy hệ thống.
- **Ví dụ minh họa HTTP Request thô:**

```http
POST /api/orders HTTP/1.1
Host: shop.example.com
Content-Type: application/json
Cookie: __Host-sid=a9f3c2e1
Content-Length: 36

{"productId":"SKU-101","quantity":2}
```

- **Giải thích từng phần của Request trên:**
  - **Dòng 1 (`Request-line`):**
    - `POST` là phương thức hành động (`Method`), `/api/orders` là đường dẫn tài nguyên (`Request-Target`), `HTTP/1.1` là phiên bản giao thức.
  - **Dòng 2–5 (`Headers`):**
    - Báo tên miền đích (`Host`), định dạng dữ liệu gửi lên (`Content-Type`), mã phiên đăng nhập (`Cookie`) cùng tổng kích thước chính xác của phần thân (`Content-Length: 36` byte).
  - **Dòng 6 (dòng trống `CRLF`):**
    - Dấu hiệu bắt buộc cho server biết danh sách header đã kết thúc.
  - **Dòng 7 (`Body`):**
    - Dữ liệu đơn hàng định dạng JSON.
- **Ví dụ minh họa HTTP Response thô:**

```http
HTTP/1.1 201 Created
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Content-Type-Options: nosniff
Content-Length: 35

{"orderId":"ORD-882","status":"ok"}
```

- **Giải thích từng phần của Response trên:**
  - **Dòng 1 (`Status-line`):**
    - Phiên bản `HTTP/1.1`, mã trạng thái `201` cùng nhãn `Created` báo tạo mới đơn hàng thành công.
  - **Dòng 2–5 (`Headers`):**
    - Khai báo kiểu dữ liệu JSON kèm bảng mã UTF-8, cấm lưu bộ nhớ tạm (`Cache-Control: no-store`) và cấm trình duyệt tự đoán định dạng tệp (`X-Content-Type-Options: nosniff`).
  - **Dòng trống cùng `Body`:**
    - Dữ liệu đơn hàng mới trả cho frontend hiển thị.
- **Phân loại HTTP Methods cùng ví dụ lỗi thiết kế:**
  - **Safe methods (`GET`, `HEAD`, `OPTIONS`):**
    - Chỉ đọc dữ liệu hoặc hỏi server hỗ trợ tùy chọn nào, không được phép làm thay đổi dữ liệu trên hệ thống.
    - **Ví dụ thực tế nếu thiết kế sai:**
      - Giả sử backend tạo endpoint xóa tài khoản bằng `GET /api/delete-account?id=5`.
      - Kẻ tấn công chỉ cần chèn thẻ `<img src="https://app.example.com/api/delete-account?id=5">` vào một bài viết hoặc bình luận.
      - Ngay khi nạn nhân đang đăng nhập mở bài viết đó, trình duyệt tự động gửi request `GET` để tải hình ảnh và xóa sạch tài khoản nạn nhân.
  - **Idempotent methods (`PUT`, `DELETE`, cùng nhóm Safe):**
    - **Idempotent** *(lũy đẳng)* nghĩa là nếu mạng chập chờn khiến client gửi lặp lại cùng một request nhiều lần, trạng thái cuối cùng trên server vẫn giống hệt như gọi 1 lần.
    - Ví dụ cụ thể: gửi `DELETE /api/cart/items/9` một lần hay ba lần liên tiếp thì món hàng số 9 trong giỏ đều kết thúc ở trạng thái đã xóa.
  - **Non-safe cùng non-idempotent (`POST`, `PATCH` tùy thiết kế):**
    - Tạo bản ghi mới hoặc kích hoạt giao dịch làm thay đổi dữ liệu (như tạo đơn hàng, chuyển tiền), nên bắt buộc đi kèm kiểm tra phân quyền chặt cùng cơ chế chống gửi trùng.
- **Phân biệt 3 mã trạng thái bảo mật hay bị nhầm:**
  - `401 Unauthorized`:
    - Server **chưa biết bạn là ai** vì thiếu token, cookie hết hạn hoặc chữ ký không hợp lệ (ví dụ gọi `GET /api/profile` khi chưa đăng nhập).
  - `403 Forbidden`:
    - Server **đã biết bạn là ai**, nhưng tài khoản đó **không đủ quyền** thực hiện hành động yêu cầu (ví dụ tài khoản khách hàng cố mở `GET /api/admin/users`).
  - `405 Method Not Allowed`:
    - Đường dẫn có tồn tại nhưng không cho phép dùng HTTP method vừa gửi, đồng thời cần trả kèm header `Allow` liệt kê các method hợp lệ (ví dụ gửi `GET` vào endpoint chỉ nhận `POST`).

### 2.2 Tiến hóa phiên bản HTTP

- **Vấn đề cần giải quyết:**
  - Một trang web hiện đại cần tải hàng chục tệp CSS, JavaScript, ảnh cùng dữ liệu API ngay khi người dùng mở trang.
  - Các phiên bản HTTP phát triển để tải song song nhanh hơn, nhưng khi hệ thống pha trộn phiên bản mới ở lớp ngoài với phiên bản cũ ở lớp trong thì lỗi lệch ranh giới gói tin dễ xuất hiện.
- **HTTP/1.1 (`RFC 9112`):**
  - Gửi thông điệp dạng văn bản nối tiếp nhau trên cùng một kết nối TCP được giữ mở (`keep-alive`), trong đó request sau phải chờ request trước hoàn tất.
  - Để server biết chính xác điểm kết thúc body của từng request, HTTP/1.1 dùng 1 trong 2 cách:
    - **Cách 1 — Báo tổng số byte cố định bằng `Content-Length`:**

      ```http
      POST /api/note HTTP/1.1
      Host: app.example.com
      Content-Length: 17

      {"status":"paid"}
      ```

      - Server đọc đúng 17 byte sau dòng trống rồi kết thúc request.
    - **Cách 2 — Chia nhỏ từng mảnh bằng `Transfer-Encoding: chunked`:**

      ```http
      POST /api/note HTTP/1.1
      Host: app.example.com
      Transfer-Encoding: chunked

      b
      {"status":"
      6
      paid"}
      0
      ```

      - Trước mỗi mảnh dữ liệu có 1 dòng ghi độ dài mảnh đó theo hệ thập lục phân (`b` bằng 11 byte, `6` bằng 6 byte), và dòng `0` kèm dòng trống kết thúc báo hiệu toàn bộ body đã hết.
- **HTTP/2 (`RFC 9113`):**
  - Giải quyết tình trạng xếp hàng chờ nhau của HTTP/1.1 bằng 3 cải tiến chính:
    - **Binary framing *(đóng khung nhị phân)*:**
      - Cắt thông điệp thành các khung nhị phân có ghi sẵn kích thước chính xác ngay đầu khung thay vì dùng văn bản thuần tự dò dòng trống.
    - **Multiplexing *(ghép kênh)*:**
      - Cho phép gửi song song nhiều request tải ảnh, JS, API trên cùng một kết nối TCP mà không phải chờ nhau xong từng cái.
    - **HPACK:**
      - Nén các HTTP header lặp lại giữa các request (như `Cookie`, `User-Agent`) để giảm dung lượng đường truyền.
  - **Rủi ro thực tế — Lỗi downgrade `H2.CL`:**
    - Kết nối HTTP/2 thuần có độ dài khung rõ ràng nên không mơ hồ.
    - Tuy nhiên, CDN hoặc Load Balancer bên ngoài thường nhận **HTTP/2** từ trình duyệt rồi dịch ngược (**downgrade**) thành **HTTP/1.1** để gửi tới backend cũ bên trong.
    - Nếu kẻ tấn công gửi request HTTP/2 kèm header `Content-Length` khai sai độ dài và CDN không kiểm tra đối chiếu mà chép nguyên giá trị sai đó vào gói HTTP/1.1 gửi cho backend, hai tầng sẽ cắt gói tin ở hai vị trí khác nhau (gọi là lỗi **H2.CL**).
- **HTTP/3 (`RFC 9114`):**
  - **Vấn đề cần giải quyết:**
    - Ở HTTP/2, dù nhiều file chạy song song nhưng vẫn đi chung một kết nối TCP.
    - Nếu mạng di động rớt 1 gói tin của tấm ảnh số 1, tầng TCP buộc cả kết nối dừng lại chờ gửi lại gói đó, làm file JavaScript số 2 cũng bị đứng theo (gọi là **head-of-line blocking** — tắc nghẽn đầu hàng).
  - **Cách hoạt động:**
    - HTTP/3 chuyển sang chạy trên giao thức **QUIC** (xây trên nền UDP) và tích hợp sẵn **TLS 1.3** ngay trong lớp vận chuyển.
    - Mỗi luồng dữ liệu độc lập với nhau nên mất 1 gói của ảnh số 1 không làm dừng file JavaScript số 2.
    - Khi tầng CDN chạy HTTP/3 bên ngoài nhưng vẫn hạ cấp sang HTTP/1.1 vào backend nội bộ, lớp Edge vẫn bắt buộc chuẩn hóa chặt header.

### 2.3 Mã hóa truyền tải TLS 1.3

- **Vấn đề cần giải quyết:**
  - Giả sử bạn ngồi quán cà phê dùng Wi-Fi công cộng rồi đăng nhập vào `http://shop.example.com`.
  - Toàn bộ gói HTTP (gồm tên đăng nhập, mật khẩu, Cookie) đi qua router Wi-Fi ở dạng chữ đọc được ngay bằng mắt thường, nên chủ router có thể đọc trộm tài khoản hoặc sửa trang web trả về.
  - Khi chuyển sang `https://shop.example.com` dùng **TLS 1.3** (`RFC 8446`), toàn bộ gói HTTP bị mã hóa thành chuỗi byte vô nghĩa trước khi rời khỏi thiết bị của bạn.
- **5 cơ chế cốt lõi của TLS 1.3:**
  - **Bắt tay 1-RTT *(One Round-Trip Time)*:**
    - Trước khi gửi dữ liệu ứng dụng, trình duyệt cùng server phải bắt tay (**Handshake**) để xác minh chứng chỉ và tạo khóa phiên chung.
    - TLS 1.3 loại bỏ toàn bộ thuật toán cũ yếu (như RC4, 3DES, CBC, SHA-1) và gửi sẵn thông tin thỏa thuận khóa ngay trong gói chào đầu tiên nên chỉ tốn **1 lượt gửi–nhận (1-RTT)** thay vì 2 lượt như TLS 1.2.
  - **Forward Secrecy *(bảo mật chuyển tiếp)*:**
    - Mỗi phiên kết nối tạo một khóa tạm thời riêng, kết thúc phiên là hủy bỏ.
    - **Ví dụ cụ thể:**
      - Giả sử hôm nay kẻ nghe lén lưu lại toàn bộ dữ liệu HTTPS trên mạng, rồi sang năm sau hắn tấn công server lấy trộm được **private key** của chứng chỉ máy chủ.
      - Hắn vẫn **không thể giải mã** dữ liệu đã thu thập hôm nay vì khóa mã hóa của hôm nay chỉ tồn tại tạm thời trong phiên đó.
  - **AEAD *(Authenticated Encryption with Associated Data)*:**
    - Hiểu đơn giản là **mã hóa đi kèm mã kiểm tra toàn vẹn** (TLS 1.3 chỉ cho phép các bộ mã hóa loại này như `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`).
    - Nếu kẻ trung gian cố sửa lén dù chỉ 1 byte trong gói tin mã hóa, mã kiểm tra không khớp và server loại bỏ gói tin ngay lập tức.
  - **SNI *(Server Name Indication)* cùng ECH *(Encrypted Client Hello)*:**
    - Một máy chủ có thể chạy chung nhiều tên miền trên cùng một địa chỉ IP, nên ở TLS truyền thống gói chào đầu tiên `ClientHello` vẫn gửi tên miền đích (ví dụ `bank.example.com`) ở dạng chữ thường trong trường **SNI** để server chọn đúng chứng chỉ trả về.
    - Điều đó khiến nhà mạng hoặc bộ phát Wi-Fi vẫn biết bạn đang truy cập tên miền nào dù không đọc được nội dung bên trong.
    - Cơ chế **ECH** khắc phục bằng cách mã hóa luôn phần tên miền đích này nhờ khóa công khai phân phối qua bản ghi DNS `HTTPS`.
  - **Thỏa thuận khóa lai hậu lượng tử (`X25519MLKEM768`):**
    - Ngăn chiến thuật lưu trữ dữ liệu mã hóa hôm nay để chờ máy tính lượng tử mạnh trong tương lai giải mã (*harvest now, decrypt later*).
    - Theo chuẩn `RFC 10024` (ban hành tháng 08/2026), trình duyệt cùng server trộn khóa cổ điển (`X25519`) với khóa hậu lượng tử (`ML-KEM-768` thuộc NIST FIPS 203), buộc kẻ tấn công phải phá được đồng thời cả hai mới giải mã được dữ liệu.

```mermaid
sequenceDiagram
    participant Client as Browser / Client
    participant Server as Reverse Proxy / Server

    Client->>Server: 1. ClientHello (TLS 1.3, Cipher Suites, Key Share X25519MLKEM768)
    Server-->>Client: 2. ServerHello (Selected Cipher Suite, Server Key Share)
    Server-->>Client: 3. EncryptedExtensions, Certificate, CertificateVerify, Finished
    Note over Client,Server: Hoàn tất 1-RTT Handshake cùng khóa phiên AEAD (Forward Secrecy)
    Client->>Server: 4. Finished + HTTP Request được mã hóa
    Server-->>Client: 5. HTTP Response được mã hóa + Security Headers
```

### 2.4 Bộ HTTP Security Headers

- Bên cạnh mã hóa đường truyền, server cần gắn đồng bộ 7 nhóm Security Headers sau vào HTTP Response để hướng dẫn trình duyệt tự chặn các kỹ thuật tấn công phổ biến:
  1. `Strict-Transport-Security: max-age=63072000; includeSubDomains` (**HSTS**):
     - **Vấn đề nếu thiếu:**
       - Người dùng thường chỉ gõ `bank.example.com` thay vì gõ đủ `https://bank.example.com`, khiến trình duyệt gửi request `http://` đầu tiên để chờ server chuyển hướng sang HTTPS.
       - Trên Wi-Fi công cộng, kẻ trung gian chặn ngay gói `http://` đầu tiên đó để giữ nạn nhân ở kết nối không mã hóa (gọi là **SSL Stripping**).
     - **Ví dụ cụ thể:**
       - Lần đầu người dùng vào `https://bank.example.com`, server gửi header `Strict-Transport-Security: max-age=63072000; includeSubDomains`.
     - **Khi gắn header trình duyệt làm gì:**
       - Trình duyệt lưu chính sách này trong 2 năm (`63072000` giây) cho cả tên miền chính lẫn mọi subdomain (như `api.bank.example.com`).
       - Lần sau dù người dùng gõ `http://bank.example.com`, trình duyệt tự đổi sang `https://` ngay trên máy trước khi gửi gói tin ra mạng.
       - Chỉ gửi header này trên phản hồi HTTPS thật, và chỉ thêm `preload` khi chắc chắn mọi subdomain đều hỗ trợ HTTPS ổn định.
  2. `X-Content-Type-Options: nosniff`:
     - **Vấn đề nếu thiếu:**
       - Một số trình duyệt có tính năng **MIME sniffing** *(tự đọc vài dòng đầu nội dung tệp để đoán kiểu tệp thật thay vì tin header `Content-Type` server khai báo)*.
     - **Ví dụ cụ thể:**
       - Người dùng tải lên tệp `ghichu.txt` có nội dung là `<script>alert(1)</script>`.
       - Nếu server trả tệp với `Content-Type: text/plain` nhưng quên `nosniff`, trình duyệt có thể đoán nhầm tệp là HTML rồi chạy đoạn `<script>` ngay dưới tên miền của ứng dụng.
     - **Khi gắn header trình duyệt làm gì:**
       - Ép trình duyệt tuân thủ tuyệt đối kiểu `Content-Type` server khai báo (`text/plain`), chỉ hiển thị văn bản thuần chứ không chạy mã.
  3. `Referrer-Policy: strict-origin-when-cross-origin`:
     - **Vấn đề nếu thiếu:**
       - Khi người dùng bấm liên kết chuyển từ trang A sang trang B, trình duyệt tự gửi kèm header `Referer` báo cho trang B biết URL đầy đủ của trang A.
     - **Ví dụ cụ thể:**
       - Người dùng đang ở `https://app.example.com/reset?token=SECRET999` rồi bấm liên kết sang `https://partner.example.org/help`.
       - Nếu thiếu policy chặt, trình duyệt có thể gửi nguyên `Referer: https://app.example.com/reset?token=SECRET999`, làm lộ `SECRET999` thẳng vào log máy chủ bên ngoài.
     - **Khi gắn header trình duyệt làm gì:**
       - Giữ đầy đủ URL khi di chuyển trong cùng website, cắt sạch đường dẫn cùng tham số chỉ gửi `Referer: https://app.example.com/` khi đi sang trang HTTPS khác, và không gửi gì nếu chuyển xuống trang HTTP thường.
  4. `Permissions-Policy: camera=(), microphone=(), geolocation=()`:
     - **Vấn đề nếu thiếu:**
       - Một widget bên thứ ba hoặc khung quảng cáo nhúng qua `<iframe>` trên trang có thể lén gọi API trình duyệt để xin bật camera, micro hoặc lấy vị trí người dùng.
     - **Ví dụ cụ thể:**
       - Ứng dụng kế toán nhúng một khung hỗ trợ khách hàng bên thứ ba qua `<iframe>`, trong khi ứng dụng không hề có tính năng gọi video hay định vị.
     - **Khi gắn header trình duyệt làm gì:**
       - Cặp ngoặc rỗng `()` tắt hoàn toàn quyền truy cập camera, micro cùng định vị cho cả trang chính lẫn mọi iframe nhúng bên trong.
  5. `X-Frame-Options: DENY`:
     - **Vấn đề nếu thiếu:**
       - Kẻ tấn công nhúng trang web của bạn vào một `<iframe>` trong suốt trên trang độc hại rồi đặt nút chuyển tiền trùng khít vị trí nút giả mạo "Nhận quà" để lừa người dùng bấm nhầm (gọi là **Clickjacking**).
     - **Ví dụ cụ thể:**
       - Trang `https://promo.example.org` chèn `<iframe src="https://app.example.com/transfer"></iframe>`.
     - **Khi gắn header trình duyệt làm gì:**
       - Chặn hoàn toàn việc hiển thị trang bên trong mọi `<iframe>`.
       - Đây là header cũ giữ lại để tương thích trình duyệt đời cũ, còn trong ứng dụng hiện đại bắt buộc kết hợp chỉ thị `frame-ancestors 'none'` của `Content-Security-Policy` (học chi tiết ở `03_browser_security.md`).
  6. `Cache-Control: no-store`:
     - **Vấn đề nếu thiếu:**
       - Trình duyệt hoặc proxy dùng chung có thể lưu tạm phản hồi xuống ổ đĩa để tăng tốc tải trang.
     - **Ví dụ cụ thể:**
       - Người dùng xem trang thông tin cá nhân `/api/profile` trên máy tính công cộng rồi đăng xuất.
       - Nếu phản hồi bị lưu cache, người dùng máy ngay sau đó bấm nút Back vẫn xem lại được dữ liệu cá nhân vừa hiển thị.
     - **Khi gắn header trình duyệt làm gì:**
       - Cấm tuyệt đối cả trình duyệt lẫn proxy trung gian lưu bất kỳ bản sao nào của phản hồi nhạy cảm.
  7. `X-XSS-Protection: 0` cùng tắt `X-Powered-By`:
     - **Vấn đề nếu thiếu hoặc đặt sai:**
       - Bộ lọc **XSS** *(Cross-Site Scripting — chèn mã JavaScript độc hại)* cũ kích hoạt bằng `X-XSS-Protection: 1` từng bị kẻ tấn công lợi dụng để chặn có chọn lọc script hợp pháp hoặc dò dữ liệu chéo trang, nên các trình duyệt hiện đại đã gỡ bỏ hoàn toàn.
       - Header `X-Powered-By` (ví dụ `Express`) hay chuỗi phiên bản chi tiết trong `Server` tự động báo cho công cụ quét biết công nghệ cùng phiên bản dễ tìm lỗi CVE.
     - **Ví dụ cụ thể:**
       - Chạy `curl -I http://127.0.0.1:3101/` lập tức lộ `X-Powered-By: NodeJS-Custom-Demo/1.0`.
     - **Khi cấu hình đúng:**
       - Đặt `X-XSS-Protection: 0` theo khuyến nghị OWASP để tắt hẳn bộ lọc cũ (thay bằng CSP cùng **output encoding** *(mã hóa ký tự đặc biệt trước khi hiển thị)*), đồng thời tắt `X-Powered-By` (như `app.disable("x-powered-by")` trong Express) và ẩn phiên bản trong header `Server`.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Server cục bộ tại `http://127.0.0.1:3101` lấy trực tiếp header `X-Forwarded-Host` hoặc `Host` từ client để tạo đường dẫn đặt lại mật khẩu.
  - Endpoint trả tệp người dùng tải lên thiếu `X-Content-Type-Options: nosniff` cùng `Content-Disposition: attachment`.
  - Hệ thống có Reverse Proxy chuyển tiếp HTTP/1.1 vào Backend nhưng hai tầng dùng quy tắc khác nhau khi gặp request chứa cả `Content-Length` lẫn `Transfer-Encoding: chunked`.
- **Trình tự khai thác minh họa từng bước (trên sandbox cục bộ `127.0.0.1:3101`):**
  1. **Host Header Poisoning *(đầu độc liên kết đặt lại mật khẩu)*:**
     - **Bước 1:**
       - Kẻ tấn công biết email nạn nhân (`victim@example.com`) nên gửi request yêu cầu đặt lại mật khẩu kèm header giả mạo `X-Forwarded-Host`:

       ```bash
       curl -i -X POST http://127.0.0.1:3101/api/password-reset \
         -H "Content-Type: application/json" \
         -H "X-Forwarded-Host: attacker.example.com" \
         -d '{"email":"victim@example.com"}'
       ```

     - **Bước 2:**
       - Server lỗi ghép thẳng giá trị header đó thành liên kết `http://attacker.example.com/reset?token=8f2a...` rồi gửi vào email thật của nạn nhân.
     - **Bước 3:**
       - Nạn nhân thấy email đến từ hệ thống thật nên bấm vào liên kết, khiến trình duyệt gửi thẳng `token=8f2a...` sang máy chủ `attacker.example.com`.
       - Kẻ tấn công dùng chính token đó đặt mật khẩu mới và chiếm tài khoản.
  2. **MIME Sniffing trên tệp văn bản tải lên:**
     - **Bước 1:**
       - Kẻ tấn công tải lên tệp văn bản chứa thẻ HTML (`<html><body><h1>Demo Report</h1></body></html>`) và gửi đường dẫn `http://127.0.0.1:3101/api/files/report` cho nạn nhân.
     - **Bước 2:**
       - Server trả tệp với `Content-Type: text/plain` nhưng thiếu `X-Content-Type-Options: nosniff` và thiếu `Content-Disposition: attachment`.
     - **Bước 3:**
       - Trình duyệt hoặc trình xem nhúng có bật tự đoán định dạng hiểu nhầm nội dung là `text/html` rồi diễn giải thẻ HTML/script thay vì in chữ thuần.
  3. **HTTP Request Smuggling (`CL.TE`):**
     - Giả sử phía trước Backend HTTP/1.1 có một Reverse Proxy dùng chung kết nối TCP (`keep-alive`) cho nhiều người dùng.
     - Kẻ tấn công gửi gói tin HTTP thô chứa đồng thời `Content-Length` (59 byte tính theo chuẩn xuống dòng `CRLF`) cùng `Transfer-Encoding: chunked`:

       ```http
       POST / HTTP/1.1
       Host: 127.0.0.1:3101
       Content-Type: application/x-www-form-urlencoded
       Content-Length: 59
       Transfer-Encoding: chunked

       0

       GET /admin HTTP/1.1
       Host: 127.0.0.1:3101
       X-Ignore: a
       ```

     - **Bước 1 (Proxy tin `Content-Length`):**
       - Reverse Proxy đếm đủ 59 byte rồi đẩy trọn vẹn toàn bộ gói tin trên vào Backend như đúng 1 request duy nhất.
     - **Bước 2 (Backend tin `Transfer-Encoding: chunked`):**
       - Backend ưu tiên `chunked`, thấy ngay dòng `0` kèm dòng trống đầu tiên là đóng request thứ nhất.
       - Toàn bộ đoạn thừa phía sau (`GET /admin HTTP/1.1...`) nằm lại sẵn trong đường ống kết nối TCP.
     - **Bước 3 (Ghép vào request của nạn nhân kế tiếp):**
       - Khi người dùng hợp lệ kế tiếp gửi `GET /api/profile HTTP/1.1` (kèm Cookie của họ) đi chung kết nối đó, Backend nối thẳng request của nạn nhân vào sau `X-Ignore: a`.
       - Request của nạn nhân bị biến thành `GET /admin HTTP/1.1` gửi kèm Cookie nạn nhân, vượt qua luật chặn `/admin` ở tầng Proxy.
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - **Kiểm tra `Host` bằng `includes()` hoặc `startsWith()`:**
    - Nếu developer viết `if (host.includes("localhost"))` để lọc tên miền, kẻ tấn công chỉ cần gửi `Host: localhost.attacker.example.com`.
    - Chuỗi vẫn chứa chữ `"localhost"` nên vượt qua phép kiểm tra, nhưng liên kết sinh ra lại trỏ ra miền ngoài.
  - **Đã lọc `req.headers.host` nhưng vẫn ưu tiên đọc `X-Forwarded-Host`:**
    - Nếu ứng dụng nhận lưu lượng trực tiếp từ Internet (hoặc Reverse Proxy không xóa header cũ do client gửi), kẻ tấn công giữ nguyên `Host: 127.0.0.1:3101` hợp lệ nhưng tự chèn thêm `X-Forwarded-Host: attacker.example.com` để ghi đè tên miền.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import { json } from "node:stream/consumers";

const server = http.createServer(async (req, res) => {
  // Lỗi 1: Lộ thông tin công nghệ và thiếu toàn bộ HTTP Security Headers
  res.setHeader("X-Powered-By", "NodeJS-Custom-Demo/1.0");

  if (req.url === "/api/password-reset" && req.method === "POST") {
    const body = await json(req).catch(() => ({}));
    const token = crypto.randomBytes(16).toString("hex");

    // Lỗi 2: Tin trực tiếp X-Forwarded-Host / Host từ client để dựng URL
    const untrustedHost = req.headers["x-forwarded-host"] || req.headers.host;
    const resetLink = `http://${untrustedHost}/reset?token=${token}`;

    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ email: body?.email, resetLink }));
  }

  if (req.url === "/api/profile" && req.method === "GET") {
    // Lỗi 3: Dữ liệu nhạy cảm thiếu Cache-Control: no-store và charset
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ userId: "u-1001", email: "dev@example.com" }));
  }

  if (req.url === "/api/files/report" && req.method === "GET") {
    // Lỗi 4: Trả tệp người dùng thiếu nosniff và Content-Disposition: attachment
    res.writeHead(200, { "Content-Type": "text/plain" });
    return res.end("<html><body><h1>Demo Report</h1></body></html>");
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(3101, "127.0.0.1", () => {
  console.log("Vulnerable HTTP demo listening on http://127.0.0.1:3101");
});
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1:**
    - Server gửi `X-Powered-By` làm lộ công nghệ chạy phía sau và thiếu sạch 7 nhóm Security Headers (`HSTS`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options`, `CSP`, `X-XSS-Protection: 0`).
  - **Lỗi 2:**
    - Dòng `const untrustedHost = req.headers["x-forwarded-host"] || req.headers.host` lấy dữ liệu không tin cậy từ client ghép thẳng vào `resetLink`, gây lỗi Host Header Poisoning.
  - **Lỗi 3:**
    - Endpoint `/api/profile` trả dữ liệu cá nhân nhưng không có `Cache-Control: no-store` cùng `charset=utf-8`.
  - **Lỗi 4:**
    - Endpoint `/api/files/report` trả nội dung tệp người dùng có chứa thẻ HTML mà không có `X-Content-Type-Options: nosniff` và không ép tải xuống bằng `Content-Disposition: attachment`.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — chạy cục bộ tại `127.0.0.1:3101`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import { json } from "node:stream/consumers";

// Vá 1: Khóa cứng Host hợp lệ cùng URL gốc từ cấu hình server
const ALLOWED_HOSTS = new Set(["127.0.0.1:3101", "localhost:3101"]);
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || "http://127.0.0.1:3101";

// Vá 2: Bộ Security Headers tập trung (không gửi X-Powered-By)
// Production chỉ gửi HSTS trên HTTPS; demo cục bộ gắn sẵn để quan sát qua curl -i
const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "X-XSS-Protection": "0"
};

const sendJson = (res, status, data, extra = {}) => {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extra
  });
  res.end(JSON.stringify(data));
};

const server = http.createServer(async (req, res) => {
  // Vá 3: Chặn Host lạ theo allowlist, bỏ qua hoàn toàn X-Forwarded-Host từ client
  if (!ALLOWED_HOSTS.has((req.headers.host || "").toLowerCase())) {
    return sendJson(res, 400, { error: "Invalid Host header" });
  }
  const { pathname } = new URL(req.url || "/", PUBLIC_BASE_URL);

  if (pathname === "/api/password-reset") {
    if (req.method !== "POST") return sendJson(res, 405, { error: "Method not allowed" }, { Allow: "POST" });
    try {
      const body = await json(req);
      if (!body || typeof body !== "object" || Array.isArray(body)) return sendJson(res, 400, { error: "Invalid JSON body" });
      if (typeof body.email !== "string" || !body.email.trim().includes("@")) return sendJson(res, 400, { error: "Valid email is required" });
      // Vá 4: Dựng liên kết từ PUBLIC_BASE_URL cố định bằng API URL chuẩn
      const resetUrl = new URL("/reset", PUBLIC_BASE_URL);
      resetUrl.searchParams.set("token", crypto.randomBytes(32).toString("hex"));
      return sendJson(res, 200, { email: body.email.trim(), resetLink: resetUrl.toString() });
    } catch {
      return sendJson(res, 400, { error: "Invalid JSON body" });
    }
  }

  if (pathname === "/api/profile") {
    if (req.method !== "GET") return sendJson(res, 405, { error: "Method not allowed" }, { Allow: "GET" });
    return sendJson(res, 200, { userId: "u-1001", email: "dev@example.com" });
  }

  if (pathname === "/api/files/report") {
    if (req.method !== "GET") return sendJson(res, 405, { error: "Method not allowed" }, { Allow: "GET" });
    // Vá 5: Ép tải tệp xuống (attachment) kết hợp nosniff cùng charset rõ ràng
    res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Content-Disposition": 'attachment; filename="report.txt"', "Cache-Control": "no-store" });
    return res.end("<html><body><h1>Demo Report</h1></body></html>");
  }

  return sendJson(res, 404, { error: "Not found" });
});

server.listen(3101, "127.0.0.1", () => console.log("Hardened HTTP demo on http://127.0.0.1:3101"));
```

- **Giải thích thay đổi:**
  - **Chặn Host Header Poisoning:**
    - Đối chiếu chính xác `req.headers.host` với tập `ALLOWED_HOSTS`, bỏ qua hoàn toàn `X-Forwarded-Host` và luôn dựng `resetUrl` từ biến cấu hình cố định `PUBLIC_BASE_URL` (trên production đặt là `https://app.example.com`).
  - **Gắn tập trung bộ Security Headers:**
    - Mọi phản hồi đi qua `SECURITY_HEADERS` mang đủ 7 lớp bảo vệ và không gửi `X-Powered-By`.
    - Trên môi trường production chỉ gửi `Strict-Transport-Security` qua kết nối HTTPS vì trình duyệt bỏ qua HSTS trên HTTP thường, còn bản demo cục bộ gắn sẵn để kiểm tra trực tiếp bằng `curl -i`.
  - **Chặn MIME Sniffing cùng lưu cache nhầm:**
    - Phản hồi JSON luôn kèm `Content-Type: application/json; charset=utf-8` cùng `Cache-Control: no-store`.
    - Tệp người dùng tại `/api/files/report` gắn thêm `Content-Disposition: attachment; filename="report.txt"` kết hợp `nosniff` để ép trình duyệt tải về thay vì mở trực tiếp.
  - **Xử lý đầu vào cùng HTTP Method an toàn:**
    - Kiểm tra chắc chắn `body` đọc từ `json(req)` là plain object (từ chối `null`, mảng hoặc JSON sai cú pháp bằng mã `400`), mỗi endpoint trả `405 Method Not Allowed` kèm header `Allow` khi gửi sai phương thức.
    - Trong ứng dụng production cần bật thêm giới hạn kích thước body (như `express.json({ limit: "4kb" })` hoặc `client_max_body_size` trên Reverse Proxy).

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Dùng middleware tập trung gắn Security Headers (như `helmet` trong Express) và tắt `X-Powered-By`.
  - Không bao giờ lấy `Host`, `X-Forwarded-Host` hay `Origin` để tạo liên kết đặt lại mật khẩu, OAuth callback hay webhook, mà luôn đọc tên miền gốc từ biến cấu hình server.
  - Khai báo rõ `Content-Type` kèm `charset=utf-8`, đặt `Cache-Control: no-store` cho dữ liệu nhạy cảm và `Content-Disposition: attachment` cho tệp người dùng tải lên.
- **Tầng Edge:**
  - Chấm dứt kết nối bằng **TLS 1.3** hỗ trợ khóa lai hậu lượng tử `X25519MLKEM768`, tắt hoàn toàn TLS 1.0/1.1 và chỉ redirect HTTP sang HTTPS cho endpoint phục vụ trình duyệt.
  - Cấu hình Reverse Proxy / Load Balancer (Nginx, Envoy, AWS ALB, CloudFront) xóa toàn bộ header `X-Forwarded-*` đến từ Internet trước khi tự ghi giá trị tin cậy, đồng thời trả `400` nếu một request mang cả `Content-Length` lẫn `Transfer-Encoding` để chặn Request Smuggling.
  - Duy trì HTTP/2 xuyên suốt từ Edge vào Backend (end-to-end HTTP/2) để loại bỏ nguy cơ downgrade `H2.CL`.
- **Tầng Hạ tầng:**
  - Mã hóa cả kênh giao tiếp nội bộ giữa các microservice (TLS hoặc mTLS trong VPC/Service Mesh), không mặc định mạng nội bộ không bị nghe lén.
  - Tự động gia hạn chứng chỉ TLS (ACM, cert-manager) kèm cảnh báo sớm trước ngày hết hạn để tránh gián đoạn truy cập khi đã bật HSTS thời hạn dài.
- **Tầng CI/CD:**
  - Viết integration test gọi tự động các endpoint chính để kiểm tra đủ Security Headers, không lộ `X-Powered-By` và từ chối `Host` lạ với mã `400`.
  - Dùng Semgrep phát hiện mẫu code đọc `req.headers["x-forwarded-host"]` đưa vào URL, kết hợp OWASP ZAP hoặc `testssl.sh` rà soát cấu hình TLS trên staging.

## 7. Checklist kiểm tra

- **TLS 1.3 cùng bộ mã hóa mạnh (`ASVS 5.0 V12.1.1`, `V12.1.2`, `V12.2`):**
  - Endpoint công khai chỉ cho phép TLS 1.2 trở lên (ưu tiên TLS 1.3 dùng AEAD, Forward Secrecy cùng khóa lai `X25519MLKEM768` khi hạ tầng hỗ trợ), tắt hoàn toàn SSL cùng TLS 1.0/1.1.
- **Bắt buộc HTTPS bằng HSTS (`ASVS 5.0 V3.4.1`, `V4.1.2`):**
  - Toàn bộ phản hồi HTTPS gắn `Strict-Transport-Security` với `max-age` tối thiểu 1 năm (khuyến nghị `63072000; includeSubDomains`), đồng thời chỉ tự động redirect HTTP sang HTTPS trên endpoint hướng trình duyệt.
- **Chống MIME Sniffing cùng `Content-Type` chính xác (`ASVS 5.0 V3.4.4`, `V4.1.1`):**
  - Mọi phản hồi có body khai báo rõ `Content-Type` kèm `charset=utf-8` và đi cùng `X-Content-Type-Options: nosniff`.
- **Chính sách `Referrer-Policy` an toàn (`ASVS 5.0 V3.4.5`):**
  - Gắn `Referrer-Policy: strict-origin-when-cross-origin` (hoặc `no-referrer`) nhằm tránh rò rỉ đường dẫn hay tham số bí mật khi điều hướng ra trang ngoài.
- **Chặn giả mạo `Host` cùng proxy headers (`ASVS 5.0 V4.1.3`):**
  - Reverse Proxy ghi đè toàn bộ `X-Forwarded-*` đến từ Internet, còn backend xác thực `Host` bằng allowlist cố định và không dùng header từ request để dựng liên kết nhạy cảm.
- **Giới hạn HTTP methods cùng kiểm soát cache (`ASVS 5.0 V4.1.4`, `V14.3.2`):**
  - Mỗi endpoint chỉ chấp nhận đúng HTTP method được thiết kế (trả `405` kèm header `Allow` cho method khác — `V4.1.4`) và đặt `Cache-Control: no-store` cho dữ liệu cá nhân hoặc phiên đăng nhập (`V14.3.2`).
- **Bảo vệ siêu dữ liệu TLS cùng lưu lượng nội bộ (`ASVS 5.0 V12.1.5`, `V12.3`):**
  - Mã hóa kênh giao tiếp giữa các dịch vụ nội bộ (TLS/mTLS) và đánh giá bật `ECH` ở tầng CDN/Edge cho hệ thống yêu cầu bảo mật cao.

### Tài liệu tham khảo

- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)
- [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 10024 — Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [CWE-319 — Cleartext Transmission of Sensitive Information](https://cwe.mitre.org/data/definitions/319.html)
- [CWE-444 — Inconsistent Interpretation of HTTP Requests](https://cwe.mitre.org/data/definitions/444.html)
- [CWE-693 — Protection Mechanism Failure](https://cwe.mitre.org/data/definitions/693.html)

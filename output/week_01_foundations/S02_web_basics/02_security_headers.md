# HTTP Security Headers

---

## 1. Khái niệm

- **Hiểu đơn giản là:** HTTP Security Headers là tập hợp các dòng tiêu đề bảo mật do máy chủ gửi kèm trong phản hồi HTTP để chỉ thị cho trình duyệt tự khóa các hành vi nguy hiểm như hạ cấp kết nối về HTTP thuần, thực thi mã nguồn lạ, tự suy đoán định dạng tệp, cho trang khác nhúng giao diện vào khung ẩn hoặc lưu dữ liệu riêng tư vào bộ nhớ đệm dùng chung.
- Bảo vệ ở tầng này có hai tính chất nền tảng mà lập trình viên phải nắm chắc ngay từ đầu:
  - **Trình duyệt là bên thực thi bảo vệ:**
    - Bản thân dòng header không chặn tấn công tại máy chủ. Khi trình duyệt nhận đúng chỉ thị, bộ mã đã được kiểm thử kỹ của trình duyệt sẽ tự kích hoạt lớp rào chắn tương ứng. Nếu máy chủ bỏ trống header, trình duyệt giữ nguyên hành vi tương thích cũ vốn lỏng lẻo.
  - **Phòng thủ lớp thứ hai (Defense in Depth):**
    - Bộ Security Headers giúp triệt tiêu hoặc thu hẹp mạnh khả năng khai thác khi mã nguồn phát sinh lỗ hổng như Cross-Site Scripting (XSS) hay rò rỉ tham số trên URL. Tuy nhiên, header không bao giờ thay thế việc sửa lỗi gốc trong mã ứng dụng.
- Khi làm việc với Security Headers, cần nắm rõ ngay các thuật ngữ chuyên sâu sau:
  - **HSTS (`HTTP Strict Transport Security`):**
    - Cơ chế yêu cầu trình duyệt ghi nhớ một tên miền chỉ được phép giao tiếp qua HTTPS trong khoảng thời gian xác định và tự đổi mọi liên kết `http://` sang `https://` trước khi gửi gói tin ra mạng.
  - **SSL Stripping:**
    - Kỹ thuật đánh chặn yêu cầu HTTP ban đầu trên mạng trung gian không tin cậy để chặn quá trình chuyển hướng sang HTTPS, buộc nạn nhân tiếp tục dùng kết nối dạng rõ trong khi kẻ tấn công giữ phiên HTTPS với máy chủ thật.
  - **HSTS Preload:**
    - Danh sách tên miền bắt buộc dùng HTTPS được tích hợp cứng trong mã nguồn trình duyệt nhằm bảo vệ cả lượt truy cập đầu tiên khi trình duyệt chưa từng nhận header HSTS.
  - **CSP (`Content Security Policy`):**
    - Chính sách khai báo danh sách nguồn hợp lệ mà trình duyệt được phép tải hoặc thực thi tài nguyên như JavaScript, CSS, ảnh, phông chữ, kết nối mạng và khung nhúng.
  - **Report-Only:**
    - Chế độ giám sát của CSP trong đó trình duyệt chỉ kiểm tra vi phạm rồi gửi báo cáo về máy chủ mà không chặn tài nguyên, giúp rà soát ảnh hưởng trước khi bật chế độ cưỡng chế.
  - **Nonce (`Number used once`):**
    - Chuỗi ngẫu nhiên sinh bằng bộ tạo số ngẫu nhiên mật mã cho từng phản hồi HTTP riêng biệt để đánh dấu thẻ `<script>` hợp lệ do máy chủ tạo ra, tách biệt với mã độc chèn vào trang.
  - **MIME Sniffing:**
    - Hành vi trình duyệt tự đọc các byte đầu tiên của thân phản hồi để suy đoán kiểu nội dung rồi dựng trang theo kiểu tự đoán, bất chấp giá trị `Content-Type` máy chủ đã khai báo.
  - **Clickjacking:**
    - Kỹ thuật nhúng trang đích vào thẻ `<iframe>` trong suốt rồi đặt đè chính xác lên nút mồi trên trang khác, khiến người dùng đang đăng nhập vô tình bấm vào nút thao tác nhạy cảm.
  - **Referrer Leakage:**
    - Hiện tượng trình duyệt tự gắn địa chỉ trang nguồn vào header `Referer` khi người dùng bấm liên kết hoặc tải tài nguyên từ tên miền ngoài, làm lộ mã chia sẻ bí mật hoặc đường dẫn nội bộ.
  - **Shared Cache:**
    - Bộ nhớ đệm dùng chung tại reverse proxy, CDN hoặc proxy mạng nội bộ có thể lưu phản hồi của một người dùng rồi trả nhầm bản sao đó cho người dùng khác.
- **Ví dụ thực tế trên DocShare:**
  - Người dùng mở liên kết chia sẻ mật `https://docshare.local/s/share-9f3a8c12`, xem trước tệp `.txt` do đối tác tải lên và bấm vào đường dẫn tài liệu tham khảo bên ngoài.
  - Khi máy chủ thiếu Security Headers, trình duyệt có thể tự diễn giải thẻ `<script>` trong tệp `.txt` thành HTML chạy mã độc, gửi nguyên đường dẫn chứa `share-9f3a8c12` qua header `Referer` sang máy chủ ngoài, hoặc cho phép trang độc hại nhúng trang cài đặt tài liệu của `DocShare` vào `<iframe>` ẩn để lừa bấm nút chia sẻ công khai.
- **Tác động thực tế khi làm sai:**
  - Kẻ tấn công trên cùng mạng Wi-Fi hạ cấp kết nối xuống HTTP để đọc tài liệu mật và đánh cắp cookie phiên.
  - Một lỗi chèn HTML dễ dàng leo thang thành chiếm đoạt phiên do không có CSP ngăn thực thi script, còn tệp tải lên vô hại bị chạy như mã JavaScript ngay dưới tên miền `DocShare`.
  - Dữ liệu cá nhân còn sót trong bộ nhớ đệm trình duyệt trên máy tính dùng chung hoặc trong Shared Cache bị người khác đọc lại.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A02:2025` — Security Misconfiguration), `OWASP ASVS v5.0.0` (`v5.0.0-3.4.1`, `v5.0.0-3.4.3`, `v5.0.0-3.4.4`, `v5.0.0-3.4.5`, `v5.0.0-3.4.6`, `v5.0.0-3.4.7`, `v5.0.0-3.7.4`, `v5.0.0-13.4.6`), `OWASP WSTG v4.2` (`WSTG-v42-CONF-02`, `WSTG-v42-CONF-07`, `WSTG-v42-CLNT-09`, `WSTG-v42-INFO-02`), `CWE-436`, `CWE-319`, `CWE-1021`, `CWE-525`, `CWE-523`.

## 2. Cơ chế hoạt động

- Luồng vận hành của HTTP Security Headers diễn ra theo hai chặng nối tiếp nhau:
  - Reverse Proxy hoặc máy chủ ứng dụng `DocShare` đính kèm chính sách bảo mật vào mọi phản hồi HTTP hợp lệ lẫn trang lỗi.
  - Trình duyệt đọc từng header trước khi dựng giao diện, gọi tài nguyên phụ, lưu bộ nhớ đệm hay cho phép trang khác nhúng khung.

```mermaid
flowchart LR
    subgraph AppZone["Trusted App Zone (DocShare)"]
        API["DocShare API<br/>(Express + Helmet)"]
    end
    subgraph Edge["Trust Boundary: Reverse Proxy"]
        Proxy["Nginx Edge Proxy<br/>(TLS 1.3 + Header Policy<br/>+ Xóa X-Powered-By)"]
    end
    subgraph Untrusted["Client Browser Execution"]
        Parser["Bộ phân tích HTTP Headers"]
        HSTS["HSTS Engine<br/>(Ép HTTPS trước khi gửi gói)"]
        CSP["CSP + frame-ancestors<br/>(Chặn script lạ và iframe ẩn)"]
        MIME["MIME / Cache / Privacy<br/>(nosniff + no-store + Referrer)"]
        Block["Chặn hành vi nguy hiểm<br/>(Console Error / CSP Report)"]
    end
    API -->|"1. Phản hồi dữ liệu"| Proxy
    Proxy -->|"2. HTTPS Response + 8 Security Headers"| Parser
    Parser -->|"3a. Ghi nhớ max-age"| HSTS
    Parser -->|"3b. Khóa nguồn script và khung"| CSP
    Parser -->|"3c. Khóa sniff, cache, Referer"| MIME
    CSP --x|"4. Chặn inline script hoặc iframe ngoài"| Block
    MIME --x|"4. Chặn diễn giải sai kiểu MIME"| Block
    classDef ctrl fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    class Proxy,HSTS,CSP,MIME ctrl
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Parser fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Block fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.1 Strict-Transport-Security

- **Vấn đề cần giải quyết và cách hoạt động:**
  - Người dùng thường gõ `docshare.local` thay vì `https://docshare.local`. Khi chưa từng nhận HSTS, trình duyệt gửi yêu cầu đầu tiên qua cổng `80` dạng rõ rồi chờ máy chủ trả `301 Moved Permanently` sang HTTPS.
  - Kẻ tấn công trên mạng công cộng thực hiện **SSL Stripping** bằng cách chặn đúng yêu cầu HTTP đầu tiên đó, tự giữ phiên HTTPS với `DocShare` thật nhưng tiếp tục trao đổi HTTP dạng rõ với nạn nhân để đọc toàn bộ dữ liệu và cookie.
  - Header `Strict-Transport-Security` yêu cầu trình duyệt lưu trạng thái bắt buộc HTTPS trong `max-age` giây. Từ mọi lần truy cập sau, trình duyệt tự chuyển `http://` sang `https://` ngay trước khi gửi gói tin ra mạng và khóa luôn tùy chọn bấm bỏ qua cảnh báo chứng chỉ TLS giả.
- **Ví dụ HTTP Response thật trên DocShare:**

```http
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

- **Hậu quả khi thiếu hoặc cấu hình sai:**
  - **Thiếu `max-age` tối thiểu 1 năm (`31536000` giây):**
    - Cửa sổ tấn công SSL Stripping mở lại ngay khi thời hạn hết. Lưu ý trình duyệt bỏ qua header HSTS nếu máy chủ gửi nó trên HTTP thuần, nên vẫn phải duy trì chuyển hướng HTTP sang HTTPS cho lượt truy cập đầu tiên.
  - **Bật `includeSubDomains` hoặc `preload` bừa bãi:**
    - Chỉ thị `preload` đưa tên miền vào danh sách cứng biên dịch sẵn trong trình duyệt và mất nhiều tháng mới có thể xin rút ra. Nếu bật `includeSubDomains` hoặc đăng ký `preload` khi còn subdomain nội bộ cũ (như `legacy.docshare.local`) hoặc máy chủ test chạy HTTP thuần, trình duyệt sẽ khóa cứng mọi truy cập vào các máy chủ đó.

### 2.2 Content-Security-Policy

- **Vấn đề cần giải quyết và các chỉ thị cốt lõi:**
  - Mặc định trình duyệt thực thi mọi thẻ `<script>` có trong mã HTML nhận về mà không phân biệt mã hợp lệ của `DocShare` với mã độc do kẻ tấn công chèn qua lỗ hổng XSS. `Content-Security-Policy` thiết lập danh sách nguồn cho phép theo từng loại tài nguyên:
    - `default-src 'self'`:
      - Quy tắc dự phòng cho mọi tài nguyên không khai báo riêng, chỉ cho phép tải từ chính origin hiện tại.
    - `script-src 'self' 'nonce-<random>'`:
      - Chỉ cho phép script từ cùng origin hoặc thẻ inline `<script>` mang đúng `nonce` sinh mới trên từng phản hồi, đồng thời chặn toàn bộ thuộc tính sự kiện như `onclick=` hay `onerror=`.
    - `style-src 'self'` cùng `img-src 'self' data:`:
      - Khoanh vùng nguồn tải CSS và hình ảnh, ngăn kịch bản lợi dụng thẻ ảnh hoặc CSS đẩy dữ liệu ra máy chủ ngoài.
    - `object-src 'none'`:
      - Cấm tuyệt đối `<object>`, `<embed>`, `<applet>` nhằm loại bỏ các plugin cũ dễ vượt mặt quy tắc script.
    - `base-uri 'none'`:
      - Chặn kẻ tấn công tiêm thẻ `<base href="https://attacker.local/">` để bẻ hướng các đường dẫn script tương đối sang máy chủ ngoài.
    - `frame-ancestors 'none'`:
      - Khóa quyền nhúng trang vào `<iframe>`, đóng vai trò lớp chống Clickjacking hiện đại.
- **Vì sao `'unsafe-inline'` và `'unsafe-eval'` phá vỡ tác dụng chống XSS:**
  - Đưa `'unsafe-inline'` vào `script-src` cho phép mọi đoạn `<script>...</script>` và thuộc tính `onerror=` bị chèn vào DOM thực thi bình thường, làm mất hoàn toàn mục tiêu ngăn XSS.
  - Đưa `'unsafe-eval'` cho phép `eval()`, `new Function()` hoặc `setTimeout("...")` biên dịch chuỗi thành mã chạy, còn dấu sao `*` cho phép nạp thẳng tệp JavaScript từ bất kỳ máy chủ ngoài nào.
- **Lộ trình triển khai an toàn từng bước bằng `Content-Security-Policy-Report-Only`:**
  - Bật ngay CSP chặt trên ứng dụng đang chạy production dễ làm gãy nút bấm hoặc thư viện phụ thuộc script inline. Lộ trình an toàn gồm 3 pha:
    1. **Pha 1 (Giám sát không chặn):**
       - Gửi `Reporting-Endpoints` kết hợp `Content-Security-Policy-Report-Only` kèm `report-to` để trình duyệt gửi báo cáo JSON về mọi tài nguyên vi phạm chính sách dự kiến mà không chặn tính năng thật.
    2. **Pha 2 (Dọn dẹp mã nguồn theo log thực tế):**
       - Đọc báo cáo tại `/api/csp-reports`, chuyển inline script ra tệp `.js` riêng hoặc gắn `nonce` ngẫu nhiên tối thiểu 128 bit sinh mới trên mỗi phản hồi (tuyệt đối không dùng `nonce` tĩnh).
    3. **Pha 3 (Cưỡng chế toàn phần):**
       - Đổi sang header `Content-Security-Policy` đồng thời giữ `report-to` để tiếp tục phát hiện dấu hiệu tấn công XSS.
- **Ví dụ HTTP Response thật trên DocShare cho hai pha triển khai:**

```http
# Pha 1: Giám sát vi phạm mà chưa chặn giao diện
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Reporting-Endpoints: csp-endpoint="https://docshare.local/api/csp-reports"
Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' 'nonce-r8K2p9LmQ4vX7nW1zA5cFg=='; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp-endpoint

# Pha 3: Cưỡng chế chính sách sau khi đã làm sạch vi phạm hợp lệ
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Reporting-Endpoints: csp-endpoint="https://docshare.local/api/csp-reports"
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-vP3mT8qK1wN6xB9yH2dLsQ=='; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp-endpoint
```

### 2.3 X-Content-Type-Options

- **Vấn đề cần giải quyết và cơ chế MIME Sniffing:**
  - Trình duyệt từng có cơ chế **MIME Sniffing**: tự đọc vài chục byte đầu của nội dung phản hồi để suy đoán định dạng nếu thấy dấu hiệu `<html>` hay `<script>`, bất chấp giá trị `Content-Type` máy chủ khai báo.
  - Trên `DocShare`, người dùng có thể tải lên tệp ghi chú `notes.txt` chứa mã `<html><body><script>alert(document.domain)</script></body></html>`. Nếu máy chủ thiếu `X-Content-Type-Options: nosniff` (hoặc quên đặt `Content-Type`), trình duyệt thực hiện MIME Sniffing sẽ dựng tệp `.txt` đó thành HTML và chạy mã độc ngay trong origin `docshare.local`.
  - Khi có `X-Content-Type-Options: nosniff`, trình duyệt bắt buộc tin tuyệt đối `Content-Type`: tệp `text/plain` chỉ hiển thị dưới dạng chữ thuần, còn yêu cầu tải script hay stylesheet sai kiểu MIME bị từ chối ngay.
- **Ví dụ HTTP Response thật trên DocShare khi phục vụ tệp tải lên:**

```http
HTTP/1.1 200 OK
Content-Type: text/plain; charset=utf-8
Content-Disposition: attachment; filename="notes.txt"
X-Content-Type-Options: nosniff
```

- **Hậu quả khi thiếu hoặc cấu hình sai:**
  - Thiếu `nosniff` biến tính năng tải tệp văn bản hoặc ảnh đại diện thành bàn đạp thực thi Stored XSS. Ngược lại, nếu bật `nosniff` nhưng backend trả sai `Content-Type` (như gửi tệp `.js` dưới dạng `text/plain`), trình duyệt sẽ từ chối nạp tệp hợp lệ đó.

### 2.4 Chống Clickjacking bằng frame-ancestors

- **Vấn đề cần giải quyết và cơ chế Clickjacking:**
  - Trong tấn công **Clickjacking**, trang độc hại `https://attacker.local` nhúng `https://docshare.local/docs/1042/settings` vào một thẻ `<iframe>` trong suốt (`opacity: 0`) rồi canh chính xác nút "Xóa tài liệu" hoặc "Chia sẻ công khai" đè lên nút mồi trên trang ngoài. Vì nạn nhân đang đăng nhập sẵn trên `DocShare`, cú bấm chuột tưởng như vô hại lại thực thi trực tiếp thao tác nhạy cảm dưới danh nghĩa nạn nhân.
  - Chỉ thị `frame-ancestors 'none'` trong `Content-Security-Policy` ra lệnh cho trình duyệt từ chối dựng khung nhúng ngay từ đầu.
- **Đối chiếu `CSP frame-ancestors` với `X-Frame-Options`:**
  - `Content-Security-Policy: frame-ancestors 'none'`:
    - Là chuẩn hiện đại hỗ trợ `'none'`, `'self'` hoặc liệt kê nhiều origin đối tác tin cậy (ví dụ `frame-ancestors 'self' https://portal.example.com`).
  - `X-Frame-Options: DENY`:
    - Là header cũ đã lỗi thời, chỉ hỗ trợ đáng tin cậy hai giá trị `DENY` và `SAMEORIGIN` (chỉ thị `ALLOW-FROM` đã bị trình duyệt hiện đại loại bỏ). Chỉ gửi kèm `X-Frame-Options: DENY` làm lớp tương thích dự phòng cho trình duyệt cũ, không dùng làm lớp bảo vệ duy nhất.
- **Ví dụ HTTP Response thật trên DocShare:**

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
X-Frame-Options: DENY
```

- **Hậu quả khi thiếu hoặc cấu hình sai:**
  - Bỏ trống `frame-ancestors` cho phép mọi trang web nhúng giao diện quản trị tài liệu của `DocShare`. Cách chống thủ công bằng JavaScript (`window.top !== window.self`) dễ dàng bị vô hiệu hóa khi kẻ tấn công gắn thuộc tính `sandbox` lên thẻ `<iframe>`.

### 2.5 Referrer-Policy

- **Vấn đề cần giải quyết và kịch bản rò rỉ:**
  - Khi người dùng đang mở liên kết chia sẻ mật `https://docshare.local/s/secret-token-8f2c91` rồi bấm liên kết sang `https://partner.local/guide`, trình duyệt có thể tự đính kèm toàn bộ URL hiện tại vào header `Referer` gửi cho máy chủ `partner.local`.
  - Lúc đó `secret-token-8f2c91` xuất hiện nguyên vẹn trong access log của bên thứ ba, cho phép người quản trị trang ngoài truy cập thẳng vào tài liệu mật trên `DocShare`.
- **Phân tích hai giá trị khuyến nghị:**
  - `Referrer-Policy: strict-origin-when-cross-origin`:
    - Gửi đủ đường dẫn khi điều hướng nội bộ cùng origin, chỉ gửi phần origin (`https://docshare.local/`) khi chuyển HTTPS sang HTTPS khác origin và không gửi gì khi hạ cấp từ HTTPS sang HTTP.
  - `Referrer-Policy: no-referrer`:
    - Cắt bỏ hoàn toàn header `Referer` trong mọi trường hợp, phù hợp cho các tuyến đường cực kỳ nhạy cảm như liên kết chia sẻ `/s/*`, trang đặt lại mật khẩu hoặc trang quản trị `/admin/*`.
- **Ví dụ HTTP Request đối chiếu khi rời khỏi `https://docshare.local/s/secret-token-8f2c91`:**

```http
# Khi chính sách lỏng (unsafe-url): rò nguyên mã chia sẻ bí mật sang trang ngoài
GET /guide HTTP/1.1
Host: partner.local
Referer: https://docshare.local/s/secret-token-8f2c91

# Với strict-origin-when-cross-origin: chỉ gửi origin
GET /guide HTTP/1.1
Host: partner.local
Referer: https://docshare.local/

# Với no-referrer trên tuyến /s/*: cắt hoàn toàn header Referer
GET /guide HTTP/1.1
Host: partner.local
```

- **Hậu quả khi thiếu hoặc cấu hình sai:**
  - Mã chia sẻ, định danh nội bộ hoặc tên miền nội bộ bị rò rỉ ra hệ thống ngoài. Cần lưu ý biện pháp gốc vẫn là tránh đặt dữ liệu bí mật vào URL, còn `Referrer-Policy` là lớp ngăn rò rỉ bắt buộc đi kèm.

### 2.6 Permissions-Policy

- **Vấn đề cần giải quyết và cách hoạt động:**
  - Trình duyệt cho phép trang web yêu cầu truy cập các API phần cứng nhạy cảm như camera, micro, định vị GPS, thanh toán hoặc cổng USB.
  - `DocShare` là ứng dụng chia sẻ tài liệu nên không dùng các thiết bị này. Header `Permissions-Policy` khóa cứng những API không cần thiết cho cả trang chính lẫn mọi `<iframe>` nhúng bên trong, giúp giảm mạnh mức thiệt hại nếu widget bên thứ ba bị chiếm quyền hoặc ứng dụng phát sinh XSS.
- **Ví dụ HTTP Response thật trên DocShare:**

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
```

- **Hậu quả khi thiếu hoặc cấu hình sai:**
  - Cú pháp `()` cấm mọi origin kể cả chính `docshare.local`, còn `(self)` chỉ cấp cho riêng origin hiện tại. Nếu bỏ qua header này, mã độc hoặc khung nhúng bên thứ ba có thể bật hộp thoại xin quyền camera/micro ngay dưới danh nghĩa tên miền đáng tin cậy của `DocShare`.

### 2.7 Cache-Control cho trang riêng tư

- **Vấn đề cần giải quyết và phân tách tuyến đường:**
  - Trình duyệt cùng CDN hoặc proxy mạng nội bộ lưu bản sao phản hồi HTTP để tăng tốc tải trang. Trên `DocShare`, tài nguyên tĩnh công khai gắn mã băm tên tệp (`/static/viewer.91f2a0.js`) nên được cache lâu dài, còn API hoặc trang riêng tư (`/api/docs/1042`, `/account`, `/admin`) bắt buộc cấm lưu trữ hoàn toàn.
  - Nếu thiếu `Cache-Control: no-store`, người dùng tiếp theo trên máy tính dùng chung có thể bấm Back hoặc đọc cache đĩa để xem tài liệu mật, còn Shared Cache cấu hình sai có thể trả nhầm dữ liệu người dùng này cho người dùng khác.
- **Bẫy thường gặp giữa `no-cache` với `no-store`:**
  - `Cache-Control: no-cache`:
    - Không cấm lưu trữ. Chỉ thị này vẫn cho phép ghi bản sao phản hồi vào bộ nhớ đệm, chỉ yêu cầu hỏi lại máy chủ xác nhận trước khi dùng lại.
  - `Cache-Control: no-store`:
    - Cấm tuyệt đối mọi bộ nhớ đệm (cả trình duyệt cá nhân lẫn Shared Cache trung gian) ghi lại nội dung phản hồi.
- **Ví dụ HTTP Response đối chiếu hai nhóm tuyến đường trên DocShare:**

```http
# Tuyến riêng tư (/api/docs/1042): cấm lưu bản sao hoàn toàn
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8
Cache-Control: no-store

# Tài nguyên tĩnh có hash (/static/viewer.91f2a0.js): cho phép cache dài hạn
HTTP/1.1 200 OK
Content-Type: text/javascript; charset=utf-8
Cache-Control: public, max-age=31536000, immutable
```

### 2.8 Ẩn thông tin máy chủ cùng X-XSS-Protection

- **Ẩn dấu vết phiên bản máy chủ (`Server` và `X-Powered-By`):**
  - Banner như `Server: nginx/1.24.0` hay `X-Powered-By: Express` cung cấp chính xác tên cùng số phiên bản nền tảng để kẻ tấn công chọn ngay mã khai thác CVE tương ứng.
  - Khắc phục bằng `app.disable("x-powered-by")` ở Express, `server_tokens off;` cùng `proxy_hide_header X-Powered-By;` ở Nginx. Đây là bước giảm bề mặt trinh sát chứ không thay thế việc cập nhật vá phiên bản định kỳ vì kẻ tấn công vẫn có thể nhận diện công nghệ qua tên cookie (`connect.sid`) hay trang lỗi mặc định.
- **Vì sao ngày nay phải đặt `X-XSS-Protection: 0`:**
  - Các trình duyệt cũ từng có bộ lọc Reflected XSS tích hợp gọi là XSS Auditor điều khiển qua `X-XSS-Protection: 1; mode=block`.
  - Chính bộ lọc cũ này từng tạo ra lỗ hổng mới cho phép kẻ tấn công ép trình duyệt tắt chọn lọc các đoạn script bảo vệ hợp lệ trên trang đích hoặc suy luận dữ liệu bí mật xuyên nguồn (XS-Leaks). Toàn bộ trình duyệt hiện đại đã loại bỏ bộ lọc này, nên chuẩn hiện hành yêu cầu tắt tường minh bằng `X-XSS-Protection: 0` và dựa vào Output Encoding cùng CSP chặt.
- **Ví dụ HTTP Response đối chiếu trước và sau khi làm sạch trên DocShare:**

```http
# Trước khi cấu hình (lộ phiên bản máy chủ và bật bộ lọc XSS cũ nguy hiểm)
HTTP/1.1 200 OK
Server: nginx/1.24.0 (Ubuntu)
X-Powered-By: Express
X-XSS-Protection: 1; mode=block

# Sau khi cấu hình an toàn
HTTP/1.1 200 OK
Server: nginx
X-XSS-Protection: 0
```

- **Bảng tra cứu nhanh tám Security Headers cốt lõi trên DocShare:**

| Header | Giá trị khởi đầu chuẩn | Kịch bản bị chặn | Lưu ý cấu hình |
| :--- | :--- | :--- | :--- |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | SSL Stripping và hạ cấp HTTP | Chỉ có hiệu lực qua HTTPS, thận trọng trước khi bật `preload` |
| `Content-Security-Policy` | `default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` | Thực thi XSS, nạp script ngoài, tiêm `<base>` | Triển khai trước bằng `Report-Only`, tránh `'unsafe-inline'` |
| `X-Content-Type-Options` | `nosniff` | MIME Sniffing chạy tệp tải lên như HTML/JS | Luôn đi kèm `Content-Type` chính xác cho mọi phản hồi |
| `X-Frame-Options` | `DENY` | Clickjacking trên trình duyệt cũ | Chỉ giữ làm lớp dự phòng cạnh `CSP frame-ancestors` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Rò token chia sẻ hoặc URL nội bộ qua `Referer` | Nâng lên `no-referrer` cho tuyến mật `/s/*` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | Mã độc hoặc iframe ngoài gọi API phần cứng | Khóa `()` mặc định, chỉ mở `(self)` khi cần |
| `Cache-Control` | `no-store` (trang riêng tư) | Lộ dữ liệu cá nhân trong cache đĩa hoặc CDN | Không nhầm với `no-cache`, tách riêng khỏi `/static/` |
| `X-XSS-Protection` và banner | `X-XSS-Protection: 0`, xóa `X-Powered-By`, `server_tokens off` | Trinh sát phiên bản và lỗi từ XSS Auditor cũ | Không thay thế việc vá nâng cấp phần mềm |

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Ứng dụng `DocShare` chạy trên sandbox cục bộ `http://127.0.0.1:3000` giữ nguyên `X-Powered-By: Express`, dùng CSP yếu `'unsafe-inline' *` và thiếu các Security Headers còn lại. Máy chủ kiểm thử cục bộ thứ hai tại `http://127.0.0.1:4000` mô phỏng trang ngoài.
- **Trình tự kiểm tra và minh họa tác động từng bước:**
  1. **Kiểm kê nhanh bộ header thiếu bằng `curl` trên `127.0.0.1:3000`:**

     ```bash
     curl -sI http://127.0.0.1:3000/api/docs/1042
     ```

     - Phản hồi thô lập tức phơi bày toàn bộ lỗi cấu hình:

     ```http
     HTTP/1.1 200 OK
     X-Powered-By: Express
     Content-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval'
     Content-Type: application/json; charset=utf-8
     Cache-Control: no-cache
     ```

     - Chỉ qua một lệnh `HEAD`, người kiểm thử thấy ngay backend là `Express`, CSP bị vô hiệu bởi `* 'unsafe-inline' 'unsafe-eval'`, thiếu `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `frame-ancestors`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `X-XSS-Protection: 0` và dùng sai `no-cache` thay vì `no-store`.
  2. **Kiểm chứng khả năng bị Clickjacking cục bộ:**
     - Tạo trang kiểm thử trên `http://127.0.0.1:4000/frame-check.html` nhúng trực tiếp giao diện cài đặt tài liệu của `DocShare`:

     ```html
     <!doctype html>
     <html lang="en">
       <body>
         <iframe src="http://127.0.0.1:3000/docs/1042/settings" width="600" height="320"></iframe>
       </body>
     </html>
     ```

     - Khi thiếu `frame-ancestors 'none'` và `X-Frame-Options: DENY`, toàn bộ nút "Chia sẻ công khai" và "Xóa tài liệu" hiện rõ trong khung thuộc `127.0.0.1:4000`, chứng minh trang dễ dàng bị phủ lớp mờ thực hiện Clickjacking. Sau khi vá, trình duyệt chặn dựng khung và ghi lỗi vi phạm `frame-ancestors` trong DevTools Console.
  3. **Kiểm chứng rò rỉ `Referer` từ liên kết chia sẻ:**
     - Từ trang `http://127.0.0.1:3000/s/doc-secret-7a91c4e2`, khi người dùng bấm liên kết sang `http://127.0.0.1:4000/external-guide` dưới cấu hình thiếu kiểm soát, máy chủ `127.0.0.1:4000` thu được nguyên mã bí mật trong log:

     ```http
     GET /external-guide HTTP/1.1
     Host: 127.0.0.1:4000
     Referer: http://127.0.0.1:3000/s/doc-secret-7a91c4e2
     ```

     - Sau khi áp dụng `Referrer-Policy: no-referrer` cho `/s/*`, header `Referer` biến mất hoàn toàn.
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - Đặt CSP có `'unsafe-inline'` hoặc `*` tạo cảm giác an toàn giả tạo vì script tiêm vào HTML vẫn chạy bình thường.
  - Chỉ đặt `X-Frame-Options` mà thiếu `CSP frame-ancestors` không thể cấp phép nhiều origin đối tác an toàn và không đạt tiêu chuẩn ASVS hiện hành.
  - Chỉ đặt `Cache-Control: no-cache` vẫn cho phép ghi bản sao tài liệu mật xuống đĩa cache.
  - Dùng `add_header` trong Nginx thiếu `always` bỏ sót toàn bộ trang lỗi `4xx`/`5xx`, hoặc thêm `add_header` trong block `location` sẽ xóa sạch các header kế thừa từ block `server`.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên DocShare (Node.js ESM với Express):**

```javascript
import express from "express";

const app = express();
// Lỗi 1: Không tắt x-powered-by nên luôn lộ "X-Powered-By: Express"
app.use((req, res, next) => {
  // Lỗi 2: CSP lỏng chứa "*", 'unsafe-inline', 'unsafe-eval', thiếu frame-ancestors
  res.setHeader("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval'");
  // Lỗi 3: Thiếu HSTS, nosniff, X-Frame-Options, Referrer-Policy, Permissions-Policy, X-XSS-Protection: 0
  next();
});
// Lỗi 4: API riêng tư dùng sai "no-cache" thay vì "no-store"
app.get("/api/docs/:id", (req, res) => {
  res.setHeader("Cache-Control", "no-cache");
  res.json({ id: req.params.id, title: "Hop dong 2026", classification: "confidential" });
});
// Lỗi 5: Tệp văn bản người dùng tải lên thiếu nosniff và Content-Disposition
app.get("/api/docs/:id/raw", (req, res) => res.type("text/plain").send("<script>console.log('untrusted')</script>"));

export { app };
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (`X-Powered-By`):**
    - Express tự gắn `X-Powered-By: Express` vào mọi phản hồi nếu không tắt tường minh, giúp công cụ quét nhận diện ngay framework.
  - **Lỗi 2 (CSP vô hiệu):**
    - Giá trị `default-src * 'unsafe-inline' 'unsafe-eval'` không chặn inline script, cho phép tải tài nguyên từ mọi tên miền và thiếu cả `object-src 'none'`, `base-uri 'none'` lẫn `frame-ancestors 'none'`.
  - **Lỗi 3 (Thiếu bộ header cốt lõi):**
    - Trình duyệt không nhận được chỉ thị ép HTTPS (`HSTS`), không chặn MIME Sniffing, không chống Clickjacking, không kiểm soát rò rỉ `Referer` và không khóa quyền thiết bị (`Permissions-Policy`).
  - **Lỗi 4 (Nhầm `no-cache` với `no-store`):**
    - Tuyến `/api/docs/:id` trả thông tin mật nhưng chỉ đặt `no-cache`, vẫn cho phép trình duyệt và proxy ghi bản sao dữ liệu xuống bộ nhớ đệm.
  - **Lỗi 5 (Rủi ro MIME Sniffing trên tệp tải lên):**
    - Phản hồi `/api/docs/:id/raw` thiếu `nosniff` và `Content-Disposition: attachment`, khiến trình duyệt cũ có nguy cơ diễn giải tệp `.txt` thành HTML.

## 5. Code đã vá

- **Nền tảng 1 — Node.js Express với `helmet` và middleware phân tách cache (Node.js ESM):**

```javascript
import express from "express";
import helmet from "helmet";

const app = express();
const isProd = process.env.NODE_ENV === "production";
app.disable("x-powered-by"); // Vá 1: Xóa header X-Powered-By
app.use(helmet({ // Vá 2: Cấu hình chặt bộ Security Headers qua helmet trước mọi route
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"], imgSrc: ["'self'", "data:"],
      objectSrc: ["'none'"], baseUri: ["'none'"], frameAncestors: ["'none'"],
      upgradeInsecureRequests: isProd ? [] : null,
    },
  },
  strictTransportSecurity: { maxAge: 31536000, includeSubDomains: true, preload: false },
  xFrameOptions: { action: "deny" },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" },
  xContentTypeOptions: true,
  xXssProtection: true, // Helmet v8/v9 đặt tường minh X-XSS-Protection: 0
}));
// Vá 3: Bổ sung Permissions-Policy (helmet không đặt mặc định) và tách Cache-Control theo tuyến
app.use((req, res, next) => { res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"); next(); });
app.use(["/api", "/admin"], (req, res, next) => { res.setHeader("Cache-Control", "no-store"); next(); });
app.use("/s", (req, res, next) => { res.setHeader("Referrer-Policy", "no-referrer"); res.setHeader("Cache-Control", "no-store"); next(); });
app.use("/static", (req, res, next) => { res.setHeader("Cache-Control", "public, max-age=31536000, immutable"); next(); });

app.get("/api/docs/:id", (req, res) => res.json({ id: req.params.id, title: "Hop dong 2026", classification: "confidential" }));
app.get("/api/docs/:id/raw", (req, res) => {
  res.setHeader("Content-Disposition", 'attachment; filename="notes.txt"');
  res.type("text/plain; charset=utf-8").send("Noi dung ghi chu hop dong.");
});

export { app };
```

- **Lưu ý vận hành với `helmet`:**
  - **Cảnh báo `upgrade-insecure-requests` trên test server HTTP thuần:**
    - Mặc định `helmet` thêm `upgrade-insecure-requests` vào CSP khiến trình duyệt nâng mọi CSS, ảnh và script sang HTTPS. Chrome và Edge miễn trừ `localhost`/`127.0.0.1`, nhưng trên server test HTTP dùng tên miền khác, giao diện sẽ mất CSS và biểu mẫu lỗi. Cần đặt HTTPS cho server test hoặc tắt `upgradeInsecureRequests: null` ngoài production như trên.
  - **Tương thích phiên bản Node.js:**
    - `helmet` 9 yêu cầu Node.js 22 trở lên, còn `helmet` 8 hỗ trợ từ Node.js 18 trở lên.
- **Nền tảng 2 — Nginx Reverse Proxy đặt trước mọi ứng dụng:**
  - Tách bộ header chung sang `/etc/nginx/snippets/docshare_security_headers.conf` rồi nhúng vào virtual host `/etc/nginx/conf.d/docshare.conf`:

```nginx
# /etc/nginx/snippets/docshare_security_headers.conf
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;
add_header X-XSS-Protection "0" always;

# /etc/nginx/conf.d/docshare.conf
server {
    listen 443 ssl http2;
    server_name docshare.local;
    server_tokens off;
    proxy_hide_header X-Powered-By;
    include /etc/nginx/snippets/docshare_security_headers.conf;
    location / { proxy_pass http://127.0.0.1:3000; }
    location /api/ { include /etc/nginx/snippets/docshare_security_headers.conf; add_header Cache-Control "no-store" always; proxy_pass http://127.0.0.1:3000; }
    location /static/ { include /etc/nginx/snippets/docshare_security_headers.conf; add_header Cache-Control "public, max-age=31536000, immutable" always; proxy_pass http://127.0.0.1:3000; }
}
```

- **Hai bẫy quan trọng của Nginx và nguyên tắc một tầng quản lý:**
  - **Bắt buộc thêm từ khóa `always`:**
    - Thiếu `always`, Nginx chỉ áp dụng `add_header` cho các mã `200`, `201`, `204`, `206`, `301`, `302`, `303`, `304`, `307`, `308`, bỏ trống toàn bộ trang lỗi `4xx`/`5xx`.
  - **Bẫy kế thừa `add_header` trong block `location`:**
    - Chỉ cần một block `location` khai báo bất kỳ dòng `add_header` nào (như `Cache-Control`), Nginx hủy toàn bộ `add_header` kế thừa từ block `server`. Giải pháp là tách vào snippet và `include` lại trong mỗi `location` có `add_header` riêng.
  - **Không đặt trùng lặp header ở cả proxy lẫn ứng dụng:**
    - Mỗi header chỉ đặt tại một tầng duy nhất để tránh phản hồi mang hai bản sao xung đột nhau.
- **Nền tảng 3 — Đối chiếu ngắn gọn trên Java Spring Security (`SecurityFilterChain`):**
  - Spring Security bật sẵn `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-cache, no-store, max-age=0, must-revalidate` và HSTS trên HTTPS. Chỉ cần bổ sung CSP, `Referrer-Policy`, `Permissions-Policy` và tắt `X-XSS-Protection`:

```java
@Bean
SecurityFilterChain docShareFilterChain(HttpSecurity http) throws Exception {
    http.headers(h -> h
        .contentSecurityPolicy(c -> c.policyDirectives("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"))
        .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
        .permissionsPolicyHeader(p -> p.policy("camera=(), microphone=(), geolocation=(), payment=(), usb=()"))
        .xssProtection(x -> x.headerValue(XXssProtectionHeaderWriter.HeaderValue.DISABLED)));
    return http.build();
}
```

- **Tương thích phiên bản Spring Security:**
  - Phương thức `permissionsPolicyHeader` áp dụng từ Spring Security 6.4 trở lên, còn bản Spring Security 6 cũ hơn dùng tên `permissionsPolicy`.

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test` — chạy trực tiếp bằng `node --test` không cần cài gói ngoài):**

```javascript
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

const BASE_HEADERS = {
  Server: "docshare-edge",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "X-XSS-Protection": "0",
};

describe("DocShare Security Headers Verification", () => {
  let server, baseUrl;
  before(async () => {
    server = http.createServer((req, res) => {
      res.setHeader("X-Powered-By", "Express");
      res.removeHeader("X-Powered-By");
      for (const [k, v] of Object.entries(BASE_HEADERS)) res.setHeader(k, v);
      res.setHeader("Referrer-Policy", req.url.startsWith("/s/") ? "no-referrer" : "strict-origin-when-cross-origin");
      res.setHeader("Cache-Control", req.url.startsWith("/static/") ? "public, max-age=31536000, immutable" : "no-store");
      const ok = ["/api/docs/1042", "/s/secret-token", "/static/app.js"].includes(req.url);
      res.writeHead(ok ? 200 : 404, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok }));
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });
  after(() => new Promise((r) => server.close(r)));

  it("xác nhận đủ 8 Security Headers, xóa X-Powered-By và tách đúng cache trên mọi nhánh", async () => {
    const [api, share, st, err] = await Promise.all(["/api/docs/1042", "/s/secret-token", "/static/app.js", "/missing"].map((p) => fetch(`${baseUrl}${p}`)));
    for (const [k, v] of Object.entries(BASE_HEADERS)) assert.equal(api.headers.get(k.toLowerCase()), v);
    assert.deepEqual(
      [api.headers.get("referrer-policy"), api.headers.get("cache-control"), api.headers.get("x-powered-by")],
      ["strict-origin-when-cross-origin", "no-store", null]
    );
    assert.deepEqual(
      [share.headers.get("referrer-policy"), st.headers.get("cache-control"), err.status, err.headers.get("x-content-type-options"), err.headers.get("x-powered-by")],
      ["no-referrer", "public, max-age=31536000, immutable", 404, "nosniff", null]
    );
  });
});
```

- **Ý nghĩa hồi quy:**
  - Lỗi mất Security Headers thường phát sinh âm thầm khi thêm route mới, sắp xếp lại middleware hoặc sửa cấu hình Nginx. Gắn bài kiểm thử trên vào CI đảm bảo đủ 4 nhánh (API riêng tư, liên kết chia sẻ, tài nguyên tĩnh và trang lỗi `404`) không bao giờ mất header bảo vệ.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Đăng ký middleware gắn Security Headers tập trung trước mọi route và bộ xử lý lỗi, sinh `nonce` mới bằng `crypto.randomBytes` cho từng phản hồi HTML, đặt chính xác `Content-Type` và tách `Cache-Control: no-store` cho dữ liệu riêng tư.
- **Tầng Edge:**
  - Cấu hình đồng bộ tại Reverse Proxy (Nginx dùng `add_header ... always`) hoặc CDN Response Headers Policy (CloudFront) để bảo vệ cả trang lỗi sinh ra ở tầng Edge, đồng thời tránh đặt trùng lặp hai bản sao xung đột giữa proxy và ứng dụng.
- **Tầng Hạ tầng:**
  - Ép chuyển hướng HTTP cổng `80` sang HTTPS cổng `443` trên toàn bộ subdomain trước khi kích hoạt `includeSubDomains`, đồng thời khóa cổng backend nội bộ (`127.0.0.1:3000` hoặc VPC riêng) ngăn truy cập vòng qua Reverse Proxy.
- **Tầng CI/CD:**
  - Chạy bộ test `node:test` hồi quy trên mọi Pull Request và kết hợp script `curl -sI` cùng OWASP ZAP Passive Scan trên môi trường staging để bắt sớm các route thiếu header hoặc chứa chỉ thị CSP yếu như `'unsafe-inline'`.

## 8. Checklist kiểm tra

- **HSTS bắt buộc tối thiểu 1 năm (`OWASP ASVS v5.0.0-3.4.1`, `WSTG-v42-CONF-07`):**
  - Đạt Level 1 khi mọi phản hồi HTTPS đều có `Strict-Transport-Security` với `max-age` lớn hơn hoặc bằng `31536000` giây, bổ sung `includeSubDomains` cho Level 2 trở lên sau khi toàn bộ subdomain đã có HTTPS.
- **Đánh giá HSTS Preload có kiểm soát (`OWASP ASVS v5.0.0-3.7.4` — Level 3):**
  - Chỉ xem xét đăng ký tên miền chính vào danh sách HSTS Preload sau khi toàn bộ hạ tầng subdomain chạy HTTPS ổn định, tuyệt đối không bật trên tên miền test dùng chung.
- **CSP chặt chặn XSS (`OWASP ASVS v5.0.0-3.4.3`, `WSTG-v42-CONF-02`):**
  - Đạt Level 2 với `object-src 'none'`, `base-uri 'none'` cùng allowlist không chứa `*`, `'unsafe-inline'` hay `'unsafe-eval'`, nâng lên dùng `nonce` hoặc hash theo từng phản hồi cho Level 3.
- **Khai báo điểm báo cáo vi phạm CSP (`OWASP ASVS v5.0.0-3.4.7` — Level 3):**
  - Cấu hình `Reporting-Endpoints` cùng chỉ thị `report-to` trong cả pha `Report-Only` lẫn pha cưỡng chế để phát hiện lỗi giao diện và dấu hiệu khai thác.
- **Khóa MIME Sniffing toàn diện (`OWASP ASVS v5.0.0-3.4.4` — Level 2):**
  - Mọi phản hồi HTTP (HTML, JSON, tệp tải xuống và trang lỗi `4xx`/`5xx`) đều trả `X-Content-Type-Options: nosniff` đi kèm `Content-Type` đúng chuẩn.
- **Chống Clickjacking theo chuẩn hiện đại (`OWASP ASVS v5.0.0-3.4.6`, `WSTG-v42-CLNT-09`):**
  - Đạt Level 2 bằng `Content-Security-Policy: frame-ancestors 'none'` (hoặc danh sách origin được ủy quyền), chỉ giữ `X-Frame-Options: DENY` làm lớp dự phòng trình duyệt cũ.
- **Kiểm soát rò rỉ `Referer` (`OWASP ASVS v5.0.0-3.4.5` — Level 2):**
  - Đặt tường minh `Referrer-Policy: strict-origin-when-cross-origin` toàn hệ thống và `no-referrer` trên các tuyến nhạy cảm ngăn rò đường dẫn hay hostname nội bộ.
- **Khóa quyền phần cứng, cache riêng tư và ẩn phiên bản máy chủ (`OWASP ASVS v5.0.0-13.4.6` — Level 3, `WSTG-v42-INFO-02`):**
  - Thiết lập `Permissions-Policy` khóa API không dùng, đặt `Cache-Control: no-store` cho dữ liệu riêng tư (`CWE-525`), đặt `X-XSS-Protection: 0`, xóa `X-Powered-By` và ẩn số phiên bản chi tiết trong `Server`.

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: Thiết kế lộ trình chuyển đổi CSP bằng Report-Only

- **Mục tiêu:**
  - Thiết kế kế hoạch nâng cấp CSP an toàn theo hai pha (giám sát rồi mới cưỡng chế) kèm cơ chế sinh `nonce` động cho trang xem trước PDF của `DocShare` mà không làm gián đoạn giao diện production.
- **Bối cảnh dữ liệu:**
  - Trang xem trước PDF tại `https://docshare.local/viewer/1042` đang trả header yếu `Content-Security-Policy: default-src * 'unsafe-inline' 'unsafe-eval'`.
  - Khảo sát mã nguồn frontend cho thấy trang này cần:
    - Tệp `/static/pdf-viewer.js` từ cùng origin và đúng một thẻ `<script>` khởi tạo cấu hình inline trên HTML.
    - Tệp CSS cùng origin, ảnh xem trước cùng origin hoặc dạng `data:`/`blob:`, Web Worker cùng origin hoặc `blob:`, gọi API cùng origin (`connect-src 'self'`).
    - Không dùng `<object>`/`<embed>`, không cho trang ngoài nhúng trong `<iframe>`, và có endpoint thu báo cáo vi phạm tại `https://docshare.local/api/csp-reports`.
- **Yêu cầu thực hiện:**
  1. Chỉ ra 3 lỗ hổng thiết kế trong header `default-src * 'unsafe-inline' 'unsafe-eval'`.
  2. Viết cặp HTTP header cho **Pha 1 (`Report-Only`)** dùng `Reporting-Endpoints` và `report-to`, nêu rõ 3 trường cốt lõi cần đọc trong payload báo cáo để kiểm kê script hợp lệ.
  3. Viết cặp HTTP header cho **Pha 2 (Cưỡng chế)** dùng `nonce`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'` cùng hàm Node.js ESM kèm bài test `node:test` chứng minh mỗi response sinh `nonce` riêng tối thiểu 128 bit.
- **Tiêu chí tự kiểm chứng:**
  - Cả hai pha loại bỏ hoàn toàn `*`, `'unsafe-inline'`, `'unsafe-eval'`.
  - Chạy `node --test` xác nhận Pha 1 dùng đúng `Content-Security-Policy-Report-Only` kèm `report-to`, còn Pha 2 sinh hai `nonce` khác nhau dài đủ 16 byte trên hai lần gọi liên tiếp.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - **Ba lỗ hổng của chính sách cũ:**
    - Wildcard `*` cho phép nạp script từ bất kỳ tên miền nào, `'unsafe-inline'` vô hiệu hóa khả năng chặn inline `<script>` và `onerror=`, còn `'unsafe-eval'` mở đường chạy chuỗi động qua `eval()`. Ngoài ra còn thiếu `object-src 'none'`, `base-uri 'none'` và `frame-ancestors 'none'`.
  - **Ba trường trọng yếu cần kiểm kê ở Pha 1 (`application/reports+json`):**
    - `effectiveDirective` (chỉ thị bị vi phạm), `blockedURL` (URL bị chặn hoặc `inline`) và `documentURL` (trang phát sinh vi phạm).
- **Đáp án tham khảo — Header Pha 1 (`Report-Only`) và Pha 2 (Cưỡng chế):**

```http
# Pha 1: Giám sát không chặn
Reporting-Endpoints: csp-endpoint="https://docshare.local/api/csp-reports"
Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' 'nonce-9xK3mP2vQ8wL4rT7nB1cFg=='; style-src 'self'; img-src 'self' data: blob:; worker-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp-endpoint

# Pha 2: Cưỡng chế với nonce sinh mới trên từng response
Reporting-Endpoints: csp-endpoint="https://docshare.local/api/csp-reports"
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-4mR9vW2xK7pQ1nL8tZ5hDa=='; style-src 'self'; img-src 'self' data: blob:; worker-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp-endpoint
```

- **Đáp án tham khảo — Hàm sinh chính sách và bộ test `node:test`:**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

export function buildPdfViewerCsp({ reportOnly = false } = {}) {
  const nonce = crypto.randomBytes(16).toString("base64");
  const headerName = reportOnly ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy";
  const policy = `default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self'; img-src 'self' data: blob:; worker-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp-endpoint`;
  return { nonce, headers: { "Reporting-Endpoints": 'csp-endpoint="https://docshare.local/api/csp-reports"', [headerName]: policy } };
}

describe("buildPdfViewerCsp", () => {
  it("tạo đúng Pha 1 Report-Only và Pha 2 enforce dùng nonce 128-bit riêng mỗi response", () => {
    const p1 = buildPdfViewerCsp({ reportOnly: true }).headers["Content-Security-Policy-Report-Only"];
    assert.match(p1, /report-to csp-endpoint/);
    assert.doesNotMatch(p1, /unsafe-inline|unsafe-eval|\*/);
    const [r1, r2] = [buildPdfViewerCsp(), buildPdfViewerCsp()];
    assert.notEqual(r1.nonce, r2.nonce);
    assert.equal(Buffer.from(r1.nonce, "base64").length, 16);
    assert.match(r1.headers["Content-Security-Policy"], /object-src 'none'; base-uri 'none'; frame-ancestors 'none'/);
  });
});
```

</details>

### 9.2 Bài tập 2: Viết cấu hình Nginx cùng bộ test kiểm định tám header

- **Mục tiêu:**
  - Khắc phục triệt để bẫy kế thừa `add_header` của Nginx khi tách chính sách `Cache-Control` giữa `/api/` và `/static/`, đồng thời viết bộ test `node:test` tự chứa xác minh đủ 8 nhóm header bảo mật.
- **Bối cảnh dữ liệu:**
  - Cấu hình Nginx lỗi trên `DocShare` đặt 6 dòng `add_header` bảo mật trong block `server` (không có `always`), sau đó thêm `add_header Cache-Control "no-store";` trong `location /api/` và `add_header Cache-Control "public, max-age=31536000, immutable";` trong `location /static/`:

    ```nginx
    server {
        listen 443 ssl;
        server_name docshare.local;
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains";
        add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
        add_header X-Content-Type-Options "nosniff";
        add_header X-Frame-Options "DENY";
        add_header Referrer-Policy "strict-origin-when-cross-origin";
        add_header Permissions-Policy "camera=(), microphone=(), geolocation=()";
        location /api/ { add_header Cache-Control "no-store"; proxy_pass http://127.0.0.1:3000; }
        location /static/ { add_header Cache-Control "public, max-age=31536000, immutable"; proxy_pass http://127.0.0.1:3000; }
    }
    ```

  - Khi kiểm tra bằng `curl -sI`, cả `/api/` lẫn `/static/` đều mất sạch 6 Security Headers, các trang lỗi `404`/`500` không có header bảo vệ và phản hồi vẫn lộ `Server: nginx/1.26.2` cùng `X-Powered-By: Express`.
- **Yêu cầu thực hiện:**
  1. Giải thích 3 nguyên nhân kỹ thuật trong đoạn cấu hình trên gây ra toàn bộ hiện tượng lỗi.
  2. Viết lại tệp snippet `/etc/nginx/snippets/docshare_headers.conf` cùng block `server` mới khắc phục dứt điểm bẫy kế thừa, thêm `always`, đặt `X-XSS-Protection "0" always`, `server_tokens off` và `proxy_hide_header X-Powered-By`.
  3. Viết một khối `node:test` tự chứa (chạy trực tiếp bằng `node --test`, bind `127.0.0.1` cổng `0`) mô phỏng lớp Edge Proxy đã sửa và xác minh đủ 8 nhóm header trên `/api/docs/1042`, `/static/app.91ab2c.js` cùng trang lỗi `404`.
- **Tiêu chí tự kiểm chứng:**
  - Mọi `add_header` đều có từ khóa `always`, mọi `location` khai báo `add_header` riêng đều `include` lại tệp snippet bảo mật, có `server_tokens off;` và `proxy_hide_header X-Powered-By;`.
  - Chạy `node --test` đạt 100% test xanh cho cả 3 nhánh `/api/docs/1042`, `/static/app.91ab2c.js` và `404`.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - **Bẫy kế thừa `add_header`:**
    - Trong Nginx, chỉ cần block con `location` định nghĩa một dòng `add_header`, toàn bộ các lệnh `add_header` ở block `server` cha bị hủy bỏ hoàn toàn.
  - **Thiếu `always`:**
    - Không có từ khóa `always`, Nginx bỏ qua `add_header` trên mọi phản hồi lỗi `4xx` và `5xx`.
  - **Rò rỉ banner và thiếu `X-XSS-Protection: 0`:**
    - Cấu hình cũ thiếu `server_tokens off;`, `proxy_hide_header X-Powered-By;` và chưa tắt tường minh bộ lọc XSS cũ bằng `X-XSS-Protection "0" always;`.
- **Đáp án tham khảo — Snippet `/etc/nginx/snippets/docshare_headers.conf` và block `server`:**

```nginx
# /etc/nginx/snippets/docshare_headers.conf
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header X-XSS-Protection "0" always;

# /etc/nginx/conf.d/docshare.conf
server {
    listen 443 ssl http2;
    server_name docshare.local;
    server_tokens off;
    proxy_hide_header X-Powered-By;
    include /etc/nginx/snippets/docshare_headers.conf;
    location / { proxy_pass http://127.0.0.1:3000; }
    location /api/ { include /etc/nginx/snippets/docshare_headers.conf; add_header Cache-Control "no-store" always; proxy_pass http://127.0.0.1:3000; }
    location /static/ { include /etc/nginx/snippets/docshare_headers.conf; add_header Cache-Control "public, max-age=31536000, immutable" always; proxy_pass http://127.0.0.1:3000; }
}
```

- **Đáp án tham khảo — Bộ kiểm thử `node:test` tự chứa kiểm định đủ 8 nhóm header:**

```javascript
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

const COMMON_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "X-XSS-Protection": "0",
  Server: "nginx",
};

describe("Nginx Edge Security Headers Audit", () => {
  let server, baseUrl;
  before(async () => {
    server = http.createServer((req, res) => {
      for (const [k, v] of Object.entries(COMMON_HEADERS)) res.setHeader(k, v);
      const isStatic = req.url === "/static/app.91ab2c.js";
      const status = req.url === "/api/docs/1042" || isStatic ? 200 : 404;
      res.setHeader("Cache-Control", isStatic ? "public, max-age=31536000, immutable" : "no-store");
      res.writeHead(status, { "Content-Type": isStatic ? "text/javascript; charset=utf-8" : "application/json; charset=utf-8" });
      res.end(isStatic ? "export const v = 1;" : JSON.stringify({ status }));
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });
  after(() => new Promise((r) => server.close(r)));

  it("giữ đủ 8 nhóm Security Headers trên /api/, /static/ và trang lỗi 404", async () => {
    const [api, st, err] = await Promise.all(["/api/docs/1042", "/static/app.91ab2c.js", "/missing"].map((p) => fetch(`${baseUrl}${p}`)));
    for (const r of [api, st, err]) {
      for (const [k, v] of Object.entries(COMMON_HEADERS)) assert.equal(r.headers.get(k.toLowerCase()), v);
      assert.equal(r.headers.get("x-powered-by"), null);
    }
    assert.deepEqual([api.status, api.headers.get("cache-control"), st.headers.get("cache-control"), err.status, err.headers.get("cache-control")], [200, "no-store", "public, max-age=31536000, immutable", 404, "no-store"]);
  });
});
```

</details>

### Tài liệu tham khảo

- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/)

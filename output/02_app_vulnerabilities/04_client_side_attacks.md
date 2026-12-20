# Tấn công phía Client

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Trình duyệt vừa biên dịch dữ liệu trả về thành giao diện và mã JavaScript, vừa tự động đính kèm cookie phiên vào từng request gửi lên server, nên mọi sai sót khi mã hóa đầu ra, xác minh nguồn gốc request, khóa nhúng khung hoặc hợp nhất đối tượng JavaScript đều cho phép thao túng hành vi dưới danh nghĩa người dùng hợp lệ.
- **Tấn công phía Client (Client-Side Attacks)** gồm 4 nhóm lỗ hổng nhắm vào ngữ cảnh thực thi của trình duyệt, cơ chế đính kèm thông tin phiên xác thực hoặc **prototype chain** *(chuỗi kế thừa nguyên mẫu dùng chung cho mọi đối tượng trong JavaScript và Node.js)*:
  - **Cross-Site Scripting (XSS):**
    - Dữ liệu người dùng chưa mã hóa hoặc chưa làm sạch bị trình duyệt diễn giải thành thẻ HTML hay mã JavaScript thực thi ngay trong trang web.
  - **Cross-Site Request Forgery (CSRF):**
    - Trang web bên ngoài ép trình duyệt của người dùng đang đăng nhập tự động gửi request thay đổi dữ liệu sang ứng dụng đích kèm theo cookie phiên hợp lệ.
  - **Clickjacking:**
    - Trang web bên ngoài nhúng giao diện ứng dụng đích vào khung `<iframe>` trong suốt rồi đặt nút mồi trùng vị trí để người dùng nhấp nhầm vào thao tác nhạy cảm.
  - **Prototype Pollution:**
    - Dữ liệu JSON hoặc tham số đầu vào chứa khóa đặc biệt ghi đè thuộc tính lên `Object.prototype`, làm thay đổi hành vi của các đối tượng khác trên trình duyệt hoặc toàn tiến trình Node.js.
- Bài học kế thừa trực tiếp nền tảng Same-Origin Policy, CORS, Strict CSP, Trusted Types cùng Fetch Metadata từ [03_browser_security.md](../01_web_foundation/03_browser_security.md) để phân tích sâu nguyên nhân phát sinh lỗ hổng ở tầng ứng dụng cùng cách vá trực tiếp trong mã nguồn.
- **Ví dụ thực tế nhanh:**
  - Người dùng nhập chuỗi tiểu sử `<b>Xin chao</b>` nhưng server nối thẳng vào HTML không mã hóa, khiến trình duyệt hiển thị chữ in đậm theo thẻ `<b>` thay vì in nguyên văn bản thuần.
  - Một trang ngoài âm thầm gửi form `POST /api/profile/bio` sang ứng dụng đích trong khi người dùng đang đăng nhập, và backend cập nhật tiểu sử ngay vì chỉ kiểm tra cookie mà thiếu `X-CSRF-Token`.
  - Một API gộp trực tiếp JSON `{"__proto__": {"themeOverride": true}}` vào đối tượng tùy chọn bằng hàm đệ quy, khiến một đối tượng rỗng mới tạo `{}` cũng tự động trả `true` khi đọc `{}.themeOverride`.
- **Tác động thực tế khi làm sai:**
  - Thực thi JavaScript trái phép ngay trong origin của ứng dụng đích để đọc dữ liệu hiển thị trên trang, lấy token lưu ở `localStorage` hoặc `sessionStorage` hay gọi API nhạy cảm thay mặt tài khoản đang đăng nhập.
  - Ép trình duyệt người dùng tự gửi yêu cầu thay đổi hồ sơ, cài đặt bảo mật hoặc kích hoạt thao tác ẩn dưới khung giao diện chồng lớp mà không cần biết mật khẩu.
  - Khi Prototype Pollution xảy ra trên ứng dụng frontend hoặc máy chủ Node.js, thuộc tính bị ghi đè trên `Object.prototype` có thể kích hoạt DOM XSS qua thư viện bên thứ ba, làm sai lệch nhánh kiểm tra phân quyền hoặc gây gián đoạn trên toàn tiến trình phục vụ.
- **Chuẩn tham chiếu:**
  - **XSS:**
    - `OWASP Top 10:2025` (`A05:2025` — Injection), `CWE-79`, `OWASP ASVS 5.0` (`V1.2.1`–`V1.2.3`, `V1.3.1`–`V1.3.2`, `V3.2.1`–`V3.2.3`, `V3.4.3` chỉ áp dụng cho chính sách CSP, `V3.4.4` cho `nosniff`), bổ trợ riêng **Trusted Types (W3C)** ở tầng trình duyệt cho DOM XSS (không thay thế `nonce` hoặc hash trong `V3.4.3`).
  - **CSRF:**
    - `OWASP Top 10:2025` (`A01:2025` — Broken Access Control), `CWE-352`, `OWASP ASVS 5.0` (`V3.5.1`–`V3.5.3`).
  - **Clickjacking:**
    - `OWASP Top 10:2025` (`A06:2025` — Insecure Design), `CWE-1021`, `OWASP ASVS 5.0` (`V3.4.6`, `V3.4.8`).
  - **Prototype Pollution:**
    - `CWE-1321`, `OWASP ASVS 5.0` (`V15.3.6`).

## 2. Cơ chế hoạt động

- Toàn bộ 4 nhóm lỗ hổng phía Client đều bắt nguồn từ việc dữ liệu hoặc yêu cầu không tin cậy đi qua ranh giới trình duyệt mà thiếu kiểm soát tương ứng theo đúng ngữ cảnh đích (`Source → Sanitizer → Sink`):
  - Với **XSS**, dữ liệu chưa mã hóa hoặc chưa sanitize đi vào trình phân tích HTML, thuộc tính URL, khối `<script>` hoặc DOM sink của trình duyệt.
  - Với **CSRF**, yêu cầu cross-site lợi dụng cookie tự động đính kèm đi vào endpoint thay đổi trạng thái không xác minh nguồn gốc hay anti-CSRF token.
  - Với **Clickjacking**, tài liệu HTML thiếu chính sách chống nhúng khung cho phép trang ngoài đặt giao diện ứng dụng vào `<iframe>` chồng lớp.
  - Với **Prototype Pollution**, khóa đặc biệt (`__proto__`, `constructor`, `prototype`) trong JSON hoặc query string lọt qua hàm gộp đệ quy để sửa thẳng `Object.prototype`.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (External Input / Cross-Site)"]
        Src["Untrusted Data / Cross-Site Request<br/>(Query, JSON Body, Framed UI)"]
    end

    subgraph Controls["Trust Boundary: AppSec Controls"]
        Enc["Context Encoding / DOMPurify<br/>(textContent, Safe URL Check)"]
        CsrfGuard["CSRF + Preflight Guard<br/>(Token, JSON Type, Sec-Fetch-Site)"]
        FrameGuard["Framing Policy<br/>(CSP frame-ancestors 'none')"]
        ProtoGuard["Safe Object Handling<br/>(Map / Set / Key Allowlist)"]
    end

    subgraph Sinks["Execution Context (Browser / Node.js)"]
        DomSink["HTML / DOM Render<br/>(Safe Text or Sanitized HTML)"]
        StateSink["State-Changing API<br/>(Verified Same-Origin Request)"]
        UiSink["Top-Level Document<br/>(Protected UI Layer)"]
        ObjSink["JS Object / Prototype Chain<br/>(Clean Object.prototype)"]
    end

    Src -->|"1. Output Data"| Enc
    Enc -->|"Đã mã hóa / làm sạch"| DomSink
    Src -->|"2. Mutation Request"| CsrfGuard
    CsrfGuard --x|"403 / 415 Thiếu Token hoặc sai Content-Type"| Src
    CsrfGuard -->|"Hợp lệ nguồn gốc"| StateSink
    Src -->|"3. Iframe Embed"| FrameGuard
    FrameGuard --x|"Trình duyệt chặn nhúng khung"| Src
    FrameGuard -->|"Chỉ render cửa sổ gốc"| UiSink
    Src -->|"4. Nested JSON Keys"| ProtoGuard
    ProtoGuard --x|"400 Chặn __proto__ / constructor"| Src
    ProtoGuard -->|"Chỉ ghi trường trong Allowlist"| ObjSink

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Controls fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Sinks fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Src fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Enc fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style CsrfGuard fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style FrameGuard fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style ProtoGuard fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style DomSink fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style StateSink fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style UiSink fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style ObjSink fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.1 Cross-Site Scripting

- **Vấn đề cần giải quyết:**
  - Trình duyệt sử dụng chung một luồng văn bản HTML để biểu diễn cả phần tử điều khiển (thẻ `<...>`, thuộc tính, khối `<script>`) lẫn dữ liệu hiển thị (tên, tiểu sử, liên kết của người dùng).
  - Nếu ứng dụng ghép trực tiếp dữ liệu chưa mã hóa hoặc chưa làm sạch vào tài liệu web, trình duyệt không phân biệt được ranh giới giữa văn bản người dùng nhập với mã thực thi, gây ra lỗi **Cross-Site Scripting (XSS)**.
- **Cách hoạt động từng bước:**
  - **Ba biến thể chính theo đường đi dữ liệu:**
    - **Reflected XSS:**
      - Dữ liệu từ HTTP request (như query parameter hoặc path) được server đưa thẳng vào HTTP response trả về ngay trong lượt đó mà không mã hóa đúng ngữ cảnh.
    - **Stored XSS:**
      - Dữ liệu không tin cậy (như tiểu sử cá nhân, bình luận, tên sản phẩm) được lưu trong cơ sở dữ liệu rồi kết xuất lại vào trang HTML mỗi khi người dùng khác truy cập, nên tự động kích hoạt trên mọi lượt xem trang.
    - **DOM-based XSS:**
      - Toàn bộ luồng từ `Source` đến `Sink` diễn ra trong mã JavaScript phía trình duyệt, trong khi tài liệu HTML gốc từ server không hề chứa dữ liệu lỗi.
      - Các **DOM Source** phổ biến gồm `window.location.search`, `window.location.hash`, `document.referrer`, `window.name`, dữ liệu nhận từ `window.addEventListener("message", ...)` hoặc trường văn bản trả về từ API JSON.
      - Các **DOM Sink** nguy hiểm gồm thuộc tính phân tích HTML (`element.innerHTML`, `element.outerHTML`, `insertAdjacentHTML()`, `document.write()`), thuộc tính nhận URL thực thi (`a.href`, `iframe.src`, `location.assign()`) và hàm biên dịch chuỗi thành mã (`eval()`, `new Function()`, `setTimeout(string)`).
      - Cần phòng tránh thêm **DOM Clobbering** *(hiện tượng phần tử HTML mang thuộc tính `id` hoặc `name` bị trình duyệt tự động ánh xạ thành thuộc tính toàn cục trên `window` hoặc `document`, làm ghi đè biến cấu hình chưa khai báo tường minh bằng `const`/`let` hoặc chưa kiểm tra kiểu dữ liệu chặt chẽ)*.
  - **Mã hóa đầu ra theo ngữ cảnh (Context-Aware Output Encoding):**
    - Một hàm thay thế ký tự đơn lẻ không thể bảo vệ mọi vị trí trong tài liệu web, nên phải áp dụng đúng quy tắc ứng với từng ngữ cảnh:
      - **Ngữ cảnh nội dung HTML (`HTML Element Body`):**
        - Chuyển tối thiểu 5 ký tự `&`, `<`, `>`, `"`, `'` thành **HTML entity** *(chuỗi ký hiệu đại diện giúp trình duyệt hiển thị đúng ký tự gốc mà không diễn giải thành thẻ HTML, gồm `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`)*, hoặc phía trình duyệt chỉ gán văn bản thuần qua `textContent` hay `document.createTextNode()`.
      - **Ngữ cảnh thuộc tính HTML (`HTML Attribute`):**
        - Luôn đặt giá trị thuộc tính trong dấu ngoặc kép hoặc ngoặc đơn kèm mã hóa ký tự đặc biệt.
        - Không nội suy dữ liệu người dùng vào thuộc tính chứa mã thực thi (như nhóm thuộc tính sự kiện `on*`) hay tên thẻ, tên thuộc tính động.
      - **Ngữ cảnh URL:**
        - Dùng `encodeURIComponent()` cho tham số query hoặc đoạn path.
        - Với liên kết người dùng cung cấp (`href`, `src`), phân tích cú pháp bằng `new URL(...)` rồi đối chiếu `url.protocol` với allowlist cố định (`https:`, `http:`, `mailto:`), từ chối hoàn toàn giao thức thực thi như `javascript:` hoặc `data:`.
      - **Ngữ cảnh JavaScript cùng JSON nhúng trong HTML:**
        - Hàm `JSON.stringify()` tiêu chuẩn không tự thoát ký tự `<` hay chuỗi đóng thẻ script.
        - Khi nhúng dữ liệu JSON vào `<script type="application/json">`, thoát `<`, `>`, `&`, `\u2028`, `\u2029` sang dạng Unicode escape (`\u003c`, `\u003e`, `\u0026`) rồi đọc lại phía client bằng `JSON.parse(el.textContent)`.
      - **Ngữ cảnh bắt buộc hỗ trợ Rich HTML:**
        - Không tự viết regex lọc thẻ HTML, mà dùng thư viện HTML sanitizer phân tích DOM chuẩn như `DOMPurify` kèm allowlist thẻ và thuộc tính cụ thể để hạn chế nguy cơ **Mutation XSS (mXSS)** *(lỗi phát sinh khi trình duyệt tự sửa cú pháp HTML lồng nhau lệch chuẩn, biến chuỗi vừa đi qua bộ lọc thành thẻ thực thi mới)*.
      - **Ngăn render sai ngữ cảnh cùng chính sách CSP:**
        - Phản hồi API JSON hoặc tệp người dùng tải lên luôn gắn đúng `Content-Type` kèm `X-Content-Type-Options: nosniff`, kết hợp `Content-Disposition: attachment` cho tệp tải xuống để trình duyệt không tự diễn giải thành `text/html`.
        - Tài liệu HTML áp đặt `Content-Security-Policy` dùng `nonce` hoặc hash, `object-src 'none'`, `base-uri 'none'`, đồng thời có thể bật bổ trợ riêng **Trusted Types (W3C)** ở tầng trình duyệt để khóa các DOM sink chống DOM XSS.
- **Ví dụ minh họa cụ thể:**
  - **Ví dụ 1 — Đối chiếu chuỗi vô hại trước và sau `escapeHtml`:**
    - Giả sử người dùng nhập tiểu sử: `<b>Xin chao</b>`.
    - **Chưa mã hóa (nối thẳng vào HTML):**

      ```html
      <p>Tieu su: <b>Xin chao</b></p>
      ```

      - Trình duyệt diễn giải `<b>` thành thẻ in đậm thay vì hiển thị chữ nguyên bản.
    - **Đã mã hóa bằng `escapeHtml` (chuyển sang HTML entity):**

      ```html
      <p>Tieu su: &lt;b&gt;Xin chao&lt;/b&gt;</p>
      ```

      - Trình duyệt in ra đúng chuỗi văn bản thuần `<b>Xin chao</b>` và không tạo thêm nút phần tử DOM nào.
  - **Ví dụ 2 — Đối chiếu kiểm tra giao thức URL bằng allowlist:**
    - Đầu vào `website` là `"javascript:void(0)"`:
      - `new URL("javascript:void(0)").protocol` trả về `"javascript:"`, không nằm trong allowlist `http:` hay `https:` nên hàm lọc trả `null` và từ chối lưu.
    - Đầu vào `website` là `"https://example.com/alice"`:
      - `new URL("https://example.com/alice").protocol` trả về `"https:"`, khớp allowlist nên được chấp nhận rồi mã hóa tiếp trước khi đưa vào thuộc tính `href`.

### 2.2 Cross-Site Request Forgery

- **Vấn đề cần giải quyết:**
  - Trình duyệt tự động gắn **Ambient Credentials** *(thông tin xác thực gắn sẵn theo ngữ cảnh như cookie phiên, chứng chỉ client hoặc HTTP Basic Auth mà trình duyệt tự đính kèm vào request gửi tới đúng tên miền đích)* bất kể request đó khởi phát từ trang web nào.
  - Như đã phân tích tại [03_browser_security.md](../01_web_foundation/03_browser_security.md), Same-Origin Policy chỉ ngăn trang ngoài đọc nội dung phản hồi chứ không chặn trình duyệt gửi các **Simple Request** (như biểu mẫu HTML `<form method="POST">` với `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain` hoặc điều hướng `GET`).
  - Khi backend chỉ kiểm tra cookie mà không xác minh nguồn gốc yêu cầu hay token chống giả mạo, trang web bên ngoài có thể ép trình duyệt người dùng đang đăng nhập tự động gửi request thay đổi dữ liệu (**CSRF**).
- **Cách hoạt động từng bước:**
  - **Giới hạn khi chỉ dựa vào cookie `SameSite=Lax`:**
    - Thuộc tính `SameSite=Lax` ngăn trình duyệt đính kèm cookie trong yêu cầu POST cross-site ngầm, nhưng vẫn đính kèm cookie trên các lượt điều hướng cấp cao dùng phương thức `GET`.
    - Vì vậy, mọi thao tác thay đổi trạng thái bắt buộc dùng phương thức không an toàn theo đặc tả HTTP (`POST`, `PUT`, `PATCH`, `DELETE`) thay vì `GET`.
    - Phạm vi `SameSite` cũng được tính theo **Site (`eTLD+1`)** chứ không theo **Origin**, nên nếu một subdomain cùng site (ví dụ `legacy.example.com`) bị lỗi XSS thì yêu cầu gửi sang `app.example.com` vẫn là same-site và vẫn đi kèm đủ cookie `SameSite=Lax` lẫn `SameSite=Strict`.
  - **Bốn cơ chế phòng thủ chuẩn phía server:**
    - **Synchronizer Token Pattern:**
      - Server sinh token ngẫu nhiên mật mã tối thiểu 128 bit (`crypto.randomBytes(32).toString("hex")`) gắn chặt với phiên đăng nhập phía server, sau đó yêu cầu client gửi kèm trong header tùy chỉnh (`X-CSRF-Token`) hoặc trường form ẩn rồi đối chiếu bằng `crypto.timingSafeEqual()`.
    - **Signed Double-Submit Cookie (cho kiến trúc stateless):**
      - Khi không lưu trạng thái phiên trên server, giá trị token phải được ký bằng HMAC-SHA256 ràng buộc với định danh phiên hợp lệ bằng khóa bí mật phía server thay vì so sánh trực tiếp cookie chưa ký (vốn có nguy cơ bị ghi đè từ subdomain).
    - **Ép chặt `Content-Type: application/json` để buộc CORS Preflight:**
      - Endpoint API nhận JSON kiểm tra nghiêm ngặt `Content-Type: application/json` (từ chối bằng mã `415 Unsupported Media Type` nếu nhận `text/plain` hoặc `application/x-www-form-urlencoded`), đồng thời yêu cầu header không nằm trong danh sách CORS-safelisted như `X-CSRF-Token`.
    - **Kiểm tra Fetch Metadata kết hợp `Origin`:**
      - Xác minh header `Sec-Fetch-Site` do trình duyệt gắn tự động (từ chối `cross-site` trên endpoint thay đổi trạng thái) đi kèm kiểm tra chính xác header `Origin` theo allowlist theo nguyên tắc fail-closed.
- **Ví dụ minh họa cụ thể:**
  - Giả sử một trang ngoài tại `http://example.org` gửi ngầm biểu mẫu sang server cục bộ trong khi người dùng đang giữ phiên hợp lệ:

  ```http
  POST /api/profile/bio HTTP/1.1
  Host: 127.0.0.1:3214
  Origin: http://example.org
  Sec-Fetch-Site: cross-site
  Content-Type: text/plain
  Cookie: session_id=demo-alice-session

  {"bio":"Updated from external form","website":"https://example.com"}
  ```

  - **Phân tích từng dòng trên gói tin trên:**
    - Trình duyệt tự động đính kèm `Cookie: session_id=demo-alice-session` (Ambient Credentials) dù trang `http://example.org` không đọc được giá trị cookie này.
    - Vì `Content-Type: text/plain` nằm trong nhóm Simple Request, trình duyệt gửi thẳng gói tin mà không chạy CORS preflight, nhưng đồng thời gửi kèm `Sec-Fetch-Site: cross-site`, `Origin: http://example.org` và hoàn toàn thiếu header `X-CSRF-Token`.
    - Backend lỗi chỉ kiểm tra cookie rồi gọi `JSON.parse()` trên chuỗi thân nên vẫn cập nhật hồ sơ thành công.
    - Backend đã vá từ chối ngay request này bằng mã `403` (do `Sec-Fetch-Site: cross-site`, sai `Origin`, thiếu `X-CSRF-Token`) và mã `415` (do `Content-Type` không phải `application/json`).

### 2.3 Clickjacking

- **Vấn đề cần giải quyết:**
  - Khi tài liệu HTML không khai báo chính sách cấm nhúng khung, trang web bên ngoài có thể đưa giao diện ứng dụng đích vào một thẻ `<iframe>` trong suốt rồi đặt nút bấm giả mạo khớp đúng tọa độ để đánh lừa người dùng nhấp nhầm vào thao tác nhạy cảm (**Clickjacking**, hay còn gọi là **UI Redressing** — *đánh tráo lớp giao diện bằng cách chồng đè khung hiển thị*).
- **Cách hoạt động từng bước:**
  - Người dùng đang duy trì phiên đăng nhập tại ứng dụng đích đồng thời truy cập một trang web bên ngoài.
  - Trang ngoài xếp lớp `<iframe>` trỏ tới trang chức năng nhạy cảm của ứng dụng đích ngay dưới nút bấm mà người dùng dự định nhấp, khiến thao tác nhấp chuột hợp lệ của người dùng kích hoạt hành động bên trong ứng dụng đích.
  - **Các lớp kiểm soát chống nhúng khung:**
    - **CSP `frame-ancestors`:**
      - Là biện pháp chuẩn chính cần đặt làm mặc định trên mọi phản hồi HTTP (`Content-Security-Policy: frame-ancestors 'none'`, hoặc chỉ liệt kê đúng danh sách origin tin cậy khi thực sự cần nhúng).
      - Chỉ thị này kiểm tra toàn bộ chuỗi tổ tiên (ancestors) của khung nhúng thay vì chỉ khung cha trực tiếp.
    - **Giới hạn của `X-Frame-Options`:**
      - Header `X-Frame-Options: DENY` hoặc `SAMEORIGIN` đã lỗi thời do không hỗ trợ khai báo danh sách nhiều origin tin cậy, chỉ nên giữ làm lớp dự phòng song song cho trình duyệt cũ.
    - **Giới hạn của Frame-Busting bằng JavaScript:**
      - Đoạn script kiểm tra `window.top !== window.self` phía client không đảm bảo an toàn vì trang nhúng có thể đặt `sandbox="allow-scripts allow-forms"` trên `<iframe>` để chặn quyền điều hướng cửa sổ cha trong khi vẫn cho phép tương tác bên trong khung.
    - **Lớp hỗ trợ từ Cookie cùng COOP:**
      - Cookie đặt `SameSite=Lax` hoặc `Strict` hạn chế trình duyệt đính kèm phiên đăng nhập trong ngữ cảnh khung cross-site, còn `Cross-Origin-Opener-Policy: same-origin` cô lập tham chiếu cửa sổ `window.opener` cho tài liệu HTML.
- **Ví dụ minh họa cụ thể:**
  - Phản hồi chuẩn của `GET /profile` gắn đồng thời CSP `frame-ancestors 'none'` cùng lớp dự phòng `X-Frame-Options: DENY`:

  ```http
  HTTP/1.1 200 OK
  Content-Type: text/html; charset=utf-8
  Content-Security-Policy: default-src 'self'; script-src 'nonce-9fK2...'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
  X-Frame-Options: DENY
  Cross-Origin-Opener-Policy: same-origin
  X-Content-Type-Options: nosniff
  ```

  - Khi trang ngoài chèn `<iframe src="http://127.0.0.1:3214/profile"></iframe>`, trình duyệt đọc chỉ thị `frame-ancestors 'none'` (và `X-Frame-Options: DENY` trên trình duyệt cũ) rồi chặn hoàn toàn việc hiển thị tài liệu trong khung, ngăn kịch bản phủ giao diện.

### 2.4 Prototype Pollution

- **Vấn đề cần giải quyết:**
  - Trong JavaScript và Node.js, mọi đối tượng thông thường (`{}`) đều kế thừa thuộc tính từ một nguyên mẫu dùng chung là `Object.prototype` thông qua **prototype chain** *(chuỗi kế thừa nguyên mẫu: khi mã nguồn đọc một thuộc tính chưa được định nghĩa trực tiếp trên đối tượng, JavaScript engine tự động tra cứu ngược lên các đối tượng nguyên mẫu cha cho tới `Object.prototype`)*.
  - Nếu ứng dụng cho phép gán đệ quy theo khóa động từ JSON hoặc query string do người dùng cung cấp (`target[key] = source[key]`), dữ liệu không tin cậy có thể thêm hoặc sửa thuộc tính trên `Object.prototype` (**Prototype Pollution**), làm ảnh hưởng dây chuyền tới mọi đối tượng khác trong toàn trang hoặc toàn bộ tiến trình Node.js.
- **Cách hoạt động từng bước:**
  - **Hai đường dẫn khóa làm thay đổi `Object.prototype`:**
    - **Khóa `__proto__`:**
      - Truy cập trực tiếp vào nguyên mẫu của đối tượng khi dùng như khóa gán trên đối tượng đích (`target["__proto__"]["themeOverride"] = true`).
    - **Cặp khóa `constructor` kết hợp `prototype`:**
      - Đường đi vòng qua `target["constructor"]["prototype"]["themeOverride"] = true` vẫn trỏ đúng tới `Object.prototype` ngay cả khi mã nguồn chỉ lọc riêng chuỗi `"__proto__"`.
  - **Các mẫu mã nguồn thường phát sinh lỗi:**
    - Hàm gộp đối tượng đệ quy *(recursive merge)*, hàm sao chép sâu *(deep clone)*, hàm gán giá trị theo chuỗi đường dẫn dấu chấm *(dot-path setter)* và bộ phân tích query string hỗ trợ khóa lồng nhau.
  - **Hai hướng ảnh hưởng trong ứng dụng thực tế:**
    - **Trên trình duyệt (Client-Side Prototype Pollution):**
      - Thuộc tính bị ô nhiễm trên `Object.prototype` trở thành giá trị mặc định cho các tùy chọn chưa khai báo trong thư viện giao diện hoặc bộ sanitizer — những đoạn mã sẵn có vô tình đọc thuộc tính kế thừa này được gọi là **gadget** *(đoạn mã hợp pháp có sẵn trong ứng dụng hoặc thư viện bên thứ ba bị tận dụng làm cầu nối biến dữ liệu ô nhiễm thành hành vi nguy hiểm như DOM XSS)*.
    - **Trên máy chủ Node.js (Server-Side Prototype Pollution):**
      - Do `Object.prototype` dùng chung trên toàn tiến trình Node.js, một yêu cầu gây ô nhiễm có thể ảnh hưởng tới mọi yêu cầu tiếp theo của các người dùng khác.
      - Hậu quả phổ biến gồm làm sai lệch biểu thức kiểm tra phân quyền không có sẵn trên đối tượng người dùng (ví dụ `if (profile.isAdmin)`), ghi đè tùy chọn mặc định trong thư viện HTTP/template hoặc làm thay đổi tham số môi trường truyền vào hàm hệ thống.
  - **Nguyên tắc phòng chống chuẩn:**
    - Ưu tiên sử dụng `Map()` hoặc `Set()` thay cho plain object literal khi lưu cặp khóa-giá trị lấy khóa từ đầu vào người dùng.
    - Khi cần dùng object, khởi tạo đối tượng không có nguyên mẫu bằng `Object.create(null)`, áp dụng schema allowlist chỉ sao chép đúng tập khóa hợp lệ và loại bỏ tuyệt đối `__proto__`, `constructor`, `prototype` kết hợp kiểm tra thuộc tính sở hữu bằng `Object.hasOwn()`.
    - Ở tầng runtime Node.js 24 LTS, có thể khởi chạy tiến trình kèm cờ `--disable-proto=delete` hoặc `--disable-proto=throw` để vô hiệu hóa `Object.prototype.__proto__`, nhưng vẫn bắt buộc duy trì kiểm soát trong mã nguồn vì cờ này không tự chặn đường đi qua `constructor.prototype`.
- **Ví dụ minh họa cụ thể:**
  - Giả sử client gửi gói JSON sau vào endpoint sử dụng hàm gộp đệ quy `unsafeMerge(userPreferences, parsed)`:

  ```json
  {
    "__proto__": {
      "themeOverride": true
    }
  }
  ```

  - **Quá trình ô nhiễm diễn ra từng bước:**
    1. `JSON.parse()` tạo ra một đối tượng có khóa riêng mang tên `"__proto__"` với giá trị là `{ "themeOverride": true }`.
    2. Khi `unsafeMerge` truy cập `userPreferences["__proto__"]`, JavaScript trả về tham chiếu trực tiếp tới `Object.prototype`, rồi lời gọi đệ quy gán `Object.prototype.themeOverride = true`.
    3. Ngay sau thời điểm đó, một đối tượng rỗng mới tinh tạo ở nơi khác trên toàn tiến trình (`const freshObj = {};`) sẽ tự động trả về `freshObj.themeOverride === true` dù chưa bao giờ được gán thuộc tính này.
  - **Khi áp dụng bản vá an toàn:**
    - Hàm `hasForbiddenKey(body)` phát hiện khóa `"__proto__"` thuộc tập `FORBIDDEN_KEYS` và từ chối ngay với mã `400 Bad Request`.
    - Đồng thời các đối tượng dữ liệu khởi tạo bằng `Object.create(null)` tách biệt hoàn toàn khỏi `Object.prototype`, kết hợp kiểm tra bằng `Object.hasOwn()` để không bao giờ đọc nhầm thuộc tính kế thừa.

## 3. Kịch bản khai thác

- **Điều kiện cấu hình sai trên ứng dụng học tập cục bộ (`http://127.0.0.1:3214`):**
  - Endpoint `GET /profile` ghép trực tiếp dữ liệu hồ sơ (`bio`, `website`) vào tài liệu HTML mà không mã hóa đầu ra theo ngữ cảnh, không kiểm tra giao thức URL, đồng thời bỏ trống các header phòng thủ (`Content-Security-Policy`, `X-Frame-Options`, `Cross-Origin-Opener-Policy`, `X-Content-Type-Options`).
  - Cookie phiên học tập (`session_id`) được phát hành thiếu thuộc tính `HttpOnly` cùng `SameSite`, nên trình duyệt tự động đính kèm cookie trong cả các yêu cầu xuất phát từ nguồn khác.
  - Endpoint `POST /api/profile/bio` cho phép thay đổi trạng thái hồ sơ mà chỉ kiểm tra sự tồn tại của cookie phiên, chấp nhận nhiều định dạng `Content-Type` khác nhau và không xác minh `Origin`, `Sec-Fetch-Site` hay anti-CSRF token.
  - Endpoint `POST /api/preferences` sử dụng hàm gộp đối tượng đệ quy trực tiếp từ JSON đầu vào vào plain object mà không loại trừ các khóa nhạy cảm trên chuỗi nguyên mẫu.
- **Quy trình kiểm tra phản hồi cùng header phòng thủ trên môi trường cục bộ:**
  1. **Kiểm tra khả năng rò rỉ ngữ cảnh kết xuất (XSS):**
     - Đối chiếu mã nguồn HTML trả về từ `GET /profile` khi trường `bio` chứa ký tự cú pháp đánh dấu HTML và trường `website` chứa giao thức không thuộc nhóm web chuẩn.
     - Quan sát thấy máy chủ xuất nguyên văn các ký tự đặc biệt vào nội dung phần tử HTML cùng thuộc tính liên kết thay vì chuyển đổi sang dạng thực thể an toàn, đồng thời thiếu header `Content-Security-Policy` có `nonce` để giới hạn tập script hợp lệ.
  2. **Kiểm tra cơ chế bảo vệ yêu cầu thay đổi trạng thái (CSRF):**
     - Xem xét header yêu cầu mà endpoint `POST /api/profile/bio` chấp nhận khi gửi dữ liệu dưới dạng biểu mẫu chuẩn hoặc văn bản thuần không kích hoạt CORS preflight.
     - Máy chủ xử lý cập nhật ngay khi thấy cookie `session_id` hợp lệ mà không từ chối bằng mã `415 Unsupported Media Type` hoặc `403 Forbidden`, xác nhận endpoint hoàn toàn thiếu xác minh nguồn gốc yêu cầu cùng Synchronizer Token.
  3. **Kiểm tra chính sách chống nhúng khung (Clickjacking):**
     - Kiểm tra danh sách HTTP response header của `GET /profile` tại bảng Network của trình duyệt trên `http://127.0.0.1:3214/profile`.
     - Phản hồi hoàn toàn vắng mặt chỉ thị `frame-ancestors 'none'` trong `Content-Security-Policy` lẫn header dự phòng `X-Frame-Options: DENY` và `Cross-Origin-Opener-Policy: same-origin`, cho phép tài liệu bên ngoài nhúng trực tiếp giao diện hồ sơ vào khung `<iframe>`.
  4. **Kiểm tra tác động ô nhiễm chuỗi nguyên mẫu (Prototype Pollution):**
     - Theo dõi hành vi của `POST /api/preferences` khi thân JSON chứa cấu trúc lồng nhau mang khóa đặc biệt thuộc chuỗi nguyên mẫu rồi đọc lại trạng thái hiển thị quyền tại `GET /profile`.
     - Do hàm gộp đệ quy ghi thuộc tính lên `Object.prototype` dùng chung trên toàn tiến trình Node.js, biểu thức đọc `profile.isAdmin` vốn chưa được khai báo trực tiếp trên đối tượng hồ sơ lại kế thừa giá trị từ nguyên mẫu chung và trả về kết quả sai lệch.
- **Phân tích nguyên nhân các biện pháp chặn sơ sài không an toàn:**
  - **Bộ lọc danh sách đen bằng biểu thức chính quy (regex denylist) cho XSS:**
    - Các biểu thức chỉ tìm xóa một vài tên thẻ cố định không hiểu cây cú pháp HTML của trình duyệt nên không bảo vệ được vị trí thuộc tính liên kết, sự biến đổi chữ hoa thường, cấu trúc thẻ lồng nhau hoặc các ký tự thay thế khi trình duyệt tự sửa lỗi cú pháp.
    - Biện pháp tin cậy phải mã hóa đầu ra đúng ngữ cảnh ở thời điểm kết xuất hoặc dùng thư viện phân tích DOM chuẩn như `DOMPurify` khi bắt buộc cho phép HTML định dạng.
  - **Kiểm tra `Content-Type` lỏng lẻo hoặc chỉ dựa vào `SameSite` cho CSRF:**
    - Nếu backend chỉ gọi `JSON.parse()` trên chuỗi body thô mà không kiểm tra header `Content-Type` phải là `application/json`, yêu cầu gắn `text/plain` từ biểu mẫu bên ngoài vẫn đi qua mà không kích hoạt CORS preflight.
    - Ngoài ra, chỉ dựa vào cookie `SameSite=Lax` vẫn không đủ nếu ứng dụng có subdomain cùng site tồn tại lỗ hổng hoặc dùng phương thức `GET` cho hành động thay đổi trạng thái.
  - **Chặn nhúng khung bằng mã JavaScript phía client thay vì HTTP header:**
    - Đoạn kiểm tra cửa sổ cha phía trình duyệt có thể bị vô hiệu hóa khi khung nhúng áp dụng thuộc tính `sandbox` chặn quyền điều hướng cửa sổ gốc, nên bắt buộc đặt chính sách ở tầng phản hồi HTTP bằng CSP `frame-ancestors`.
  - **Chỉ chặn riêng khóa `"__proto__"` khi gộp đối tượng:**
    - Cơ chế kiểm tra `key === "__proto__"` bỏ sót đường dẫn vòng qua khóa `"constructor"` nối tiếp khóa `"prototype"`, vốn vẫn tham chiếu trực tiếp tới cùng đối tượng `Object.prototype` của tiến trình JavaScript.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3214`, không cần cài gói ngoài):**

```javascript
import http from "node:http";
import { text } from "node:stream/consumers";

const SESSION_ID = "demo-alice-session";
const profile = { username: "alice", bio: "Backend Developer", website: "https://example.com/alice" };
const userPreferences = { theme: "light", compactMode: false, language: "vi" };
const getCookie = (req, name) => (req.headers.cookie || "").split(";")
  .map((p) => p.trim()).find((p) => p.startsWith(`${name}=`))?.slice(name.length + 1);
const sendJson = (res, status, data) => res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(data));

// Lỗi 4 (Prototype Pollution): gộp đệ quy không chặn __proto__, constructor, prototype
function unsafeMerge(target, source) {
  for (const key of Object.keys(source)) {
    const val = source[key];
    if (val && typeof val === "object" && !Array.isArray(val)) {
      if (!target[key] || (typeof target[key] !== "object" && typeof target[key] !== "function")) target[key] = {};
      unsafeMerge(target[key], val);
    } else {
      target[key] = val;
    }
  }
}

const server = http.createServer(async (req, res) => {
  const { pathname } = new URL(req.url || "/", "http://127.0.0.1:3214");

  if (pathname === "/profile" && req.method === "GET") {
    // Lỗi 1 (Clickjacking + Cookie yếu): thiếu CSP frame-ancestors, X-Frame-Options, COOP, HttpOnly, SameSite
    const headers = { "Content-Type": "text/html; charset=utf-8" };
    if (getCookie(req, "session_id") !== SESSION_ID) headers["Set-Cookie"] = `session_id=${SESSION_ID}; Path=/`;
    const adminBanner = profile.isAdmin ? "Admin Panel Enabled" : "Standard Member View";
    // Lỗi 2 (Stored XSS): nối thẳng bio, website vào HTML không mã hóa và không kiểm tra giao thức URL
    res.writeHead(200, headers);
    return res.end(`<!doctype html><html lang="vi"><body><h1>Ho so: ${profile.username}</h1><p>${adminBanner}</p>` +
      `<p>Tieu su: ${profile.bio}</p><a href="${profile.website}">${profile.website}</a><p>${userPreferences.theme}</p></body></html>`);
  }

  if (getCookie(req, "session_id") !== SESSION_ID) return sendJson(res, 401, { error: "Unauthenticated" });

  if (pathname === "/api/profile/bio" && req.method === "POST") {
    // Lỗi 3 (CSRF): bỏ qua Sec-Fetch-Site, Origin, X-CSRF-Token và chấp nhận cả form lẫn text/plain
    try {
      const raw = await text(req);
      const ct = String(req.headers["content-type"] || "").toLowerCase();
      const body = ct.includes("application/x-www-form-urlencoded")
        ? Object.fromEntries(new URLSearchParams(raw))
        : JSON.parse(raw || "{}");
      if (typeof body.bio === "string") profile.bio = body.bio;
      if (typeof body.website === "string") profile.website = body.website;
      return sendJson(res, 200, { status: "updated", profile });
    } catch { return sendJson(res, 400, { error: "Invalid request body" }); }
  }

  if (pathname === "/api/preferences" && req.method === "POST") {
    try {
      unsafeMerge(userPreferences, JSON.parse((await text(req)) || "{}"));
      return sendJson(res, 200, { status: "preferences_updated", preferences: userPreferences, effectiveAdminFlag: Boolean(profile.isAdmin) });
    } catch { return sendJson(res, 400, { error: "Invalid JSON" }); }
  }

  return sendJson(res, 404, { error: "Not found" });
});

server.listen(3214, "127.0.0.1", () => console.log("Vulnerable demo on http://127.0.0.1:3214"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1:**
    - Phản hồi của `GET /profile` thiếu toàn bộ header phòng thủ phía trình duyệt (`Content-Security-Policy`, `X-Frame-Options`, `Cross-Origin-Opener-Policy`, `X-Content-Type-Options`) và cấp cookie phiên thiếu `HttpOnly` cùng `SameSite`, mở ra lỗi Clickjacking và mở rộng tác động của XSS lẫn CSRF.
  - **Lỗi 2:**
    - Biến `profile.bio` cùng `profile.website` đi thẳng vào chuỗi HTML không mã hóa ngữ cảnh và không lọc giao thức URL, tạo lỗ hổng Stored XSS ở cả phần thân thẻ lẫn thuộc tính `href`.
  - **Lỗi 3:**
    - Endpoint `POST /api/profile/bio` không xác minh `Sec-Fetch-Site`, `Origin`, `X-CSRF-Token` và chấp nhận cả `application/x-www-form-urlencoded` lẫn `text/plain` (không kích hoạt CORS preflight), khiến yêu cầu cross-site mang cookie tự động vẫn thay đổi được hồ sơ.
  - **Lỗi 4:**
    - Hàm `unsafeMerge` duyệt toàn bộ khóa từ JSON đầu vào rồi đệ quy vào cả thuộc tính kế thừa kiểu `object` lẫn `function`, cho phép khóa `__proto__` hoặc cặp `constructor` kết hợp `prototype` ghi đè `Object.prototype` và làm sai lệch biểu thức kiểm tra `profile.isAdmin`.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3214`, không cần cài gói ngoài):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import { json } from "node:stream/consumers";

const ALLOWED_ORIGIN = "http://127.0.0.1:3214";
const ALLOWED_FETCH_SITES = new Set(["same-origin", "none"]);
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const ALLOWED_PREFERENCE_KEYS = new Set(["theme", "compactMode", "language"]);
const PREF_RULES = Object.assign(Object.create(null), {
  theme: (v) => v === "light" || v === "dark", compactMode: (v) => typeof v === "boolean", language: (v) => v === "vi" || v === "en"
});
const sessions = new Map();
// Vá 4: Khởi tạo đối tượng không có nguyên mẫu để cô lập khỏi Object.prototype
const profile = Object.assign(Object.create(null), { username: "alice", bio: "Backend Developer", website: "https://example.com/alice", isAdmin: false });
const userPreferences = Object.assign(Object.create(null), { theme: "light", compactMode: false, language: "vi" });

// Vá 1: Mã hóa ngữ cảnh HTML, lọc giao thức URL và thoát JSON nhúng HTML
const escapeHtml = (v) => String(v).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
const sanitizeHttpUrl = (raw) => {
  if (typeof raw !== "string" || !raw || raw.length > 2048) return null;
  try { const u = new URL(raw); return u.protocol === "http:" || u.protocol === "https:" ? u.href : null; } catch { return null; }
};
const serializeJsonForHtml = (d) => JSON.stringify(d).replaceAll("<", "\\u003c").replaceAll(">", "\\u003e").replaceAll("&", "\\u0026").replaceAll("\u2028", "\\u2028").replaceAll("\u2029", "\\u2029");
const hasForbiddenKey = (node) => Boolean(node && typeof node === "object") && (Array.isArray(node)
  ? node.some(hasForbiddenKey)
  : Object.keys(node).some((k) => Object.hasOwn(node, k) && (FORBIDDEN_KEYS.has(k) || hasForbiddenKey(node[k]))));
const getCookie = (req, name) => (req.headers.cookie || "").split(";").map((p) => p.trim()).find((p) => p.startsWith(`${name}=`))?.slice(name.length + 1);
const timingSafeMatch = (a, b) => typeof a === "string" && typeof b === "string" && Buffer.byteLength(a) === Buffer.byteLength(b) && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const sendJson = (res, status, data) => (res.writeHead(status, {
  "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "frame-ancestors 'none'", "X-Frame-Options": "DENY"
}).end(JSON.stringify(data)), null);

// Vá 3: Chống CSRF đa lớp (Sec-Fetch-Site + Origin + Content-Type + X-CSRF-Token)
function verifyCsrfAndSession(req, res) {
  const fetchSite = req.headers["sec-fetch-site"];
  if (typeof fetchSite === "string" && !ALLOWED_FETCH_SITES.has(fetchSite)) return sendJson(res, 403, { error: "Cross-site blocked" });
  if (typeof req.headers.origin === "string" && req.headers.origin !== ALLOWED_ORIGIN) return sendJson(res, 403, { error: "Origin denied" });
  if (String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase() !== "application/json") return sendJson(res, 415, { error: "Content-Type must be application/json" });
  const session = sessions.get(getCookie(req, "session_id"));
  if (!session) return sendJson(res, 401, { error: "Unauthenticated" });
  return timingSafeMatch(session.csrfToken, req.headers["x-csrf-token"]) ? session : sendJson(res, 403, { error: "Invalid CSRF token" });
}

const server = http.createServer(async (req, res) => {
  const { pathname } = new URL(req.url || "/", ALLOWED_ORIGIN);
  if (pathname === "/profile" && req.method === "GET") {
    let sid = getCookie(req, "session_id");
    const isNew = !sid || !sessions.has(sid);
    if (isNew) { sid = crypto.randomBytes(24).toString("hex"); sessions.set(sid, { csrfToken: crypto.randomBytes(32).toString("hex") }); }
    const nonce = crypto.randomBytes(16).toString("base64");
    const safeUrl = sanitizeHttpUrl(profile.website) || "https://example.com";
    const isAdmin = Object.hasOwn(profile, "isAdmin") && profile.isAdmin === true;
    // Vá 2: CSP nonce + frame-ancestors 'none' + X-Frame-Options + COOP + nosniff + Cookie an toàn
    const headers = {
      "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin", "Referrer-Policy": "strict-origin-when-cross-origin",
      "Content-Security-Policy": `default-src 'self'; script-src 'nonce-${nonce}'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
    };
    if (isNew) headers["Set-Cookie"] = `session_id=${sid}; HttpOnly; SameSite=Lax; Path=/`; // HTTPS production thêm Secure và tiền tố __Host-
    const state = serializeJsonForHtml({ csrfToken: sessions.get(sid).csrfToken, theme: userPreferences.theme });
    return res.writeHead(200, headers).end(`<!doctype html><html lang="vi"><body><h1>Ho so: ${escapeHtml(profile.username)}</h1>` +
      `<p>${isAdmin ? "Admin Panel Enabled" : "Standard Member View"}</p><p>Tieu su: ${escapeHtml(profile.bio)}</p>` +
      `<a href="${escapeHtml(safeUrl)}" rel="noopener noreferrer">${escapeHtml(safeUrl)}</a><span id="theme"></span>` +
      `<script id="app-state" type="application/json">${state}</script>` +
      `<script nonce="${nonce}">const s=JSON.parse(document.getElementById("app-state").textContent);document.getElementById("theme").textContent=s.theme;</script></body></html>`);
  }

  if ((pathname === "/api/profile/bio" || pathname === "/api/preferences") && req.method === "POST") {
    if (!verifyCsrfAndSession(req, res)) return;
    let body;
    try { body = await json(req); } catch { return sendJson(res, 400, { error: "Invalid JSON body" }); }
    if (!body || typeof body !== "object" || Array.isArray(body)) return sendJson(res, 400, { error: "Invalid JSON body" });
    if (hasForbiddenKey(body)) return sendJson(res, 400, { error: "Forbidden prototype key" });

    if (pathname === "/api/profile/bio") {
      const validUrl = sanitizeHttpUrl(body.website);
      if (typeof body.bio !== "string" || !body.bio || body.bio.length > 200 || !validUrl) return sendJson(res, 400, { error: "Invalid profile payload" });
      profile.bio = body.bio; profile.website = validUrl;
      return sendJson(res, 200, { status: "updated", profile: { username: profile.username, bio: profile.bio, website: profile.website } });
    }

    const updated = Object.create(null);
    for (const key of Object.keys(body)) {
      if (!Object.hasOwn(body, key) || !ALLOWED_PREFERENCE_KEYS.has(key) || !PREF_RULES[key](body[key])) return sendJson(res, 400, { error: `Invalid preference: ${key}` });
      updated[key] = body[key];
    }
    Object.assign(userPreferences, updated);
    return sendJson(res, 200, { status: "preferences_updated", preferences: { ...userPreferences }, effectiveAdminFlag: Object.hasOwn(profile, "isAdmin") && profile.isAdmin === true });
  }
  return sendJson(res, 404, { error: "Not found" });
});

server.listen(3214, "127.0.0.1", () => console.log(`Hardened demo on ${ALLOWED_ORIGIN}`));
```

- **Giải thích thay đổi:**
  - **Vá 1 — Chặn XSS theo đúng ngữ cảnh:**
    - Hàm `escapeHtml()` mã hóa 5 ký tự HTML trọng yếu trước khi kết xuất `username`, `bio`, `website`.
    - Hàm `sanitizeHttpUrl()` phân tích URL bằng `new URL()` và chỉ chấp nhận giao thức `http:` hoặc `https:`, từ chối hoàn toàn giao thức thực thi.
    - Hàm `serializeJsonForHtml()` thoát ký tự `<`, `>`, `&`, `\u2028`, `\u2029` khi nhúng JSON vào `<script type="application/json">`, kết hợp script nội tuyến gắn `nonce` ngẫu nhiên từng request chỉ cập nhật DOM qua `textContent`.
  - **Vá 2 — Chặn Clickjacking cùng củng cố HTTP headers:**
    - Mọi phản hồi đều gắn `Content-Security-Policy` chứa `frame-ancestors 'none'` cùng dự phòng `X-Frame-Options: DENY` và `X-Content-Type-Options: nosniff`.
    - Tài liệu HTML của `GET /profile` bổ sung `Cross-Origin-Opener-Policy: same-origin` cùng cookie phiên đặt `HttpOnly; SameSite=Lax`.
  - **Vá 3 — Chặn CSRF đa lớp trên mọi endpoint thay đổi trạng thái:**
    - Hàm `verifyCsrfAndSession()` lần lượt kiểm tra `Sec-Fetch-Site`, đối chiếu `Origin` với `ALLOWED_ORIGIN`, ép chặt `Content-Type: application/json` (trả `415` nếu sai) và xác minh Synchronizer Token trong `X-CSRF-Token` bằng `crypto.timingSafeEqual()`.
  - **Vá 4 — Chặn Prototype Pollution tận gốc:**
    - Loại bỏ hoàn toàn hàm `unsafeMerge` đệ quy, dùng `hasForbiddenKey()` kiểm tra đệ quy toàn bộ cây JSON đầu vào với `FORBIDDEN_KEYS` (`__proto__`, `constructor`, `prototype`) cùng `Object.hasOwn()`.
    - Hai đối tượng `profile` và `userPreferences` đều tạo bằng `Object.create(null)`, chỉ sao chép các khóa hợp lệ qua `ALLOWED_PREFERENCE_KEYS` kèm kiểm tra kiểu dữ liệu từng trường và xác minh quyền quản trị bằng `Object.hasOwn(profile, "isAdmin")`.
  - **Bản triển khai đầy đủ trên Docker Compose:**
    - Để thực hành cặp máy chủ đầy đủ đóng gói trong container non-root kèm giới hạn dung lượng payload và kiểm thử qua `curl` cùng Burp Suite, xem **Lab 04** tại [09_labs.md](09_labs.md).

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Sử dụng cơ chế auto-escaping mặc định của template engine hoặc frontend framework hiện đại, chỉ dùng `textContent` hay `document.createTextNode()` cho văn bản thuần và hạn chế tối đa các API kết xuất HTML thô như `dangerouslySetInnerHTML`, `v-html`, `innerHTML`.
  - Khi nghiệp vụ bắt buộc hỗ trợ nội dung định dạng Rich HTML, lọc toàn bộ đầu vào bằng `DOMPurify` với cấu hình allowlist rõ ràng thay vì tự xây dựng bộ lọc regex.
  - Áp dụng đồng thời cơ chế chống CSRF ở lớp middleware chung cho toàn bộ endpoint `POST`, `PUT`, `PATCH`, `DELETE`:
    - Xác minh Synchronizer Token (hoặc Signed Double-Submit Cookie) bằng `crypto.timingSafeEqual()`.
    - Ép chặt `Content-Type: application/json` kết hợp kiểm tra `Sec-Fetch-Site` cùng `Origin`.
  - Ưu tiên dùng `Map()` hoặc `Set()` thay cho plain object khi khóa được sinh từ dữ liệu người dùng, hoặc dùng `Object.create(null)` kèm schema validation allowlist (Zod, Ajv) để loại bỏ nguy cơ Prototype Pollution.
- **Tầng Edge:**
  - Thiết lập Response Headers Policy tại [Amazon CloudFront](../../../aws/output/cloudfront/01_tong_quan.md) để bảo đảm mọi phản hồi HTML và tài nguyên tĩnh đi qua biên mạng luôn mang đầy đủ `Content-Security-Policy` (kèm `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin` và `Referrer-Policy`.
  - Kết hợp [AWS WAF](../../../aws/output/waf/01_tong_quan.md) (`AWSManagedRulesCommonRuleSet`) cùng lớp kiểm tra JSON schema tại [Amazon API Gateway](../../../aws/output/api_gateway/01_tong_quan.md) nhằm lọc sớm các mẫu yêu cầu bất thường ở biên mạng, nhưng vẫn giữ mã hóa ngữ cảnh và kiểm soát CSRF đầy đủ ở tầng ứng dụng.
- **Tầng Hạ tầng:**
  - Khởi chạy dịch vụ Node.js 24 LTS trong môi trường production kèm cờ dòng lệnh `--disable-proto=throw` (hoặc `--disable-proto=delete`) để vô hiệu hóa thuộc tính `Object.prototype.__proto__` ở cấp runtime V8, đồng thời vẫn duy trì lớp chặn trong mã nguồn vì cờ này không chặn đường đi qua `constructor.prototype`.
  - Cô lập toàn bộ tệp người dùng tải lên trên domain tách biệt thông qua [Amazon S3](../../../aws/output/s3/01_tong_quan.md) gắn `Content-Disposition: attachment` cùng `X-Content-Type-Options: nosniff` để ngăn tệp HTML hoặc SVG thực thi trong cùng origin của ứng dụng chính.
  - Bật chỉ thị báo cáo vi phạm CSP (`report-to`) và tập trung sự kiện bảo mật về [Amazon CloudWatch](../../../aws/output/cloudwatch/01_tong_quan.md) để cảnh báo sớm khi xuất hiện hành vi vi phạm chính sách script hoặc nỗ lực nhúng khung trái phép.
- **Tầng CI/CD:**
  - Tích hợp công cụ SAST như Semgrep hoặc CodeQL vào mọi Pull Request với bộ rule chuyên biệt phát hiện DOM sink nguy hiểm (`innerHTML`, `outerHTML`, `document.write`, `eval`, `new Function`), route thay đổi trạng thái thiếu middleware CSRF và hàm hợp nhất đối tượng không lọc khóa chuỗi nguyên mẫu.
  - Duy trì bộ unit test và integration test tự động chạy trên môi trường cục bộ xác minh đủ 4 nhóm kiểm soát:
    - Kiểm tra phản hồi chứa header CSP kèm `frame-ancestors 'none'`, `X-Frame-Options: DENY` và `Cross-Origin-Opener-Policy: same-origin`.
    - Kiểm tra endpoint thay đổi trạng thái trả `415` khi sai `Content-Type` và trả `403` khi thiếu hoặc sai `X-CSRF-Token`.
    - Kiểm tra endpoint cập nhật tùy chọn trả `400` khi thân JSON chứa khóa `__proto__`, `constructor` hoặc `prototype`.
  - Kết hợp kiểm tra phụ thuộc phần mềm (SCA) để cập nhật kịp thời các thư viện JavaScript có CVE liên quan đến Prototype Pollution hoặc lỗ hổng vượt bộ lọc sanitizer.

## 7. Checklist kiểm tra

- **Mã hóa đầu ra theo đúng ngữ cảnh kết xuất (`ASVS 5.0 V1.2.1`, `V1.2.2`, `V1.2.3`):**
  - Toàn bộ dữ liệu không tin cậy đều được mã hóa đúng theo ngữ cảnh HTML body, thuộc tính HTML, tham số URL (kèm allowlist giao thức `http:`/`https:`, loại bỏ `javascript:`/`data:`) cùng JavaScript/JSON nhúng trong tài liệu HTML.
- **Làm sạch HTML an toàn cùng cấm thực thi mã động (`ASVS 5.0 V1.3.1`, `V1.3.2`):**
  - Nội dung Rich HTML bắt buộc hiển thị phải đi qua thư viện HTML sanitizer uy tín như `DOMPurify` thay vì regex tự viết, đồng thời không truyền dữ liệu người dùng vào `eval()`, `new Function()` hoặc hàm biên dịch chuỗi động.
- **Kiểm soát ngữ cảnh trình duyệt cùng chống DOM Clobbering (`ASVS 5.0 V3.2.1`, `V3.2.2`, `V3.2.3`, `V3.4.4`):**
  - Phản hồi đặt đúng `Content-Type` kèm `X-Content-Type-Options: nosniff` (`V3.4.4`) và áp dụng `Sec-Fetch-*`, CSP `sandbox` hoặc `Content-Disposition: attachment` với tệp tải lên (`V3.2.1`), gán văn bản thuần bằng `textContent`/`document.createTextNode()` (`V3.2.2`), khai báo biến rõ ràng bằng `const`/`let` kèm kiểm tra kiểu dữ liệu để tránh DOM Clobbering (`V3.2.3`).
- **Áp đặt Content Security Policy chặt chẽ (`ASVS 5.0 V3.4.3`):**
  - Tài liệu HTML gửi kèm header `Content-Security-Policy` sử dụng `nonce` ngẫu nhiên từng request (hoặc hash cho trang tĩnh), đặt `object-src 'none'` cùng `base-uri 'none'` và tránh `'unsafe-inline'`, `'unsafe-eval'`.
  - Khi ứng dụng có nhiều thao tác DOM phía client, bật bổ trợ riêng **Trusted Types (W3C)** để khóa các DOM sink chống DOM XSS mà không dùng để thay thế `nonce` hoặc hash.
- **Chống Clickjacking cùng cô lập cửa sổ trình duyệt (`ASVS 5.0 V3.4.6`, `V3.4.8`):**
  - Mọi phản hồi HTTP đều áp dụng chỉ thị CSP `frame-ancestors 'none'` (hoặc danh sách origin tin cậy tường minh) kèm lớp dự phòng `X-Frame-Options: DENY`, còn tài liệu HTML đặt `Cross-Origin-Opener-Policy: same-origin`.
- **Phòng thủ CSRF đa lớp cho mọi thao tác thay đổi trạng thái (`ASVS 5.0 V3.5.1`, `V3.5.2`, `V3.5.3`):**
  - Chỉ dùng `POST`, `PUT`, `PATCH`, `DELETE` cho hành động thay đổi trạng thái, kết hợp Synchronizer Token so sánh bằng `crypto.timingSafeEqual()`, ép chặt `Content-Type: application/json` để buộc CORS preflight và xác minh `Sec-Fetch-Site` cùng `Origin`.
- **Phòng chống Prototype Pollution trong mã JavaScript (`ASVS 5.0 V15.3.6`):**
  - Dùng `Map()`/`Set()` hoặc `Object.create(null)` kèm allowlist khóa khi xử lý đối tượng từ đầu vào người dùng, kiểm tra thuộc tính sở hữu bằng `Object.hasOwn()`, từ chối các khóa `__proto__`, `constructor`, `prototype` và cân nhắc bật cờ `--disable-proto=throw` trên Node.js.

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A01:2025 Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/)
- [OWASP Top 10:2025 — A05:2025 Injection](https://owasp.org/Top10/2025/A05_2025-Injection/)
- [OWASP Top 10:2025 — A06:2025 Insecure Design](https://owasp.org/Top10/2025/A06_2025-Insecure_Design/)
- [OWASP Application Security Verification Standard (ASVS 5.0)](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP DOM based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- [OWASP Prototype Pollution Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html)
- [CWE-79 — Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-352 — Cross-Site Request Forgery (CSRF)](https://cwe.mitre.org/data/definitions/352.html)
- [CWE-1021 — Improper Restriction of Rendered UI Layers or Frames](https://cwe.mitre.org/data/definitions/1021.html)
- [CWE-1321 — Improperly Controlled Modification of Object Prototype Attributes](https://cwe.mitre.org/data/definitions/1321.html)
- [Node.js Documentation — Command-line API (--disable-proto)](https://nodejs.org/api/cli.html)
- [DOMPurify — Official GitHub Repository](https://github.com/cure53/DOMPurify)
- [PortSwigger Web Security Academy — Prototype Pollution](https://portswigger.net/web-security/prototype-pollution)

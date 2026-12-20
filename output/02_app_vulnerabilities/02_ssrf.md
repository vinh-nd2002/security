# Lỗ hổng SSRF

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Máy chủ backend nhận một đường dẫn URL do người dùng gửi lên rồi tự thay mặt người dùng gọi kết nối mạng đến địa chỉ đó mà không kiểm tra xem đích đến có nằm trong mạng nội bộ bị cấm hay không.
- **Server-Side Request Forgery (SSRF)** là lỗ hổng xảy ra khi ứng dụng phía server tạo kết nối mạng ra ngoài (**outbound request** — yêu cầu mạng khởi phát từ chính tiến trình ứng dụng backend thay vì từ trình duyệt người dùng) dựa vào địa chỉ URL, hostname hoặc IP do client cung cấp mà thiếu cơ chế xác thực đích đến theo danh sách cho phép (**allowlist**).
- **Lý do tính năng này tồn tại trong ứng dụng thực tế:**
  - Nhiều nghiệp vụ web cùng API buộc máy chủ backend phải tự tải dữ liệu từ địa chỉ bên ngoài như tính năng tạo thẻ xem trước liên kết (link preview), đăng ký **webhook** (cơ chế máy chủ tự gọi HTTP callback về hệ thống đối tác khi có sự kiện mới), tải ảnh đại diện từ URL, kiểm tra nguồn cấp RSS hoặc chuyển đổi trang HTML sang tệp PDF.
  - Khác với trình duyệt người dùng đứng ngoài Internet công cộng, máy chủ ứng dụng thường đặt bên trong mạng riêng ảo (**VPC — Virtual Private Cloud**) nên có quyền kết nối trực tiếp tới các dịch vụ nội bộ vốn bị tường lửa chặn khỏi Internet.
- **Ví dụ thực tế nhanh:**
  - Một ứng dụng quản lý dự án cung cấp endpoint `POST /api/fetch-preview` cho phép người dùng dán địa chỉ bài viết `https://example.com/release-notes` để backend tải thẻ `<title>` hiển thị lên giao diện.
  - Nếu backend không xác minh tên miền đích cùng địa chỉ IP sau phân giải DNS, người gửi có thể thay địa chỉ bài viết bằng một địa chỉ mạng cục bộ như `http://127.0.0.1:9000/internal/config` hoặc địa chỉ dịch vụ metadata nội bộ của máy ảo cloud.
  - Vì request xuất phát từ chính tiến trình backend đang nằm bên trong VPC, tường lửa biên không chặn lưu lượng nội bộ này và server có thể đọc dữ liệu vốn không bao giờ công khai ra Internet.
- **Tác động thực tế khi làm sai:**
  - Truy cập trái phép các giao diện quản trị nội bộ, dịch vụ lưu trữ tạm, cụm tìm kiếm hoặc microservice trong mạng riêng vốn chỉ dựa vào lớp mạng để bảo vệ thay vì xác thực đầy đủ.
  - Trích xuất thông tin xác thực tạm thời của IAM Role gắn trên máy ảo cloud thông qua dịch vụ Instance Metadata nếu hạ tầng chưa bật cơ chế bảo vệ phiên.
  - Thăm dò cấu trúc mạng nội bộ gồm dải địa chỉ đang hoạt động, cổng dịch vụ đang mở cùng phiên bản phần mềm chạy trong VPC.
  - Kích hoạt các hành động thay đổi trạng thái trên API nội bộ hoặc gây cạn kiệt tài nguyên bộ nhớ, luồng xử lý của backend khi ép server tải phản hồi dung lượng lớn hoặc giữ kết nối treo kéo dài.
- **Chuẩn tham chiếu:**
  - **OWASP Top 10:2025:**
    - `A01:2025 – Broken Access Control` (phiên bản 2025 đã hợp nhất nhóm rủi ro SSRF `CWE-918` từ mục riêng `A10:2021` trước đây vào `A01:2025` vì cùng bản chất vượt qua ranh giới kiểm soát truy cập tài nguyên).
  - **OWASP API Security Top 10:2023:** `API7:2023 – Server Side Request Forgery`.
  - **CWE:** `CWE-918` (Server-Side Request Forgery).
  - **OWASP ASVS v5.0.0:** `V1.3.6`, `V1.5.3`, `V12.3.1`, `V12.3.2`, `V13.1.1`, `V13.2.4`, `V13.2.5`, `V15.3.2`.
  - **IANA / RFC:**
    - `RFC 6890` cùng `RFC 8190` (Special-Purpose IP Address Registries), `RFC 1918` (IPv4 Private-Use), `RFC 6598` (CGNAT), `RFC 4193` (IPv6 ULA), `RFC 4291` (IPv6 Addressing), `RFC 6052` (NAT64).

## 2. Cơ chế hoạt động

### 2.1 Kiến trúc kết nối outbound

- **Vấn đề cần giải quyết:**
  - Khi người dùng gửi một URL lên backend, ứng dụng đang nhận dữ liệu đi xuyên qua **Trust Boundary** (ranh giới tin cậy phân tách vùng Internet không tin cậy với vùng mạng ứng dụng nội bộ bên trong VPC).
  - Nếu backend đưa thẳng dữ liệu từ `Source` (tham số `req.body.url` hoặc `req.query.target`) tới `Sink` kết nối mạng (`fetch()`, `http.request()`, `axios`) mà không đặt chốt chặn ở cả tầng phân tích URL lẫn tầng địa chỉ IP, toàn bộ đặc quyền mạng của máy chủ ứng dụng sẽ bị đặt dưới quyền điều khiển của client bên ngoài.
- **Cách hoạt động từng bước:**
  1. **Tiếp nhận đầu vào không tin cậy (`Source`):**
     - Client gửi chuỗi URL trong JSON body, query string, form field, header (như `Referer` trong một số hệ thống thống kê) hoặc tài liệu SVG/HTML đưa vào bộ dựng PDF phía server.
  2. **Phân tích cú pháp URL (`URL Parsing`):**
     - Ứng dụng tách chuỗi đầu vào thành các thành phần gồm `protocol` (giao thức như `https:`), `username`/`password` (thông tin xác thực nhúng trong URL), `hostname` (tên miền hoặc địa chỉ IP), `port` (cổng kết nối) cùng `pathname`.
  3. **Phân giải tên miền (`DNS Resolution`):**
     - Nếu `hostname` là tên miền, thư viện mạng gọi bộ phân giải hệ điều hành hoặc DNS resolver để chuyển tên miền đó sang một hoặc nhiều bản ghi IPv4 (`A`) hay IPv6 (`AAAA`).
  4. **Thiết lập kết nối tầng vận chuyển (`TCP / TLS`):**
     - Máy chủ ứng dụng mở socket TCP tới địa chỉ IP vừa phân giải, thực hiện bắt tay TLS nếu dùng `https:` rồi gửi gói tin HTTP request (`Sink`).
  5. **Xử lý phản hồi cùng chuyển hướng (`Response / Redirect`):**
     - Nhiều thư viện HTTP client mặc định bật chế độ tự động đi theo mã chuyển hướng `301`, `302`, `307`, `308` dựa vào header `Location`.
     - Nếu bước kiểm tra chỉ chạy trước request đầu tiên mà không kiểm soát lại đích mới sau mỗi lần chuyển hướng, kết nối thứ hai có thể nhảy thẳng vào địa chỉ mạng nội bộ.
- **Ví dụ minh họa cụ thể:**
  - Gói tin client gửi tới dịch vụ xem trước liên kết cục bộ `http://127.0.0.1:3212`:

  ```http
  POST /api/fetch-preview HTTP/1.1
  Host: 127.0.0.1:3212
  Content-Type: application/json

  {
    "url": "https://example.com/announcements"
  }
  ```

  - Khi hợp lệ, backend phân giải `example.com` sang địa chỉ IP công cộng toàn cầu (globally reachable), mở kết nối `HTTPS` cổng `443` ra Internet rồi trích xuất tiêu đề bài viết.
  - Khi thiếu chốt chặn, cùng một endpoint `POST /api/fetch-preview` lại bị điều hướng để kết nối trực tiếp vào dịch vụ nội bộ nằm trên loopback `127.0.0.1`, subnet riêng `10.0.0.0/8` hoặc điểm cuối metadata `169.254.169.254` của hạ tầng cloud.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Client["Client / Attacker<br/>(Untrusted URL Input)"]
    end

    subgraph AppZone["Trust Boundary 1: Private VPC App"]
        API["Preview API<br/>(POST /api/fetch-preview)"]
        Guard["Outbound Guard<br/>(Parse URL + DNS Lookup + IP Filter + No Redirect)"]
    end

    subgraph ExternalZone["Trust Boundary 2: Approved Public Destination"]
        Public["Allowlisted HTTPS Host<br/>(Public IP on Port 443)"]
    end

    subgraph InternalZone["Isolated Internal Network"]
        Loopback["Loopback Service<br/>(127.0.0.1 / ::1)"]
        PrivateSvc["Internal VPC Service<br/>(10.0.0.0/8 / 172.16.0.0/12)"]
        IMDS["Cloud Metadata Service<br/>(169.254.169.254 IMDSv2)"]
    end

    Client -->|"1. Send URL in JSON"| API
    API -->|"2. Validate before socket connect"| Guard
    Guard -->|"3. Verified public IP"| Public
    Guard --x|"Block loopback"| Loopback
    Guard --x|"Block RFC 1918 private IP"| PrivateSvc
    Guard --x|"Block link-local metadata"| IMDS

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style ExternalZone fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style InternalZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Guard fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Public fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Loopback fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style PrivateSvc fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style IMDS fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.2 Phân loại Classic SSRF

- **Vấn đề cần giải quyết:**
  - Trong **Classic SSRF** (còn gọi là **In-Band SSRF** hay **Full-Read SSRF**), ứng dụng đọc toàn bộ hoặc một phần nội dung phản hồi từ kết nối outbound rồi trả thẳng dữ liệu đó về cho client trong HTTP response.
  - Đây là dạng SSRF có mức độ lộ lọt dữ liệu trực tiếp cao nhất vì mọi tài nguyên nội bộ mà máy chủ đọc được đều hiện nguyên văn trên màn hình người gọi API.
- **Cách hoạt động từng bước:**
  1. Client gửi địa chỉ trỏ về một tài nguyên nội bộ tới endpoint có chức năng tải dữ liệu hộ (ví dụ xem trước nội dung, kiểm tra trạng thái URL, nhập tệp từ xa).
  2. Máy chủ backend thực thi kết nối tới đích nội bộ đó và nhận mã trạng thái HTTP cùng phần body phản hồi.
  3. Backend không kiểm tra nguồn gốc phản hồi mà sao chép nguyên văn (hoặc trích đoạn text/JSON) trả lại trong phản hồi HTTP cho client.
- **Ví dụ minh họa cụ thể:**
  - Giả sử trên máy học cục bộ có dịch vụ nội bộ chỉ mở trên loopback tại `http://127.0.0.1:9000/internal/status` trả về dữ liệu vận hành.
  - Khi endpoint `POST /api/fetch-preview` trên `http://127.0.0.1:3212` mắc lỗi Classic SSRF, phản hồi trả về cho client có thể chứa trực tiếp phần nội dung của dịch vụ nội bộ:

  ```http
  HTTP/1.1 200 OK
  Content-Type: application/json; charset=utf-8

  {
    "requestedUrl": "http://127.0.0.1:9000/internal/status",
    "upstreamStatus": 200,
    "contentType": "application/json",
    "preview": "{\"service\":\"billing-internal\",\"dbHost\":\"10.0.2.15\",\"build\":\"2026.12\"}"
  }
  ```

  - Chỉ qua một request duy nhất, client đứng ngoài đã thu được địa chỉ máy chủ cơ sở dữ liệu nội bộ `10.0.2.15` cùng thông tin cấu hình của dịch vụ không công khai.

### 2.3 Phân loại Blind SSRF

- **Vấn đề cần giải quyết:**
  - Nhiều đội phát triển nhận định sai rằng nếu endpoint chỉ trả về phản hồi ngắn gọn như `{"queued": true}` hoặc mã `202 Accepted` mà không hiển thị nội dung phản hồi từ đích đến thì hệ thống đã an toàn trước SSRF.
  - Thực tế đây là dạng **Blind SSRF** (SSRF mù — server vẫn thực hiện kết nối mạng theo URL đầu vào nhưng ẩn phần nội dung phản hồi khỏi kết quả trả về cho client), và nó vẫn gây ra ba nhóm rủi ro nghiêm trọng.
- **Cách hoạt động từng bước:**
  - **Kích hoạt hành động có tác dụng phụ (State-Changing Side Effects):**
    - Nếu một dịch vụ nội bộ cho phép thực hiện thao tác quản trị qua HTTP request không có xác thực mạnh (ví dụ endpoint làm mới bộ đệm, khởi động lại tác vụ, xóa dữ liệu tạm qua `GET` hoặc `POST`), việc ép backend gửi request là đủ để gây thay đổi trạng thái mà không cần đọc kết quả trả về.
  - **Suy luận qua kênh kề thời gian (*Timing Side-Channel*) cùng thông báo lỗi:**
    - Dù body phản hồi bị ẩn, thời gian chờ cùng mã lỗi HTTP trả về từ backend (kênh kề đo độ trễ phản hồi để suy ra trạng thái dịch vụ nội bộ) thường khác biệt rõ giữa một cổng đang đóng, một cổng đang mở và một địa chỉ IP không tồn tại bị tường lửa thả gói tin.
  - **Xác nhận qua kênh ngoài băng tần (*Out-of-Band / OOB*):**
    - Trong hoạt động kiểm thử bảo mật hợp pháp, kỹ sư kiểm định trỏ URL tới một listener nội bộ được kiểm soát để quan sát tương tác DNS hoặc HTTP gửi ra ngoài kèm header `User-Agent` đặc trưng của thư viện backend.
- **Ví dụ minh họa cụ thể:**
  - Bảng dưới đây minh họa sự khác biệt tín hiệu khi một endpoint Blind SSRF trên môi trường thực hành cục bộ kiểm tra ba trạng thái cổng nội bộ khác nhau:

| Trạng thái đích nội bộ | Phản ứng tầng TCP trên backend | Thời gian phản hồi quan sát được | Tín hiệu rò rỉ ra client |
| :--- | :--- | :--- | :--- |
| Cổng đóng trên host đang bật | Nhận gói `TCP RST` (`ECONNREFUSED`) ngay lập tức | Khoảng 2 ms đến 10 ms | Trả nhanh mã `502` hoặc thông báo lỗi kết nối bị từ chối |
| Cổng mở đang chạy dịch vụ HTTP | Bắt tay TCP thành công cùng trả HTTP header | Khoảng 15 ms đến 80 ms | Trả `200 OK` hoặc `202 Accepted` cho biết đích có phản hồi |
| Địa chỉ IP không tồn tại hoặc tường lửa DROP | Không nhận phản hồi, chờ hết hạn timeout | Chạm đúng ngưỡng timeout (ví dụ 5000 ms) | Trả mã `504 Gateway Timeout` sau đúng 5 giây |

### 2.4 Bề mặt mạng nội bộ

- **Vấn đề cần giải quyết:**
  - Để thiết kế lớp chặn địa chỉ IP chính xác, lập trình viên cần nắm rõ toàn bộ các dải địa chỉ đặc biệt không được định tuyến công khai trên Internet theo danh mục chính thức của **IANA Special-Purpose Address Registries**.
  - Trong mạng máy tính, mỗi dải địa chỉ được viết theo ký pháp **CIDR** (*Classless Inter-Domain Routing*), gồm địa chỉ gốc kèm dấu `/` và số bit cố định của phần mạng (ví dụ `10.0.0.0/8` cố định 8 bit đầu, bao trùm toàn bộ địa chỉ từ `10.0.0.0` đến `10.255.255.255`).
- **Cách phân loại các dải địa chỉ cần chặn tuyệt đối:**
  - **Loopback (`127.0.0.0/8` trên IPv4 cùng `::1/128` trên IPv6):**
    - Giao diện mạng ảo luôn trỏ ngược về chính máy chủ đang chạy ứng dụng, nơi thường đặt dịch vụ quản trị cục bộ, agent thu thập metrics hoặc cổng debug.
  - **Unspecified / Current Network (`0.0.0.0/8` trên IPv4 cùng `::/128` trên IPv6):**
    - Trên Linux cùng nhiều hệ điều hành phổ biến, kết nối tới `0.0.0.0` thường được định tuyến thẳng vào chính giao diện loopback của máy chủ cục bộ.
  - **Private-Use (`RFC 1918` gồm `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) cùng Unique Local Address (`fc00::/7` trên IPv6):**
    - Dải địa chỉ dành riêng cho mạng nội bộ doanh nghiệp, VPC cloud, Kubernetes Pod network cùng các cụm database, Redis, Elasticsearch nội bộ.
  - **Link-Local (`169.254.0.0/16` trên IPv4 cùng `fe80::/10` trên IPv6):**
    - Dải địa chỉ chỉ có phạm vi trong phân đoạn mạng cục bộ, không vượt qua bộ định tuyến Internet.
    - Trên hạ tầng AWS, các địa chỉ quan trọng nhất nằm trong chính dải này cùng dải ULA IPv6:
      - `169.254.169.254` (IPv4) cùng `fd00:ec2::254` (IPv6 thuộc `fc00::/7`):
        - Điểm cuối **Amazon EC2 Instance Metadata Service (IMDS)** cung cấp cấu hình máy ảo cùng thông tin xác thực tạm thời của IAM Instance Profile.
      - `169.254.170.2`:
        - Điểm cuối **Amazon ECS / AWS Fargate Task Metadata** cấp thông tin xác thực Task IAM Role theo đường dẫn riêng trong biến môi trường `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`.
      - `169.254.170.23` (IPv4) cùng `fd00:ec2::23` (IPv6):
        - Điểm cuối **Amazon EKS Pod Identity Agent** cấp thông tin xác thực cho Pod khi đi kèm token xác thực gắn trong container.
  - **Shared Address Space / CGNAT (`100.64.0.0/10`):**
    - Thường dùng trong mạng nhà cung cấp hạ tầng, mạng overlay container hoặc mạng mesh nội bộ (như Tailscale hay một số dải phụ VPC mở rộng), không phải địa chỉ công cộng toàn cầu.
  - **Multicast (`224.0.0.0/4`) cùng Reserved (`240.0.0.0/4`):**
    - Các dải địa chỉ đa hướng cùng dự phòng không bao giờ là đích đến hợp lệ của HTTP outbound thông thường.
  - **IPv4-mapped IPv6 (`::ffff:0:0/96`):**
    - Cơ chế biểu diễn một địa chỉ IPv4 32-bit bên trong không gian địa chỉ IPv6 128-bit (ví dụ `::ffff:127.0.0.1` hay `::ffff:169.254.169.254` tương đương `::ffff:7f00:1` và `::ffff:a9fe:a9fe`).
    - Nếu hàm kiểm tra chỉ viết luật khớp chuỗi IPv4 mà quên bóc tách phần IPv4 nằm bên trong định dạng `::ffff:...`, hệ điều hành dual-stack vẫn mở kết nối tới đúng địa chỉ IPv4 nội bộ đó.
  - **NAT64 (`64:ff9b::/96`):**
    - Cơ chế dịch địa chỉ cho phép mạng thuần IPv6 kết nối sang địa chỉ IPv4 bằng cách nhúng 32 bit IPv4 vào phần đuôi của tiền tố `64:ff9b::/96` (ví dụ `64:ff9b::127.0.0.1` hay `64:ff9b::169.254.169.254`).
    - Bộ lọc địa chỉ IP phải bóc tách 32 bit cuối của dải này để chặn mọi địa chỉ IPv4 nội bộ nhúng bên trong.
- **Ví dụ minh họa cụ thể (Bảng tổng hợp dải địa chỉ cần chặn theo IANA):**

| Dải CIDR | Phiên bản IP | Phân loại chuẩn IANA / RFC | Tài nguyên nội bộ thường gặp |
| :--- | :--- | :--- | :--- |
| `0.0.0.0/8` | IPv4 | This host on this network (`RFC 1122`) | Tự định tuyến về dịch vụ lắng nghe trên host cục bộ |
| `10.0.0.0/8` | IPv4 | Private-Use (`RFC 1918`) | Subnet VPC nội bộ, database, Redis, microservice |
| `100.64.0.0/10` | IPv4 | Shared Address Space (`RFC 6598`) | Mạng overlay, CGNAT nội bộ, mạng container mở rộng |
| `127.0.0.0/8` | IPv4 | Loopback (`RFC 1122`) | Dịch vụ chạy cục bộ trên chính máy chủ ứng dụng |
| `169.254.0.0/16` | IPv4 | Link-Local (`RFC 3927`) | AWS EC2 IMDS (`169.254.169.254`), ECS (`169.254.170.2`), EKS (`169.254.170.23`) |
| `172.16.0.0/12` | IPv4 | Private-Use (`RFC 1918`) | Docker bridge mặc định, subnet VPC doanh nghiệp |
| `192.168.0.0/16` | IPv4 | Private-Use (`RFC 1918`) | Mạng LAN nội bộ, thiết bị quản trị mạng |
| `224.0.0.0/4` | IPv4 | Multicast (`RFC 5771`) | Lưu lượng quảng bá nhóm cục bộ |
| `240.0.0.0/4` | IPv4 | Reserved (`RFC 1112`) | Dải dự phòng cùng địa chỉ broadcast `255.255.255.255` |
| `::/128` | IPv6 | Unspecified Address (`RFC 4291`) | Địa chỉ không xác định trên stack IPv6 |
| `::1/128` | IPv6 | Loopback Address (`RFC 4291`) | Giao diện loopback IPv6 của chính máy chủ |
| `fc00::/7` | IPv6 | Unique Local Address (`RFC 4193`) | Mạng nội bộ IPv6, AWS IMDS IPv6 (`fd00:ec2::254`) |
| `fe80::/10` | IPv6 | Link-Local Unicast (`RFC 4291`) | Giao tiếp liên kết cục bộ IPv6 cùng neighbor discovery |
| `::ffff:0:0/96` | IPv6 | IPv4-mapped IPv6 (`RFC 4291`) | Bọc địa chỉ IPv4 nội bộ sang dạng IPv6 để vượt bộ lọc sơ sài |
| `64:ff9b::/96` | IPv6 | NAT64 IPv4-IPv6 Translation (`RFC 6052`) | Nhúng địa chỉ IPv4 nội bộ vào tiền tố dịch NAT64 |

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Máy chủ học tập cục bộ chạy tại `http://127.0.0.1:3212` cung cấp endpoint `POST /api/fetch-preview` cho phép người dùng gửi một URL để lấy đoạn trích nội dung trang đích.
  - Để tự phòng vệ, đoạn mã lỗi chỉ áp dụng bộ lọc chuỗi sơ sài kiểm tra xem chuỗi đầu vào có chứa `"localhost"` hay `"127.0.0.1"` không, sau đó truyền thẳng URL đó vào `fetch(url)` với cấu hình mặc định:
    - Không giới hạn giao thức (`https:`) cùng cổng (`443`).
    - Không phân giải DNS để đối chiếu địa chỉ IP thực tế với các dải đặc biệt theo chuẩn IANA.
    - Để mặc định `redirect: "follow"` khiến thư viện tự động đi theo mọi mã chuyển hướng `3xx`.
    - Trả trực tiếp nội dung phản hồi từ kết nối outbound về cho client.
- **Quy trình kiểm định phòng thủ trên máy chủ cục bộ (`http://127.0.0.1:3212`):**
  1. **Kiểm tra bộ lọc chuỗi với địa chỉ tiêu chuẩn:**
     - Kỹ sư kiểm định gửi request thử gọi tuyến nội bộ mô phỏng `http://127.0.0.1:3212/internal/status` qua endpoint `POST /api/fetch-preview`:

     ```bash
     curl -i -X POST http://127.0.0.1:3212/api/fetch-preview \
       -H "Content-Type: application/json" \
       -d '{"url":"http://127.0.0.1:3212/internal/status"}'
     ```

     - Máy chủ trả `400 Bad Request` do chuỗi đầu vào khớp chính xác từ khóa `"127.0.0.1"` trong danh sách chặn.
     - Kết quả này dễ tạo cảm giác an toàn giả tạo dù nguyên nhân gốc của lỗ hổng vẫn còn nguyên.
  2. **Kiểm định sai lệch biểu diễn địa chỉ loopback theo chuẩn RFC:**
     - Theo đặc tả chuẩn hóa IPv4 trong trình phân tích WHATWG URL, dạng rút gọn `127.1` vẫn đại diện cho chính địa chỉ loopback `127.0.0.1`, nhưng chuỗi văn bản không chứa đoạn `"127.0.0.1"`:

     ```bash
     curl -i -X POST http://127.0.0.1:3212/api/fetch-preview \
       -H "Content-Type: application/json" \
       -d '{"url":"http://127.1:3212/internal/status"}'
     ```

     - Bộ lọc chuỗi bỏ qua địa chỉ này rồi gọi `fetch()`.
     - Trình phân tích URL bên trong `fetch()` chuẩn hóa `127.1` thành `127.0.0.1`, kết nối thẳng tới tuyến nội bộ `/internal/status` và trả toàn bộ dữ liệu mô phỏng nội bộ về cho người gọi.
  3. **Kiểm định lỗ hổng qua cơ chế tự động theo HTTP Redirect:**
     - Trên cùng máy chủ cục bộ, tuyến `/demo-redirect` mô phỏng một máy chủ bên ngoài trả về mã `302 Found` kèm header `Location: http://127.0.0.1:3212/internal/status`:

     ```bash
     curl -i -X POST http://127.0.0.1:3212/api/fetch-preview \
       -H "Content-Type: application/json" \
       -d '{"url":"http://127.1:3212/demo-redirect"}'
     ```

     - Khi ứng dụng chỉ kiểm tra URL ban đầu mà để `fetch()` tự động theo `302 Found`, yêu cầu thứ hai chuyển thẳng tới `http://127.0.0.1:3212/internal/status` mà không đi qua lại bất kỳ bước kiểm tra nào.
- **Vì sao bốn cơ chế phòng thủ sơ sài bị vô hiệu hóa:**
  - **Lọc chuỗi hostname theo blacklist:**
    - Danh sách chặn dạng chuỗi văn bản không bao giờ bao quát hết các biểu diễn hợp lệ của một địa chỉ IP nội bộ theo chuẩn RFC cùng IANA như toàn bộ dải `127.0.0.0/8`, dạng rút gọn `127.1`, địa chỉ IPv6 `[::1]`, dạng IPv4-mapped IPv6 `[::ffff:127.0.0.1]`, hay một tên miền công khai có bản ghi DNS `A` trỏ trực tiếp sang dải `RFC 1918` (`10.0.0.0/8`).
    - Giải pháp bắt buộc phải kiểm tra giá trị địa chỉ IP đã được chuẩn hóa sau phân giải DNS thay vì so chuỗi tên miền.
  - **Tự động theo HTTP Redirect:**
    - Nếu URL ban đầu thuộc một tên miền bên ngoài nằm trong allowlist nhưng trang đích cho phép chuyển hướng mở hoặc bị chiếm quyền, phản hồi `301`/`302`/`307`/`308` sẽ điều hướng kết nối tiếp theo sang mạng nội bộ.
    - Khi tắt auto-redirect hoặc xác minh lại đầy đủ cả URL lẫn địa chỉ IP sau phân giải DNS cho từng bước nhảy, nguy cơ này bị loại bỏ hoàn toàn.
  - **Khác biệt giữa các trình phân tích URL (`URL Parser Discrepancy`):**
    - Nếu bước kiểm tra dùng biểu thức chính quy (regex) hoặc bộ phân tích cũ tách chuỗi không nhất quán với bộ phân tích WHATWG URL của thư viện HTTP client, các cấu trúc đặc biệt như thành phần userinfo (`https://allowed.example.com@target.example.org`), dấu gạch chéo ngược (`\`) hoặc dấu chấm cuối tên miền có thể khiến bộ kiểm tra đọc ra host hợp lệ nhưng thư viện mạng lại kết nối tới host khác.
    - Ứng dụng phải dùng thống nhất đúng một chuẩn phân tích URL (`new URL()`) ở cả bước xác thực lẫn bước gửi request và từ chối mọi URL có chứa `username` hoặc `password`.
  - **DNS Rebinding (Lỗi tranh chấp `TOCTOU`):**
    - **TOCTOU** (*Time-of-Check to Time-of-Use* — khoảng trống thời gian giữa thời điểm kiểm tra điều kiện với thời điểm tài nguyên thực sự được sử dụng) xảy ra khi ứng dụng gọi `dns.lookup(hostname)` để xác minh IP công cộng ở bước 1, rồi gọi `fetch(url)` ở bước 2 khiến thư viện mạng thực hiện thêm một lượt truy vấn DNS độc lập.
    - Nếu máy chủ DNS quản lý tên miền đặt **TTL** (*Time To Live* — thời gian bộ đệm DNS giữ kết quả phân giải) bằng `0` giây, lượt truy vấn đầu tiên trả về một địa chỉ IP công cộng vượt qua bước kiểm tra, còn lượt truy vấn thứ hai ngay sau đó trả về một địa chỉ nội bộ thuộc `RFC 1918` hoặc `169.254.0.0/16` đúng lúc socket TCP mở kết nối.
    - Để triệt tiêu DNS Rebinding, mã nguồn phải phân giải DNS đúng một lần, xác minh mọi IP trả về đều hợp lệ rồi ghim cứng đúng IP đã xác minh vào kết nối socket thông qua hàm `lookup` tùy biến.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3212`):**

```javascript
import http from "node:http";
import { json } from "node:stream/consumers";

const sendJson = (res, status, data) => { res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" }); res.end(JSON.stringify(data)); };

// Lỗi 1: Bộ lọc blacklist chỉ so chuỗi thô "localhost" và "127.0.0.1" (bỏ sót 127.1, ::1, RFC 1918, IMDS)
const isNaiveBlocked = (url) => url.toLowerCase().includes("localhost") || url.includes("127.0.0.1");

const server = http.createServer(async (req, res) => {
  const { pathname } = new URL(req.url || "/", "http://127.0.0.1:3212");

  // Hai tuyến cục bộ mô phỏng dịch vụ nội bộ VPC cùng máy chủ ngoài trả 302 Redirect
  if (req.method === "GET" && pathname === "/internal/status") {
    return sendJson(res, 200, { service: "billing-internal", dbHost: "10.0.2.15" });
  }
  if (req.method === "GET" && pathname === "/demo-redirect") {
    res.writeHead(302, { Location: "http://127.0.0.1:3212/internal/status" });
    return res.end();
  }
  if (req.method !== "POST" || pathname !== "/api/fetch-preview") {
    return sendJson(res, 404, { error: "Not found" });
  }

  const body = await json(req).catch(() => ({}));
  const targetUrl = typeof body?.url === "string" ? body.url.trim() : "";
  if (!targetUrl || isNaiveBlocked(targetUrl)) return sendJson(res, 400, { error: "Invalid or blocked URL" });

  try {
    // Lỗi 2: Gọi thẳng fetch(targetUrl) thiếu khóa https/port 443, thiếu lọc IP sau DNS, bật mặc định redirect: "follow"
    const upstream = await fetch(targetUrl);
    // Lỗi 3: Trả trực tiếp nội dung phản hồi nội bộ về cho client (Classic SSRF)
    return sendJson(res, 200, { requestedUrl: targetUrl, upstreamStatus: upstream.status, preview: (await upstream.text()).slice(0, 500) });
  } catch (err) {
    return sendJson(res, 502, { error: "Upstream request failed", detail: err.message });
  }
});

server.listen(3212, "127.0.0.1", () => console.log("Vulnerable SSRF demo on http://127.0.0.1:3212"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (`isNaiveBlocked` lọc chuỗi thô):**
    - Chỉ kiểm tra `.includes("localhost")` hay `.includes("127.0.0.1")` trên chuỗi gốc chưa qua chuẩn hóa `new URL()`, nên dễ dàng bị vượt qua bởi dạng rút gọn `http://127.1:3212/internal/status`, mọi IP khác trong `127.0.0.0/8`, IPv6 (`::1`), dải `RFC 1918`, dải link-local `169.254.0.0/16` hoặc tên miền có bản ghi DNS trỏ vào IP nội bộ.
  - **Lỗi 2 (`fetch(targetUrl)` thiếu chốt chặn mạng cùng redirect):**
    - Không khóa giao thức `https:` hay cổng `443`, không kiểm tra địa chỉ IP sau phân giải DNS và để mặc định `redirect: "follow"` khiến `302 Found` chuyển hướng tự động vào `/internal/status`.
    - Thiếu `timeout` cùng giới hạn số byte đọc nên đích đến có thể kéo dài kết nối hoặc trả phản hồi quá lớn làm cạn bộ nhớ backend.
  - **Lỗi 3 (Phản xạ trực tiếp dữ liệu nội bộ):**
    - Trả nguyên `preview` cùng thông điệp lỗi `err.message`, tạo cả lỗ hổng Classic SSRF lẫn tín hiệu suy luận trạng thái cổng cho Blind SSRF.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js 24 LTS ESM — xuất các hàm kiểm soát cốt lõi kèm endpoint chạy cục bộ tại `127.0.0.1:3212`):**

```javascript
import http from "node:http";
import https from "node:https";
import net from "node:net";
import dns from "node:dns/promises";
import { json } from "node:stream/consumers";

const ALLOWED_HOSTS = new Set(["example.com", "www.example.com"]);
const MAX_RESPONSE_BYTES = 64 * 1024;

// Vá 1: Chặn toàn bộ dải IPv4 đặc biệt theo IANA (0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, >=224)
const parseV4 = (ip) => (net.isIP(ip) === 4 ? ip.split(".").map(Number) : null);
const isBlockedV4 = ([a, b]) =>
  a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
  (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
const parseV6 = (ip) => {
  let norm = ip.toLowerCase();
  const idx = norm.lastIndexOf(":");
  if (idx !== -1 && norm.slice(idx + 1).includes(".")) {
    const v4 = parseV4(norm.slice(idx + 1));
    if (!v4) return null;
    norm = `${norm.slice(0, idx)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = norm.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [], right = halves[1] ? halves[1].split(":") : [];
  const missing = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (halves.length === 2 ? missing < 1 : left.length !== 8) return null;
  const parts = [...left, ...Array(missing).fill("0"), ...right];
  return parts.every((p) => /^[0-9a-f]{1,4}$/.test(p)) ? parts.map((p) => Number.parseInt(p, 16)) : null;
};

// Vá 2: Kiểm tra tổng hợp IPv4 cùng IPv6 theo nguyên tắc Fail-Closed (gồm ::ffff: và NAT64 64:ff9b::)
export function isBlockedIp(ip) {
  const clean = String(ip || "").trim().split("%")[0], ver = net.isIP(clean);
  if (ver === 4) return isBlockedV4(parseV4(clean));
  if (ver !== 6) return true;
  const g = parseV6(clean);
  if (!g || g.slice(0, 6).every((x) => x === 0)) return true; // Lỗi định dạng, ::, ::1, ::/96
  const v4 = [g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff];
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return isBlockedV4(v4); // IPv4-mapped ::ffff:0:0/96
  if (g[0] === 0x0064 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return isBlockedV4(v4); // NAT64 64:ff9b::/96
  return (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00; // ULA, Link-Local, Multicast
}

// Vá 3: Chuẩn hóa bằng duy nhất WHATWG URL, ép HTTPS:443, chặn IP trần cùng Positive Allowlist
export function validateTargetUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:") throw new Error("Only HTTPS protocol is allowed");
  if (parsed.username || parsed.password) throw new Error("Credentials in URL are not allowed");
  if (parsed.port !== "" && parsed.port !== "443") throw new Error("Only port 443 is allowed");
  const hostname = parsed.hostname.toLowerCase(), bareHost = hostname.replace(/^\[|\]$/g, "");
  if (hostname.endsWith(".") || net.isIP(bareHost) !== 0) throw new Error("Raw IP and trailing dots are not allowed");
  if (!ALLOWED_HOSTS.has(hostname)) throw new Error("Target host is not in allowlist");
  return parsed;
}

// Vá 4: Phân giải DNS 1 lần, ghim IP vào socket (chống DNS Rebinding), từ chối 3xx cùng giới hạn dung lượng
export async function safeFetchHttps(rawUrl) {
  const parsedUrl = validateTargetUrl(rawUrl);
  const records = await dns.lookup(parsedUrl.hostname, { all: true, verbatim: true });
  if (!records.length || records.some((r) => isBlockedIp(r.address))) throw new Error("Blocked destination IP");
  const pinned = records[0];
  return new Promise((resolve, reject) => {
    const req = https.request({
      protocol: "https:", hostname: parsedUrl.hostname, servername: parsedUrl.hostname, port: 443,
      path: `${parsedUrl.pathname}${parsedUrl.search}`, method: "GET", rejectUnauthorized: true, autoSelectFamily: false,
      timeout: 5000, headers: { "User-Agent": "SafePreviewBot/1.0", Accept: "text/html, text/plain" },
      lookup: (_h, opts, cb) => {
        const done = typeof opts === "function" ? opts : cb;
        if (typeof opts === "object" && opts?.all) return done(null, [{ address: pinned.address, family: pinned.family }]);
        done(null, pinned.address, pinned.family);
      }
    }, (res) => {
      if ((res.statusCode || 0) >= 300 && res.statusCode < 400) { res.resume(); return reject(new Error("Redirects not allowed")); }
      const chunks = [];
      let total = 0;
      res.on("data", (c) => ((total += c.length) > MAX_RESPONSE_BYTES ? (res.destroy(), reject(new Error("Response too large"))) : chunks.push(c)));
      res.on("end", () => {
        const match = Buffer.concat(chunks).toString("utf8").match(/<title[^>]*>([^<]{1,120})<\/title>/i);
        resolve({ statusCode: res.statusCode || 0, title: match ? match[1].trim() : "No title available" });
      }).on("error", reject);
    });
    req.on("timeout", () => req.destroy(new Error("Upstream request timed out"))).on("error", reject).end();
  });
}

// Vá 5: Endpoint nhận URL bằng json(req), chỉ trả tiêu đề trích gọn cùng lỗi đồng nhất
http.createServer(async (req, res) => {
  const send = (code, data) => { res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" }); res.end(JSON.stringify(data)); };
  if (req.method !== "POST" || new URL(req.url || "/", "http://127.0.0.1:3212").pathname !== "/api/fetch-preview") return send(404, { error: "Not found" });
  try {
    const body = await json(req);
    if (!body || typeof body.url !== "string" || !body.url.trim()) return send(400, { error: "Invalid request body" });
    const { statusCode, title } = await safeFetchHttps(body.url.trim());
    return send(200, { status: statusCode, title });
  } catch { return send(400, { error: "URL could not be fetched safely" }); }
}).listen(3212, "127.0.0.1", () => console.log("Hardened SSRF demo on http://127.0.0.1:3212"));
```

- **Giải thích thay đổi:**
  - **Chuẩn hóa URL cùng Positive Allowlist (`validateTargetUrl`):**
    - Phân tích URL bằng duy nhất bộ phân tích WHATWG `new URL()`, ép buộc giao thức `https:`, từ chối `username`/`password`, chỉ cho phép cổng `443`, gỡ dấu ngoặc vuông IPv6 (`bareHost`) để chặn mọi địa chỉ IP trần (gồm cả `https://[::1]/`) cùng dấu chấm cuối tên miền rồi đối chiếu danh sách cho phép `ALLOWED_HOSTS`.
  - **Lọc toàn diện địa chỉ IPv4 cùng IPv6 theo chuẩn IANA (`isBlockedIp`):**
    - Chặn đủ 9 nhóm IPv4 đặc biệt (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`) cùng IPv6 (`::`, `::1`, `::/96`, `fc00::/7`, `fe80::/10`, `ff00::/8`).
    - Mở rộng IPv6 thành 8 nhóm 16-bit để bóc tách chính xác 32 bit IPv4 nằm trong dạng IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:7f00:1`) cùng NAT64 (`64:ff9b::127.0.0.1`), đồng thời áp dụng nguyên tắc **Fail-Closed** *(mặc định từ chối khi gặp chuỗi IP sai định dạng hoặc lỗi phân tích)*.
  - **Triệt tiêu DNS Rebinding bằng DNS Pinning (`safeFetchHttps`):**
    - Gọi `dns.lookup(parsedUrl.hostname, { all: true, verbatim: true })` đúng một lần và kiểm tra toàn bộ danh sách IP trả về để ngăn trường hợp tên miền trả xen kẽ IP công cộng với IP nội bộ.
    - Truyền hàm `lookup` tùy biến vào `https.request` để ghim cứng đúng cặp `{ address, family }` đã xác minh vào socket TCP, đồng thời giữ nguyên `hostname`, `servername` *(SNI — tên miền gửi trong gói chào TLS để máy chủ chọn đúng chứng chỉ)* cùng `rejectUnauthorized: true`.
  - **Tắt Auto-Redirect cùng giới hạn tài nguyên:**
    - Từ chối hoàn toàn mã chuyển hướng `3xx`, đặt `timeout: 5000` ms cùng trần `MAX_RESPONSE_BYTES` (64 KB), chỉ trích xuất trường `<title>` tối giản và trả thông báo lỗi tổng quát thay vì rò rỉ chi tiết mạng nội bộ.
    - Trong hệ thống production cần cấu hình thêm giới hạn kích thước request body ở tầng middleware hoặc Reverse Proxy.
    - Bản dựng server Docker đầy đủ kèm `internal-service` cùng bộ kiểm thử nằm tại **Lab 02** của [09_labs.md](09_labs.md).

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Áp dụng **Positive Allowlist** nghiêm ngặt thay cho blacklist: cố định giao thức `https:`, cổng `443`, danh sách tên miền hoặc đường dẫn cho phép theo nghiệp vụ.
  - Đóng gói cơ chế `safeFetchHttps` (chuẩn hóa `new URL()`, kiểm tra IP sau phân giải DNS trên cả IPv4 lẫn IPv6, ghim cứng IP vào `lookup`, tắt redirect `3xx`, bật `rejectUnauthorized: true`, giới hạn timeout cùng dung lượng body) thành một thư viện nội bộ dùng chung cho toàn dự án.
  - Chỉ trích xuất và trả về đúng dữ liệu tối thiểu cần cho giao diện (ví dụ tiêu đề bài viết hoặc ảnh đã xử lý lại), tuyệt đối không phản xạ raw HTTP response hoặc raw stack trace từ kết nối outbound về cho client.
- **Tầng Edge:**
  - Bật kiểm tra JSON schema chặt chẽ tại tầng API Gateway cùng cấu hình Rate-based rules trên [AWS WAF](../../../aws/output/waf/01_tong_quan.md) cho các endpoint nhận URL đầu vào nhằm làm chậm và phát hiện sớm hành vi thăm dò Blind SSRF.
  - Tách các tính năng buộc phải gọi URL do người dùng chỉ định (webhook delivery, link preview, PDF rendering) ra một microservice riêng biệt đi qua **Outbound Forward Proxy** có danh sách đích cho phép tập trung, giảm phạm vi ảnh hưởng đối với các API nghiệp vụ lõi.
- **Tầng Hạ tầng:**
  - **Bắt buộc AWS EC2 IMDSv2 (Instance Metadata Service Version 2):**
    - Tham chiếu cấu trúc máy ảo cùng Instance Metadata tại [Amazon EC2](../../../aws/output/ec2/01_tong_quan.md).
    - Ở phiên bản cũ **IMDSv1**, chỉ một yêu cầu `GET` đơn giản tới `169.254.169.254` là đủ để đọc thông tin xác thực tạm thời của EC2 Instance Profile, khiến hầu hết lỗ hổng Classic SSRF có thể trích xuất IAM credentials trực tiếp.
    - **IMDSv2** chuyển sang mô hình xác thực theo phiên 2 bước: ứng dụng bắt buộc gửi yêu cầu `PUT` tới `/latest/api/token` kèm header `X-aws-ec2-metadata-token-ttl-seconds` (đồng thời từ chối mọi request chứa header `X-Forwarded-For`) để lấy session token, sau đó mới gửi yêu cầu `GET` kèm header `X-aws-ec2-metadata-token`.
    - Nhờ yêu cầu phương thức `PUT` cùng custom header riêng biệt, các lỗi SSRF thông thường chỉ ép backend gửi `GET` hoặc đi qua lớp reverse proxy không thể tự lấy được session token.
    - Ba thiết lập hạ tầng bắt buộc trên Amazon EC2 gồm:
      - `HttpTokens = required`:
        - Khóa chặt chế độ chỉ chấp nhận IMDSv2 và vô hiệu hóa hoàn toàn IMDSv1.
      - `HttpPutResponseHopLimit = 1`:
        - Giới hạn giá trị **IP TTL** (số chặng mạng tối đa mà gói phản hồi `PUT` được phép đi qua) ở mức `1`.
        - Mức `1` đảm bảo phản hồi cấp token không đi xuyên qua lớp cầu nối mạng ảo (như Docker bridge) vào bên trong container ứng dụng, ngăn container bị SSRF kế thừa quyền từ EC2 host.
        - Chỉ điều chỉnh giá trị này lên `2` khi container trên EC2 thực sự bắt buộc phải gọi IMDSv2 theo thiết kế có kiểm soát.
        - Khuyến nghị ưu tiên chuyển sang ECS Task IAM Role hoặc EKS Pod Identity để giữ hop limit ở mức `1`.
      - **Khóa mặc định toàn tài khoản theo Region (`ap-northeast-1`):**
        - Chạy lệnh AWS CLI áp dụng chính sách mặc định cho mọi EC2 instance khởi tạo mới trong tài khoản kết hợp Service Control Policy (SCP) kiểm tra điều kiện `ec2:MetadataHttpTokens`:

        ```bash
        aws ec2 modify-instance-metadata-defaults \
          --region ap-northeast-1 \
          --http-tokens required \
          --http-put-response-hop-limit 1
        ```

  - **Dùng định danh riêng cho từng Container trên AWS thay vì dùng chung EC2 Instance Profile:**
    - **Amazon ECS Task IAM Role:**
      - Tham chiếu mô hình task tại [Amazon ECS](../../../aws/output/ecs/01_tong_quan.md).
      - Khai báo `taskRoleArn` riêng theo nguyên tắc đặc quyền tối thiểu cho từng Task Definition.
      - ECS cấp thông tin xác thực qua `169.254.170.2` tại đường dẫn động chứa chuỗi định danh ngẫu nhiên trong biến môi trường `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` thay vì đường dẫn tĩnh.
    - **Amazon EKS Pod Identity:**
      - Ánh xạ từng IAM Role tới đúng Kubernetes ServiceAccount thông qua **EKS Pod Identity Agent** tại `169.254.170.23` (hoặc `fd00:ec2::23` trên IPv6).
      - Mọi yêu cầu tới `/v1/credentials` đều bắt buộc đính kèm header `Authorization` đọc từ tệp projected token gắn trong Pod (`AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`), nên một lỗi SSRF đơn thuần không có quyền đọc tệp cục bộ cùng chèn header tùy chỉnh sẽ không thể lấy được credentials của Pod.
  - **Lọc lưu lượng ra ngoài ở tầng mạng (Egress Filtering):**
    - Đặt dịch vụ fetcher trong private subnet tách biệt của [Amazon VPC](../../../aws/output/vpc/01_tong_quan.md), áp dụng Security Group egress hoặc AWS Network Firewall chặn toàn bộ kết nối ra ngoài nhắm vào dải CIDR nội bộ (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`) trừ những đích dịch vụ được phê duyệt rõ ràng.
- **Tầng CI/CD:**
  - Thiết lập **Semgrep custom rule** tự động gắn cờ và chặn merge Pull Request khi phát hiện mã nguồn gọi trực tiếp `fetch()`, `axios()`, `http.request()` hoặc `https.request()` với đối số URL xuất phát từ `req.body`, `req.query` hay `req.params` mà chưa đi qua wrapper `safeFetchHttps` chuẩn.
  - Bổ sung bộ **Unit Test cùng Integration Test** chạy trên mọi Pull Request để xác minh hàm `isBlockedIp()` chặn đúng 100% các dải IPv4, IPv6, IPv4-mapped IPv6 cùng NAT64 theo chuẩn IANA, đồng thời kiểm thử từ chối `http:`, cổng khác `443` cùng mã phản hồi `302`.
  - Chạy công cụ quét **IaC (Checkov)** trên mã Terraform/CloudFormation để chặn mọi thay đổi khởi tạo `aws_instance` hay `aws_launch_template` thiếu khối `metadata_options` với `http_tokens = "required"` và `http_put_response_hop_limit = 1`.

## 7. Checklist kiểm tra

- **Lập danh mục kết nối outbound (`ASVS v5.0.0 V13.1.1` — Level 2):**
  - Toàn bộ tính năng khởi phát kết nối mạng từ backend đều được kiểm kê rõ ràng, đánh dấu cụ thể các endpoint tiếp nhận URL hoặc hostname từ người dùng để áp dụng cơ chế phòng vệ bắt buộc.
- **Áp dụng positive allowlist cho URL đích (`ASVS v5.0.0 V1.3.6` — Level 2):**
  - Xác thực nghiêm ngặt giao thức (`https:`), tên miền thuộc danh sách cho phép, cổng kết nối (`443`), đường dẫn dự kiến, đồng thời loại bỏ hoàn toàn `username`/`password` trong URL cùng ký tự điều khiển nguy hiểm.
- **Thống nhất duy nhất một trình phân tích URL (`ASVS v5.0.0 V1.5.3` — Level 3):**
  - Cả bước kiểm tra lẫn bước thực thi kết nối outbound đều dùng chung chuẩn phân tích WHATWG `new URL()`, không kết hợp biểu thức chính quy hoặc bộ phân tích cũ gây sai lệch parser discrepancy.
- **Kiểm soát dải IP sau DNS cùng tường lửa egress (`ASVS v5.0.0 V13.2.4`, `V13.2.5` — Level 2):**
  - Phân giải DNS một lần, từ chối mọi IP nằm trong dải đặc biệt IANA (IPv4, IPv6, IPv4-mapped IPv6), ghim cứng IP đã xác minh qua hàm `lookup` tùy biến chống DNS Rebinding và thực thi allowlist đồng bộ tại tầng mạng egress.
- **Tắt tự động theo chuyển hướng HTTP (`ASVS v5.0.0 V15.3.2` — Level 2):**
  - Vô hiệu hóa auto-redirect trên mọi HTTP client outbound.
  - Nếu nghiệp vụ bắt buộc phải đi theo `3xx` thì chạy lại đầy đủ toàn bộ quy trình kiểm tra URL, DNS cùng địa chỉ IP cho mỗi bước chuyển hướng.
- **Bắt buộc TLS cùng xác minh chứng chỉ outbound (`ASVS v5.0.0 V12.3.1`, `V12.3.2` — Level 2):**
  - Mọi kết nối từ backend ra tài nguyên bên ngoài đều sử dụng HTTPS với cơ chế kiểm tra chứng chỉ cùng tên miền đích bật mặc định (`rejectUnauthorized: true`), tuyệt đối không bỏ qua lỗi chứng chỉ TLS.
- **Khóa chặt dịch vụ metadata cloud cùng giới hạn phản hồi (AWS Defense-in-Depth):**
  - Bật bắt buộc AWS EC2 **IMDSv2** (`HttpTokens = required`, `HttpPutResponseHopLimit = 1`, áp dụng mặc định qua `modify-instance-metadata-defaults`), sử dụng ECS Task IAM Role hoặc EKS Pod Identity cho container, kết hợp đặt `timeout`, giới hạn dung lượng phản hồi và không trả raw upstream body ra client.

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A01:2025 Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/)
- [OWASP API Security Top 10:2023 — API7:2023 Server Side Request Forgery](https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/)
- [OWASP ASVS v5.0.0 — Chapter V1: Encoding and Sanitization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [OWASP ASVS v5.0.0 — Chapter V12: Secure Communication](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md)
- [OWASP ASVS v5.0.0 — Chapter V13: Configuration](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)
- [OWASP ASVS v5.0.0 — Chapter V15: Secure Coding and Architecture](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [OWASP Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-918 — Server-Side Request Forgery (SSRF)](https://cwe.mitre.org/data/definitions/918.html)
- [IANA — IPv4 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)
- [IANA — IPv6 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml)
- [AWS EC2 Documentation — Configure Instance Metadata Options (IMDSv2)](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)
- [AWS ECS Documentation — Task IAM Role](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)
- [AWS EKS Documentation — Learn how EKS Pod Identity works](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html)
- [PortSwigger Web Security Academy — Server-Side Request Forgery (SSRF)](https://portswigger.net/web-security/ssrf)

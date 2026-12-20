# Lỗi xử lý tệp

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Ứng dụng web thường cho phép người dùng tải lên ảnh, tải xuống chứng từ hoặc nhập tệp cấu hình, nhưng nếu backend tin thẳng tên tệp, đường dẫn, cấu trúc XML hay chuỗi dữ liệu tuần tự hóa từ client thì dữ liệu đầu vào có thể thoát khỏi thư mục lưu trữ hoặc thay đổi hành vi thực thi của máy chủ.
- **Lỗi xử lý tệp cùng bộ phân tích cú pháp (File Handling & Parser Flaws)** là nhóm lỗ hổng phát sinh tại các điểm ứng dụng thao tác với hệ thống tệp tin (file system) hoặc giải mã định dạng có cấu trúc như XML, YAML, tệp nén ZIP cùng đối tượng tuần tự hóa mà thiếu kiểm soát ranh giới tin cậy.
- Trong thực tế phát triển ứng dụng, nhóm lỗi này hội tụ thành bốn bề mặt rủi ro gắn chặt với nhau:
  - **Unrestricted File Upload:**
    - Chấp nhận tệp tải lên mà không kiểm tra dung lượng tối đa, chữ ký nội dung thực (magic bytes) cùng vị trí lưu trữ cô lập.
  - **Path Traversal:**
    - Ghép thẳng tên tệp hoặc đường dẫn từ client vào hàm đọc/ghi ổ đĩa khiến truy vấn vượt ra ngoài thư mục gốc cho phép.
  - **XML External Entity (XXE):**
    - Cấu hình bộ phân tích XML cho phép xử lý khai báo thực thể bên ngoài khiến máy chủ tự đọc tệp cục bộ hoặc gửi truy vấn mạng nội bộ.
  - **Insecure Deserialization:**
    - Khôi phục đối tượng từ chuỗi dữ liệu không tin cậy bằng cơ chế cho phép khởi tạo kiểu tùy ý hoặc chạy mã động.
- **Ví dụ thực tế nhanh:**
  - Một hệ thống quản lý hồ sơ nhân sự cung cấp ba tính năng quen thuộc gồm tải ảnh đại diện (`POST /api/upload`), tải lại hợp đồng PDF (`GET /api/files?name=...`) cùng nhập cấu hình quy tắc báo cáo (`POST /api/import-config`).
  - Nếu backend chỉ nhìn header `Content-Type` khi nhận ảnh, nối chuỗi trực tiếp tham số `name` vào thư mục lưu trữ và cho phép tệp cấu hình khai báo thực thể ngoài hoặc biểu thức khởi tạo động, cả ba tính năng nghiệp vụ bình thường này đều trở thành đường truy cập trái phép vào dữ liệu nội bộ của máy chủ.
- **Tác động thực tế khi làm sai:**
  - Lộ tệp cấu hình chứa khóa bí mật, chứng chỉ TLS, thông tin kết nối cơ sở dữ liệu hoặc dữ liệu người dùng khác nằm ngoài thư mục tải lên.
  - Thực thi mã JavaScript trái phép trong trình duyệt nạn nhân (Stored XSS) khi phục vụ tệp `.svg` hoặc `.html` tải lên trên cùng origin với ứng dụng chính.
  - Chiếm quyền thực thi mã trên máy chủ (Remote Code Execution — RCE) nếu tệp tải lên được lưu trong thư mục thực thi mã hoặc dữ liệu giải tuần tự kích hoạt hàm thực thi động.
  - Gây từ chối dịch vụ (Denial of Service — DoS) do đầy ổ đĩa hoặc tràn bộ nhớ RAM khi xử lý tệp nén phình dung lượng (Zip Bomb), ảnh kích thước điểm ảnh khổng lồ (Pixel Flood) hoặc mở rộng thực thể XML theo cấp số nhân.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025`:
    - `A01:2025 – Broken Access Control` (Path Traversal `CWE-22`).
    - `A02:2025 – Security Misconfiguration` (XML External Entity `CWE-611`).
    - `A06:2025 – Insecure Design` (Unrestricted File Upload `CWE-434`).
    - `A08:2025 – Software or Data Integrity Failures` (Insecure Deserialization `CWE-502`).
  - `OWASP ASVS 5.0` (`v5.0.0`):
    - `V1.5` (`V1.5.1`, `V1.5.2`, `V1.5.3` — Safe Deserialization cùng phòng chống XXE).
    - `V5` (`V5.1.1`, `V5.2.1`–`V5.2.6`, `V5.3.1`–`V5.3.3`, `V5.4.1`–`V5.4.3` — File Upload, File Storage, File Download).
  - `RFC 6266`:
    - Quy cách sử dụng cùng mã hóa tên tệp an toàn trong header `Content-Disposition`.

## 2. Cơ chế hoạt động

### 2.1 Unrestricted File Upload

- **Vấn đề cần giải quyết:**
  - Người dùng hoàn toàn có thể sửa đổi tùy ý phần mở rộng tệp (ví dụ đổi `.html` thành `.png`) lẫn header `Content-Type` trong gói HTTP request trước khi gửi lên máy chủ.
  - Nếu hệ thống chỉ kiểm tra bề mặt (đuôi tệp hoặc `Content-Type`), lưu tệp trực tiếp vào ổ đĩa cục bộ của máy chủ ứng dụng hoặc trả thẳng tệp ra trình duyệt trên cùng tên miền chính, tệp dữ liệu có thể biến thành mã độc phía trình duyệt, mã thực thi phía máy chủ hoặc tác nhân làm cạn kiệt tài nguyên.
- **Cách hoạt động từng bước:**
  - **Kiểm tra chữ ký nhị phân (Magic Bytes):**
    - **Magic Bytes** *(còn gọi là file signature)* là chuỗi byte cố định nằm ở đầu nội dung nhị phân của tệp giúp xác định định dạng thực tế độc lập với tên tệp hay header HTTP.
    - Thay vì tin `Content-Type: image/png` do client khai báo, server đọc trực tiếp các byte đầu tiên của `Buffer` để xác minh định dạng thật khớp với danh sách phần mở rộng cho phép (allowlist).
  - **Tái mã hóa tệp ảnh (Image Re-encoding):**
    - Một tệp **Polyglot** có thể mang phần đầu đúng chuẩn Magic Bytes của ảnh hợp lệ nhưng chèn thêm payload văn bản hoặc siêu dữ liệu EXIF độc hại ở phần sau.
    - Khi hệ thống giải mã rồi mã hóa lại ảnh bằng thư viện chuyên dụng (như `sharp`), toàn bộ byte rác ngoài cấu trúc điểm ảnh cùng metadata không cần thiết bị loại bỏ sạch, đồng thời kiểm soát được kích thước chiều rộng/chiều cao điểm ảnh.
  - **Ngăn chặn tấn công tài nguyên tệp nén cùng hình ảnh:**
    - **Zip Bomb** là tệp nén dung lượng nhỏ (vài chục KB) chứa dữ liệu lặp nén ở tỉ lệ cực cao khiến kích thước sau giải nén phình lên hàng gigabyte làm đầy ổ đĩa hoặc treo CPU.
    - **Pixel Flood** là tệp ảnh dung lượng byte nhỏ nhưng khai báo kích thước khung hình cực lớn (ví dụ `65535 x 65535` pixel) khiến thư viện xử lý ảnh cấp phát hàng gigabyte RAM khi bung mảng điểm ảnh.
    - Hệ thống cần áp đặt ngưỡng dung lượng tệp tải lên, giới hạn dung lượng sau giải nén, giới hạn số tệp con trong archive, giới hạn kích thước pixel tối đa cùng hạn mức dung lượng (quota) theo từng tài khoản.
  - **Chặn thực thi trên trình duyệt cùng máy chủ:**
    - **MIME Sniffing** là cơ chế trình duyệt tự đọc vài byte đầu của phản hồi để tự đoán định dạng nếu thiếu chỉ thị từ server, dễ làm tệp tải lên chứa thẻ HTML chạy thành mã kịch bản.
    - Tệp **SVG** (`.svg`) dù thuộc nhóm đồ họa vector nhưng bản chất là tài liệu XML có thể chứa thẻ `<script>` cùng trình xử lý sự kiện như `onload`, gây Stored XSS nếu mở trực tiếp trên cùng origin của ứng dụng chính.
    - Do đó tệp do người dùng tải lên không bao giờ được lưu trong thư mục thực thi mã của web server, luôn đổi tên bằng định danh nội bộ (UUID), phục vụ ở một tên miền tách biệt (sandbox domain không chứa cookie phiên của ứng dụng chính) kèm `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` cùng `Content-Security-Policy: default-src 'none'`.
  - **Mô hình lưu trữ cô lập với Amazon S3 cùng quét mã độc bất đồng bộ:**
    - Thay vì đẩy toàn bộ luồng dữ liệu nhị phân đi qua máy chủ Node.js gây nghẽn băng thông cùng bộ nhớ, backend cấp một **S3 Presigned POST** *(chính sách POST có chữ ký thời hạn ngắn kèm điều kiện `["content-length-range", min, max]` cùng `Content-Type` cố định cho một object key duy nhất để S3 cưỡng chế ngưỡng dung lượng tối đa ngay tại biên lưu trữ)*.
    - Lưu ý phân biệt với **S3 Presigned PUT URL**:
      - **S3 Presigned PUT URL** không hỗ trợ điều kiện khoảng dung lượng `content-length-range`, chỉ ký được một giá trị `Content-Length` cố định chính xác từng byte nếu biết trước kích thước tệp (và nếu bỏ trống không ký thì S3 cho phép tải lên tới 5 GB trong một yêu cầu PUT đơn).
      - Do đó khi cần cưỡng chế ngưỡng dung lượng tối đa cho luồng tải tệp trực tiếp từ trình duyệt lên S3, hệ thống sử dụng **S3 Presigned POST** kèm POST Policy `content-length-range`.
    - Tệp mới đi vào **Landing/Staging Bucket** khóa kín bằng **S3 Block Public Access** để người dùng tuyệt đối không thể truy cập công khai trước khi kiểm định.
    - **Amazon GuardDuty Malware Protection for S3** tự động quét từng object vừa tải lên và gắn nhãn kết quả `GuardDutyMalwareScanStatus` (`NO_THREATS_FOUND`, `THREATS_FOUND`, `UNSUPPORTED`, `ACCESS_DENIED`, `FAILED`) đồng thời phát sự kiện qua **Amazon EventBridge**.
    - Worker kiểm định phía sau chỉ chuyển các tệp đạt `NO_THREATS_FOUND` kèm xác minh Magic Bytes/re-encoding sang **Clean Bucket** để phân phối qua **CloudFront** ở tên miền riêng tách origin (ví dụ `uploads-cdn.example.com`), còn tệp phát hiện mối đe dọa bị cách ly sang **Quarantine Bucket** hoặc xóa tự động.
- **Ví dụ minh họa cụ thể:**
  - Bảng đối chiếu chữ ký Magic Bytes thật của bốn định dạng phổ biến:

| Định dạng | Đuôi mở rộng | Magic Bytes (Hex) | Chuỗi ASCII tương ứng |
| :--- | :--- | :--- | :--- |
| PNG | `.png` | `89 50 4E 47 0D 0A 1A 0A` | `.PNG....` |
| JPEG | `.jpg` / `.jpeg` | `FF D8 FF` | *(nhị phân SOI + marker)* |
| PDF | `.pdf` | `25 50 44 46 2D` | `%PDF-` |
| ZIP | `.zip` | `50 4B 03 04` | `PK..` |

  - Minh họa request giả mạo header `Content-Type` khi gửi nội dung SVG nhưng khai báo là ảnh PNG:

```http
POST /api/upload HTTP/1.1
Host: 127.0.0.1:3217
Content-Type: image/png
X-Filename: avatar.png
Content-Length: 55

<svg xmlns="http://www.w3.org/2000/svg"><text>x</text></svg>
```

  - Quan sát 8 byte đầu của thân request:
    - Nội dung thực bắt đầu bằng `3C 73 76 67 20 78 6D 6C` (`<svg xml`), hoàn toàn không khớp chữ ký PNG `89 50 4E 47 0D 0A 1A 0A`.
    - Bộ lọc chỉ đọc header `Content-Type: image/png` sẽ cho lọt tệp này, còn bộ kiểm tra Magic Bytes trên `Buffer` từ chối ngay với mã `415 Unsupported Media Type`.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Client)"]
        Browser["User Browser<br/>(Upload File)"]
    end

    subgraph AppZone["Trusted App Zone (API)"]
        API["Backend API<br/>(Auth + Quota + Sign POST)"]
        Worker["Validation Worker<br/>(Magic Bytes + Re-encode)"]
    end

    subgraph StagingZone["Isolated Staging Storage"]
        Landing["S3 Landing Bucket<br/>(Block Public Access)"]
        GuardDuty["GuardDuty Malware<br/>Protection for S3"]
        Quarantine["S3 Quarantine Bucket<br/>(Restricted Access)"]
    end

    subgraph DeliveryZone["Isolated Delivery Domain"]
        Clean["S3 Clean Bucket<br/>(UUID Key Only)"]
        CDN["CloudFront Sandbox Domain<br/>(uploads-cdn.example.com)"]
    end

    Browser -->|"1. Xin Presigned POST"| API
    API -->|"2. Trả POST Policy + UUID Key"| Browser
    Browser -->|"3. POST trực tiếp theo Policy size limit"| Landing
    Landing -.->|"4. Tự động quét object mới"| GuardDuty
    GuardDuty --x|"5a. THREATS_FOUND: Cách ly"| Quarantine
    GuardDuty -->|"5b. NO_THREATS_FOUND (EventBridge)"| Worker
    Worker -->|"6. Verify Magic Bytes + Copy sạch"| Clean
    Clean -->|"7. OAC Private Read"| CDN
    CDN -->|"8. Attachment + nosniff + CSP none"| Browser

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style StagingZone fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style DeliveryZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Browser fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Worker fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Landing fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style GuardDuty fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    style Quarantine fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Clean fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style CDN fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.2 Path Traversal

- **Vấn đề cần giải quyết:**
  - Nhiều endpoint tải xuống tài liệu hoặc giải nén tệp nhận tên tệp trực tiếp từ query string, URL parameter hoặc metadata nằm trong tệp nén ZIP.
  - Hệ điều hành diễn giải các ký hiệu điều hướng thư mục tương đối khi mở tệp, nên nếu ứng dụng chỉ ghép chuỗi đường dẫn mà không khóa chặt phạm vi thư mục gốc thì thao tác đọc hoặc ghi sẽ thoát khỏi thư mục lưu trữ dự định.
- **Cách hoạt động từng bước:**
  - **Ký hiệu điều hướng ngược (`../` và `..\`):**
    - Trên hệ điều hành POSIX (Linux, macOS), chuỗi `../` yêu cầu hệ thống tệp lùi lên một cấp thư mục cha.
    - Trên Windows, cả `../` lẫn `..\` đều hoạt động như dấu phân tách thư mục.
    - Khi truyền tên tệp dạng `../config.json` vào `path.join("/tmp/app-uploads", name)`, Node.js rút gọn thành `/tmp/config.json`, vượt ra khỏi thư mục `/tmp/app-uploads`.
  - **Chuẩn hóa đường dẫn (Canonicalization):**
    - **Canonicalization** là quá trình quy đổi mọi biểu diễn đường dẫn phức tạp (chứa `.`, `..`, dấu `/` lặp lại hoặc liên kết mềm symlink) về một đường dẫn tuyệt đối duy nhất trên đĩa trước khi đối chiếu quyền truy cập.
    - Trong Node.js, `path.resolve(BASE_DIR, filename)` tính ra đường dẫn tuyệt đối sau khi rút gọn các đoạn `..`, còn `fs.realpath()` giải quyết thêm các liên kết tượng trưng (**symlink** — lối tắt trỏ sang vị trí tệp khác trên ổ đĩa) để chặn tình huống tệp nằm trong thư mục gốc nhưng trỏ ra tệp nhạy cảm bên ngoài.
  - **Lỗi khớp tiền tố thư mục (Directory Prefix Confusion):**
    - Giả sử thư mục lưu trữ công khai là `/tmp/uploads` và máy chủ có thêm thư mục anh em `/tmp/uploads-private` chứa tệp nhạy cảm.
    - Nếu lập trình viên chỉ viết `resolved.startsWith(BASE_DIR)` mà thiếu dấu phân tách thư mục `path.sep` (`/` trên POSIX), biểu thức `"/tmp/uploads-private/key.txt".startsWith("/tmp/uploads")` vẫn trả về `true` dù đường dẫn đã thoát khỏi `/tmp/uploads`.
    - Kiểm tra chính xác bắt buộc so sánh với `BASE_DIR + path.sep` (sau khi đã chuẩn hóa `BASE_DIR` bằng `path.resolve`), tốt hơn nữa là tránh hoàn toàn việc dùng tên tệp từ client làm khóa tra cứu trên ổ đĩa mà chỉ tra theo mã `UUID` sinh nội bộ.
  - **Biến thể trên tệp nén (Zip Slip cùng Symlink Attack):**
    - **Zip Slip:**
      - Xảy ra khi tệp nén `.zip` hoặc `.tar` chứa mục có đường dẫn tương đối như `../../app/config.json`.
      - Nếu thư viện giải nén nối thẳng tên mục vào thư mục đích mà không loại bỏ đường dẫn cha, quá trình giải nén sẽ ghi đè tệp hệ thống ngoài ý muốn.
    - **Symlink Attack:**
      - Xảy ra khi tệp nén nhúng một liên kết tượng trưng trỏ tới tệp nhạy cảm ngoài thư mục giải nén.
      - Nếu dịch vụ giải nén giữ nguyên symlink rồi cho tải xuống, người dùng sẽ đọc được tệp đích ngoài phạm vi lưu trữ.
- **Ví dụ minh họa cụ thể:**
  - Xét thư mục gốc chuẩn hóa `BASE_DIR = "/tmp/app-uploads"` (nên `BASE_DIR + path.sep` là `"/tmp/app-uploads/"`):

| Giá trị `name` đầu vào | Kết quả `path.resolve(BASE_DIR, name)` | Kiểm tra thiếu `path.sep` (`startsWith(BASE_DIR)`) | Kiểm tra chuẩn (`startsWith(BASE_DIR + path.sep)`) |
| :--- | :--- | :--- | :--- |
| `report-q1.png` | `/tmp/app-uploads/report-q1.png` | `true` (hợp lệ) | `true` (hợp lệ) |
| `../sandbox-secret.txt` | `/tmp/sandbox-secret.txt` | `false` (bị chặn) | `false` (bị chặn) |
| `../app-uploads-private/token.txt` | `/tmp/app-uploads-private/token.txt` | `true` (lọt lỗi tiền tố) | `false` (bị chặn) |

### 2.3 XML External Entity

- **Vấn đề cần giải quyết:**
  - Định dạng **XML** *(Extensible Markup Language)* xuất hiện rộng rãi trong giao thức SOAP, xác thực SAML, nguồn cấp RSS, bản đồ trang web sitemap cùng các định dạng đóng gói nén chứa XML bên trong như `.docx`, `.xlsx`, `.pptx`, `.odt` hay `.svg`.
  - Tiêu chuẩn XML cổ điển hỗ trợ cơ chế **DTD** để định nghĩa các biến thay thế gọi là thực thể (entity). Nếu bộ phân tích XML bật tính năng nạp thực thể từ bên ngoài theo mặc định, dữ liệu đầu vào có thể điều khiển chính máy chủ đọc tệp cục bộ hoặc gửi truy vấn mạng nội bộ.
- **Cách hoạt động từng bước:**
  - **DTD (Document Type Definition):**
    - Là khối khai báo bắt đầu bằng `<!DOCTYPE ...>` đặt ở đầu tài liệu XML nhằm mô tả quy tắc cấu trúc cùng danh sách thực thể nội bộ hoặc bên ngoài.
  - **External Entity (Thực thể bên ngoài):**
    - Được khai báo bằng từ khóa `SYSTEM` hoặc `PUBLIC` đi kèm một URI (như giao thức `file://` trỏ tới tệp cục bộ hoặc `http://` trỏ tới địa chỉ mạng nội bộ).
    - Khi XML parser gặp tham chiếu thực thể (ví dụ `&ref;`) trong nội dung tài liệu, nếu tính năng giải thực thể bên ngoài đang mở, parser tự động đọc nội dung từ URI đó rồi chèn kết quả vào cây dữ liệu XML trả cho ứng dụng.
  - **Các dạng hệ quả thường gặp:**
    - **In-band XXE:**
      - Nội dung đọc từ thực thể ngoài được ứng dụng hiển thị lại trực tiếp trong phản hồi HTTP hoặc thông báo lỗi.
    - **Out-of-Band (Blind) XXE:**
      - Ứng dụng không trả nội dung XML ra màn hình nhưng parser vẫn thực hiện truy vấn mạng ra ngoài hoặc dò quét dịch vụ nội bộ tương tự SSRF khi xử lý thực thể tham số (`%entity;`).
    - **XML Entity Expansion (Billion Laughs):**
      - Dùng nhiều thực thể nội bộ tham chiếu lồng nhau theo cấp số nhân khiến một thông điệp XML nhỏ nở ra hàng gigabyte trong bộ nhớ máy chủ, gây treo ứng dụng.
  - **Nguyên tắc chặn triệt để:**
    - Ưu tiên sử dụng định dạng dữ liệu đơn giản không có cơ chế thực thể như **JSON**.
    - Nếu yêu cầu nghiệp vụ bắt buộc xử lý XML, cấu hình parser vô hiệu hóa hoàn toàn khai báo `DOCTYPE` (DTD) cùng việc giải thực thể bên ngoài (`external-general-entities = false`, `external-parameter-entities = false`, `load-external-dtd = false`).
- **Ví dụ minh họa cụ thể:**
  - Đối chiếu cấu trúc tài liệu XML cấu hình hợp lệ với cấu trúc XML chứa khai báo `DOCTYPE` định nghĩa thực thể cục bộ trong môi trường kiểm thử học tập:

```xml
<!-- Tài liệu XML cấu hình hợp lệ: không có DOCTYPE, chỉ mang dữ liệu thuần -->
<config>
  <reportTitle>Monthly Summary</reportTitle>
  <retentionDays>30</retentionDays>
</config>
```

```xml
<!-- Cấu trúc XML không an toàn: khai báo DOCTYPE kèm External Entity trỏ tới tệp kiểm thử cục bộ -->
<!DOCTYPE config [
  <!ENTITY demoRef SYSTEM "file:///tmp/demo-sandbox/internal-note.txt">
]>
<config>
  <reportTitle>&demoRef;</reportTitle>
</config>
```

  - Nếu bộ phân tích XML không vô hiệu hóa `DOCTYPE`, phần tử `<reportTitle>` sẽ bị thay bằng toàn bộ nội dung của tệp `/tmp/demo-sandbox/internal-note.txt`.
  - Khi vô hiệu hóa DTD ngay tại tầng parser, mọi tài liệu chứa `<!DOCTYPE` đều bị từ chối lập tức trước khi thực hiện bất kỳ thao tác đọc tệp hay kết nối mạng nào.

### 2.4 Insecure Deserialization

- **Vấn đề cần giải quyết:**
  - Khi lưu trạng thái phiên, bộ nhớ đệm (cache), hàng đợi tin nhắn hoặc tệp cấu hình nâng cao, ứng dụng thực hiện **Serialization** *(chuyển đối tượng trong bộ nhớ thành chuỗi ký tự hoặc mảng byte)* và **Deserialization** *(dựng lại đối tượng trong bộ nhớ từ chuỗi ký tự hoặc mảng byte đó)*.
  - Một số bộ giải tuần tự hỗ trợ nhúng thông tin kiểu lớp (class/type tag) hoặc mã khởi tạo trực tiếp vào luồng dữ liệu. Nếu ứng dụng giải tuần tự dữ liệu đến từ người dùng chưa được xác minh toàn vẹn, luồng dữ liệu có thể ép ứng dụng khởi tạo lớp ngoài dự kiến hoặc thực thi mã tùy ý ngay trong bước giải mã.
- **Cách hoạt động từng bước:**
  - **Gadget Chain:**
    - Trong các ngôn ngữ hướng đối tượng có sẵn bộ giải tuần tự nhị phân đa hình (như `ObjectInputStream` của Java, `unserialize()` của PHP hay `pickle` của Python), kẻ tấn công ghép nối các lớp có sẵn trong thư viện ứng dụng (**gadgets**) có phương thức tự chạy lúc khôi phục đối tượng (như `readObject`, `__wakeup`, `__reduce__`) thành một chuỗi gọi liên hoàn đạt tới thao tác hệ thống.
  - **Bối cảnh thực tế trong Node.js:**
    - Hàm `JSON.parse()` tích hợp sẵn trong JavaScript chỉ sinh ra dữ liệu thuần (`object`, `array`, `string`, `number`, `boolean`, `null`), không hỗ trợ khôi phục hàm hay tự gọi hàm khởi tạo lớp tùy ý. Tuy nhiên kết quả sau `JSON.parse()` vẫn cần kiểm soát khóa `__proto__`, `constructor`, `prototype` khi sao chép thuộc tính để tránh Prototype Pollution (học ở `04_client_side_attacks.md`).
    - Rủi ro Insecure Deserialization trong Node.js chủ yếu xuất hiện khi lập trình viên:
      - Dùng thư viện tuần tự hóa hàm không an toàn như `node-serialize` (hỗ trợ tiền tố `_$$ND_FUNC$$_` rồi gọi `eval` lúc khôi phục).
      - Tự viết trình nạp cấu hình cho phép biểu thức tính toán động bằng `new Function(...)` hoặc `eval(...)` trên chuỗi lấy từ tệp người dùng tải lên.
      - Dùng `js-yaml` phiên bản trước `v4` với hàm `yaml.load()` mặc định hỗ trợ các tag thực thi hàm JavaScript (`!!js/function`) thay vì `yaml.safeLoad()`. Từ `js-yaml` `v4` trở đi, `yaml.load()` đã an toàn theo mặc định (`DEFAULT_SCHEMA`), và có thể khóa hẹp thêm về `JSON_SCHEMA` khi chỉ cần các kiểu dữ liệu cơ bản của JSON.
- **Ví dụ minh họa cụ thể:**
  - So sánh hai cách nạp cấu hình lọc báo cáo trong Node.js:
    - **Thiết kế thiếu an toàn (nhận chuỗi mã khởi tạo động trong JSON):**

```json
{
  "reportTitle": "Quarterly Export",
  "retentionDays": 30,
  "formatRule": "return value.trim().toUpperCase()"
}
```

    - Nếu backend đưa thẳng giá trị chuỗi `formatRule` vào `new Function("value", config.formatRule)` để biên dịch thành hàm chạy trên dữ liệu báo cáo, ranh giới giữa dữ liệu cấu hình với mã thực thi đã bị xóa bỏ hoàn toàn.
    - **Thiết kế an toàn (dùng JSON thuần với tên quy tắc thuộc allowlist cố định):**

```json
{
  "reportTitle": "Quarterly Export",
  "retentionDays": 30,
  "formatPreset": "uppercase_trim"
}
```

    - Backend dùng `JSON.parse()` rồi tra cứu `formatPreset` trong một `Map` cố định các hàm viết sẵn phía server (`uppercase_trim`, `lowercase_trim`, `plain`), tuyệt đối không biên dịch hay thực thi bất kỳ chuỗi mã nào lấy từ dữ liệu đầu vào.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Ứng dụng học tập chạy cục bộ tại `http://127.0.0.1:3217` (khởi tạo không gian lưu trữ tạm cô lập trong `os.tmpdir()`) mắc đồng thời các sai sót cấu hình cùng thiết kế xử lý đầu vào:
    - Endpoint `POST /api/upload` chỉ đối chiếu header `Content-Type` do client gửi, không đặt ngưỡng dung lượng tối đa nghiêm ngặt, không kiểm tra chữ ký nhị phân (Magic Bytes) và ghép trực tiếp tên tệp từ client vào thư mục lưu trữ.
    - Endpoint `GET /api/files?name=...` nối chuỗi đường dẫn bằng `path.join(UPLOAD_DIR, name)` mà không chuẩn hóa cùng đối chiếu ranh giới `UPLOAD_DIR + path.sep`, đồng thời trả phản hồi thiếu `Content-Disposition: attachment`, thiếu `X-Content-Type-Options: nosniff` cùng thiếu `Content-Security-Policy: default-src 'none'`.
    - Endpoint `POST /api/import-config` tiếp nhận biểu thức chuỗi trong tệp cấu hình JSON rồi biên dịch trực tiếp thành hàm bằng `new Function(...)` thay vì đối chiếu tên preset cố định, tương tự rủi ro khi một dịch vụ phân tích XML cấu hình giữ nguyên tính năng xử lý `DOCTYPE` cùng thực thể bên ngoài.
- **Trình tự kiểm tra phản hồi phòng thủ từng bước:**
  1. **Kiểm định quy trình nhận tệp tại `POST /api/upload` trên `http://127.0.0.1:3217`:**
     - Khi gửi yêu cầu tải lên với nội dung văn bản XML/SVG nhưng gắn header `Content-Type: image/png` kèm tên tệp kết thúc bằng `.svg` hoặc `.html`, máy chủ chỉ đọc giá trị header nên vẫn chấp nhận và trả mã `201 Created`.
     - Khi trình duyệt truy cập lại tệp đã lưu mà phản hồi HTTP thiếu `Content-Disposition: attachment`, thiếu `X-Content-Type-Options: nosniff` cùng thiếu `Content-Security-Policy: default-src 'none'`, trình duyệt có thể tự suy đoán kiểu MIME hoặc hiển thị trực tiếp nội dung kịch bản dưới cùng origin của ứng dụng chính.
  2. **Kiểm định ranh giới đường dẫn tại `GET /api/files` trên `http://127.0.0.1:3217`:**
     - Khi tham số truy vấn `name` chứa phân đoạn điều hướng thư mục cha đi ra ngoài thư mục tải lên công khai, hàm `path.join` tự rút gọn các phân đoạn tương đối mà không kiểm tra đường dẫn đích có còn nằm trong `UPLOAD_DIR` hay không.
     - Kết quả là máy chủ mở nhầm tệp ghi chú nội bộ nằm ở thư mục cha cô lập bên trong sandbox rồi trả mã `200 OK` kèm nội dung tệp ngoài phạm vi cho phép.
  3. **Kiểm định hành vi bộ phân tích XML ở chế độ mặc định thiếu an toàn:**
     - Nếu một tính năng nhập cấu hình XML sử dụng parser vẫn cho phép khai báo `DOCTYPE` kèm giải thực thể bên ngoài, tài liệu XML hợp lệ cú pháp nhưng chứa thực thể trỏ tới nguồn cục bộ hoặc mạng nội bộ sẽ kích hoạt thao tác đọc tài nguyên ngay trong bước phân tích cú pháp.
     - Ngoài nguy cơ lộ dữ liệu ngoài ý muốn, các định nghĩa thực thể tham chiếu lồng nhau theo cấp số nhân còn làm bộ nhớ tiêu thụ tăng đột biến trước khi tầng logic nghiệp vụ kịp kiểm tra nội dung.
  4. **Kiểm định ranh giới dữ liệu cùng mã thực thi tại `POST /api/import-config` trên `http://127.0.0.1:3217`:**
     - Khi trường `formatRule` trong thân JSON được đưa thẳng vào `new Function("value", config.formatRule)`, chuỗi dữ liệu đầu vào không còn là tham số cấu hình thuần mà trở thành mã JavaScript chạy trực tiếp trong tiến trình Node.js của máy chủ.
     - Phản hồi `200 OK` trả về kết quả đánh giá của biểu thức vừa biên dịch, xác nhận ranh giới giữa dữ liệu không tin cậy với mã thực thi đã bị phá vỡ.
- **Vì sao các biện pháp lọc sơ sài vẫn không an toàn:**
  - **Dùng `filename.replace("../", "")` một lần:**
    - Phép thay thế đơn lẻ chỉ loại bỏ đúng một lượt xuất hiện của chuỗi con cố định nên chuỗi lồng ghép vẫn tái tạo lại phân đoạn điều hướng thư mục cha sau bước lọc.
    - Cách lọc chuỗi đen này còn bỏ sót dấu phân tách thư mục khác nền tảng cùng các biến thể mã hóa ký tự đường dẫn.
  - **Dùng `path.join` kết hợp `startsWith(UPLOAD_DIR)` thiếu `path.sep`:**
    - Hàm `path.join` chỉ ghép và rút gọn cú pháp đường dẫn chứ không tự khóa phạm vi trong thư mục gốc.
    - Nếu bước kiểm tra tiền tố chỉ đối chiếu `resolved.startsWith(UPLOAD_DIR)` mà quên nối thêm dấu phân tách `path.sep`, đường dẫn trỏ tới thư mục anh em trùng phần đầu tên (ví dụ `/tmp/uploads-private/note.txt` so với `/tmp/uploads`) vẫn vượt qua điều kiện kiểm tra.
  - **Chỉ tin header `Content-Type` hoặc phần mở rộng tên tệp:**
    - Header HTTP lẫn đuôi tệp đều do phía client tự khai báo và có thể thay đổi tùy ý trước khi gửi lên máy chủ.
    - Muốn xác định đúng định dạng tệp, backend bắt buộc đọc chữ ký nhị phân Magic Bytes từ `Buffer`, kết hợp tái mã hóa nội dung ảnh cùng đổi tên lưu trữ bằng định danh nội bộ sinh phía máy chủ.
  - **Dùng danh sách đen từ khóa trên chuỗi XML hoặc giữ trình giải tuần tự biên dịch mã động:**
    - Lọc từ khóa bằng biểu thức chính quy trên văn bản thô thường không khớp hoàn toàn với cách bộ phân tích xử lý mã hóa ký tự hoặc khoảng trắng, tạo sai lệch parser differential.
    - Biện pháp an toàn triệt để là vô hiệu hóa hoàn toàn `DOCTYPE` ngay ở cấu hình XML parser và chỉ nạp dữ liệu cấu hình bằng `JSON.parse()` kết hợp lược đồ allowlist cùng bảng ánh xạ preset tĩnh.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — chạy cục bộ tại `127.0.0.1:3217` trong thư mục tạm cô lập):**

```javascript
import http from "node:http";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { buffer, json } from "node:stream/consumers";

const SANDBOX_ROOT = await fs.mkdtemp(path.join(os.tmpdir(), "file-flaws-vuln-"));
const UPLOAD_DIR = path.join(SANDBOX_ROOT, "uploads");
await fs.mkdir(UPLOAD_DIR, { recursive: true });
await fs.writeFile(path.join(UPLOAD_DIR, "welcome.txt"), "Public sample file.\n");
await fs.writeFile(path.join(SANDBOX_ROOT, "internal-config-demo.txt"), "Demo marker outside uploads.\n");

const MIME_BY_EXT = { ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".svg": "image/svg+xml", ".html": "text/html; charset=utf-8" };
const sendJson = (res, status, data) => { res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" }); res.end(JSON.stringify(data)); };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1:3217");

  if (req.method === "POST" && url.pathname === "/api/upload") {
    // Lỗi 1: Chỉ tin header Content-Type từ client, bỏ qua Magic Bytes và không giới hạn dung lượng
    const declaredType = String(req.headers["content-type"] || "").split(";")[0].trim();
    if (declaredType !== "image/png" && declaredType !== "image/jpeg") return sendJson(res, 415, { error: "Only image/png or image/jpeg header is accepted" });
    // Lỗi 2: Lọc tên tệp sơ sài bằng replace("../", "") một lần và lưu trực tiếp theo tên client
    const naiveFilename = String(req.headers["x-filename"] || "upload.bin").replace("../", "");
    try {
      const body = await buffer(req);
      await fs.writeFile(path.join(UPLOAD_DIR, naiveFilename), body);
      return sendJson(res, 201, { storedAs: naiveFilename, bytes: body.length });
    } catch { return sendJson(res, 400, { error: "Failed to store file" }); }
  }

  if (req.method === "GET" && url.pathname === "/api/files") {
    const requestedName = url.searchParams.get("name") || "";
    if (!requestedName) return sendJson(res, 400, { error: "Missing name query parameter" });
    try {
      // Lỗi 3: Nối thẳng tham số name vào UPLOAD_DIR mà không kiểm tra ranh giới đường dẫn
      const content = await fs.readFile(path.join(UPLOAD_DIR, requestedName));
      // Lỗi 4: Trả tệp theo phần mở rộng, thiếu Content-Disposition: attachment, nosniff và CSP
      const ext = path.extname(requestedName).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_BY_EXT[ext] || "text/plain; charset=utf-8" });
      return res.end(content);
    } catch { return sendJson(res, 404, { error: "File not found" }); }
  }

  if (req.method === "POST" && url.pathname === "/api/import-config") {
    try {
      const config = await json(req);
      // Lỗi 5: Biên dịch chuỗi cấu hình từ client thành mã JavaScript chạy động
      const formatter = new Function("value", String(config?.formatRule || "return value;"));
      return sendJson(res, 200, { reportTitle: String(config?.reportTitle || "Untitled"), formattedPreview: String(formatter(String(config?.sampleValue || "quarterly report"))) });
    } catch { return sendJson(res, 400, { error: "Invalid configuration payload" }); }
  }
  return sendJson(res, 404, { error: "Not found" });
});
server.listen(3217, "127.0.0.1", () => console.log(`Vulnerable demo on http://127.0.0.1:3217 (${SANDBOX_ROOT})`));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (`POST /api/upload`, kiểm tra `declaredType` cùng `buffer(req)` không giới hạn):**
    - Điều kiện xác thực chỉ đọc header `Content-Type` do client tự khai báo mà bỏ qua chữ ký Magic Bytes thực tế trên `Buffer`, đồng thời nạp trọn thân request vào RAM mà không đặt ngưỡng dung lượng tối đa.
  - **Lỗi 2 (`POST /api/upload`, `replace("../", "")` cùng lưu theo tên client):**
    - Phép thay thế chuỗi đen một lần dễ bị vượt qua bằng chuỗi lồng nhau và vẫn giữ nguyên phần mở rộng không tin cậy từ client như `.svg` hay `.html`.
  - **Lỗi 3 (`GET /api/files`, `path.join(UPLOAD_DIR, requestedName)`):**
    - Nối thẳng tham số `name` vào thư mục gốc mà không chuẩn hóa bằng `path.resolve` lẫn `fs.realpath` và không đối chiếu điều kiện nằm trong `UPLOAD_DIR + path.sep`, cho phép đọc tệp `internal-config-demo.txt` ngoài phạm vi lưu trữ.
  - **Lỗi 4 (`GET /api/files`, thiếu header bảo vệ khi phục vụ tệp):**
    - Phản hồi gán `Content-Type` theo đuôi tệp (như `image/svg+xml` hoặc `text/html`) mà thiếu `Content-Disposition: attachment`, thiếu `X-Content-Type-Options: nosniff` và thiếu `Content-Security-Policy: default-src 'none'`.
  - **Lỗi 5 (`POST /api/import-config`, `new Function`):**
    - Đưa thẳng chuỗi `config.formatRule` từ thân JSON vào `new Function(...)` làm xóa bỏ ranh giới giữa dữ liệu cấu hình với mã thực thi trong tiến trình Node.js.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — chạy cục bộ tại `127.0.0.1:3217` trong thư mục tạm cô lập):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { buffer } from "node:stream/consumers";

const MAX_UPLOAD_BYTES = 2 * 1024 * 1024, MAX_CONFIG_BYTES = 16 * 1024, MAX_STORED_FILES = 100;
const SANDBOX_ROOT = await fs.mkdtemp(path.join(os.tmpdir(), "file-flaws-fixed-"));
await fs.mkdir(path.join(SANDBOX_ROOT, "uploads"), { recursive: true });
const UPLOAD_DIR = await fs.realpath(path.join(SANDBOX_ROOT, "uploads"));

const fileStore = new Map();
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_SIGNATURE = Buffer.from([0xff, 0xd8, 0xff]);
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_CONFIG_KEYS = new Set(["reportTitle", "retentionDays", "sampleValue", "formatPreset"]);
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const FORMAT_PRESETS = new Map([["uppercase_trim", (v) => v.trim().toUpperCase()], ["lowercase_trim", (v) => v.trim().toLowerCase()], ["plain", (v) => v.trim()]]);
const sendJson = (res, status, data) => { res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "X-Content-Type-Options": "nosniff" }); res.end(JSON.stringify(data)); };

async function readLimited(req, maxBytes) {
  if (Number(req.headers["content-length"]) > maxBytes) return { status: 413 };
  const data = await buffer(req).catch(() => null);
  return !data ? { status: 400 } : data.length > maxBytes ? { status: 413 } : { data };
}

// Vá 1: Xác minh chữ ký Magic Bytes thực tế trên Buffer thay vì tin header Content-Type
function detectImageByMagicBytes(buf) {
  if (buf.length >= 8 && buf.subarray(0, 8).equals(PNG_SIGNATURE)) return { ext: "png", mime: "image/png" };
  if (buf.length >= 3 && buf.subarray(0, 3).equals(JPEG_SIGNATURE)) return { ext: "jpg", mime: "image/jpeg" };
  return null;
}

// Vá 2: Chuẩn hóa tên hiển thị tải xuống an toàn theo RFC 6266 (chặn ký tự điều khiển và dấu ngoặc kép)
const sanitizeDownloadBaseName = (rawName) =>
  path.basename(String(rawName || "file")).replace(/\.[^.]*$/, "").replace(/[^A-Za-z0-9_-]/g, "_").replace(/^_+|_+$/g, "").slice(0, 64) || "file";

function validateConfig(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  if (Object.keys(parsed).some((k) => FORBIDDEN_KEYS.has(k) || !ALLOWED_CONFIG_KEYS.has(k))) return null;
  const { reportTitle, retentionDays, sampleValue, formatPreset } = parsed;
  if (typeof reportTitle !== "string" || !reportTitle.trim() || reportTitle.length > 100 || !Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 365) return null;
  if (typeof sampleValue !== "string" || sampleValue.length > 200 || typeof formatPreset !== "string" || !FORMAT_PRESETS.has(formatPreset)) return null;
  return { reportTitle: reportTitle.trim(), retentionDays, sampleValue, formatPreset };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1:3217");

  if (req.method === "POST" && url.pathname === "/api/upload") {
    if (fileStore.size >= MAX_STORED_FILES) return sendJson(res, 429, { error: "Storage file quota exceeded" });
    const body = await readLimited(req, MAX_UPLOAD_BYTES);
    if (!body.data) return sendJson(res, body.status, { error: body.status === 413 ? "File exceeds maximum size" : "Failed to read body" });
    const detected = detectImageByMagicBytes(body.data);
    if (!detected) return sendJson(res, 415, { error: "Unsupported file signature: only PNG and JPEG are allowed" });
    const fileId = crypto.randomUUID(), storedName = `${fileId}.${detected.ext}`;
    const destination = path.resolve(UPLOAD_DIR, storedName);
    if (!destination.startsWith(UPLOAD_DIR + path.sep)) return sendJson(res, 400, { error: "Invalid storage path" });
    await fs.writeFile(destination, body.data, { mode: 0o600, flag: "wx" });
    fileStore.set(fileId, { storedName, downloadName: `${sanitizeDownloadBaseName(req.headers["x-filename"])}.${detected.ext}`, mime: detected.mime });
    return sendJson(res, 201, { fileId, downloadUrl: `/api/files/${fileId}`, contentType: detected.mime, bytes: body.data.length });
  }

  if (req.method === "GET" && url.pathname.startsWith("/api/files/")) {
    const fileId = url.pathname.slice("/api/files/".length);
    if (!UUID_V4_RE.test(fileId)) return sendJson(res, 400, { error: "Invalid file identifier" });
    const record = fileStore.get(fileId);
    if (!record) return sendJson(res, 404, { error: "File not found" });
    // Vá 3: Khóa đường dẫn bằng path.resolve + fs.realpath đối chiếu UPLOAD_DIR + path.sep
    const resolvedPath = path.resolve(UPLOAD_DIR, record.storedName);
    if (!resolvedPath.startsWith(UPLOAD_DIR + path.sep)) return sendJson(res, 403, { error: "Access denied" });
    try {
      const realPath = await fs.realpath(resolvedPath);
      if (!realPath.startsWith(UPLOAD_DIR + path.sep)) return sendJson(res, 403, { error: "Access denied" });
      const content = await fs.readFile(realPath);
      // Vá 4: Ép tải xuống bằng Content-Disposition: attachment kèm nosniff và CSP default-src 'none'
      res.writeHead(200, { "Content-Type": record.mime, "Content-Disposition": `attachment; filename="${record.downloadName}"`, "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'", "Cache-Control": "private, no-store" });
      return res.end(content);
    } catch { return sendJson(res, 404, { error: "File not found" }); }
  }

  if (req.method === "POST" && url.pathname === "/api/import-config") {
    if (String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase() !== "application/json") return sendJson(res, 415, { error: "Only application/json is accepted" });
    const body = await readLimited(req, MAX_CONFIG_BYTES);
    if (!body.data) return sendJson(res, body.status, { error: body.status === 413 ? "Configuration payload too large" : "Failed to read body" });
    try {
      // Vá 5: Dùng thuần JSON.parse, lọc allowlist schema chặn khóa prototype và tra FORMAT_PRESETS tĩnh
      const valid = validateConfig(JSON.parse(body.data.toString("utf8")));
      if (!valid) return sendJson(res, 400, { error: "Invalid configuration schema" });
      return sendJson(res, 200, { reportTitle: valid.reportTitle, retentionDays: valid.retentionDays, formatPreset: valid.formatPreset, formattedPreview: FORMAT_PRESETS.get(valid.formatPreset)(valid.sampleValue) });
    } catch { return sendJson(res, 400, { error: "Malformed JSON" }); }
  }
  return sendJson(res, 404, { error: "Not found" });
});
server.listen(3217, "127.0.0.1", () => console.log(`Hardened demo on http://127.0.0.1:3217 (${SANDBOX_ROOT})`));
```

- **Giải thích thay đổi:**
  - **Vá 1 (Giới hạn dung lượng, quota cùng xác minh Magic Bytes trên `Buffer`):**
    - Kiểm tra `MAX_STORED_FILES` cùng ngưỡng `MAX_UPLOAD_BYTES` (2 MB cho tệp tải lên, 16 KB cho cấu hình) để trả `429` hoặc `413 Payload Too Large`, đồng thời đối chiếu trực tiếp 8 byte đầu `89 50 4E 47 0D 0A 1A 0A` cho PNG và 3 byte đầu `FF D8 FF` cho JPEG nhằm chặn tệp SVG/HTML đội lốt ảnh bằng mã `415`.
    - Trên môi trường production, bên cạnh kiểm tra tại ứng dụng, bắt buộc áp đặt giới hạn dung lượng luồng sớm ngay ở tầng Reverse Proxy (như `client_max_body_size` trên Nginx), middleware đọc luồng có trần kích thước (`express.raw({ limit: "2mb" })`) hoặc **S3 Presigned POST** kèm điều kiện `["content-length-range", min, max]` để không nạp payload quá khổ vào bộ nhớ tiến trình Node.js.
  - **Vá 2 (Sinh định danh UUID nội bộ cùng chuẩn hóa tên tải xuống theo `RFC 6266`):**
    - Không bao giờ dùng tên tệp từ client làm tên lưu trữ trên ổ đĩa mà sinh `${crypto.randomUUID()}.${detected.ext}` ghi bằng `flag: "wx"` cùng quyền `0o600`, lưu ánh xạ trong `fileStore`.
    - Tên hiển thị khi tải xuống đi qua `sanitizeDownloadBaseName` để loại bỏ ký tự điều hướng, ký tự điều khiển, dấu ngoặc kép theo quy tắc an toàn của `RFC 6266`.
  - **Vá 3 (Khóa ranh giới đường dẫn bằng `path.resolve` cùng `fs.realpath` với `UPLOAD_DIR + path.sep`):**
    - Endpoint `GET /api/files/:fileId` chỉ nhận định danh khớp `UUID_V4_RE`, sau đó đối chiếu cả đường dẫn chuẩn hóa lẫn đường dẫn thực sau khi giải symlink với `UPLOAD_DIR + path.sep`, chặn đồng thời Path Traversal, Symlink Attack và lỗi trùng tiền tố thư mục anh em.
  - **Vá 4 (Gắn đủ bộ header bảo vệ tải xuống):**
    - Ép trình duyệt tải tệp về đĩa bằng `Content-Disposition: attachment; filename="..."`, chặn tự đoán định dạng bằng `X-Content-Type-Options: nosniff`, khóa thực thi kịch bản bằng `Content-Security-Policy: default-src 'none'` cùng `Cache-Control: private, no-store`.
  - **Vá 5 (Loại bỏ hoàn toàn `new Function` bằng `JSON.parse` cùng `FORMAT_PRESETS` tĩnh):**
    - Endpoint `POST /api/import-config` chỉ chấp nhận `application/json`, giải mã bằng `JSON.parse()`, lọc chặt các trường trong `ALLOWED_CONFIG_KEYS` kèm chặn tường minh `__proto__`, `constructor`, `prototype` rồi tra cứu hàm định dạng cố định trong `FORMAT_PRESETS`.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Áp dụng danh sách cho phép (allowlist) định dạng tệp kết hợp kiểm tra Magic Bytes trên `Buffer`, tái mã hóa ảnh qua thư viện xử lý ảnh (như `sharp`) nhằm xóa siêu dữ liệu EXIF, vô hiệu hóa tệp Polyglot và áp đặt giới hạn chiều rộng/chiều cao điểm ảnh chặn Pixel Flood.
  - Khi bắt buộc xử lý tệp nén (`.zip`, `.tar`), kiểm tra trước tổng dung lượng sau giải nén, tổng số tệp con, từ chối mọi mục chứa symlink và loại bỏ toàn bộ đường dẫn thư mục cha do tệp nén khai báo để ngăn Zip Bomb cùng Zip Slip.
  - Ưu tiên tuyệt đối định dạng JSON cho trao đổi cấu hình.
  - Khi nghiệp vụ bắt buộc phải đọc XML, tắt hoàn toàn `DOCTYPE` cùng External Entity ngay tại cấu hình khởi tạo parser.
  - Tuyệt đối không sử dụng các bộ giải tuần tự không an toàn (như `node-serialize`, `yaml.load` trên `js-yaml` trước `v4`, `pickle`, `ObjectInputStream` chưa lọc lớp) hay `new Function`/`eval` trên dữ liệu do client gửi lên.
- **Tầng Edge:**
  - Áp đặt giới hạn kích thước thân request tối đa cùng Rate Limiting ngay tại reverse proxy (ví dụ chỉ thị `client_max_body_size` trên Nginx), API Gateway và [AWS WAF](../../../aws/output/waf/01_tong_quan.md) để từ chối sớm yêu cầu tải tệp quá khổ hoặc mẫu chuỗi thăm dò điều hướng thư mục (`../`, `%2e%2e%2f`) cùng khối khai báo `<!DOCTYPE` trước khi chạm tới tiến trình ứng dụng.
  - Phục vụ mọi tệp do người dùng tải lên từ một **sandbox domain** tách biệt hẳn tên miền ứng dụng chính (ví dụ `uploads-cdn.example.com` đi qua CloudFront có gắn Response Headers Policy cố định `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`) để trình duyệt không gửi kèm cookie phiên của ứng dụng chính.
- **Tầng Hạ tầng:**
  - **Lưu trữ tách biệt cùng quét mã độc bất đồng bộ trên [Amazon S3](../../../aws/output/s3/01_tong_quan.md):**
    - Sử dụng **S3 Presigned POST** thời hạn ngắn kèm POST Policy khai báo điều kiện `["content-length-range", min, max]` cùng `Content-Type` cố định để client tải tệp thẳng lên **Landing Bucket**, tránh đẩy luồng tệp lớn đi xuyên qua máy chủ ứng dụng Node.js.
    - Không dùng **S3 Presigned PUT URL** cho mục đích giới hạn khoảng dung lượng tối đa vì Presigned PUT không hỗ trợ `content-length-range`, chỉ có thể ký một giá trị `Content-Length` cố định từng byte nếu biết trước kích thước tệp (và nếu bỏ trống không ký thì S3 cho phép tải lên tới 5 GB trong một yêu cầu PUT đơn).
    - Bật đầy đủ bốn tùy chọn **S3 Block Public Access** trên Landing Bucket lẫn Quarantine Bucket nhằm ngăn tuyệt đối mọi truy cập công khai trực tiếp tới tệp chưa qua kiểm định.
    - Bật **Amazon GuardDuty Malware Protection for S3** quét tự động mọi object mới tải lên.
    - Worker kiểm định chỉ sao chép tệp có kết quả `NO_THREATS_FOUND` (sau khi xác minh lại Magic Bytes hoặc tái mã hóa ảnh) sang Clean Bucket, còn tệp có kết quả `THREATS_FOUND` bị cách ly ngay sang Quarantine Bucket.
    - Đẩy nhật ký truy cập cùng sự kiện quét mã độc sang [Amazon CloudWatch](../../../aws/output/cloudwatch/01_tong_quan.md) để cảnh báo tự động khi xuất hiện tệp độc hại hoặc số lượng upload bị từ chối tăng đột biến.
  - **Cô lập hệ thống tệp của Container cùng máy chủ:**
    - Chạy tiến trình ứng dụng dưới tài khoản non-root (`USER node`), cấu hình `readOnlyRootFilesystem: true` trên Kubernetes hoặc Docker Compose và chỉ gắn một thư mục tạm giới hạn dung lượng với cờ `noexec,nosuid,nodev` để tệp tải lên không bao giờ ghi đè mã nguồn hay chạy được dưới dạng tệp thực thi.
- **Tầng CI/CD:**
  - Tích hợp **Semgrep custom rules** trong pipeline kiểm tra Pull Request để tự động chặn các mẫu mã rủi ro như `new Function(...)`, `eval(...)`, gọi `fs.readFile`/`fs.writeFile` trên `path.join` có đầu vào từ `req.*` mà thiếu kiểm tra `startsWith(BASE_DIR + path.sep)`, hoặc cấu hình XML parser chưa tắt `DOCTYPE`.
  - Chạy bộ **Security Unit Tests** bắt buộc trên mỗi Pull Request nhằm xác minh ứng dụng trả `415` cho tệp giả mạo `Content-Type`, trả `413` khi vượt `MAX_UPLOAD_BYTES`, chặn đường dẫn thoát thư mục cùng symlink, đính kèm đủ ba header bảo vệ tải xuống và từ chối mọi `formatPreset` nằm ngoài `Map` cho phép.
  - Quét hạ tầng bằng **Checkov** trên mã Terraform/Kubernetes để đảm bảo mọi S3 bucket chứa tệp người dùng đều khai báo `aws_s3_bucket_public_access_block` đầy đủ và mọi workload container đều bật `readOnlyRootFilesystem: true`.

## 7. Checklist kiểm tra

- **Tài liệu hóa đặc tả tải lên cùng giới hạn dung lượng (`ASVS 5.0 V5.1.1`, `V5.2.1`, `V5.2.4`):**
  - Ghi rõ danh sách định dạng, đuôi mở rộng, dung lượng tối đa (kể cả sau khi giải nén) cùng quy trình xử lý tệp độc hại (`V5.1.1`).
  - Áp đặt trần kích thước tệp tránh DoS (`V5.2.1`) kết hợp giới hạn quota dung lượng cùng số lượng tệp cho mỗi tài khoản (`V5.2.4`).
- **Xác minh chữ ký thực của tệp cùng chặn Pixel Flood (`ASVS 5.0 V5.2.2`, `V5.2.6`):**
  - Đối chiếu đuôi tệp theo allowlist kết hợp đọc chữ ký Magic Bytes thực tế trên `Buffer` hoặc tái mã hóa nội dung ảnh thay vì tin header `Content-Type` (`V5.2.2`), đồng thời từ chối ảnh có kích thước pixel vượt ngưỡng cho phép (`V5.2.6`).
- **Kiểm soát tệp nén chặn Zip Bomb cùng Zip Slip (`ASVS 5.0 V5.2.3`, `V5.2.5`, `V5.3.3`):**
  - Xác minh tổng dung lượng sau giải nén cùng số lượng tệp con tối đa trước khi giải nén (`V5.2.3`), từ chối tệp nén chứa symlink trừ trường hợp có allowlist rõ ràng (`V5.2.5`) và bỏ qua toàn bộ đường dẫn tương đối khai báo trong archive (`V5.3.3`).
- **Cô lập thư mục lưu trữ cùng khóa ranh giới đường dẫn (`ASVS 5.0 V5.3.1`, `V5.3.2`):**
  - Lưu tệp ngoài thư mục thực thi mã để máy chủ web không bao giờ chạy tệp tải lên như mã chương trình (`V5.3.1`).
  - Sinh tên tệp nội bộ bằng UUID phía server thay cho tên người dùng gửi và xác minh đường dẫn chuẩn hóa bằng `path.resolve` kết hợp `fs.realpath` với `UPLOAD_DIR + path.sep` (`V5.3.2`).
- **Bảo vệ luồng tải xuống cùng quét mã độc (`ASVS 5.0 V5.4.1`, `V5.4.2`, `V5.4.3`, `V3.4.3`, `V3.4.4`):**
  - Truy xuất tệp theo định danh nội bộ và đính kèm `Content-Disposition: attachment` (`V5.4.1`), đồng thời chuẩn hóa hoặc mã hóa tên tệp trong header theo chuẩn `RFC 6266` để chống header injection (`V5.4.2`).
  - Gắn `Content-Security-Policy: default-src 'none'` ngăn thực thi kịch bản (`V3.4.3`) cùng `X-Content-Type-Options: nosniff` chặn MIME sniffing trên mọi phản hồi phục vụ tệp (`V3.4.4`).
  - Quét mã độc toàn bộ tệp nhận từ nguồn không tin cậy bằng cơ chế như GuardDuty Malware Protection for S3 trước khi đưa vào sử dụng hoặc phân phối (`V5.4.3`).
- **Vô hiệu hóa DTD cùng thực thể bên ngoài trên XML parser (`ASVS 5.0 V1.5.1`):**
  - Dùng JSON cho các API cấu hình mới.
  - Ở mọi điểm bắt buộc phân tích XML, khóa chặt cấu hình parser để tắt `DOCTYPE` cùng giải thực thể ngoài nhằm chặn triệt để XXE lẫn tấn công mở rộng thực thể.
- **Loại bỏ giải tuần tự không an toàn cùng thống nhất parser (`ASVS 5.0 V1.5.2`, `V1.5.3`):**
  - Cấm dùng cơ chế giải tuần tự đa hình không an toàn hoặc biên dịch chuỗi mã động từ đầu vào, áp dụng schema allowlist cùng bảng ánh xạ cố định sau `JSON.parse()` (`V1.5.2`), đồng thời sử dụng thống nhất một bộ phân tích cùng bộ mã ký tự xuyên suốt các tầng xử lý để loại bỏ sai lệch parser differential (`V1.5.3`).

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A01:2025 Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/)
- [OWASP Top 10:2025 — A02:2025 Security Misconfiguration](https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/)
- [OWASP Top 10:2025 — A06:2025 Insecure Design](https://owasp.org/Top10/2025/A06_2025-Insecure_Design/)
- [OWASP Top 10:2025 — A08:2025 Software or Data Integrity Failures](https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/)
- [OWASP ASVS v5.0.0 — Chapter V1: Encoding and Sanitization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- [OWASP ASVS v5.0.0 — Chapter V3: Web Frontend Security](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
- [OWASP ASVS v5.0.0 — Chapter V5: File Handling](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x14-V5-File-Handling.md)
- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [OWASP XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [CWE-22 — Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')](https://cwe.mitre.org/data/definitions/22.html)
- [CWE-434 — Unrestricted Upload of File with Dangerous Type](https://cwe.mitre.org/data/definitions/434.html)
- [CWE-502 — Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html)
- [CWE-611 — Improper Restriction of XML External Entity Reference](https://cwe.mitre.org/data/definitions/611.html)
- [RFC 6266 — Use of the Content-Disposition Header Field in the Hypertext Transfer Protocol (HTTP)](https://datatracker.ietf.org/doc/html/rfc6266)
- [Amazon S3 Documentation — Uploading Objects with Presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/PresignedUrlUploadObject.html)
- [Amazon S3 Documentation — Blocking Public Access to Your Amazon S3 Storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Amazon GuardDuty Documentation — Malware Protection for S3](https://docs.aws.amazon.com/guardduty/latest/ug/gdu-malware-protection-s3.html)

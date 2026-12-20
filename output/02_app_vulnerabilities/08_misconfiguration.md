# Sai cấu hình hệ thống

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Kể cả khi logic xác thực và phân quyền hoạt động đúng lúc bình thường, một cấu hình mặc định thừa, một phiên bản API cũ quên tắt, một khối `catch` xử lý lỗi Fail-Open hoặc một hệ thống log không có cảnh báo vẫn mở lối vào trực tiếp cho sự cố bảo mật trên production.
- Bài học này tổng hợp 3 trục rủi ro vận hành cốt lõi quyết định ứng dụng có giữ vững ranh giới tin cậy khi triển khai thật và khi phát sinh sự cố hạ tầng hay không:
  - **Cấu hình sai cùng API tồn dư:**
    - Máy chủ, framework, API gateway hoặc dịch vụ cloud giữ nguyên cấu hình mặc định yếu, bật chế độ gỡ lỗi (debug), công khai tài liệu nội bộ hoặc quên tắt các phiên bản API cũ (**Shadow API**, **Zombie API**).
  - **Xử lý ngoại lệ Fail-Open:**
    - Khi hệ thống gặp lỗi mạng, timeout hay ngoại lệ bất ngờ, khối `catch` lại nuốt lỗi rồi cho phép đi qua chốt chặn bảo mật (**Fail-Open**), hoặc in thẳng `stack trace` cùng câu truy vấn SQL nội bộ ra phản hồi HTTP `500`.
  - **Nhật ký cùng cảnh báo bảo mật:**
    - Ứng dụng không ghi đủ sự kiện bảo mật quan trọng, ghi lộ mật khẩu hoặc token vào kho log dùng chung, cho phép chèn dòng log giả mạo, hoặc chỉ ghi log thụ động mà thiếu cơ chế cảnh báo tự động khi có dấu hiệu xâm nhập.
- **Ví dụ thực tế nhanh:**
  - Endpoint `/api/v2/admin/reports` gọi sang dịch vụ kiểm tra chính sách nội bộ để xác minh quyền quản trị, nhưng dịch vụ đó bất ngờ bị timeout.
  - Khối `catch` được viết vội bằng `return true` để tránh báo lỗi cho người dùng, khiến một tài khoản thường (`member`) đọc trọn báo cáo doanh thu quản trị dù chưa từng được cấp quyền admin.
- **Tác động thực tế khi làm sai:**
  - Lộ chuỗi kết nối cơ sở dữ liệu, khóa ký token hoặc danh sách tài khoản qua endpoint debug cùng Zombie API thiếu xác thực.
  - Vượt qua bước kiểm tra quyền quản trị mỗi khi dịch vụ kiểm tra chính sách gặp timeout hoặc lỗi kết nối do thiết kế Fail-Open.
  - Rò rỉ tên bảng, cấu trúc truy vấn và đường dẫn mã nguồn qua stack trace trả về ở phản hồi HTTP `500`.
  - Mất khả năng quan sát trong quy trình ứng phó sự cố khi thiếu nhật ký bảo mật, lộ thông tin xác thực trong kho log dùng chung hoặc bị chèn dòng log giả làm sai lệch dữ liệu phân tích.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A02:2025` — Security Misconfiguration tăng từ hạng 5 bản 2021 lên hạng 2, `A09:2025` — Security Logging and Alerting Failures đổi từ *Monitoring* sang *Alerting*, `A10:2025` — Mishandling of Exceptional Conditions nhóm mới bản 2025).
  - `OWASP API Security Top 10:2023` (`API8:2023` — Security Misconfiguration, `API9:2023` — Improper Inventory Management), `OWASP ASVS 5.0` (`V3.4.2`, `V13.2.3`, `V13.3.1`, `V13.4.1`–`V13.4.6`, `V16.1.1`, `V16.2.1`–`V16.2.5`, `V16.3.1`–`V16.3.4`, `V16.4.1`–`V16.4.3`, `V16.5.1`–`V16.5.4`), `CWE-636`, `CWE-209`, `CWE-755`, `CWE-778`, `CWE-117`, `CWE-532`.

## 2. Cơ chế hoạt động

### 2.1 Cấu hình mặc định yếu

- **Vấn đề cần giải quyết:**
  - Nhiều framework web, máy chủ HTTP và dịch vụ cloud cài sẵn cấu hình ưu tiên tốc độ lập trình cục bộ thay vì mức an toàn khi mở ra Internet.
  - Nếu mang nguyên cấu hình phát triển lên môi trường production, bên ngoài có thể thu thập chuỗi kết nối, danh sách endpoint ẩn hoặc đọc dữ liệu người dùng mà không cần tìm lỗ hổng nghiệp vụ phức tạp.
- **Cách hoạt động từng bước:**
  - **Bật chế độ gỡ lỗi trên production:**
    - Giữ biến môi trường `NODE_ENV=development` hoặc cờ `debug=true` khiến ứng dụng tự bật trang báo lỗi chi tiết và mở các route chẩn đoán như `/debug/env`, `/debug/config`.
  - **Công khai tài liệu nội bộ cùng siêu dữ liệu mã nguồn:**
    - Mở công khai Swagger UI (`/docs`, `/swagger.json`), GraphQL Introspection, Spring Actuator hoặc `/metrics` không yêu cầu xác thực.
    - Triển khai luôn thư mục `.git` lên web root, bật liệt kê thư mục (directory listing) hoặc giữ header `X-Powered-By`, `Server` tiết lộ phiên bản chi tiết của backend.
  - **Thông tin xác thực mặc định cùng phương thức HTTP dư thừa:**
    - Giữ nguyên tài khoản mặc định như `admin/admin`, lưu cứng secret trong mã nguồn thay vì kho quản lý bí mật, hoặc bật phương thức `TRACE`.
  - **Cấu hình CORS phản chiếu `Origin` tùy ý:**
    - Theo chuẩn **Fetch Standard**, trình duyệt tự động từ chối phản hồi trả đồng thời `Access-Control-Allow-Origin: *` đi kèm `Access-Control-Allow-Credentials: true`.
    - Do đó, bề mặt khai thác thực tế nằm ở lỗi server phản chiếu nguyên văn header `Origin` chưa qua kiểm duyệt vào `Access-Control-Allow-Origin` kèm `Access-Control-Allow-Credentials: true` (hoặc đặt `*` trên tài nguyên chứa dữ liệu nhạy cảm không cần cookie).
- **Ví dụ minh họa cụ thể:**
  - **Lộ biến môi trường qua route chẩn đoán quên tắt (`GET /debug/env`):**

    ```http
    HTTP/1.1 200 OK
    Content-Type: application/json; charset=utf-8
    X-Powered-By: Express

    {"nodeEnv":"development","dbUrl":"postgres://demo_user:placeholder_local_only@127.0.0.1:5432/demo_billing"}
    ```

  - **Cấu hình CORS phản chiếu `Origin` tùy ý kèm `Credentials: true`:**

    ```http
    GET /api/v2/profile HTTP/1.1
    Host: api.example.com
    Origin: https://attacker.example.org
    Cookie: __Host-sid=a9f3c2e1
    ```

    ```http
    HTTP/1.1 200 OK
    Access-Control-Allow-Origin: https://attacker.example.org
    Access-Control-Allow-Credentials: true
    Content-Type: application/json; charset=utf-8
    ```

    - Vì server chép thẳng `Origin` do trang độc hại gửi lên vào phản hồi kèm `Credentials: true`, trình duyệt cho phép script tại `https://attacker.example.org` đọc trọn dữ liệu tài khoản của nạn nhân.

### 2.2 Quản lý danh mục API

- **Vấn đề cần giải quyết:**
  - Hệ thống microservices và API hiện đại thường có hàng chục đến hàng trăm endpoint thay đổi liên tục qua nhiều đợt phát hành.
  - Khi tổ chức không duy trì danh mục đặc tả **OpenAPI** tập trung làm nguồn đối chiếu duy nhất, hai bề mặt tấn công tồn dư sẽ xuất hiện ngoài tầm kiểm soát của đội bảo mật:
    - **Shadow API** *(API bóng — các endpoint đang chạy thật trên hạ tầng production như route tạm cho nhóm mobile hoặc đối tác thử nghiệm, nhưng chưa từng đăng ký trong tài liệu API, không đi qua API Gateway và nằm ngoài lịch quét bảo mật)*.
    - **Zombie API** *(API tồn dư — các phiên bản API cũ như `/api/v1/legacy-users` đã có bản thay thế `/api/v2/users`, nhưng đội vận hành quên gỡ khỏi bộ định tuyến ứng dụng hay load balancer)*.
- **Cách hoạt động từng bước:**
  - Do không còn nằm trong luồng bảo trì chủ động, Zombie API thường thiếu các bản vá xác thực, phân quyền, kiểm tra đầu vào hay rate limiting vừa bổ sung ở bản `v2`, nhưng lại nối trực tiếp tới cùng cơ sở dữ liệu thật.
  - Quy trình đóng phiên bản API cũ chuẩn mực gồm 3 bước:
    1. Công bố lịch ngừng hỗ trợ bằng header chuẩn `Deprecation` cùng `Sunset` kèm đường dẫn phiên bản thay thế qua header `Link`.
    2. Chuyển endpoint cũ sang phản hồi `410 Gone` (ngừng hoàn toàn truy vấn dữ liệu) trong giai đoạn quá độ để client cập nhật sang bản mới.
    3. Gỡ bỏ hoàn toàn route khỏi mã nguồn ứng dụng lẫn tầng API Gateway.
- **Ví dụ minh họa cụ thể:**
  - Phản hồi chuẩn khi ngừng hỗ trợ `/api/v1/legacy-users` thay vì tiếp tục truy vấn danh sách người dùng:

    ```http
    HTTP/1.1 410 Gone
    Content-Type: application/json; charset=utf-8
    Deprecation: true
    Sunset: Wed, 31 Dec 2026 23:59:59 GMT
    Link: </api/v2/users>; rel="successor-version"

    {"error":"API v1 has been retired. Migrate to /api/v2.","correlationId":"7b2e19c4-3f6a-4d10-9e81-2a0b5c7d8e9f"}
    ```

    - Client nhận rõ thông báo đường dẫn cũ đã đóng vĩnh viễn kèm liên kết bản thay thế, còn dữ liệu nội bộ hoàn toàn không bị truy xuất.

### 2.3 Xử lý ngoại lệ Fail-Open

- **Vấn đề cần giải quyết:**
  - Trên môi trường thật, kết nối mạng tới Redis, cơ sở dữ liệu hay dịch vụ kiểm tra chính sách (PDP/OPA) luôn có khả năng gặp timeout hoặc ném ngoại lệ bất ngờ.
  - Hai lỗi phổ biến khi xử lý trạng thái bất thường là **Fail-Open** *(thất bại theo hướng mở — bỏ qua chốt chặn bảo mật và cho phép truy cập mỗi khi phát sinh lỗi)* cùng việc trả nguyên stack trace hay câu SQL lỗi ra HTTP `500`.
- **Cách hoạt động từng bước:**
  - **Thực thi nguyên tắc Fail-Closed *(thất bại theo hướng đóng)* trên mọi đường kiểm soát bảo mật:**
    - Các thành phần bảo mật (Authentication, Authorization, kiểm tra thu hồi token, xác thực thanh toán) bắt buộc đặt trạng thái mặc định là từ chối (`default deny`).
    - Khi phát sinh ngoại lệ hoặc timeout, hệ thống dừng ngay luồng xử lý, trả `503 Service Unavailable` hoặc `403 Forbidden`, đồng thời ghi sự kiện mức `ERROR` để kích hoạt cảnh báo vận hành.
    - Chỉ các dịch vụ phụ không mang tính bảo mật (như hệ thống gợi ý nội dung) mới áp dụng **Circuit Breaker** *(bộ ngắt mạch tự động tạm dừng gọi dịch vụ đang lỗi nhằm tránh kéo sập dây chuyền và chuyển sang chế độ suy giảm mềm)*.
  - **Tập trung hóa xử lý lỗi kèm `correlationId`:**
    - Đặt bộ xử lý lỗi tầng ngoài cùng chỉ gửi về client thông báo lỗi chung kèm **`correlationId`** *(mã định danh duy nhất dạng UUID gắn cho từng request để kỹ sư tra cứu đúng dòng log nội bộ khi điều tra)*.
    - Tuyệt đối không trả `err.stack`, câu lệnh SQL lỗi, tên bảng hay địa chỉ IP nội bộ trong phản hồi HTTP `500`.
- **Ví dụ minh họa cụ thể:**
  - Giả sử client gửi `GET /api/v2/orders?id=invalid` làm phát sinh lỗi truy vấn nội bộ.
  - **Phản hồi HTTP `500` không an toàn (lộ câu SQL cùng stack trace):**

    ```json
    {
      "error": "invalid input syntax for type integer: \"invalid\"",
      "failedQuery": "SELECT id, owner_id, amount FROM orders WHERE id = invalid",
      "stack": "Error: invalid input syntax for type integer: \"invalid\"\n    at Server.<anonymous> (/app/server.mjs:59:21)"
    }
    ```

  - **Phản hồi HTTP `500` an toàn (chỉ trả thông báo chung kèm `correlationId`):**

    ```json
    {
      "error": "Internal server error",
      "correlationId": "9f4c8b21-6e34-4a91-b502-81c7d3e0f14a"
    }
    ```

    - Người gọi chỉ thấy thông báo lỗi chung cùng mã đối chiếu, còn kỹ sư dùng đúng `9f4c8b21-6e34-4a91-b502-81c7d3e0f14a` để xem nguyên nhân kỹ thuật trong kho log nội bộ.

### 2.4 Ghi nhật ký bảo mật

- **Vấn đề cần giải quyết:**
  - Khi ứng dụng nối chuỗi văn bản phẳng để ghi log, dữ liệu người dùng chứa ký tự xuống dòng có thể tạo ra bản ghi giả đánh lừa kỹ sư điều tra (**Log Injection** — *kỹ thuật chèn ký tự điều khiển vào đầu vào để tách dòng và giả mạo nội dung nhật ký*).
  - Nếu thiếu ghi nhận sự kiện bảo mật trọng yếu hoặc in thẳng mật khẩu, cookie, header `Authorization` vào kho log dùng chung, tổ chức vừa thiếu bằng chứng khi điều tra sự cố vừa tự làm lộ thông tin xác thực.
- **Cách hoạt động từng bước:**
  - **Ghi đủ 4 nhóm sự kiện bảo mật bắt buộc:**
    - Toàn bộ thao tác xác thực (đăng nhập thành công, thất bại, khóa tài khoản), mọi quyết định từ chối phân quyền (`403`) cùng thay đổi vai trò, các dấu hiệu vượt kiểm soát đầu vào hay chạm rate limit, và mọi ngoại lệ từ thành phần bảo vệ như lỗi Policy Engine hay lỗi TLS backend.
  - **Chuẩn hóa bằng Structured JSON Logging *(ghi mỗi bản ghi nhật ký thành đúng 1 đối tượng JSON trên 1 dòng duy nhất)*:**
    - Mỗi bản ghi mang đủ 4 trục thông tin `when` (thời gian đồng bộ chuẩn **UTC** theo ISO-8601), `where` (dịch vụ, route, `sourceIp`), `who` (`actor`), `what` (`event`, `outcome`) cùng `correlationId` để công cụ tìm kiếm lập chỉ mục chính xác.
  - **Khử ký tự điều khiển kết hợp Redaction *(cơ chế tự động che giá trị của các trường nhạy cảm như `password`, `authorization`, `cookie`, `token` thành `[REDACTED]` ngay trong logger)*:**
    - Trước khi tuần tự hóa bằng `JSON.stringify`, logger loại bỏ toàn bộ ký tự xuống dòng và ký tự điều khiển (`\r`, `\n`, `\t`, mã ASCII điều khiển), đồng thời che đệ quy khóa nhạy cảm và chuỗi mang tiền tố `Bearer`/`Basic`.
- **Ví dụ minh họa cụ thể:**
  - Giả sử client gửi `username` chứa ký tự xuống dòng `alice\r\n[INFO] admin_login_success user=root` cùng header `Authorization: Bearer demo-member-token-2026`.
  - **Bản ghi log phẳng không an toàn (bị chèn dòng giả và lộ nguyên token):**

    ```text
    [2026-08-20T03:15:00.000Z] [WARN] login_failed user=alice
    [INFO] admin_login_success user=root path=/api/v2/login auth=Bearer demo-member-token-2026
    ```

  - **Bản ghi Structured JSON chuẩn UTC (1 dòng duy nhất, đã khử `\r\n` và che `[REDACTED]`):**

    ```json
    {"timestamp":"2026-08-20T03:15:00.000Z","level":"WARN","event":"auth.login_failed","correlationId":"9f4c8b21-6e34-4a91-b502-81c7d3e0f14a","username":"alice  [INFO] admin_login_success user=root","password":"[REDACTED]","authorization":"[REDACTED]"}
    ```

    - Dữ liệu tấn công bị nhốt trọn trong đúng 1 trường chuỗi `"username"`, không thể tạo dòng log mới, còn mật khẩu và token đều được thay bằng `[REDACTED]`.

### 2.5 Cơ chế cảnh báo sự cố

- **Vấn đề cần giải quyết:**
  - Nhiều sự cố xâm nhập kéo dài hàng tuần dù hệ thống có ghi log đầy đủ, vì không có bộ lọc tự động phát hiện bất thường và gửi cảnh báo cho đội vận hành (đó là lý do chuẩn OWASP bản 2025 đổi tên nhóm 9 từ *Monitoring* sang *Alerting*).
  - Nếu tệp log chỉ lưu cục bộ trên máy chủ hoặc container ứng dụng, kẻ tấn công chiếm được quyền thực thi có thể chỉnh sửa hay xóa sạch dấu vết.
- **Cách hoạt động từng bước:**
  - **Đẩy log tập trung bất biến sang SIEM *(Security Information and Event Management — hệ thống thu thập, đối chiếu và phân tích tập trung nhật ký bảo mật theo thời gian thực)* hoặc Amazon CloudWatch Logs:**
    - Truyền luồng JSON từ `stdout` sang kho log độc lập về mặt quản trị, chỉ cấp quyền ghi nối thêm (append-only) cho ứng dụng để tách biệt hoàn toàn với quyền sửa hoặc xóa log.
  - **Thiết lập bộ lọc chỉ số có ngữ cảnh (Metric Filters):**
    - Truy vấn trực tiếp trên trường JSON chuẩn hóa thay vì tìm chuỗi mờ, ví dụ đếm `event = "auth.login_failed"` vượt ngưỡng theo cửa sổ 5 phút, đếm `event = "authz.denied"` liên tiếp từ cùng `actor`, hoặc kích hoạt báo động ngay lập tức khi xuất hiện bất kỳ sự kiện `event = "policy.fail_closed"` nào.
  - **Kiểm soát Alert Fatigue *(tình trạng mệt mỏi cảnh báo khi đội trực nhận quá nhiều cảnh báo nhiễu dẫn đến bỏ qua cảnh báo tấn công thật)*:**
    - Tách kênh cảnh báo ưu tiên cao (PagerDuty/Opsgenie cho sự cố Fail-Closed hay đột biến xâm nhập) khỏi kênh tổng hợp định kỳ, luôn đính kèm `correlationId` cùng bước xác minh ban đầu ngay trong thông báo.
- **Ví dụ minh họa cụ thể:**
  - Mẫu cấu hình **CloudWatch Metric Filter** đọc trực tiếp trường JSON để phát hiện ngay khi chốt chặn kiểm tra quyền rơi vào trạng thái Fail-Closed:

    ```json
    {
      "logGroupName": "/app/prod/billing-api",
      "filterName": "DetectPolicyFailClosed",
      "filterPattern": "{ $.event = \"policy.fail_closed\" }",
      "metricTransformations": [
        {
          "metricName": "PolicyFailClosedCount",
          "metricNamespace": "AppSec/BillingAPI",
          "metricValue": "1",
          "defaultValue": 0
        }
      ]
    }
    ```

    - Ngay khi chỉ số `PolicyFailClosedCount >= 1` trong cửa sổ 1 phút, CloudWatch Alarm gửi thông báo khẩn cho đội vận hành kèm truy vấn tra nhanh theo `correlationId`.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Client)"]
        Client["Client Request<br/>(Untrusted Input)"]
    end

    subgraph Edge["Trust Boundary 1: Edge"]
        GW["API Gateway<br/>(OpenAPI Allowlist<br/>Block Shadow/Zombie API)"]
    end

    subgraph AppZone["Trust Boundary 2: Hardened App"]
        Policy["Fail-Closed Policy Check<br/>(Deny + HTTP 503 on Error)"]
        ErrHandler["Global Error Handler<br/>(Generic Error + correlationId)"]
        Logger["Structured JSON Logger<br/>(Strip CRLF + Redact Secrets)"]
    end

    subgraph ObsZone["Trust Boundary 3: Isolated Observability"]
        CWLogs["Amazon CloudWatch Logs<br/>(Data Protection Policy Masking)"]
        Metric["CloudWatch Metric Filter<br/>(401 / 403 / Fail-Closed Threshold)"]
        Alarm["CloudWatch Alarm / SIEM<br/>(Actionable Incident Alert)"]
    end

    Client -->|"1. HTTPS Request"| GW
    GW --x|"404 / 410 Retired API"| Client
    GW -->|"2. Registered Route"| Policy
    Policy --x|"403 / 503 Fail-Closed"| Client
    Policy -->|"3. Exception Caught"| ErrHandler
    ErrHandler --x|"500 Generic + correlationId"| Client
    Policy -.->|"4a. Security Event"| Logger
    ErrHandler -.->|"4b. Sanitized Error"| Logger
    Logger -.->|"5. Redacted JSON Stream"| CWLogs
    CWLogs -.->|"6. Pattern Match"| Metric
    Metric -.->|"7. Threshold Breach"| Alarm

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style ObsZone fill:#F3E5F5,stroke:#6A1B9A,stroke-width:2px,color:#4A148C
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style GW fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Policy fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style ErrHandler fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Logger fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style CWLogs fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    style Metric fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    style Alarm fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    linkStyle default stroke:#1565C0,stroke-width:2px
```

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Máy chủ minh họa cục bộ chạy tại `http://127.0.0.1:3218` mở sẵn route chẩn đoán `/debug/config` (cùng `/debug/env`) và giữ lại phiên bản Zombie API `/api/v1/legacy-users` không gắn bước xác thực.
  - Middleware `checkAdminPolicy` bảo vệ endpoint `/api/v2/admin/reports` xử lý khối `catch` theo kiểu Fail-Open (`return true`).
  - Bộ xử lý lỗi tập trung trả thẳng `err.stack` cùng câu truy vấn nội bộ `failedQuery` ra phản hồi HTTP `500`.
  - Hàm ghi log `logPlainText` nối trực tiếp trường `username`, `password` và header `Authorization` vào chuỗi văn bản phẳng không khử ký tự xuống dòng.
- **Trình tự kiểm chứng phòng thủ trên môi trường cục bộ (`http://127.0.0.1:3218`):**
  1. **Kiểm tra endpoint debug cùng Zombie API thiếu xác thực (`A02:2025`, `API9:2023`):**
     - Gửi request ẩn danh tới `/debug/config` và `/api/v1/legacy-users` trên máy chủ cục bộ:

     ```bash
     curl -i http://127.0.0.1:3218/debug/config
     curl -i http://127.0.0.1:3218/api/v1/legacy-users
     ```

     - Phiên bản lỗi trả `200 OK` kèm cấu hình kết nối cơ sở dữ liệu nội bộ tại `/debug/config` và toàn bộ danh sách tài khoản tại `/api/v1/legacy-users` mà không yêu cầu bất kỳ token nào.
  2. **Kiểm chứng hành vi Fail-Open cùng rò rỉ stack trace (`A10:2025`, `CWE-636`, `CWE-209`):**
     - Tài khoản thường (`member`) gọi `/api/v2/admin/reports` ở trạng thái bình thường bị chặn đúng `403 Forbidden`, nhưng khi mô phỏng lỗi kết nối dịch vụ kiểm tra chính sách qua `?simulatePolicyError=1`, bản lỗi chuyển sang Fail-Open và trả `200 OK` chứa dữ liệu báo cáo quản trị:

     ```bash
     curl -i "http://127.0.0.1:3218/api/v2/admin/reports?simulatePolicyError=1" \
       -H "Authorization: Bearer demo-member-token-2026"
     ```

     - Đồng thời, gửi giá trị không hợp lệ tới `/api/v2/orders?id=invalid` để quan sát phản hồi `500` trả nguyên `failedQuery` cùng toàn bộ `stack` nội bộ:

     ```bash
     curl -i "http://127.0.0.1:3218/api/v2/orders?id=invalid"
     ```

  3. **Kiểm chứng Log Injection cùng rò rỉ token trong log (`A09:2025`, `CWE-117`, `CWE-532`):**
     - Gửi chuỗi mang cặp ký tự xuống dòng mã hóa URL `%0d%0a` trong tham số `username` kèm header `Authorization` tới endpoint đăng nhập cục bộ:

     ```bash
     curl -i -X POST http://127.0.0.1:3218/api/v2/login \
       -H "Content-Type: application/x-www-form-urlencoded" \
       -H "Authorization: Bearer demo-member-token-2026" \
       --data "username=alice%0d%0a%5BINFO%5D%20login_success%20user%3Dadmin&password=wrong-pass-123"
     ```

     - Quan sát console của phiên bản lỗi sẽ thấy dòng log bị tách làm hai bản ghi riêng với một dòng giả mạo `[INFO] login_success user=admin`, đồng thời cả `password=wrong-pass-123` lẫn `Authorization: Bearer demo-member-token-2026` đều bị ghi ở dạng văn bản rõ.
- **Kỹ thuật vượt bộ lọc yếu:**
  - **Chỉ ẩn nút trên giao diện nhưng giữ route `/api/v1/...` hoạt động trên server:**
    - Client có thể gọi trực tiếp đường dẫn cũ bằng `curl` hoặc công cụ kiểm thử API mà không cần đi qua giao diện web, khiến mọi lớp kiểm soát mới xây dựng ở `/api/v2/` hoàn toàn bị bỏ qua.
  - **Ghi log văn bản nối chuỗi thay vì Structured JSON:**
    - Dù ứng dụng có lọc riêng lẻ ký tự `\n` mà quên `\r` hoặc ký tự điều khiển Unicode, chuỗi văn bản phẳng vẫn dễ bị giả mạo cấu trúc trường dữ liệu và phá vỡ biểu thức regex của bộ phân tích SIEM.
  - **Đặt `try { ... } catch (err) { next(); }` trong middleware bảo mật:**
    - Nhiều lập trình viên thêm khối `catch` gọi `next()` để tránh sập request khi Redis hoặc dịch vụ PDP chậm, vô tình biến mọi lỗi mạng tạm thời thành cơ chế bỏ qua hoàn toàn bước phân quyền (`CWE-636`).

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3218`):**

```javascript
import http from "node:http";
import { text } from "node:stream/consumers";

const DEMO_USERS = [
  { id: "u-001", username: "ops-admin", email: "ops-admin@example.com", role: "admin" },
  { id: "u-101", username: "alice", email: "alice@example.com", role: "member" }
];
const TOKENS = new Map([["demo-admin-token-2026", DEMO_USERS[0]], ["demo-member-token-2026", DEMO_USERS[1]]]);
const RUNTIME_CONFIG = { nodeEnv: "development", debugEnabled: true, dbUrl: "postgres://demo_user:placeholder_local_only@127.0.0.1:5432/demo_billing" };

const sendJson = (res, status, data) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
};

// Lỗi 1 (Log Injection & lộ secret): Nối chuỗi văn bản phẳng không khử \r\n và in thô Authorization
const logPlainText = (level, msg, req) =>
  console.log(`[${new Date().toISOString()}] [${level}] ${msg} path=${req.url} auth=${req.headers.authorization || "none"}`);

// Lỗi 2 (Fail-Open): Nuốt ngoại lệ từ dịch vụ kiểm tra quyền và trả true cho phép đi qua
async function checkAdminPolicy(user, req, url) {
  try {
    if (url.searchParams.get("simulatePolicyError") === "1") throw new Error("POLICY_ENGINE_TIMEOUT: ECONNREFUSED 10.0.2.15:8181");
    return Boolean(user && user.role === "admin");
  } catch (err) {
    logPlainText("WARN", `policy_error fallback=allow reason=${err.message}`, req);
    return true;
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1:3218");
  try {
    // Lỗi 3: Mở công khai endpoint debug lộ cấu hình cùng Zombie API v1 thiếu xác thực
    if ((url.pathname === "/debug/env" || url.pathname === "/debug/config") && req.method === "GET") return sendJson(res, 200, { debug: true, config: RUNTIME_CONFIG });
    if (url.pathname === "/api/v1/legacy-users" && req.method === "GET") return sendJson(res, 200, { apiVersion: "v1-deprecated", users: DEMO_USERS });
    if (url.pathname === "/api/v2/login" && req.method === "POST") {
      const raw = await text(req);
      const data = (req.headers["content-type"] || "").includes("application/x-www-form-urlencoded")
        ? Object.fromEntries(new URLSearchParams(raw)) : JSON.parse(raw || "{}");
      logPlainText("WARN", `login_failed user=${data.username || ""} password=${data.password || ""}`, req);
      return sendJson(res, 401, { error: "Invalid credentials" });
    }
    if (url.pathname === "/api/v2/admin/reports" && req.method === "GET") {
      const auth = req.headers.authorization || "";
      const user = auth.startsWith("Bearer ") ? TOKENS.get(auth.slice(7).trim()) : null;
      if (!user) return sendJson(res, 401, { error: "Unauthorized" });
      if (!(await checkAdminPolicy(user, req, url))) return sendJson(res, 403, { error: "Forbidden" });
      return sendJson(res, 200, { exportedBy: user.username, confidentialSummary: { totalRevenueUsd: 982400 } });
    }
    if (url.pathname === "/api/v2/orders" && req.method === "GET") {
      const id = url.searchParams.get("id") || "";
      if (!/^\d+$/.test(id)) throw Object.assign(new Error(`invalid input syntax for type integer: "${id}"`), { failedQuery: `SELECT id, owner_id, amount FROM orders WHERE id = ${id}` });
      return sendJson(res, 200, { id: Number(id), ownerId: "u-101", amount: 150 });
    }
    return sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    // Lỗi 4 (Rò rỉ chi tiết lỗi): Trả nguyên failedQuery và err.stack ra phản hồi HTTP 500
    return sendJson(res, 500, { error: err.message, failedQuery: err.failedQuery || null, stack: err.stack });
  }
});

server.listen(3218, "127.0.0.1", () => console.log("Vulnerable demo on http://127.0.0.1:3218"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1:**
    - Hàm `logPlainText` nối thẳng `username` (có thể chứa `\r\n` gây Log Injection), `password` cùng nguyên header `Authorization` vào chuỗi log văn bản phẳng.
  - **Lỗi 2:**
    - Hàm `checkAdminPolicy` trả `true` trong nhánh `catch (err)` khi dịch vụ kiểm tra quyền timeout, tạo hành vi Fail-Open cho phép tài khoản `member` đọc báo cáo quản trị.
  - **Lỗi 3:**
    - Các đường dẫn `/debug/env`, `/debug/config` và Zombie API `/api/v1/legacy-users` vẫn mở công khai không qua xác thực.
  - **Lỗi 4:**
    - Khối `catch (err)` trả trực tiếp `err.message`, `err.failedQuery` cùng `err.stack` ra phản hồi HTTP `500`, làm lộ câu truy vấn nội bộ và đường dẫn tệp máy chủ.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3218`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import { text } from "node:stream/consumers";

const ALLOWED_METHODS = new Set(["GET", "POST"]);
const SENSITIVE_KEY_RE = /^(?:authorization|cookie|set-cookie|password|passwd|secret|token|apikey|api_key|jwt|creditcard|cardnumber)$/i;
// Demo cục bộ; production xác minh JWT qua JWKS tin cậy và nạp secret từ AWS Secrets Manager
const TOKEN_RECORDS = [
  { token: process.env.DEMO_ADMIN_TOKEN || "demo-admin-token-2026", user: Object.freeze({ id: "u-001", username: "ops-admin", role: "admin" }) },
  { token: process.env.DEMO_MEMBER_TOKEN || "demo-member-token-2026", user: Object.freeze({ id: "u-101", username: "alice", role: "member" }) }
];

// Vá 1: Khử ký tự điều khiển (\r\n), che đệ quy secret/PII và ghi Structured JSON 1 dòng chuẩn UTC
const sanitizeLogString = (v) => String(v).replace(/[\r\n\t\x00-\x1f\x7f]/g, " ").replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "[REDACTED_AUTH_VALUE]").slice(0, 256);
function redactSensitiveFields(input, seen = new WeakSet()) {
  if (input == null || typeof input !== "object") return typeof input === "string" ? sanitizeLogString(input) : input;
  if (seen.has(input)) return "[CIRCULAR]";
  seen.add(input);
  if (Array.isArray(input)) return input.map((item) => redactSensitiveFields(item, seen));
  return Object.fromEntries(Object.entries(input).map(([k, v]) => {
    const key = sanitizeLogString(k);
    return [key, SENSITIVE_KEY_RE.test(key) ? "[REDACTED]" : redactSensitiveFields(v, seen)];
  }));
}
const writeSecurityLog = (level, event, details) => process.stdout.write(`${JSON.stringify({ timestamp: new Date().toISOString(), level, event: sanitizeLogString(event), ...redactSensitiveFields(details) })}\n`);

const sendJson = (res, status, payload, cid, extra = {}) =>
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "X-Correlation-Id": cid, ...extra }).end(JSON.stringify(payload));
const safeTokenEquals = (aStr, bStr) => { const [a, b] = [Buffer.from(aStr, "utf8"), Buffer.from(bStr, "utf8")]; return a.length === b.length && crypto.timingSafeEqual(a, b); };
const authenticateRequest = (req) => ((req.headers.authorization || "").startsWith("Bearer ")
  ? TOKEN_RECORDS.find((r) => safeTokenEquals(req.headers.authorization.slice(7).trim(), r.token))?.user || null : null);

// Vá 2: Fail-Closed tuyệt đối khi dịch vụ kiểm tra quyền timeout hoặc ném ngoại lệ (trả HTTP 503)
async function checkAdminPolicy(user, url, correlationId, req) {
  try {
    if (url.searchParams.get("simulatePolicyError") === "1") throw new Error("POLICY_ENGINE_TIMEOUT: ECONNREFUSED 10.0.2.15:8181");
    if (user.role !== "admin") {
      writeSecurityLog("WARN", "authz.denied", { correlationId, actor: user.id, route: url.pathname, sourceIp: req.socket.remoteAddress });
      return { allowed: false, status: 403, error: "Forbidden" };
    }
    return { allowed: true, status: 200, error: null };
  } catch (err) {
    writeSecurityLog("ERROR", "policy.fail_closed", { correlationId, actor: user.id, route: url.pathname, errorName: err.name, errorMessage: err.message });
    return { allowed: false, status: 503, error: "Authorization service temporarily unavailable" };
  }
}

const server = http.createServer(async (req, res) => {
  const correlationId = crypto.randomUUID();
  const url = new URL(req.url || "/", "http://127.0.0.1:3218");
  try {
    if (!ALLOWED_METHODS.has(req.method)) return sendJson(res, 405, { error: "Method not allowed", correlationId }, correlationId, { Allow: "GET, POST" });
    // Vá 3: Gỡ bỏ hoàn toàn /debug/* (rơi về 404) và trả 410 Gone có kế hoạch cho Zombie API /api/v1/*
    if (url.pathname.startsWith("/api/v1/")) {
      writeSecurityLog("INFO", "api.deprecated_version_access", { correlationId, route: url.pathname, sourceIp: req.socket.remoteAddress });
      return sendJson(res, 410, { error: "API v1 has been retired. Migrate to /api/v2.", correlationId }, correlationId, { Deprecation: "true", Link: '</api/v2/>; rel="successor-version"' });
    }
    if (url.pathname === "/api/v2/login" && req.method === "POST") {
      const raw = await text(req);
      let payload;
      try { payload = (req.headers["content-type"] || "").includes("application/x-www-form-urlencoded") ? Object.fromEntries(new URLSearchParams(raw)) : JSON.parse(raw || "{}"); }
      catch { return sendJson(res, 400, { error: "Invalid request body", correlationId }, correlationId); }
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) return sendJson(res, 400, { error: "Invalid request body", correlationId }, correlationId);
      writeSecurityLog("WARN", "auth.login_failed", { correlationId, route: url.pathname, sourceIp: req.socket.remoteAddress, username: payload.username || "", password: payload.password || "", authorization: req.headers.authorization || "" });
      return sendJson(res, 401, { error: "Invalid credentials", correlationId }, correlationId);
    }
    if (url.pathname === "/api/v2/admin/reports" && req.method === "GET") {
      const user = authenticateRequest(req);
      if (!user) return sendJson(res, 401, { error: "Unauthorized", correlationId }, correlationId);
      const decision = await checkAdminPolicy(user, url, correlationId, req);
      if (!decision.allowed) return sendJson(res, decision.status, { error: decision.error, correlationId }, correlationId);
      writeSecurityLog("INFO", "admin.reports_exported", { correlationId, actor: user.id, route: url.pathname });
      return sendJson(res, 200, { exportedBy: user.username, confidentialSummary: { totalRevenueUsd: 982400 } }, correlationId);
    }
    if (url.pathname === "/api/v2/orders" && req.method === "GET") {
      const user = authenticateRequest(req);
      if (!user) return sendJson(res, 401, { error: "Unauthorized", correlationId }, correlationId);
      const id = url.searchParams.get("id") || "";
      if (!/^\d{1,10}$/.test(id)) return sendJson(res, 400, { error: "Invalid order identifier", correlationId }, correlationId);
      if (id === "999999") throw Object.assign(new Error("DB_CONNECTION_RESET"), { failedQuery: "SELECT id FROM orders WHERE id = $1" });
      return sendJson(res, 200, { id: Number(id), ownerId: "u-101", amount: 150 }, correlationId);
    }
    return sendJson(res, 404, { error: "Not found", correlationId }, correlationId);
  } catch (err) {
    // Vá 4: Bộ xử lý lỗi tập trung chỉ trả thông báo chung kèm correlationId, không lộ stack/SQL
    writeSecurityLog("ERROR", "app.unhandled_exception", { correlationId, route: url.pathname, method: req.method, errorName: err?.name || "Error", errorMessage: err?.message || "Unexpected error" });
    return sendJson(res, 500, { error: "Internal server error", correlationId }, correlationId);
  }
});
process.on("unhandledRejection", (r) => writeSecurityLog("ERROR", "process.unhandled_rejection", { errorMessage: r instanceof Error ? r.message : String(r) }));
process.on("uncaughtException", (err) => { writeSecurityLog("ERROR", "process.uncaught_exception", { errorName: err.name, errorMessage: err.message }); process.exitCode = 1; });
server.listen(3218, "127.0.0.1", () => writeSecurityLog("INFO", "server.started", { host: "127.0.0.1", port: 3218 }));
```

- **Giải thích thay đổi:**
  - **Vá 1 (Structured JSON Logger kèm khử CRLF cùng Redaction):**
    - Bộ ba `sanitizeLogString`, `redactSensitiveFields` và `writeSecurityLog` ghi nhật ký dạng JSON 1 dòng chuẩn UTC, loại bỏ mọi ký tự điều khiển `[\r\n\t\x00-\x1f\x7f]` chống Log Injection và tự động thay trường nhạy cảm cùng chuỗi `Bearer`/`Basic` thành `[REDACTED]`.
  - **Vá 2 (Fail-Closed tuyệt đối):**
    - Khi dịch vụ kiểm tra chính sách gặp timeout, nhánh `catch` trong `checkAdminPolicy` ghi sự kiện `policy.fail_closed` kèm `correlationId` rồi trả về `{ allowed: false, status: 503 }`, chấm dứt hoàn toàn khả năng rơi vào nhánh cấp quyền.
  - **Vá 3 (Loại bỏ endpoint debug, đóng Zombie API cùng giới hạn HTTP method):**
    - Toàn bộ route `/debug/env`, `/debug/config` đã gỡ bỏ khỏi router nên rơi về `404 Not Found`.
    - Nhánh `/api/v1/*` (gồm `/api/v1/legacy-users`) không truy vấn dữ liệu mà trả `410 Gone` kèm header `Deprecation: true` và `Link` trỏ tới `/api/v2/`.
    - Phương thức HTTP ngoài danh sách trắng (gồm `TRACE`) bị từ chối với `405 Method Not Allowed`, xác thực token dùng so sánh hằng thời gian `crypto.timingSafeEqual` và mọi response gắn đủ security headers.
  - **Vá 4 (Bộ xử lý lỗi tập trung an toàn):**
    - Khối `catch` tầng cuối kết hợp `unhandledRejection` và `uncaughtException` chỉ trả `{ error: "Internal server error", correlationId }` về client, còn chi tiết lỗi lưu riêng trong luồng log nội bộ.
    - Trong ứng dụng production cần cấu hình thêm giới hạn kích thước request body ở tầng framework hoặc Reverse Proxy (như `express.json({ limit: "4kb" })` hay `client_max_body_size`).

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Thiết lập hành vi mặc định an toàn (**Fail-Closed** cho mọi lớp kiểm tra bảo mật, tắt chế độ debug và introspection khi `NODE_ENV=production`).
  - Chuẩn hóa một thư viện logger duy nhất (ví dụ Pino cấu hình sẵn `redact` paths) cho toàn dự án để ép định dạng Structured JSON kèm `correlationId` và che trường nhạy cảm ở mọi điểm ghi log.
  - Tách cấu hình theo môi trường, cấm lưu cứng mật khẩu hay API key trong mã nguồn và nạp bí mật động tại thời điểm chạy từ [AWS Secrets Manager](../../../aws/output/secrets_manager/01_tong_quan.md) (`ASVS 5.0 V13.3.1`).
- **Tầng Edge:**
  - Dùng [Amazon API Gateway](../../../aws/output/api_gateway/01_tong_quan.md) định tuyến theo đúng tệp đặc tả **OpenAPI** đã phê duyệt để mọi Shadow API hay Zombie API không tồn tại trong đặc tả bị chặn ngay tại biên mạng.
  - Chuẩn hóa mẫu phản hồi lỗi (Gateway Responses) tại API Gateway và [AWS WAF](../../../aws/output/waf/01_tong_quan.md) để che giấu thông báo lỗi thô từ origin, chặn phương thức `TRACE` và gỡ bỏ header lộ phiên bản máy chủ.
- **Tầng Hạ tầng:**
  - Đẩy toàn bộ log JSON của ứng dụng tập trung sang [Amazon CloudWatch](../../../aws/output/cloudwatch/01_tong_quan.md) Logs tại hệ thống tách biệt (`ASVS 5.0 V16.4.3`), kiểm soát quyền truy cập IAM chặt chẽ và lưu trữ bất biến phục vụ điều tra sự cố (`V16.4.2`).
  - Bật **CloudWatch Logs Data Protection Policy** ở cấp log group hoặc toàn tài khoản để tự động kiểm toán và che (mask) dữ liệu nhạy cảm như `CreditCardNumber`, `EmailAddress`, `AwsSecretKey` ngay cả khi lập trình viên vô tình để sót một trường chưa redact trong mã nguồn (chỉ tài khoản có quyền IAM `logs:Unmask` mới xem được dữ liệu gốc).
  - Tạo **CloudWatch Metric Filters** trên trường JSON (như `{ $.event = "policy.fail_closed" }` hoặc `{ $.event = "authz.denied" }`) nối trực tiếp sang **CloudWatch Alarms** gửi cảnh báo tới đội vận hành khi vượt ngưỡng, đáp ứng yêu cầu phát hiện chủ động của `A09:2025`.
- **Tầng CI/CD:**
  - Kiểm tra tự động tệp cấu hình môi trường trước triển khai (xác nhận `NODE_ENV=production`, không tồn tại thư mục `.git` trong container image, không có secret lộ trong mã nguồn).
  - Chạy bước kiểm chứng đối chiếu danh mục route thực tế trong mã nguồn với đặc tả OpenAPI chính thức (API Drift Detection) để phát hiện sớm Shadow API hoặc phiên bản cũ chưa gỡ.
  - Áp dụng **Custom Semgrep Rule** trên mỗi Pull Request nhằm chặn mẫu code `catch` gọi `next()` trong middleware xác thực/phân quyền (Fail-Open) và chặn trả `err.stack` ra phản hồi HTTP:

```yaml
rules:
  - id: nodejs-auth-middleware-fail-open-next
    languages: [javascript, typescript]
    severity: ERROR
    message: >-
      Phát hiện khối catch gọi next() không đối số trong middleware bảo mật gây lỗi Fail-Open (CWE-636, OWASP A10:2025, ASVS 5.0 V16.5.3).
    patterns:
      - pattern-either:
          - pattern: |
              async function $FN($REQ, $RES, next) {
                ...
                try {
                  ...
                } catch ($ERR) {
                  ...
                  next();
                }
              }
          - pattern: |
              function $FN($REQ, $RES, next) {
                ...
                try {
                  ...
                } catch ($ERR) {
                  ...
                  next();
                }
              }
      - metavariable-regex:
          metavariable: $FN
          regex: "(?i)(auth|policy|perm|role|admin|guard|verify|rbac|abac)"
  - id: nodejs-no-stack-trace-in-http-response
    languages: [javascript, typescript]
    severity: ERROR
    message: >-
      Không trả err.stack ra phản hồi HTTP vì gây rò rỉ thông tin nội bộ (CWE-209, OWASP A10:2025, ASVS 5.0 V16.5.1).
    pattern-either:
      - pattern: '$RES.json({ ..., stack: $ERR.stack, ... })'
      - pattern: '$RES.send($ERR.stack)'
      - pattern: '$RES.end(JSON.stringify({ ..., stack: $ERR.stack, ... }))'
```

## 7. Checklist kiểm tra

- **Tắt chế độ debug cùng endpoint nội bộ trên production (`ASVS 5.0 V3.4.2`, `V13.4.1`–`V13.4.6`):**
  - Xác nhận tắt toàn bộ chế độ debug (`V13.4.2`), loại bỏ `.git` khỏi gói triển khai (`V13.4.1`), chặn phương thức `TRACE` (`V13.4.4`) và không công khai Swagger/OpenAPI nội bộ, GraphQL introspection hay endpoint metrics nếu không có chủ đích bảo vệ (`V13.4.5`).
  - Tắt directory listing (`V13.4.3`), ẩn phiên bản chi tiết backend (`V13.4.6`) và chỉ cấp `Access-Control-Allow-Origin` theo allowlist cố định (`V3.4.2`).
- **Quản trị thông tin xác thực dịch vụ cùng danh mục API (`ASVS 5.0 V13.2.3`, `V13.3.1`, `API9:2023`):**
  - Không còn tài khoản mặc định (`V13.2.3`), toàn bộ secret nạp từ kho bí mật chuyên dụng (`V13.3.1`), mọi route đang chạy đều khớp danh mục OpenAPI và các phiên bản cũ đã chuyển sang `410 Gone` hoặc gỡ bỏ hẳn.
- **Định dạng Structured JSON kèm siêu dữ liệu chuẩn UTC (`ASVS 5.0 V16.1.1`, `V16.2.1`, `V16.2.2`, `V16.2.4`):**
  - Có tài liệu danh mục logging (`V16.1.1`), mọi dòng log bảo mật ở dạng JSON một dòng có đủ `when` (chuẩn UTC), `where`, `who`, `what` và `correlationId` để truy vết xuyên suốt hệ thống.
- **Loại trừ hoàn toàn dữ liệu nhạy cảm khỏi tệp log (`ASVS 5.0 V16.2.5`, `CWE-532`):**
  - Không ghi mật khẩu, số thẻ thanh toán, khóa bí mật, cookie phiên hoặc header `Authorization` ở dạng rõ vào log.
  - Bật thêm lớp bảo vệ CloudWatch Logs Data Protection Policy ở tầng hạ tầng để tự động che dữ liệu nhạy cảm nếu phát sinh rò rỉ ngoài ý muốn.
- **Ghi đầy đủ nhóm sự kiện bảo mật cốt lõi (`ASVS 5.0 V16.3.1`–`V16.3.4`, `CWE-778`):**
  - Ghi nhận đủ xác thực thành công/thất bại (`V16.3.1`), từ chối phân quyền (`V16.3.2`), nỗ lực vượt kiểm soát đầu vào/nghiệp vụ (`V16.3.3`) và mọi ngoại lệ hay lỗi của thành phần bảo mật (`V16.3.4`).
- **Chống Log Injection cùng bảo vệ toàn vẹn log tập trung (`ASVS 5.0 V16.4.1`–`V16.4.3`, `A09:2025`):**
  - Trung hòa ký tự điều khiển `\r`/`\n` trước khi tuần tự hóa log (`V16.4.1`), bảo vệ log chống truy cập hay chỉnh sửa trái phép (`V16.4.2`) và đẩy sang hệ thống độc lập có cấu hình Metric Filter kèm Alarm cảnh báo chủ động (`V16.4.3`).
- **Xử lý lỗi tập trung theo nguyên tắc Fail-Closed (`ASVS 5.0 V16.5.1`–`V16.5.4`, `A10:2025`):**
  - Mọi ngoại lệ hoặc timeout trong middleware xác thực/phân quyền đều từ chối truy cập Fail-Closed (`V16.5.2`, `V16.5.3`), có bộ xử lý lỗi tầng cuối (`V16.5.4`) và chỉ trả thông báo lỗi tổng quát kèm `correlationId` thay vì stack trace hay câu SQL (`V16.5.1`).

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A02:2025 Security Misconfiguration](https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/)
- [OWASP Top 10:2025 — A09:2025 Security Logging and Alerting Failures](https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/)
- [OWASP Top 10:2025 — A10:2025 Mishandling of Exceptional Conditions](https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/)
- [OWASP API Security Top 10:2023 — API8:2023 Security Misconfiguration](https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/)
- [OWASP API Security Top 10:2023 — API9:2023 Improper Inventory Management](https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/)
- [OWASP ASVS 5.0 — Chapter V13: Configuration](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md)
- [OWASP ASVS 5.0 — Chapter V16: Security Logging and Error Handling](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
- [CWE-636 — Not Failing Securely ('Failing Open')](https://cwe.mitre.org/data/definitions/636.html)
- [CWE-209 — Generation of Error Message Containing Sensitive Information](https://cwe.mitre.org/data/definitions/209.html)
- [CWE-755 — Improper Handling of Exceptional Conditions](https://cwe.mitre.org/data/definitions/755.html)
- [CWE-778 — Insufficient Logging](https://cwe.mitre.org/data/definitions/778.html)
- [CWE-117 — Improper Output Neutralization for Logs](https://cwe.mitre.org/data/definitions/117.html)
- [CWE-532 — Insertion of Sensitive Information into Log File](https://cwe.mitre.org/data/definitions/532.html)
- [Amazon CloudWatch Logs — Help Protect Sensitive Log Data with Masking](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/mask-sensitive-log-data.html)
- [Amazon CloudWatch Logs — Creating Metrics from Log Events Using Filters](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/MonitoringLogData.html)

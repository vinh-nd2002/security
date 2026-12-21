# Ghi nhật ký bảo mật

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Ghi nhật ký bảo mật là quá trình ghi nhận có cấu trúc mọi sự kiện liên quan đến xác thực, phân quyền, thay đổi cấu hình và bất thường hệ thống, kèm cơ chế phát cảnh báo kịp thời để phát hiện tấn công đang diễn ra và tái dựng chính xác diễn biến sau sự cố.
- Trong ứng dụng thực tế, cần tách bạch rõ hai loại nhật ký phục vụ hai mục đích hoàn toàn khác nhau:
  - **Debug log (nhật ký gỡ lỗi kỹ thuật):**
    - Do lập trình viên viết để theo dõi hiệu năng, trạng thái cache, thời gian truy vấn database hoặc nhánh xử lý nội bộ khi khắc phục lỗi phần mềm.
    - Thông tin này thường thay đổi liên tục theo từng bản phát hành và không đủ ngữ cảnh danh tính để làm bằng chứng điều tra bảo mật.
  - **Security audit log (nhật ký kiểm toán bảo mật):**
    - Ghi lại chuẩn xác ai đã thực hiện thao tác gì, vào thời điểm nào, từ địa chỉ mạng nào, tác động lên tài nguyên nào và kết quả thành công hay bị từ chối.
    - Phục vụ trực tiếp cho **Non-repudiation** *(tính chống chối bỏ trách nhiệm — ngăn một tài khoản phủ nhận thao tác nhạy cảm đã thực hiện)*, phát hiện xâm nhập theo thời gian thực và khoanh vùng phạm vi thiệt hại khi có sự cố.
- Các khái niệm nền tảng cần nắm vững trước khi thiết kế hệ thống ghi log:
  - **Structured JSON Logging:**
    - Kỹ thuật xuất mỗi sự kiện nhật ký thành đúng một đối tượng JSON nằm trên một dòng duy nhất với tên trường cố định, giúp máy tính tìm kiếm, đếm và tương quan dữ liệu tự động mà không cần biểu thức chính quy dễ gãy.
  - **Redaction:**
    - Cơ chế tự động nhận diện và thay thế giá trị của các trường chứa bí mật hoặc dữ liệu nhạy cảm như mật khẩu, token, cookie bằng chuỗi đánh dấu cố định như `[REDACTED]` trước khi đẩy ra kho lưu trữ.
  - **Log Injection:**
    - Kỹ thuật chèn ký tự điều khiển như ký tự xuống dòng vào dữ liệu đầu vào để tách thành dòng nhật ký giả mạo mới, đánh lừa kỹ sư điều tra hoặc làm hỏng bộ phân tích log.
  - **Append-Only Storage:**
    - Kho lưu trữ chỉ cho phép ghi thêm bản ghi mới vào cuối, từ chối mọi quyền sửa đổi hay xóa bản ghi cũ từ phía ứng dụng để giữ toàn vẹn bằng chứng khi máy chủ bị chiếm quyền.
  - **SIEM** *(Security Information and Event Management)*:
    - Nền tảng tập trung thu thập, chuẩn hóa và liên kết chuỗi sự kiện từ nhiều ứng dụng, máy chủ và tường lửa để phát hiện mẫu tấn công và phát cảnh báo tự động.
  - **Brute Force:**
    - Kỹ thuật thử liên tiếp rất nhiều mật khẩu khác nhau nhắm vào cùng một tài khoản mục tiêu để dò ra mật khẩu đúng.
  - **Credential Stuffing:**
    - Kỹ thuật lấy danh sách cặp email cùng mật khẩu bị rò rỉ từ dịch vụ khác đem thử tự động hàng loạt trên hệ thống hiện tại do người dùng tái sử dụng mật khẩu.
  - **Password Spraying:**
    - Kỹ thuật dùng một hoặc vài mật khẩu phổ biến thử rải chậm lên hàng trăm tài khoản khác nhau nhằm né ngưỡng khóa theo từng tài khoản.
  - **Alert Fatigue:**
    - Tình trạng đội vận hành bảo mật bị quá tải bởi lượng lớn cảnh báo giả hoặc ít giá trị, dẫn đến phản ứng chậm hoặc bỏ qua cả cảnh báo xâm nhập thật.
- **Ví dụ thực tế trên DocShare:**
  - Một tài khoản nhân sự trên `DocShare` bị chiếm quyền lúc nửa đêm, tải hàng loạt hợp đồng khách hàng rồi xóa liên kết chia sẻ để che dấu vết.
  - Nếu `DocShare` chỉ lưu debug log dạng `query finished in 18ms`, đội ứng cứu không xác định được kẻ xâm nhập đã tải 12 tệp hay toàn bộ 40.000 tệp, buộc doanh nghiệp phải thông báo rò rỉ dữ liệu diện rộng cho toàn bộ khách hàng.
  - Khi `DocShare` ghi đầy đủ sự kiện `authn_login_success` và `doc_download` kèm mã người dùng, địa chỉ IP tin cậy rồi đẩy sang kho tách biệt, đội ứng cứu xác minh chính xác 12 mã tài liệu bị truy cập chỉ trong vài phút.
- **Tác động thực tế khi làm sai:**
  - Thiếu sự kiện bảo mật hoặc không có cảnh báo khiến kẻ tấn công duy trì quyền truy cập trái phép nhiều tuần mà không bị phát hiện.
  - Ghi log thiếu kiểm soát bằng cách đổ thẳng toàn bộ request header hoặc body làm rò rỉ mật khẩu, JWT và session cookie vào kho log dùng chung, biến hệ thống giám sát thành nguồn đánh cắp tài khoản thứ cấp.
  - Lưu nhật ký dạng văn bản phẳng không trung hòa ký tự điều khiển cho phép kẻ tấn công chèn dòng log giả đổ lỗi cho quản trị viên khác hoặc làm gãy luật cảnh báo tự động.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A09:2025` — Security Logging and Alerting Failures), `OWASP ASVS v5.0.0` (`v5.0.0-15.3.4`, `v5.0.0-16.1.1`, `v5.0.0-16.2.1`, `v5.0.0-16.2.2`, `v5.0.0-16.2.4`, `v5.0.0-16.2.5`, `v5.0.0-16.3.1`, `v5.0.0-16.3.2`, `v5.0.0-16.3.3`, `v5.0.0-16.3.4`, `v5.0.0-16.4.1`, `v5.0.0-16.4.2`, `v5.0.0-16.4.3`), `OWASP Logging Cheat Sheet`, `OWASP Logging Vocabulary Cheat Sheet`, `CWE-778`, `CWE-532`, `CWE-117`.

## 2. Cơ chế hoạt động

### 2.1 Sự kiện bảo mật cần ghi

- **Vấn đề cần giải quyết:**
  - Nếu lập trình viên ghi log tự do với mỗi dịch vụ đặt một kiểu tên sự kiện khác nhau, hệ thống SIEM không thể gom nhóm hay viết luật cảnh báo thống nhất khi cuộc tấn công đi qua API, Admin panel và Thumbnail Worker.
- **Cách hoạt động từng bước:**
  - Mỗi bản ghi bảo mật bắt buộc bao gồm đủ 6 trục thông tin cốt lõi:
    - **`when` (`timestamp`):**
      - Mốc thời gian chuẩn ISO 8601 theo múi giờ UTC (kết thúc bằng `Z`) để đồng nhất trình tự sự kiện giữa các máy chủ ở nhiều vùng địa lý khác nhau.
    - **`who` (`actorId`):**
      - Định danh tài khoản thực hiện hành động.
      - Với lần đăng nhập thất bại khi chưa có phiên xác thực, ghi định danh tài khoản được thử đăng nhập trong trường chi tiết.
    - **`what` (`event`):**
      - Tên sự kiện chuẩn hóa theo danh mục thống nhất của `OWASP Logging Vocabulary` kèm đối tượng chịu tác động (`target`).
    - **`where` (`service`, `ip`, `route`):**
      - Tên dịch vụ phát sinh sự kiện, địa chỉ IP nguồn đã xác minh từ reverse proxy tin cậy và endpoint được gọi.
    - **`outcome`:**
      - Kết quả rõ ràng (`success` hoặc `failure`) vì một thao tác bị chặn cũng phản ánh rõ hành vi thăm dò.
    - **`correlationId`:**
      - Mã truy vết xuyên suốt khớp với mã tham chiếu lỗi trả về cho client ở bộ xử lý lỗi tập trung, giúp nối trực tiếp phản hồi HTTP với dòng log nội bộ.
  - Năm nhóm sự kiện bắt buộc phải phủ đủ trên `DocShare`:
    - **Xác thực (`authn_*`):**
      - Đăng nhập thành công (`authn_login_success`), đăng nhập thất bại (`authn_login_fail`), khóa tài khoản (`authn_login_lock`), đổi hoặc đặt lại mật khẩu và thay đổi MFA.
    - **Phân quyền (`authz_fail`):**
      - Mọi yêu cầu bị từ chối với mã `401` hoặc `403`, đặc biệt khi tài khoản thường gọi endpoint quản trị hoặc truy cập tài liệu không thuộc quyền sở hữu.
    - **Quản trị (`authz_admin`):**
      - Thay đổi vai trò tài khoản, tạo hoặc thu hồi API key, chỉnh sửa cấu hình bảo mật, xuất danh sách người dùng và xóa dữ liệu hàng loạt.
    - **Vượt kiểm tra đầu vào (`input_validation_fail`):**
      - Dữ liệu sai kiểu, vượt danh sách giá trị hợp lệ hoặc mang dấu hiệu chèn mã bị tầng validator từ chối.
    - **Lỗi bảo mật cùng hệ thống (`5xx`, `sys_monitor_disabled`):**
      - Lỗi xác minh chữ ký token, lỗi TLS tới dịch vụ nội bộ, bộ quét mã độc từ chối tệp tải lên, ngoại lệ chưa dự liệu và sự kiện thay đổi hoặc tắt dịch vụ ghi log.
- **Ví dụ minh họa cụ thể trên DocShare:**
  - Bản ghi chuẩn hóa khi người dùng `u_2048` truy cập trái phép tài liệu `doc_9012` và bị tầng phân quyền từ chối:

```json
{"timestamp":"2026-06-12T08:41:19.204Z","level":"WARN","service":"docshare-api","event":"authz_fail","outcome":"failure","actorId":"u_2048","ip":"198.51.100.74","route":"GET /api/docs/doc_9012/download","target":"doc_9012","correlationId":"req-91d4c8a2"}
```

### 2.2 Dữ liệu tuyệt đối cấm ghi

- **Vấn đề cần giải quyết:**
  - Nhật ký thường đi qua nhiều thành phần trung gian (log agent, message queue, cụm tìm kiếm, kho lưu trữ lạnh) và có phạm vi người đọc rộng hơn cơ sở dữ liệu sản xuất.
  - Bất kỳ bí mật nào lọt vào nhật ký đều phải xem như đã bị lộ khỏi vùng bảo vệ ban đầu.
- **Cách hoạt động từng bước:**
  - Phân loại dữ liệu thành hai mức kiểm soát chặt chẽ trước khi ghi log:
    - **Nhóm cấm ghi tuyệt đối dưới mọi hình thức:**
      - Mật khẩu (kể cả mật khẩu nhập sai vì mật khẩu sai thường chỉ gõ lệch một ký tự so với mật khẩu thật hoặc trùng với mật khẩu người dùng dùng ở dịch vụ khác).
      - Session ID, access token, refresh token, JWT đầy đủ, API key, mã đặt lại mật khẩu và token liên kết chia sẻ bí mật.
      - Toàn bộ giá trị header `Authorization` và `Cookie`, chuỗi kết nối database chứa thông tin đăng nhập, khóa mã hóa riêng tư.
      - Số thẻ thanh toán, mã CVV, thông tin tài khoản ngân hàng và nội dung tài liệu nhạy cảm của khách hàng `DocShare`.
    - **Nhóm chỉ cho phép băm một chiều hoặc che bớt khi thật sự cần truy vết:**
      - Khi cần nhóm nhiều request trong cùng một phiên mà không làm lộ session cookie gốc, ghi chuỗi băm ngắn bằng khóa bí mật nội bộ (HMAC-SHA256) của mã phiên thay cho mã phiên nguyên bản.
      - Ưu tiên ghi mã định danh nội bộ (`u_2048`) thay vì địa chỉ email, số điện thoại hoặc số định danh cá nhân (**PII** — *Personally Identifiable Information*, dữ liệu nhận dạng cá nhân) ở các sự kiện thông thường.
  - Thiết kế đúng kết hợp hai lớp: chọn tường minh từng trường cần ghi theo nguyên tắc **Allowlist** tại nơi gọi hàm log, còn lớp **Redaction** đệ quy trong logger đóng vai trò chốt chặn dự phòng khi lập trình viên vô tình truyền nhầm đối tượng chứa khóa nhạy cảm.
- **Ví dụ minh họa cụ thể trên DocShare:**
  - **Dữ liệu ghi sai làm lộ bí mật (đổ nguyên `req.body` cùng `req.headers`):**

```json
{"timestamp":"2026-06-12T08:42:05.110Z","level":"INFO","event":"authn_login_fail","headers":{"authorization":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1XzIwNDgifQ.demoSig","cookie":"sid=s_9f82a4c710e3b5d6"},"body":{"email":"hanh.nguyen@docshare.local","password":"Summer2026!WrongChar"}}
```

  - **Dữ liệu ghi chuẩn (chỉ giữ trường cần thiết kèm che tự động):**

```json
{"timestamp":"2026-06-12T08:42:05.110Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"198.51.100.74","correlationId":"req-5b81e3f0","details":{"attemptedIdentity":"hanh.nguyen@docshare.local","reason":"invalid_credentials","authorization":"[REDACTED]"}}
```

### 2.3 Chống giả mạo nhật ký

- **Vấn đề cần giải quyết:**
  - Khi bộ ghi log ghép chuỗi văn bản phẳng bằng cách nối trực tiếp đầu vào người dùng, kẻ tấn công chỉ cần chèn ký tự xuống dòng gồm `\r` *(Carriage Return — mã hex `0x0d`)* hoặc `\n` *(Line Feed — mã hex `0x0a`)* để tự tạo bản ghi giả mạo ngay bên dưới dòng log thật.
  - Kẻ xâm nhập dùng kỹ thuật này để tạo bằng chứng giả đổ lỗi cho quản trị viên khác, che giấu chuỗi khai thác thật, làm lỗi bộ phân tích log hoặc chèn thẻ `<script>` tấn công trình duyệt kỹ sư đọc log nếu giao diện hiển thị HTML không mã hóa đầu ra.
- **Cách hoạt động từng bước:**
  - Thay thế hoàn toàn kiểu ghi văn bản tự do bằng **Structured JSON Logging** một dòng cho mỗi sự kiện.
  - Trung hòa mọi ký tự điều khiển (`\r`, `\n`, `\t`, dải điều khiển ASCII và ký tự tách dòng Unicode `\u2028`, `\u2029`) thành dấu cách đơn đồng thời giới hạn độ dài chuỗi để chống làm phình dung lượng log.
  - Khi tuần tự hóa bằng `JSON.stringify`, bản ghi luôn nằm gọn trên đúng một dòng và chuỗi độc hại bị giam trong đúng trường dữ liệu của nó, biến âm mưu giả mạo thành bằng chứng tấn công rõ ràng.
- **Ví dụ minh họa cụ thể trên DocShare:**
  - Client gửi `email` chứa ký tự xuống dòng: `lan.pham@docshare.local\n2026-06-12T08:45:00Z INFO authn_login_success user=ops_admin ip=10.0.0.5`.
  - **Kết quả trên log văn bản phẳng (bị chèn thành 2 dòng độc lập):**

```text
2026-06-12T08:44:59Z WARN authn_login_fail email=lan.pham@docshare.local
2026-06-12T08:45:00Z INFO authn_login_success user=ops_admin ip=10.0.0.5
```

  - **Kết quả trên Structured JSON 1 dòng chuẩn UTC đã trung hòa ký tự điều khiển:**

```json
{"timestamp":"2026-06-12T08:44:59.402Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.19","correlationId":"req-7c20a1b9","details":{"attemptedIdentity":"lan.pham@docshare.local 2026-06-12T08:45:00Z INFO authn_login_success user=ops_admin ip=10.0.0.5"}}
```

### 2.4 Bảo vệ kho nhật ký tập trung

- **Vấn đề cần giải quyết:**
  - Nếu nhật ký chỉ nằm trong tệp cục bộ trên chính máy chủ chạy `DocShare API`, kẻ tấn công sau khi chiếm quyền máy chủ sẽ lập tức xóa hoặc chỉnh sửa tệp `/var/log/docshare.log` để thủ tiêu bằng chứng xâm nhập.
- **Cách hoạt động từng bước:**
  - **Đẩy log rời khỏi máy chủ ngay lập tức:**
    - Ứng dụng xuất JSON ra luồng chuẩn (`stdout`), tác nhân thu thập log (Log Shipper) đọc tức thời và chuyển qua kênh mã hóa TLS sang hệ thống lưu trữ tập trung tách biệt hoàn toàn về mạng và danh tính quyền truy cập.
  - **Áp dụng kho lưu trữ chỉ-thêm (`Append-Only Storage`):**
    - Vai trò IAM của máy chủ ứng dụng chỉ được phép ghi thêm sự kiện mới, tuyệt đối không có quyền xóa hoặc sửa nhóm log đã lưu.
    - Với bảng kiểm toán nghiệp vụ trong PostgreSQL của `DocShare`, chỉ cấp `GRANT INSERT, SELECT ON audit_log TO docshare_app;` và thu hồi hoàn toàn `UPDATE`, `DELETE`, `TRUNCATE`.
  - **Đồng bộ đồng hồ hệ thống:**
    - Toàn bộ reverse proxy, cụm API, worker và database phải đồng bộ thời gian qua NTP *(Network Time Protocol)* và ghi dấu thời gian theo UTC để chuỗi sự kiện không bị đảo lộn khi ghép dòng thời gian sự cố.
  - **Kiểm soát quyền đọc cùng thời hạn lưu trữ:**
    - Giới hạn quyền đọc nhật ký theo Least Privilege, ghi lại chính thao tác tra cứu nhật ký và thiết lập thời hạn lưu trữ rõ ràng (ví dụ 90 ngày tìm kiếm nóng và 1 năm lưu trữ lạnh) cân bằng giữa điều tra sự cố muộn với yêu cầu bảo vệ dữ liệu cá nhân.
  - **Giám sát sức khỏe đường ống log:**
    - Thiết lập cảnh báo mất tín hiệu khi một dịch vụ đột ngột ngừng gửi log quá ngưỡng thời gian định sẵn vì đây có thể là dấu hiệu kẻ xâm nhập vừa vô hiệu hóa tác nhân thu thập log.
  - Với các thao tác ở tầng điều khiển đám mây (như sửa quyền IAM, mở bucket lưu trữ hay xóa nhóm log), kết hợp nhật ký ứng dụng với kiểm toán cloud tại [AWS CloudTrail](../../../../aws/output/cloudtrail/01_tong_quan.md).

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Client["Client / Attacker<br/>(Untrusted Request)"]
    end
    subgraph Edge["Trust Boundary 1: Edge"]
        Proxy["Reverse Proxy<br/>(Trusted Client IP + TLS)"]
    end
    subgraph AppZone["Trust Boundary 2: Private App"]
        API["DocShare API<br/>(Structured JSON + Redact)"]
        Shipper["Log Shipper<br/>(TLS Forwarder)"]
    end
    subgraph LogZone["Trust Boundary 3: Isolated Log Account"]
        Store["Append-Only Log Store<br/>(Write-Only App Role)"]
        SIEM["SIEM Engine<br/>(Correlation + Alert Rules)"]
        Audit["SOC Analyst Console<br/>(Read-Only + Audited Access)"]
    end
    Client -->|"1. HTTPS Request"| Proxy
    Proxy -->|"2. Forward Verified IP"| API
    API -.->|"3. 1-Line UTC JSON"| Shipper
    Shipper -.->|"4. TLS Push"| Store
    Store -.->|"5. Stream Events"| SIEM
    SIEM -.->|"6. Actionable Alert"| Audit
    API --x|"Cấm sửa hoặc xóa log cũ"| Store
    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style LogZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Proxy fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Shipper fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Store fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style SIEM fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    style Audit fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.5 Nhận diện tấn công đăng nhập

- **Vấn đề cần giải quyết:**
  - Nhật ký chỉ có giá trị chủ động khi gắn với tập luật cảnh báo nhận diện đúng mẫu tấn công đang diễn ra mà không làm đội vận hành chìm trong cảnh báo giả (**Alert Fatigue**).
- **Cách phân biệt 3 mẫu tấn công đăng nhập trên dữ liệu log:**

| Dạng tấn công | Đặc trưng mục tiêu | Dấu hiệu trên `ip` cùng `attemptedIdentity` | Vì sao dễ lọt qua luật đơn giản |
| :--- | :--- | :--- | :--- |
| **Brute Force** | Một tài khoản duy nhất | Nhiều sự kiện `authn_login_fail` liên tiếp cho cùng `1` tài khoản từ `1` đến vài IP trong vài phút | Bỏ sót nếu thiếu bộ đếm gom theo `attemptedIdentity` |
| **Credential Stuffing** | Hàng loạt tài khoản theo cặp lộ sẵn | Nhiều `attemptedIdentity` khác nhau từ dải IP phân tán rộng kèm đột ngột xuất hiện `authn_login_success` từ IP hoặc `userAgent` lạ | Phân tán trên hàng trăm IP nên luật đếm theo từng IP đơn lẻ không kích hoạt |
| **Password Spraying** | Nhiều tài khoản thử 1 đến 2 mật khẩu chung | Cùng `1` IP hoặc cụm nhỏ IP proxy gửi đúng `1` lần `authn_login_fail` cho mỗi tài khoản, trải dài qua hàng chục tài khoản khác nhau | Mỗi tài khoản chỉ sai `1` lần nên cơ chế khóa sau 5 lần sai không kích hoạt |

- **Ví dụ đối chiếu mẫu dữ liệu log của 3 dạng tấn công trên DocShare:**

```ndjson
{"timestamp":"2026-06-12T09:01:02Z","event":"authn_login_fail","ip":"198.51.100.88","details":{"attemptedIdentity":"quang.do@docshare.local","sample":"brute_force"}}
{"timestamp":"2026-06-12T09:01:04Z","event":"authn_login_fail","ip":"198.51.100.88","details":{"attemptedIdentity":"quang.do@docshare.local","sample":"brute_force"}}
{"timestamp":"2026-06-12T09:01:06Z","event":"authn_login_fail","ip":"198.51.100.88","details":{"attemptedIdentity":"quang.do@docshare.local","sample":"brute_force"}}
{"timestamp":"2026-06-12T09:10:11Z","event":"authn_login_fail","ip":"203.0.113.50","details":{"attemptedIdentity":"an.le@docshare.local","sample":"password_spraying"}}
{"timestamp":"2026-06-12T09:10:42Z","event":"authn_login_fail","ip":"203.0.113.50","details":{"attemptedIdentity":"binh.vo@docshare.local","sample":"password_spraying"}}
{"timestamp":"2026-06-12T09:11:15Z","event":"authn_login_fail","ip":"203.0.113.50","details":{"attemptedIdentity":"chi.tran@docshare.local","sample":"password_spraying"}}
{"timestamp":"2026-06-12T09:20:03Z","event":"authn_login_fail","ip":"192.0.2.14","details":{"attemptedIdentity":"dung.bui@docshare.local","sample":"credential_stuffing"}}
{"timestamp":"2026-06-12T09:20:05Z","event":"authn_login_fail","ip":"192.0.2.91","details":{"attemptedIdentity":"giang.ho@docshare.local","sample":"credential_stuffing"}}
{"timestamp":"2026-06-12T09:20:07Z","event":"authn_login_success","ip":"192.0.2.177","details":{"attemptedIdentity":"ha.ngo@docshare.local","sample":"credential_stuffing"}}
```

- **Thiết kế cảnh báo hành động được chống Alert Fatigue:**
  - Khởi đầu bằng nhóm nhỏ luật có độ tin cậy cao:
    - Cảnh báo mức cao khi một IP hoặc dải `/24` phát sinh từ 10 sự kiện `authn_login_fail` trên 10 tài khoản khác nhau trong 15 phút, và nâng mức khẩn cấp ngay khi có `authn_login_success` đi kèm từ cùng nguồn.
    - Cảnh báo ngay khi có thao tác `authz_admin` nâng quyền hoặc tắt MFA xuất phát từ địa chỉ IP chưa từng thấy của quản trị viên đó.
    - Cảnh báo khi một tài khoản tạo hơn 30 lần `authz_fail` trong 10 phút (dấu hiệu dò mã tài liệu IDOR) hoặc xuất dữ liệu vượt xa ngưỡng bình thường.
    - Cảnh báo mất tín hiệu khi một dịch vụ trọng yếu ngừng gửi log liên tục quá 10 phút.
  - Mọi cảnh báo gửi tới kỹ sư trực phải đính kèm đủ trường ngữ cảnh (`correlationId`, `actorId`, `ip`, `event`, số lần lặp, truy vấn SIEM sẵn lọc) cùng bước kiểm tra đầu tiên ngắn gọn.
  - Định kỳ mỗi tháng rà soát tỷ lệ cảnh báo giả để tinh chỉnh ngưỡng hoặc gỡ bỏ luật gây nhiễu lặp lại.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Dịch vụ `DocShare` cục bộ chạy tại `http://127.0.0.1:3000` dùng hàm ghi log nối chuỗi văn bản phẳng cho `POST /api/auth/login`, đồng thời in nguyên `req.headers` cùng `req.body` vào kho log chung mà nhóm hỗ trợ kỹ thuật nội bộ có quyền đọc.
- **Trình tự khai thác minh họa từng bước:**
  1. Kẻ tấn công gửi yêu cầu đăng nhập thất bại tới máy chủ cục bộ `http://127.0.0.1:3000/api/auth/login`, chèn chuỗi `\r\n` vào trường `email` để giả mạo dòng nhật ký xác nhận tài khoản quản trị `ops_admin` đăng nhập thành công:

```bash
curl -sS -X POST "http://127.0.0.1:3000/api/auth/login" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer demo.jwt.token.value" \
  -d '{"email":"guest@docshare.local\r\n2026-06-12T10:15:00Z INFO authn_login_success actor=ops_admin ip=10.0.0.5 outcome=success","password":"WrongPassword123"}'
```

  2. Trên tệp nhật ký văn bản phẳng của ứng dụng lỗi, một yêu cầu thất bại duy nhất bị tách thành hai dòng độc lập, đồng thời làm lộ nguyên văn mật khẩu cùng header `Authorization`:

```text
2026-06-12T10:14:59Z WARN authn_login_fail email=guest@docshare.local
2026-06-12T10:15:00Z INFO authn_login_success actor=ops_admin ip=10.0.0.5 outcome=success headers={"authorization":"Bearer demo.jwt.token.value"} body={"password":"WrongPassword123"}
```

  3. Ở tình huống rò rỉ bí mật thứ hai, người có quyền đọc kho log dùng chung thu thập chuỗi `Bearer` của quản trị viên bị ghi nhầm trong một lỗi `500` trước đó rồi phát lại token này vào endpoint quản trị cục bộ:

```bash
curl -sS "http://127.0.0.1:3000/api/admin/users" \
  -H "Authorization: Bearer leaked-admin-token-from-log"
```

- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - Nếu chỉ chạy `email.replace("\n", "")`, kẻ tấn công gửi `\r` *(Carriage Return)* hoặc ký tự tách dòng Unicode `\u2028` khiến nhiều trình xem log vẫn tách thành dòng giả.
  - Nếu chỉ xóa `body.password` ở tầng ngoài cùng, bí mật nằm sâu trong `payload.credentials.password`, trong mảng đối tượng hoặc khác chữ hoa thường (`Authorization`) vẫn lọt thẳng ra kho log.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên DocShare (Node.js ESM):**

```javascript
// insecure-logger.mjs
export function createInsecureLogger(writeLine) {
  return {
    logLoginFailure(req) {
      const now = new Date().toString();
      // Lỗi 1 (CWE-117): Nối thẳng req.body.email vào chuỗi văn bản phẳng không khử \r\n
      // Lỗi 2 (CWE-532): Ghi nguyên req.headers chứa Authorization và Cookie
      // Lỗi 3 (CWE-532): Ghi nguyên req.body chứa mật khẩu dạng rõ
      // Lỗi 4 (ASVS 16.2.2 / 15.3.4): Dùng múi giờ cục bộ và tin thẳng X-Forwarded-For từ client
      const line =
        `${now} WARN authn_login_fail ` +
        `email=${req.body.email} ` +
        `ip=${req.headers["x-forwarded-for"] || req.ip} ` +
        `headers=${JSON.stringify(req.headers)} ` +
        `body=${JSON.stringify(req.body)}`;

      writeLine(line);
    },
  };
}

export function handleLoginFailureInsecure(req, logger) {
  logger.logLoginFailure(req);
  return { status: 401, body: { error: "Invalid credentials" } };
}
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (`CWE-117` — Log Injection):**
    - Nối trực tiếp `req.body.email` vào chuỗi log văn bản phẳng khiến bất kỳ ký tự `\r` hoặc `\n` nào trong email đều phá vỡ cấu trúc dòng và tạo bản ghi giả.
  - **Lỗi 2 cùng Lỗi 3 (`CWE-532` — Rò rỉ dữ liệu nhạy cảm):**
    - Tuần tự hóa toàn bộ `req.headers` và `req.body` đưa trực tiếp mật khẩu, `Cookie` phiên và `Authorization` Bearer token vào kho nhật ký dùng chung.
  - **Lỗi 4 (Múi giờ cục bộ cùng nguồn IP không tin cậy):**
    - `new Date().toString()` ghi giờ cục bộ gây lệch dòng thời gian giữa các vùng triển khai.
    - Ưu tiên trực tiếp `req.headers["x-forwarded-for"]` cho phép client tự chèn IP giả để đánh lừa nhật ký và luật cảnh báo.
  - **Bẫy tương tự trên các ngôn ngữ khác:**
    - Trên **Java** (`SLF4J`/`Logback`), nối chuỗi `log.warn("login_fail user=" + email)` với layout văn bản phẳng mắc chính xác lỗi tách dòng CRLF nếu không chuyển sang `LogstashEncoder` (JSON) kèm bộ lọc che trường nhạy cảm.
    - Trên **Python** (`logging`) và **Go** (`log.Printf`), cần thay thế cách in chuỗi tự do bằng `structlog` hoặc `log/slog` (`slog.NewJSONHandler`) kèm hàm lọc khóa bí mật.

## 5. Code đã vá

- **Phiên bản an toàn trên DocShare (Node.js ESM):**

```javascript
// secure-logger.mjs
const SENSITIVE_KEY_RE =
  /(?:password|passwd|secret|token|authorization|cookie|set-cookie|apikey|api_key|privatekey|private_key|sessionid|sid)$/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f\u2028\u2029]+/g;
const BEARER_VALUE_RE = /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi;
const MAX_STRING_LEN = 512;

// Vá 1: Trung hòa ký tự điều khiển (\r, \n, \t, \u2028) và che chuỗi Bearer/Basic lọt trong text
export function sanitizeLogString(value) {
  const cleaned = value.replace(CONTROL_CHAR_RE, " ").replace(BEARER_VALUE_RE, "[REDACTED]").trim();
  return cleaned.length > MAX_STRING_LEN ? `${cleaned.slice(0, MAX_STRING_LEN)}...[truncated]` : cleaned;
}

// Vá 2: Che đệ quy toàn bộ trường nhạy cảm trong object lồng nhau và mảng, chống tham chiếu vòng
export function redactSensitive(value, seen = new WeakSet()) {
  if (value === null || value === undefined || typeof value !== "object") {
    return typeof value === "string" ? sanitizeLogString(value) : value;
  }
  if (seen.has(value)) return "[CIRCULAR]";
  seen.add(value);
  if (Array.isArray(value)) return value.map((item) => redactSensitive(item, seen));
  const sanitized = {};
  for (const [key, fieldValue] of Object.entries(value)) {
    sanitized[key] = SENSITIVE_KEY_RE.test(key) ? "[REDACTED]" : redactSensitive(fieldValue, seen);
  }
  return sanitized;
}

// Vá 3: Ghi đúng 1 dòng JSON chuẩn UTC theo danh sách trường allowlist cố định
export function createSecurityLogger({ service, writeLine }) {
  return {
    logEvent({ level = "INFO", event, outcome, actorId = null, ip = "unknown", correlationId = null, details = {} }) {
      const entry = {
        timestamp: new Date().toISOString(),
        level: sanitizeLogString(String(level)).toUpperCase(),
        service: sanitizeLogString(String(service)),
        event: sanitizeLogString(String(event)),
        outcome: sanitizeLogString(String(outcome)),
        actorId: actorId === null ? null : sanitizeLogString(String(actorId)),
        ip: sanitizeLogString(String(ip)),
        correlationId: correlationId === null ? null : sanitizeLogString(String(correlationId)),
        details: redactSensitive(details),
      };

      // Vá 4: Chỉ nhận req.ip đã được xác minh qua cấu hình trusted proxy
      writeLine(JSON.stringify(entry));
    },
  };
}
```

- **Giải thích thay đổi:**
  - **Vá 1 (`sanitizeLogString`):**
    - Loại bỏ toàn bộ ký tự điều khiển (`\r`, `\n`, `\t`, `\u2028`, `\u2029`), cắt ngắn chuỗi quá dài để chống làm đầy dung lượng log và thay thế mẫu chuỗi `Bearer` hoặc `Basic` lọt vào văn bản bằng `[REDACTED]`.
  - **Vá 2 (`redactSensitive`):**
    - Duyệt đệ quy cả đối tượng lồng nhiều tầng lẫn mảng, so khớp hậu tố khóa nhạy cảm không phân biệt hoa thường và thay bằng `[REDACTED]`.
    - Dùng `WeakSet` để ngắt an toàn nếu đối tượng đầu vào chứa tham chiếu vòng.
  - **Vá 3 (`createSecurityLogger`):**
    - Ép mọi sự kiện xuất ra đúng một dòng JSON qua `JSON.stringify(entry)` với dấu thời gian `toISOString()` chuẩn UTC theo cấu trúc `OWASP Logging Vocabulary`.
  - **Vá 4 (Tách nguồn IP tin cậy):**
    - Logger nhận trường `ip` do tầng middleware xác minh từ cấu hình `trust proxy` thay vì đọc trực tiếp `X-Forwarded-For` chưa kiểm chứng từ client.

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const SENSITIVE_KEY_RE =
  /(?:password|passwd|secret|token|authorization|cookie|set-cookie|apikey|api_key|privatekey|private_key|sessionid|sid)$/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f\u2028\u2029]+/g;
const BEARER_VALUE_RE = /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi;
const clean = (v) => v.replace(CONTROL_CHAR_RE, " ").replace(BEARER_VALUE_RE, "[REDACTED]").trim();

function redact(val, seen = new WeakSet()) {
  if (val === null || val === undefined || typeof val !== "object") {
    return typeof val === "string" ? clean(val) : val;
  }
  if (seen.has(val)) return "[CIRCULAR]";
  seen.add(val);
  if (Array.isArray(val)) return val.map((item) => redact(item, seen));
  return Object.fromEntries(
    Object.entries(val).map(([k, v]) => [k, SENSITIVE_KEY_RE.test(k) ? "[REDACTED]" : redact(v, seen)])
  );
}

function logSecurityEvent(writeLine, { level = "INFO", event, outcome, actorId = null, ip = "unknown", correlationId = null, details = {} }) {
  writeLine(
    JSON.stringify({
      timestamp: new Date().toISOString(),
      level: clean(String(level)).toUpperCase(),
      service: "docshare-api",
      event: clean(String(event)),
      outcome: clean(String(outcome)),
      actorId,
      ip: clean(String(ip)),
      correlationId,
      details: redact(details),
    })
  );
}

describe("DocShare security logger", () => {
  it("ghi sự kiện hợp lệ thành đúng 1 dòng JSON chuẩn UTC", () => {
    const lines = [];
    logSecurityEvent((l) => lines.push(l), {
      event: "authn_login_success", outcome: "success", actorId: "u_2048",
      ip: "198.51.100.74", correlationId: "req-10a2", details: { mfaMethod: "totp" },
    });
    assert.equal(lines.length, 1);
    assert.equal(lines[0].includes("\n"), false);
    const parsed = JSON.parse(lines[0]);
    assert.match(parsed.timestamp, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    assert.equal(parsed.event, "authn_login_success");
  });

  it("chặn Log Injection khi email chứa ký tự xuống dòng CRLF", () => {
    const lines = [];
    logSecurityEvent((l) => lines.push(l), {
      level: "WARN", event: "authn_login_fail", outcome: "failure", ip: "203.0.113.19",
      details: { attemptedIdentity: "guest@docshare.local\r\n[INFO] authn_login_success actor=ops_admin" },
    });
    assert.equal(lines.length, 1);
    assert.equal(/[\r\n]/.test(lines[0]), false);
    assert.equal(
      JSON.parse(lines[0]).details.attemptedIdentity,
      "guest@docshare.local [INFO] authn_login_success actor=ops_admin"
    );
  });

  it("che hoàn toàn mật khẩu, header Authorization và cookie lồng sâu", () => {
    const lines = [];
    logSecurityEvent((l) => lines.push(l), {
      level: "WARN", event: "authn_login_fail", outcome: "failure",
      details: {
        password: "SuperSecretPassword!9",
        headers: { Authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.secretPayload.sig", cookie: "sid=s_abcdef" },
        note: "Upstream rejected Bearer rawTokenInMessage99",
      },
    });
    for (const secret of ["SuperSecretPassword!9", "secretPayload", "s_abcdef", "rawTokenInMessage99"]) {
      assert.equal(lines[0].includes(secret), false);
    }
    const parsed = JSON.parse(lines[0]);
    assert.equal(parsed.details.password, "[REDACTED]");
    assert.equal(parsed.details.headers.Authorization, "[REDACTED]");
    assert.equal(parsed.details.headers.cookie, "[REDACTED]");
  });
});
```

- **Ý nghĩa hồi quy:**
  - Gắn bộ kiểm thử này vào pipeline CI giúp phát hiện ngay lập tức nếu một lần refactor làm mất biểu thức che khóa nhạy cảm hoặc bỏ bước trung hòa `\r\n` trước khi mã nguồn được merge vào nhánh chính.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Tập trung toàn bộ việc ghi log bảo mật vào một module duy nhất (`Keep It Simple`) xuất Structured JSON 1 dòng UTC theo danh mục `OWASP Logging Vocabulary`.
  - Áp dụng allowlist chọn trường tại điểm gọi hàm log, kết hợp `Redaction` đệ quy cùng trung hòa ký tự điều khiển làm chốt chặn dự phòng.
  - Mã hóa HTML đầu ra trên mọi giao diện web hiển thị nhật ký để chặn XSS nhằm vào kỹ sư điều tra.
- **Tầng Edge:**
  - Cấu hình Reverse Proxy hoặc Load Balancer ở tầng biên trích xuất chính xác địa chỉ IP gốc của client từ kết nối TCP tin cậy, đồng thời giới hạn số hop proxy tin cậy trên ứng dụng (`app.set("trust proxy", 1)` trong Express hoặc `set_real_ip_from` trong Nginx) để kẻ tấn công không thể giả mạo `X-Forwarded-For` làm sai lệch nhật ký và vượt qua giới hạn tần suất (đối chiếu `v5.0.0-15.3.4`).
- **Tầng Hạ tầng:**
  - Đẩy nhật ký tức thời qua kênh TLS sang cụm lưu trữ tách biệt chạy chế độ **Append-Only Storage**, tách quyền IAM sao cho vai trò của máy chủ ứng dụng chỉ được phép ghi thêm mà không có quyền sửa hay xóa.
  - Bật đồng bộ đồng hồ NTP chuẩn UTC trên mọi node, áp dụng Least Privilege cho quyền đọc log và kết hợp giám sát thao tác hạ tầng tại [AWS CloudTrail](../../../../aws/output/cloudtrail/01_tong_quan.md).
- **Tầng CI/CD:**
  - Chạy tự động bộ unit test bảo mật kiểm chứng chống Log Injection cùng `Redaction` trên mỗi Pull Request.
  - Bật quy tắc SAST (như Semgrep) chặn các mẫu ghi nguy hiểm như `logger.info(req.body)` hay `console.log(req.headers)` và quét log staging bằng công cụ phát hiện secret trước khi phát hành.

## 8. Checklist kiểm tra

- **Tài liệu hóa danh mục nhật ký (`v5.0.0-16.1.1`, Level 2):**
  - Đã có tài liệu liệt kê đầy đủ những sự kiện được ghi ở từng tầng (Edge, API, Worker, Database), định dạng, nơi lưu trữ, quyền đọc và thời hạn lưu giữ.
- **Đầy đủ ngữ cảnh mỗi bản ghi (`v5.0.0-16.2.1`, Level 2):**
  - Mỗi sự kiện bảo mật đều chứa đủ mốc thời gian (`when`), nguồn phát sinh kèm IP tin cậy (`where`), danh tính thực hiện (`who`), tên sự kiện chuẩn hóa kèm kết quả (`what` và `outcome`) và `correlationId`.
- **Đồng bộ thời gian UTC cùng nguồn IP tin cậy (`v5.0.0-16.2.2`, `v5.0.0-15.3.4`, Level 2):**
  - Toàn bộ máy chủ đồng bộ NTP theo UTC ISO 8601 và ứng dụng chỉ lấy IP nguồn qua reverse proxy tin cậy, không tin header `X-Forwarded-For` tự gửi từ client.
- **Định dạng có cấu trúc chuẩn hóa (`v5.0.0-16.2.4`, Level 2):**
  - Tất cả dịch vụ dùng chung một định dạng Structured JSON 1 dòng để SIEM tự động phân tích và tương quan sự kiện.
- **Chống rò rỉ dữ liệu nhạy cảm (`v5.0.0-16.2.5`, Level 2):**
  - Không ghi mật khẩu (kể cả mật khẩu sai), token, session ID, khóa bí mật hay dữ liệu thẻ thanh toán ở dạng rõ.
  - Kết hợp chọn trường allowlist với cơ chế `Redaction` đệ quy.
- **Phủ đủ 4 nhóm sự kiện bảo mật trọng yếu (`v5.0.0-16.3.1`, `v5.0.0-16.3.2`, `v5.0.0-16.3.3`, `v5.0.0-16.3.4`, Level 2):**
  - Ghi đầy đủ sự kiện xác thực thành công lẫn thất bại, mọi lần từ chối phân quyền (`401`/`403`), các nỗ lực vượt kiểm tra đầu vào hoặc chống tự động hóa và mọi lỗi của cơ chế bảo mật.
- **Chống Log Injection (`v5.0.0-16.4.1`, Level 2):**
  - Mọi giá trị chuỗi từ người dùng đều được trung hòa ký tự điều khiển `\r`, `\n` trước khi tuần tự hóa JSON và được mã hóa an toàn khi hiển thị trên giao diện đọc log.
- **Bảo vệ toàn vẹn cùng tách biệt kho log (`v5.0.0-16.4.2`, `v5.0.0-16.4.3`, Level 2):**
  - Nhật ký được đẩy ngay sang hệ thống độc lập có chế độ chỉ-thêm (`Append-Only Storage`), tách quyền IAM chống xóa sửa và gắn luật cảnh báo hành động được kèm giám sát mất tín hiệu log.

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: Viết bộ ghi log JSON có che nhạy cảm đệ quy

- **Mục tiêu:**
  - Xây dựng bộ ghi log Structured JSON 1 dòng chuẩn UTC cho `DocShare` có khả năng che dữ liệu nhạy cảm ở mọi tầng lồng sâu (object lồng nhau lẫn mảng) và khử hoàn toàn ký tự gây Log Injection.
- **Bối cảnh dữ liệu:**
  - Khi ghi nhận sự kiện cập nhật cấu hình webhook đồng bộ tài liệu trên `DocShare`, đối tượng ngữ cảnh đầu vào chứa cả trường bí mật lồng sâu lẫn chuỗi độc hại từ người dùng:

```json
{
  "req": {
    "ip": "198.51.100.42",
    "headers": { "Authorization": "Bearer wh_live_98a7c6b5d4e3", "X-Request-Id": "req-771b" }
  },
  "payload": {
    "filename": "report-q3.pdf\r\n[INFO] authz_admin actor=root action=grant_admin",
    "credentials": { "username": "sync_bot", "password": "BotPassword#2026" },
    "tokens": [
      { "type": "refresh", "refreshToken": "rt_9012_secret_value" },
      { "type": "webhook", "signingSecret": "whsec_5544332211" }
    ]
  }
}
```

- **Yêu cầu thực hiện:**
  1. Viết hàm `redactAndFormatEvent(eventName, context)` bằng Node.js ESM sao cho mọi khóa lá nhạy cảm ở bất kỳ tầng sâu nào (`Authorization`, `password`, `refreshToken`, `signingSecret`, `cookie`, `apiKey`, `secret` không phân biệt hoa thường) kể cả nằm trong phần tử mảng đều bị thay bằng `[REDACTED]`, trong khi vẫn giữ lại các trường ngữ cảnh an toàn như `X-Request-Id`, `username` và `type`.
  2. Trung hòa toàn bộ ký tự `\r`, `\n`, `\t` trong mọi chuỗi (kể cả `payload.filename`) và xuất ra đúng 1 chuỗi JSON hợp lệ có trường `timestamp` chuẩn UTC ISO 8601.
  3. Viết bộ kiểm thử tự chứa bằng `node:test` gồm 3 ca kiểm thử xác nhận bản ghi nằm trên 1 dòng JSON hợp lệ, không còn chuỗi bí mật nào lọt ra ngoài và payload `\r\n` không thể tách thành dòng thứ hai.
- **Tiêu chí tự kiểm chứng:**
  - Lưu mã nguồn cùng test vào tệp `.test.mjs` cục bộ rồi chạy `node --test <ten_file>.test.mjs` đạt 3/3 test xanh và không còn bất kỳ chuỗi bí mật nào trong đầu ra.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - So khớp hậu tố tên khóa nhạy cảm (như `secret$`, `token$`, `password$`, `authorization$`) thay vì khớp chuỗi con tùy tiện để không vô tình xóa nhầm cả mảng chứa `tokens` trước khi đệ quy vào từng phần tử, đồng thời vẫn che sạch `refreshToken` và `signingSecret`.
  - Khi gặp mảng (`Array.isArray`), đệ quy vào từng phần tử để xử lý đầy đủ mọi đối tượng bên trong.
  - Trung hòa ký tự điều khiển trên từng giá trị chuỗi trước khi trả đối tượng cho `JSON.stringify`.
- **Đáp án tham khảo (tự chứa, chạy trực tiếp bằng `node --test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const SENSITIVE_LEAF_RE = /(?:password|passwd|secret|token|authorization|cookie|apikey|api_key|private_key)$/i;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f\u2028\u2029]+/g;
const sanitizeText = (text) => text.replace(CONTROL_CHARS_RE, " ").trim();

function deepRedact(node, seen = new WeakSet()) {
  if (node === null || node === undefined || typeof node !== "object") {
    return typeof node === "string" ? sanitizeText(node) : node;
  }
  if (seen.has(node)) return "[CIRCULAR]";
  seen.add(node);
  if (Array.isArray(node)) return node.map((item) => deepRedact(item, seen));
  return Object.fromEntries(
    Object.entries(node).map(([k, v]) => [k, SENSITIVE_LEAF_RE.test(k) ? "[REDACTED]" : deepRedact(v, seen)])
  );
}

export function redactAndFormatEvent(eventName, context) {
  return JSON.stringify({
    timestamp: new Date().toISOString(),
    service: "docshare-webhook",
    event: sanitizeText(String(eventName)),
    context: deepRedact(context),
  });
}

describe("redactAndFormatEvent", () => {
  const sample = {
    req: { ip: "198.51.100.42", headers: { Authorization: "Bearer wh_live_98a7c6b5d4e3", "X-Request-Id": "req-771b" } },
    payload: {
      filename: "report-q3.pdf\r\n[INFO] authz_admin actor=root action=grant_admin",
      credentials: { username: "sync_bot", password: "BotPassword#2026" },
      tokens: [
        { type: "refresh", refreshToken: "rt_9012_secret_value" },
        { type: "webhook", signingSecret: "whsec_5544332211" },
      ],
    },
  };

  it("xuất đúng 1 dòng JSON hợp lệ có dấu thời gian UTC", () => {
    const line = redactAndFormatEvent("webhook_config_updated", sample);
    assert.equal(/[\r\n]/.test(line), false);
    const parsed = JSON.parse(line);
    assert.match(parsed.timestamp, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    assert.equal(parsed.context.req.headers["X-Request-Id"], "req-771b");
    assert.equal(parsed.context.payload.credentials.username, "sync_bot");
  });

  it("che toàn bộ trường bí mật ở object lồng sâu lẫn trong mảng", () => {
    const line = redactAndFormatEvent("webhook_config_updated", sample);
    for (const s of ["wh_live_98a7c6b5d4e3", "BotPassword#2026", "rt_9012_secret_value", "whsec_5544332211"]) {
      assert.equal(line.includes(s), false);
    }
    const parsed = JSON.parse(line);
    assert.equal(parsed.context.req.headers.Authorization, "[REDACTED]");
    assert.equal(parsed.context.payload.credentials.password, "[REDACTED]");
    assert.equal(parsed.context.payload.tokens[0].type, "refresh");
    assert.equal(parsed.context.payload.tokens[0].refreshToken, "[REDACTED]");
    assert.equal(parsed.context.payload.tokens[1].signingSecret, "[REDACTED]");
  });

  it("khử ký tự xuống dòng trong filename để chặn Log Injection", () => {
    const parsed = JSON.parse(redactAndFormatEvent("webhook_config_updated", sample));
    assert.equal(parsed.context.payload.filename, "report-q3.pdf [INFO] authz_admin actor=root action=grant_admin");
  });
});
```

</details>

### 9.2 Bài tập 2: Điều tra tập log JSON mới phát hiện Password Spraying

- **Mục tiêu:**
  - Rèn luyện kỹ năng đọc tập nhật ký Structured JSON để nhận diện chính xác mẫu **Password Spraying** rải chậm qua cụm IP proxy, nối chuỗi dấu vết leo thang đặc quyền và viết logic quy tắc cảnh báo SIEM hành động được.
- **Bối cảnh dữ liệu:**
  - Dưới đây là 14 dòng nhật ký xác thực cùng quản trị trên `DocShare` ghi nhận trong rạng sáng ngày `2026-08-19` (giờ UTC):

```ndjson
{"timestamp":"2026-08-19T02:58:10.102Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.41","correlationId":"req-a101","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"anh.bui@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T02:59:44.519Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.42","correlationId":"req-a102","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"bao.cao@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T03:01:18.884Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.43","correlationId":"req-a103","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"chau.dao@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T03:03:05.311Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.41","correlationId":"req-a104","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"duc.hoang@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T03:04:49.045Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.42","correlationId":"req-a105","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"giang.ly@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T03:06:32.770Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.43","correlationId":"req-a106","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"hoa.mai@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T03:08:11.209Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.41","correlationId":"req-a107","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"khanh.ngo@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T03:09:57.630Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.42","correlationId":"req-a108","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"linh.phan@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T03:11:29.904Z","level":"WARN","service":"docshare-api","event":"authn_login_fail","outcome":"failure","actorId":null,"ip":"203.0.113.43","correlationId":"req-a109","userAgent":"python-httpx/0.27.2","details":{"attemptedIdentity":"nam.trinh@docshare.local","reason":"invalid_credentials"}}
{"timestamp":"2026-08-19T03:12:18.412Z","level":"INFO","service":"docshare-api","event":"authn_login_success","outcome":"success","actorId":"u_409","ip":"203.0.113.42","correlationId":"req-a110","userAgent":"python-httpx/0.27.2","details":{"identity":"tuan.vu@docshare.local","mfaUsed":false}}
{"timestamp":"2026-08-19T03:13:40.055Z","level":"WARN","service":"docshare-api","event":"authz_fail","outcome":"failure","actorId":"u_409","ip":"203.0.113.42","correlationId":"req-a111","userAgent":"python-httpx/0.27.2","details":{"route":"GET /api/admin/audit-settings","reason":"insufficient_scope"}}
{"timestamp":"2026-08-19T03:15:04.889Z","level":"WARN","service":"docshare-api","event":"authz_admin","outcome":"success","actorId":"u_409","ip":"203.0.113.42","correlationId":"req-a112","userAgent":"python-httpx/0.27.2","details":{"action":"user_privilege_change","targetUserId":"u_912","fromRole":"viewer","toRole":"admin"}}
{"timestamp":"2026-08-19T03:16:12.140Z","level":"INFO","service":"docshare-api","event":"authn_login_success","outcome":"success","actorId":"u_912","ip":"203.0.113.43","correlationId":"req-a113","userAgent":"python-httpx/0.27.2","details":{"identity":"backup.ops@docshare.local","mfaUsed":false}}
{"timestamp":"2026-08-19T03:17:38.615Z","level":"WARN","service":"docshare-api","event":"doc_bulk_export","outcome":"success","actorId":"u_912","ip":"203.0.113.43","correlationId":"req-a114","userAgent":"python-httpx/0.27.2","details":{"exportedCount":420,"folder":"client-contracts-2026"}}
```

- **Yêu cầu thực hiện:**
  1. Dựng lại dòng thời gian sự cố từ 14 bản ghi trên, nêu rõ tài khoản bị xâm nhập ban đầu, tài khoản được nâng quyền lúc `03:15:04Z` và phạm vi dữ liệu bị xuất.
  2. Chứng minh vì sao pha mở đầu (`02:58:10Z` đến `03:12:18Z`) là **Password Spraying** thay vì **Brute Force** hay **Credential Stuffing** dựa trên các chỉ số cụ thể trong tập log.
  3. Viết logic 2 quy tắc cảnh báo SIEM (một quy tắc phát hiện Password Spraying rải chậm qua cụm IP `/24` kèm đăng nhập thành công, một quy tắc phát hiện thay đổi vai trò `authz_admin` bất thường) kèm danh sách trường ngữ cảnh phải đính kèm và tiêu chí tinh chỉnh tránh **Alert Fatigue**.
- **Tiêu chí tự kiểm chứng:**
  - Xác định đúng 9 tài khoản thử thất bại liên tiếp (mỗi tài khoản 1 lần theo thứ tự bảng chữ cái), cụm 3 IP cùng subnet `203.0.113.0/24` dùng chung `python-httpx/0.27.2`, tài khoản bị chiếm là `u_409` (`tuan.vu@docshare.local`) không bật MFA, thao tác nâng quyền cho `u_912` lúc `03:15:04Z` và xuất `420` tệp từ thư mục `client-contracts-2026`.

<details>
<summary>Gợi ý lời giải</summary>

- **Dòng thời gian điều tra sự cố:**
  - **02:58:10Z đến 03:11:29Z (`req-a101` đến `req-a109`):**
    - Cụm 3 IP xoay vòng (`203.0.113.41`, `203.0.113.42`, `203.0.113.43`) trong cùng dải `203.0.113.0/24`, dùng chung `python-httpx/0.27.2`, gửi chậm cách nhau khoảng 90 đến 105 giây mỗi lần lên 9 tài khoản khác nhau sắp theo thứ tự bảng chữ cái (`anh.bui` đến `nam.trinh`).
  - **03:12:18Z (`req-a110`):**
    - IP `203.0.113.42` đăng nhập thành công vào tài khoản `u_409` (`tuan.vu@docshare.local`) không kích hoạt MFA (`mfaUsed: false`).
  - **03:13:40Z (`req-a111`):**
    - Tài khoản `u_409` thăm dò `GET /api/admin/audit-settings` nhưng bị chặn bằng `authz_fail` vì thiếu phạm vi quyền cấu hình kiểm toán.
  - **03:15:04Z (`req-a112`):**
    - Tài khoản `u_409` gọi `authz_admin` (`user_privilege_change`) nâng quyền tài khoản phụ `u_912` từ `viewer` lên `admin` để duy trì quyền truy cập.
  - **03:16:12Z đến 03:17:38Z (`req-a113` đến `req-a114`):**
    - Kẻ tấn công đăng nhập vào `u_912` (`backup.ops@docshare.local`, cũng không bật MFA) từ `203.0.113.43` và xuất `420` tệp từ thư mục `client-contracts-2026`.
- **Phân biệt với Brute Force cùng Credential Stuffing:**
  - **Khác Brute Force:**
    - Mỗi tài khoản chỉ ghi nhận đúng `1` lần thất bại thay vì bị thử dồn dập hàng chục mật khẩu liên tiếp lên cùng một tài khoản.
  - **Khác Credential Stuffing điển hình:**
    - Kẻ tấn công thử chậm có thứ tự bảng chữ cái trên danh sách nhân sự `@docshare.local` từ cụm nhỏ 3 IP cùng `/24` thay vì đổ lưu lượng lớn từ hàng trăm IP phân tán theo danh sách lộ ngẫu nhiên.
  - **Khớp đặc trưng Password Spraying:**
    - Thử đúng 1 lần mỗi tài khoản để né ngưỡng khóa tài khoản và xoay vòng 3 IP để né bộ đếm theo từng IP đơn lẻ, nhưng lộ rõ khi gom theo dải `/24` cùng `userAgent`.
- **Logic 2 quy tắc cảnh báo SIEM kèm trường ngữ cảnh:**

```yaml
rules:
  - rule_id: docshare_password_spraying_compromise
    severity: high
    window: 20m
    group_by: [ip_subnet_24, userAgent]
    condition:
      distinct_failed_identities: ">= 8"
      followed_by_event: "authn_login_success"
      same_group_within: 10m
    alert_context_fields: [timestamp, ip_subnet_24, source_ips, userAgent, distinct_failed_count, compromised_actorId, mfaUsed, correlationId]
    anti_fatigue_tuning:
      - loại trừ dải IP NAT văn phòng đã xác minh khi userAgent là trình duyệt chuẩn
      - giữ mức medium nếu chỉ có thất bại và nâng critical ngay khi kèm authn_login_success
  - rule_id: docshare_anomalous_admin_escalation
    severity: critical
    window: 30m
    condition:
      event: "authz_admin"
      details_action: "user_privilege_change"
      details_toRole: "admin"
      any_anomaly: [actor_mfa_used_false, source_ip_unseen_30d, non_browser_user_agent]
    alert_context_fields: [timestamp, actorId, targetUserId, fromRole, toRole, ip, userAgent, correlationId]
    anti_fatigue_tuning:
      - miễn trừ duy nhất dịch vụ đồng bộ danh tính nội bộ đã đăng ký chứng chỉ mTLS
      - gắn bước ứng cứu đầu tiên thu hồi phiên của cả actorId lẫn targetUserId và hoàn tác quyền vừa cấp
```

</details>

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A09:2025 Security Logging and Alerting Failures](https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [OWASP Logging Vocabulary Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html)
- [OWASP Application Security Verification Standard (ASVS) v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [CWE-532: Insertion of Sensitive Information into Log File](https://cwe.mitre.org/data/definitions/532.html)
- [CWE-117: Improper Output Neutralization for Logs](https://cwe.mitre.org/data/definitions/117.html)

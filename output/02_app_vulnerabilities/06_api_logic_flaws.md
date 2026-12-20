# Lỗi logic API

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Kẻ tấn công không cần bẻ gãy cú pháp hệ thống mà chỉ cần gửi những request hợp lệ đúng chuẩn JSON để tận dụng khe hở trong quy tắc nghiệp vụ, quyền đọc ghi từng trường dữ liệu hoặc khoảng trễ xử lý song song.
- **Lỗi logic API** *(API & Business Logic Flaws)* là nhóm lỗ hổng phát sinh từ thiếu sót trong thiết kế quy tắc nghiệp vụ, thiếu phân quyền ở cấp thuộc tính đối tượng, thiếu kiểm soát hạn mức tiêu thụ tài nguyên hoặc thiếu cơ chế đồng bộ hóa khi xử lý request đồng thời.
- **Bốn nhóm rủi ro trọng tâm:**
  - **Thiết kế thiếu an toàn *(Insecure Design)*:**
    - Thiếu kiểm soát bảo mật ngay từ khâu thiết kế kiến trúc cùng luồng nghiệp vụ, không thể bù đắp chỉ bằng cách viết mã nguồn sạch cú pháp.
  - **Lỗi phân quyền cấp thuộc tính đối tượng *(BOPLA)*:**
    - Thiếu kiểm soát quyền đọc hoặc quyền ghi ở mức từng thuộc tính của đối tượng dữ liệu, bao gồm cả **Mass Assignment** *(tự động gán trường ẩn từ input)* ở đầu vào lẫn **Excessive Data Exposure** *(trả thừa trường nội bộ)* ở đầu ra.
  - **Tiêu thụ tài nguyên không giới hạn *(Unrestricted Resource Consumption)*:**
    - Thiếu giới hạn số lượng bản ghi, kích thước payload, tốc độ gọi hoặc hạn mức chi phí khi API tiêu thụ CPU, bộ nhớ, băng thông hay dịch vụ bên thứ ba tính phí.
  - **Lạm dụng luồng nghiệp vụ nhạy cảm *(Unrestricted Access to Sensitive Business Flows)*:**
    - Không bảo vệ các luồng nghiệp vụ quan trọng (mua hàng giới hạn, chuyển tiền, đổi mã ưu đãi) trước hành vi nhảy cóc bước, thao túng giá trị nghiệp vụ hoặc tự động hóa quy mô lớn.
- **Ví dụ thực tế nhanh:**
  - Alice gửi `PATCH /api/profile` kèm JSON `{"displayName":"Alice","role":"admin"}` để đổi tên hiển thị nhưng server gán thẳng cả trường `"role":"admin"` vào hồ sơ rồi trả lộ luôn `passwordHash` trong phản hồi.
  - Trên chiếc ví đang có số dư `100`, kẻ tấn công bắn đồng thời 5 request `POST /api/wallet/withdraw` rút `80` trong cùng một khoảnh khắc khiến cả 5 request cùng đọc thấy số dư `100` đủ điều kiện và rút tổng cộng `400`.
- **Lý do WAF cùng SAST thuần túy khó phát hiện:**
  - Mọi request khai thác đều hợp lệ hoàn toàn về cú pháp HTTP cùng định dạng JSON, đi kèm token xác thực hợp lệ của một tài khoản thật, không chứa ký tự đặc biệt của SQL Injection hay thẻ HTML độc hại.
  - WAF hoạt động ở tầng biên nên không biết trường `role` có được phép chỉnh sửa trên `PATCH /api/profile` hay không, cũng không biết bước thanh toán đã hoàn tất trước bước xác nhận giao hàng hay chưa.
  - Công cụ SAST thuần túy chỉ thấy thao tác hợp nhất object, đọc tham số số nguyên hoặc chạy `SELECT` rồi `UPDATE` bình thường mà không hiểu bất biến nghiệp vụ hay hành vi tranh chấp giữa nhiều bản sao container.
- **Tác động thực tế khi làm sai:**
  - Người dùng thường tự nâng đặc quyền lên `role: "admin"`, tự sửa số dư hoặc đọc được các trường bí mật như `passwordHash`, điểm rủi ro nội bộ trong JSON trả về.
  - Hệ thống bị cạn kiệt CPU/RAM dẫn tới gián đoạn dịch vụ (DoS) hoặc phát sinh hóa đơn tăng đột biến khi kẻ tấn công gọi liên tục các endpoint gửi SMS OTP, email giao dịch hay gọi mô hình AI/LLM.
  - Doanh nghiệp chịu thất thoát tài chính trực tiếp do số dư ví bị rút âm, mã giảm giá dùng một lần bị áp dụng nhiều lần hoặc toàn bộ lượng vé/hàng khuyến mãi bị bot tự động thu gom trong vài giây.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A06:2025` — Insecure Design), `OWASP API Security Top 10:2023` (`API3:2023` — BOPLA, `API4:2023` — Unrestricted Resource Consumption, `API6:2023` — Unrestricted Access to Sensitive Business Flows), `OWASP ASVS 5.0` (`V2.2`, `V2.3`, `V2.4`, `V4.2.1`, `V4.3.1`, `V4.3.2`, `V5.2.1`, `V8.2.3`, `V15.2.2`, `V15.3.1`, `V15.3.3`, `V15.4.2`), `CWE-915`, `CWE-770`, `CWE-362`, `CWE-367`.

## 2. Cơ chế hoạt động

### 2.1 Mass Assignment

- **Vấn đề cần giải quyết:**
  - Một bản ghi người dùng trong database vừa chứa trường khách hàng được sửa (`displayName`, `locale`), vừa chứa trường nhạy cảm chỉ hệ thống mới được quản lý (`role`, `balance`, `passwordHash`, `internalRiskScore`).
  - Nếu API không tách bạch danh sách trường được phép ghi ở đầu vào với danh sách trường được phép đọc ở đầu ra, người dùng hợp lệ vẫn chiếm được quyền quản trị hoặc đọc trộm dữ liệu nội bộ.
- **Cách hoạt động từng bước:**
  - **Chiều đầu vào (Mass Assignment):**
    - Lập trình viên truyền thẳng `req.body` vào `Object.assign(user, req.body)`, toán tử spread `{ ...user, ...req.body }` hoặc hàm cập nhật của ORM mà không lọc theo danh sách trường cho phép.
    - Client tự bổ sung thêm trường nội bộ như `role` hay `balance` vào JSON request và backend ghi đè trực tiếp các thuộc tính đó vào bản ghi lưu trữ.
  - **Chiều đầu ra (Excessive Data Exposure):**
    - Endpoint truy vấn nguyên đối tượng bản ghi từ database rồi trả trực tiếp toàn bộ sang JSON response, phó mặc việc ẩn trường nhạy cảm cho giao diện frontend.
    - Thay vào đó, backend cần ánh xạ dữ liệu qua **Output DTO** *(Data Transfer Object — đối tượng chỉ giữ đúng các trường công khai được phép trả cho client)* trước khi gửi phản hồi.
- **Ví dụ minh họa cụ thể:**
  - Client gửi gói HTTP `PATCH /api/profile` chèn thêm `"role":"admin"`:

  ```http
  PATCH /api/profile HTTP/1.1
  Host: 127.0.0.1:3216
  Authorization: Bearer demo-alice-token
  Content-Type: application/json

  {"displayName":"Alice","role":"admin"}
  ```

  - **Phản hồi JSON lỗi (ghi đè `role` và trả nguyên entity nội bộ):**

  ```json
  {
    "id": "u-alice",
    "displayName": "Alice",
    "locale": "vi-VN",
    "role": "admin",
    "balance": 100,
    "passwordHash": "$argon2id$v=19$m=65536,t=3,p=1$demoHashDoNotExpose",
    "internalRiskScore": 12,
    "internalNotes": "VIP review pending"
  }
  ```

  - **Phản hồi JSON sạch khi dùng Allowlist đầu vào (chỉ nhận `displayName`, `locale`) cùng Output DTO đầu ra:**

  ```json
  {
    "id": "u-alice",
    "displayName": "Alice",
    "locale": "vi-VN",
    "role": "member"
  }
  ```

### 2.2 Cạn kiệt tài nguyên

- **Vấn đề cần giải quyết:**
  - Mỗi HTTP request đi vào backend đều tiêu tốn CPU, bộ nhớ RAM, kết nối database hoặc chi phí gọi API bên thứ ba.
  - Nếu mức tiêu thụ tài nguyên tăng tuyến tính hoặc theo hàm mũ theo tham số do client tự chọn mà không có ngưỡng trần, chỉ một vài request hợp lệ cũng đủ làm treo toàn bộ hệ thống hoặc gây thiệt hại chi phí lớn.
- **Cách hoạt động từng bước:**
  - **Phân trang cùng kích thước payload không có trần:**
    - Endpoint đọc thẳng tham số `limit` từ query string hoặc nhận thân request, tệp tải lên không giới hạn dung lượng khiến database quét hàng triệu hàng còn tiến trình Node.js cạn bộ nhớ khi dựng JSON trả về.
  - **ReDoS *(Regular Expression Denial of Service — làm treo tiến trình bằng biểu thức chính quy chậm)*:**
    - Khi backend dùng regex dễ gặp **catastrophic backtracking** *(quay lui theo hàm mũ — bộ máy regex phải thử lại hàng triệu nhánh khớp ký tự trên cùng một chuỗi đầu vào)*, chỉ 1 chuỗi dài vài chục ký tự đã khóa cứng vòng lặp sự kiện đơn luồng của Node.js.
  - **Truy vấn GraphQL tốn kém:**
    - Nếu không tắt **introspection** *(cơ chế cho phép client tự truy vấn đọc toàn bộ cấu trúc lược đồ API)* trên production, kẻ tấn công dễ dàng lập bản đồ quan hệ giữa các thực thể để gửi truy vấn lồng nhau nhiều tầng hoặc dùng **alias batching** *(gộp hàng trăm lệnh gọi vào chung 1 HTTP request bằng cách đặt nhiều tên giả khác nhau cho cùng một trường)* vượt qua bộ đếm tốc độ HTTP thông thường.
  - **Đốt hạn mức dịch vụ trả phí — Denial of Wallet *(tấn công làm phình hóa đơn đám mây hoặc dịch vụ tính phí theo lượt gọi thay vì chỉ làm sập máy chủ)*:**
    - Các endpoint kích hoạt gửi SMS OTP, gửi email giao dịch, chuyển đổi media hoặc suy luận LLM nếu thiếu rate limit kết hợp quota theo tài khoản sẽ biến request tự động thành hóa đơn khổng lồ.
- **Ví dụ minh họa cụ thể:**
  - **Ví dụ 1 — Yêu cầu phân trang không chặn ngưỡng trần:**

  ```http
  GET /api/orders?limit=1000000 HTTP/1.1
  Host: 127.0.0.1:3216
  Authorization: Bearer demo-alice-token
  ```

  - Thay vì ép `limit` trong đoạn `1..100`, server lỗi cấp phát trọn mảng `1.000.000` đối tượng rồi tuần tự hóa chuỗi JSON hàng chục megabyte trong RAM.
  - **Ví dụ 2 — Truy vấn GraphQL lồng nhau nhiều tầng gây bùng nổ truy vấn database:**

  ```graphql
  query DeepAbuse {
    user(id: "u-alice") {
      orders {
        items {
          vendor {
            orders {
              id
            }
          }
        }
      }
    }
  }
  ```

  - Nếu mỗi tầng mở rộng 50 bản ghi, chỉ 5 tầng lồng nhau đã kéo theo hàng chục nghìn lượt truy vấn liên hoàn vào cơ sở dữ liệu trong duy nhất 1 HTTP request.

### 2.3 Lạm dụng luồng nghiệp vụ

- **Vấn đề cần giải quyết:**
  - Nhiều ứng dụng mặc định người dùng sẽ thao tác đúng thứ tự nút bấm trên giao diện web hoặc di động và chỉ nhập dữ liệu dương hợp lý.
  - Khi kẻ tấn công bỏ qua giao diện để gọi trực tiếp API bằng `curl` hoặc script, mọi quy tắc nghiệp vụ không được kiểm chứng lại trên server đều bị vô hiệu hóa.
- **Cách hoạt động từng bước:**
  - **Bỏ qua bước trung gian:**
    - Trong quy trình nhiều bước như tạo giỏ hàng → thanh toán → phát hành vé, nếu endpoint bước cuối không tự kiểm tra trạng thái đã thanh toán lưu trên server, kẻ tấn công gọi thẳng bước cuối để nhận hàng miễn phí.
  - **Thao túng miền giá trị nghiệp vụ:**
    - Client gửi số lượng âm, số tiền âm, số thập phân gây sai lệch làm tròn hoặc dữ liệu mâu thuẫn (như ghép nhiều mã giảm giá hết hạn hay vượt hạn mức ngày) để đảo ngược phép toán tài chính.
  - **Tự động hóa vượt ngưỡng con người:**
    - Script gửi hàng nghìn request mỗi giây thực hiện **scalping** *(dùng bot mua sạch sản phẩm hoặc vé giới hạn để bán lại)* hoặc **inventory hoarding** *(tạo hàng loạt giỏ hàng giữ chỗ làm cạn tồn kho mà không thanh toán)*.
- **Ví dụ minh họa cụ thể:**
  - Kẻ tấn công gửi số tiền rút âm tới endpoint rút tiền đang có số dư `100`:

  ```http
  POST /api/wallet/withdraw HTTP/1.1
  Host: 127.0.0.1:3216
  Authorization: Bearer demo-alice-token
  Content-Type: application/json

  {"amount": -500}
  ```

  - Vì backend chỉ kiểm tra `if (user.balance < amount)` mà quên ép `amount > 0`, biểu thức `100 < -500` trả về `false` nên request đi thẳng tới dòng `user.balance -= amount` (`100 - (-500)`), cộng ngược `500` vào ví nâng số dư lên `600`.

### 2.4 Race Condition

- **Vấn đề cần giải quyết:**
  - Khi hai hoặc nhiều request truy cập cùng một tài nguyên có giới hạn (số dư ví, tồn kho, mã giảm giá dùng một lần) tại cùng một khoảnh khắc, dữ liệu sẽ bị sai lệch nếu bước kiểm tra điều kiện và bước ghi cập nhật bị tách rời.
- **Cách hoạt động từng bước:**
  - Lỗi phổ biến nhất là **TOCTOU** *(Time-of-check Time-of-use — khoảng trễ giữa thời điểm kiểm tra điều kiện với thời điểm thực sự thay đổi dữ liệu)* trong chuỗi `Read → Check → Write` không nguyên tử.
  - Giữa thời điểm đọc `balance = 100` (Check) và thời điểm ghi `balance = 20` (Use) luôn tồn tại một cửa sổ tranh chấp do độ trễ mạng tới database, lệnh `await` bất đồng bộ hoặc lời gọi cổng thanh toán ngoài.
  - Nếu nhiều request rút `80` lọt cùng lúc vào cửa sổ đó, toàn bộ chúng đều đọc được `balance = 100`, đều vượt qua bước kiểm tra rồi cùng trừ tiền làm số dư bị âm.
  - **Kỹ thuật HTTP/2 Single-Packet Attack (PortSwigger Research):**
    - Trước đây, việc khai thác qua Internet khó ổn định vì **network jitter** *(độ trễ biến thiên không đồng đều giữa các gói TCP riêng lẻ trên đường truyền khiến request tới server lệch nhau nhiều mili giây)*.
    - Kỹ thuật **Single-Packet Attack** tận dụng **HTTP/2 multiplexing** *(ghép kênh — gửi song song nhiều luồng request trên cùng một kết nối TCP duy nhất)*: client gửi trước gần trọn vẹn nhiều stream, giữ lại byte cuối của từng stream rồi thả toàn bộ byte cuối đó trong **duy nhất 1 gói TCP**.
    - Khi gói TCP duy nhất chạm tới máy chủ, mọi stream được giải nén và đẩy vào tầng ứng dụng gần như đồng thời, triệt tiêu network jitter và khai thác ổn định cả cửa sổ tranh chấp dưới 1 mili giây.
  - **Cơ chế chống gửi lặp bằng Idempotency-Key:**
    - **Idempotency-Key** *(mã định danh duy nhất cho một giao dịch do client sinh ra và gửi kèm header)* giúp server phân biệt rõ hai request rút tiền khác nhau với trường hợp mạng chập chờn khiến client gửi lặp lại cùng một giao dịch.
    - Khi gặp lại cùng `Idempotency-Key`, server trả đúng kết quả đã lưu thay vì trừ tiền thêm lần nữa.
- **Ví dụ minh họa cụ thể:**
  - Sơ đồ dưới đây đối chiếu trực tiếp luồng lỗi TOCTOU (hai request rút `80` song song kéo số dư từ `100` xuống `-60`) với luồng an toàn dùng cập nhật nguyên tử có điều kiện tại database kèm `Idempotency-Key`:

```mermaid
sequenceDiagram
    participant C as Client (Concurrent / HTTP/2 Single-Packet)
    participant API as Wallet API
    participant DB as Database (balance = 100)

    Note over C,DB: Luồng lỗi TOCTOU (Read - Check - Write tách rời)
    par Request 1 rút 80
        C->>API: POST /api/wallet/withdraw (amount = 80)
        API->>DB: SELECT balance (đọc được 100)
    and Request 2 rút 80
        C->>API: POST /api/wallet/withdraw (amount = 80)
        API->>DB: SELECT balance (đọc được 100)
    end
    Note over API: Cả hai đều vượt qua kiểm tra vì cùng thấy 100 đủ cho 80
    API->>DB: Ghi trừ 80 lần 1 (balance thành 20)
    API->>DB: Ghi trừ 80 lần 2 (balance thành -60)
    API-->>C: Trả 200 OK cho cả hai request

    Note over C,DB: Luồng an toàn (Atomic Conditional Update)
    par Request 1 rút 80 kèm Key 1
        C->>API: POST /api/wallet/withdraw (amount = 80, Key 1)
        API->>DB: UPDATE WHERE balance >= 80 (khóa hàng dữ liệu)
        DB-->>API: Cập nhật 1 hàng (balance còn 20)
        API-->>C: Trả 200 OK (remainingBalance = 20)
    and Request 2 rút 80 kèm Key 2
        C->>API: POST /api/wallet/withdraw (amount = 80, Key 2)
        API->>DB: Chờ khóa hàng rồi kiểm tra lại balance >= 80
        DB-->>API: Cập nhật 0 hàng (số dư 20 không đủ 80)
        API-->>C: Trả 409 Conflict (Insufficient balance)
    end
```

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Máy chủ minh họa cục bộ chạy tại `http://127.0.0.1:3216` đã xác thực phiên người dùng `alice` qua token `demo-alice-token` nhưng thiếu kiểm soát logic API ở cả ba endpoint:
    - `PATCH /api/profile` hợp nhất thẳng JSON body vào bản ghi người dùng rồi trả nguyên bản ghi nội bộ.
    - `GET /api/orders` cấp phát mảng kết quả theo đúng tham số `limit` trên query string mà không chặn ngưỡng trần.
    - `POST /api/wallet/withdraw` không chặn `amount` âm đồng thời thực hiện `Read → Check → await I/O → Write` không nguyên tử.
- **Trình tự kiểm chứng minh họa trên môi trường cục bộ (`http://127.0.0.1:3216`):**
  1. **Kiểm chứng BOPLA (Mass Assignment cùng Excessive Data Exposure):**
     - Gửi yêu cầu cập nhật hồ sơ kèm thêm trường `"role": "admin"` vốn không có trên biểu mẫu giao diện:

     ```bash
     curl -i -X PATCH http://127.0.0.1:3216/api/profile \
       -H "Authorization: Bearer demo-alice-token" \
       -H "Content-Type: application/json" \
       -d '{"displayName":"Alice","role":"admin"}'
     ```

     - Phản hồi `200 OK` xác nhận trường `role` đã bị ghi đè sang `"admin"`, đồng thời trả lộ nguyên chuỗi `passwordHash`, `internalRiskScore` cùng `internalNotes` ngay trong JSON.
  2. **Kiểm chứng cạn kiệt tài nguyên qua tham số `limit` không giới hạn:**
     - Gửi yêu cầu truy xuất danh sách đơn hàng với `limit=1000000` và đo kích thước dữ liệu cùng thời gian phản hồi:

     ```bash
     curl -s -o /dev/null -w "HTTP %{http_code} | size=%{size_download} bytes | time=%{time_total}s\n" \
       -H "Authorization: Bearer demo-alice-token" \
       "http://127.0.0.1:3216/api/orders?limit=1000000"
     ```

     - Máy chủ lỗi không từ chối tham số vượt ngưỡng mà cấp phát đủ 1.000.000 đối tượng đơn hàng rồi đẩy gói JSON hàng chục megabyte ra mạng, làm tăng vọt RAM cùng CPU.
  3. **Kiểm chứng Race Condition (TOCTOU) cùng số tiền âm:**
     - Với số dư ban đầu `balance = 100`, bắn đồng thời 5 request rút `80` bằng tiến trình nền `&` kết hợp `wait`:

     ```bash
     for i in 1 2 3 4 5; do
       curl -s -w " [HTTP %{http_code}]\n" -X POST http://127.0.0.1:3216/api/wallet/withdraw \
         -H "Authorization: Bearer demo-alice-token" \
         -H "Content-Type: application/json" \
         -d '{"amount":80}' &
     done
     wait
     ```

     - Cả 5 request đều lọt qua bước kiểm tra `user.balance < 80` trước khi lệnh `await` hoàn tất, lần lượt trả `200 OK` và kéo số dư xuống `20`, `-60`, `-140`, `-220`, `-300` (tổng cộng rút thành công `400` từ ví chỉ có `100`).
     - Tương tự, gửi `{"amount": -500}` vượt qua điều kiện `100 < -500` (sai) và thực thi `user.balance -= -500`, tự cộng thêm `500` vào ví.
- **Kỹ thuật vượt bộ lọc yếu:**
  - **Dùng blacklist xóa vài trường nhạy cảm (`delete req.body.role`):**
    - Cách chặn liệt kê đen lập tức bị hở mỗi khi schema cơ sở dữ liệu bổ sung trường mới như `isAdmin`, `subscriptionTier`, `creditBalance`, `internalRiskScore`, hoặc bị vượt qua khi payload gửi thuộc tính lồng nhau hay khóa đặc biệt như `__proto__` và `constructor`.
    - Cách phòng thủ đúng duy nhất là dùng **Allowlist Schema** chỉ cho phép đọc và gán tường minh đúng những trường người dùng có quyền chỉnh sửa.
  - **Khóa bằng biến cờ trên bộ nhớ ứng dụng (in-memory lock):**
    - Đặt biến cờ `const processingUsers = new Set()` hoặc hàng đợi cục bộ trong tiến trình Node.js chỉ ngăn được tranh chấp trên đúng 1 tiến trình đơn lẻ.
    - Khi hệ thống vận hành nhiều bản sao container trên Amazon ECS hoặc Kubernetes phía sau Load Balancer, hai request song song được định tuyến tới 2 bản sao khác nhau sẽ đọc hai vùng nhớ độc lập và vẫn gây rút tiền trùng lặp.
    - Môi trường sản xuất nhiều bản sao bắt buộc đặt cơ chế đồng bộ tại tầng dữ liệu dùng chung bằng câu lệnh **atomic conditional `UPDATE`**, khóa hàng `SELECT ... FOR UPDATE`, ràng buộc `CHECK`/`UNIQUE` trong transaction của database hoặc distributed lock đi kèm ràng buộc toàn vẹn ở tầng lưu trữ.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3216`):**

```javascript
import http from "node:http";
import { json } from "node:stream/consumers";
import { setTimeout as sleep } from "node:timers/promises";

const tokens = new Map([["demo-alice-token", "u-alice"]]);
const users = new Map([
  ["u-alice", {
    id: "u-alice",
    displayName: "Alice Nguyen",
    locale: "vi-VN",
    role: "member",
    balance: 100,
    passwordHash: "$argon2id$v=19$m=65536,t=3,p=1$demoHashDoNotExpose",
    internalRiskScore: 12,
    internalNotes: "VIP review pending"
  }]
]);

const sendJson = (res, status, data) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1:3216");
  const auth = req.headers.authorization || "";
  const user = auth.startsWith("Bearer ") ? users.get(tokens.get(auth.slice(7).trim())) : null;
  if (!user) return sendJson(res, 401, { error: "Unauthorized" });

  // Lỗi 1 (BOPLA): Hợp nhất thẳng JSON đầu vào (Mass Assignment) và trả nguyên bản ghi nội bộ
  if (url.pathname === "/api/profile" && req.method === "PATCH") {
    const body = await json(req).catch(() => ({}));
    Object.assign(user, body);
    return sendJson(res, 200, user);
  }

  // Lỗi 2 (Resource Consumption): Không kiểm tra kiểu số nguyên dương và không đặt ngưỡng trần limit
  if (url.pathname === "/api/orders" && req.method === "GET") {
    const limit = Number(url.searchParams.get("limit")) || 20;
    const items = Array.from({ length: limit }, (_, i) => ({ orderId: `ord-${i + 1}`, userId: user.id, amount: 25 }));
    return sendJson(res, 200, { count: items.length, items });
  }

  // Lỗi 3 (TOCTOU + Logic Flaw): Thiếu chặn số âm và tách rời Check - await I/O - Write
  if (url.pathname === "/api/wallet/withdraw" && req.method === "POST") {
    const { amount } = await json(req).catch(() => ({}));
    if (user.balance < amount) return sendJson(res, 409, { error: "Insufficient balance", balance: user.balance });
    await sleep(60); // Mô phỏng độ trễ I/O tạo cửa sổ tranh chấp
    user.balance -= amount;
    return sendJson(res, 200, { status: "withdrawn", amount, remainingBalance: user.balance });
  }

  return sendJson(res, 404, { error: "Not found" });
});

server.listen(3216, "127.0.0.1", () => console.log("Vulnerable API Logic demo on http://127.0.0.1:3216"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (`PATCH /api/profile`):**
    - `Object.assign(user, body)` ghi đè mọi khóa do client gửi (kể cả `role`, `balance`), còn `sendJson(res, 200, user)` trả nguyên đối tượng nội bộ làm lộ `passwordHash`, `internalRiskScore` cùng `internalNotes`.
  - **Lỗi 2 (`GET /api/orders`):**
    - `Number(url.searchParams.get("limit"))` không chặn trần tối đa, cho phép `limit=1000000` chiếm dụng bộ nhớ và CPU khi cấp phát mảng trả về, đồng thời các endpoint `PATCH`/`POST` cũng không giới hạn kích thước thân JSON.
  - **Lỗi 3 (`POST /api/wallet/withdraw`):**
    - Thiếu kiểm tra `Number.isInteger(amount) && amount > 0` khiến số tiền âm biến phép trừ thành phép cộng vào số dư, khoảng chờ `await sleep(60)` nằm giữa kiểm tra số dư với dòng `user.balance -= amount` tạo cửa sổ tranh chấp TOCTOU và không có cơ chế `Idempotency-Key` chống lặp giao dịch.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js 24 LTS ESM — chạy cục bộ tại `127.0.0.1:3216`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import { json } from "node:stream/consumers";
import { setTimeout as sleep } from "node:timers/promises";

const LIMITS = { bodyBytes: 4096, maxPage: 100, maxWithdraw: 10_000 };
const ALLOWED_PROFILE_FIELDS = new Set(["displayName", "locale"]);
const ALLOWED_LOCALES = new Set(["vi-VN", "en-US", "ja-JP"]);
const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9_-]{8,64}$/;
const tokens = new Map([["demo-alice-token", "u-alice"]]);
const users = new Map([["u-alice", {
  id: "u-alice", displayName: "Alice Nguyen", locale: "vi-VN", role: "member", balance: 100,
  passwordHash: "$argon2id$v=19$m=65536,t=3,p=1$demoHashDoNotExpose", internalRiskScore: 12, internalNotes: "VIP review pending"
}]]);
const idempotencyRecords = new Map(), accountQueues = new Map();

// Vá 3a: Tuần tự hóa vùng tới hạn theo tài khoản cho demo đơn tiến trình (production khóa tại DB)
function withAccountLock(userId, task) {
  const prev = accountQueues.get(userId) || Promise.resolve();
  const next = prev.then(task, task);
  const cleanup = next.catch(() => {}).finally(() => { if (accountQueues.get(userId) === cleanup) accountQueues.delete(userId); });
  accountQueues.set(userId, cleanup);
  return next;
}

// Vá 1b: Output DTO tường minh chặn rò rỉ passwordHash, internalRiskScore và internalNotes
const toPublicProfile = (u) => ({ id: u.id, displayName: u.displayName, locale: u.locale, role: u.role });
const sendJson = (res, status, data) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
  res.end(JSON.stringify(data));
  return null;
};
async function readSafeJson(req, res) {
  if (Number(req.headers["content-length"]) > LIMITS.bodyBytes) return sendJson(res, 413, { error: "Payload too large" });
  try { const b = await json(req); if (b && typeof b === "object" && !Array.isArray(b)) return b; } catch {}
  return sendJson(res, 400, { error: "Invalid JSON body" });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1:3216");
  const auth = req.headers.authorization || "";
  const user = auth.startsWith("Bearer ") ? users.get(tokens.get(auth.slice(7).trim())) : null;
  if (!user) return sendJson(res, 401, { error: "Unauthorized" });

  // Vá 1: Allowlist Schema đầu vào chống Mass Assignment kết hợp Output DTO đầu ra
  if (url.pathname === "/api/profile" && req.method === "PATCH") {
    const body = await readSafeJson(req, res); if (!body) return;
    const bad = Object.keys(body).filter((k) => !ALLOWED_PROFILE_FIELDS.has(k));
    if (bad.length) return sendJson(res, 400, { error: `Disallowed fields: ${bad.join(", ")}` });
    const name = Object.hasOwn(body, "displayName") ? (typeof body.displayName === "string" ? body.displayName.trim() : "") : undefined;
    const loc = Object.hasOwn(body, "locale") ? body.locale : undefined;
    if (name === undefined && loc === undefined) return sendJson(res, 400, { error: "No updatable fields" });
    if (name !== undefined && (!name || name.length > 60)) return sendJson(res, 400, { error: "Invalid displayName" });
    if (loc !== undefined && (typeof loc !== "string" || !ALLOWED_LOCALES.has(loc))) return sendJson(res, 400, { error: "Invalid locale" });
    if (name !== undefined) user.displayName = name;
    if (loc !== undefined) user.locale = loc;
    return sendJson(res, 200, toPublicProfile(user));
  }

  // Vá 2: Ép limit là số nguyên dương trong đoạn 1..100 (mặc định 20)
  if (url.pathname === "/api/orders" && req.method === "GET") {
    const raw = url.searchParams.get("limit");
    const limit = raw === null ? 20 : (/^\d+$/.test(raw) ? Number.parseInt(raw, 10) : 0);
    if (limit < 1 || limit > LIMITS.maxPage) return sendJson(res, 400, { error: `limit must be 1..${LIMITS.maxPage}` });
    const items = Array.from({ length: limit }, (_, i) => ({ orderId: `ord-${i + 1}`, userId: user.id, amount: 25 }));
    return sendJson(res, 200, { count: items.length, limit, items });
  }

  // Vá 3: Chặn số âm, bắt buộc Idempotency-Key và tuần tự hóa giao dịch rút tiền
  if (url.pathname === "/api/wallet/withdraw" && req.method === "POST") {
    const key = req.headers["idempotency-key"];
    if (typeof key !== "string" || !IDEMPOTENCY_KEY_RE.test(key)) return sendJson(res, 400, { error: "Invalid Idempotency-Key" });
    const body = await readSafeJson(req, res); if (!body) return;
    if (!Number.isInteger(body.amount) || body.amount <= 0 || body.amount > LIMITS.maxWithdraw) return sendJson(res, 400, { error: "Invalid amount" });
    const outcome = await withAccountLock(user.id, async () => {
      const storeKey = `${user.id}:${key}`;
      const existing = idempotencyRecords.get(storeKey);
      if (existing) return existing.amount !== body.amount
        ? { status: 409, payload: { error: "Idempotency-Key reused with different amount" } }
        : { status: 200, payload: { ...existing.response, idempotentReplay: true } };
      if (user.balance < body.amount) return { status: 409, payload: { error: "Insufficient balance", balance: user.balance } };
      await sleep(60);
      user.balance -= body.amount;
      const response = { status: "withdrawn", transactionId: crypto.randomUUID(), amount: body.amount, remainingBalance: user.balance };
      idempotencyRecords.set(storeKey, { amount: body.amount, response });
      return { status: 200, payload: response };
    });
    return sendJson(res, outcome.status, outcome.payload);
  }

  return sendJson(res, 404, { error: "Not found" });
});

server.listen(3216, "127.0.0.1", () => console.log("Hardened API Logic demo on http://127.0.0.1:3216"));
```

- **Mẫu PostgreSQL chuẩn sản xuất cho hệ thống chạy nhiều bản sao:**
  - Trong môi trường triển khai thực tế chạy nhiều tiến trình hoặc nhiều container phía sau Load Balancer, thay cơ chế `accountQueues` trên bộ nhớ bằng giao dịch nguyên tử kết hợp ràng buộc ở tầng cơ sở dữ liệu:

  ```sql
  -- Ràng buộc tầng schema bảo vệ bất biến số dư cùng khóa chống lặp giao dịch
  CREATE TABLE wallets (
    user_id TEXT PRIMARY KEY,
    balance INTEGER NOT NULL CHECK (balance >= 0)
  );

  CREATE TABLE wallet_withdrawals (
    id UUID PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES wallets(user_id),
    idempotency_key TEXT NOT NULL,
    amount INTEGER NOT NULL CHECK (amount > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, idempotency_key)
  );

  -- Giao dịch rút tiền nguyên tử: nếu UPDATE trả 0 hàng thì ROLLBACK rồi trả 409 Conflict
  BEGIN;

  INSERT INTO wallet_withdrawals (id, user_id, idempotency_key, amount)
  VALUES ($1, $2, $3, $4);

  UPDATE wallets
  SET balance = balance - $4
  WHERE user_id = $2 AND balance >= $4
  RETURNING balance;

  COMMIT;
  ```

- **Giải thích thay đổi:**
  - **Chống BOPLA (Vá 1):**
    - Kiểm tra mọi khóa đầu vào bằng tập allowlist `ALLOWED_PROFILE_FIELDS` (từ chối ngay mã `400` khi client chèn `role` hoặc khóa lạ), xác thực đầy đủ cả `displayName` lẫn `locale` trước khi gán tường minh rồi trả phản hồi qua Output DTO `toPublicProfile`.
  - **Chống cạn kiệt tài nguyên (Vá 2):**
    - Ép `limit` là số nguyên dương trong đoạn `1..100` (mặc định `20`) và kiểm tra `Content-Length` tối đa `4096` byte.
    - Trong môi trường production cần bật thêm giới hạn đọc theo luồng byte (như `express.json({ limit: "4kb" })` hoặc bộ đếm stream đầy đủ trong Docker server của **Lab 05** tại [09_labs.md](./09_labs.md)) để chặn cả request `Transfer-Encoding: chunked` quá cỡ.
  - **Chống TOCTOU cùng số tiền âm (Vá 3):**
    - Ép `Number.isInteger(amount) && amount > 0 && amount <= 10000`, bắt buộc header `Idempotency-Key` hợp lệ và bọc toàn bộ chuỗi kiểm tra kèm ghi sổ trong `withAccountLock` có `.catch(() => {}).finally(...)` để tránh rò rỉ bộ nhớ hàng đợi hay kẹt chuỗi Promise khi có ngoại lệ.
  - **Kết quả kiểm thử xác minh trên Node.js 24 LTS:**
    - Bắn đồng thời 5 request rút `80` trên số dư `100` với 5 khóa `Idempotency-Key` khác nhau (`withdraw-race-0001` đến `withdraw-race-0005`):

    ```bash
    for i in 1 2 3 4 5; do
      curl -s -w " [HTTP %{http_code}]\n" -X POST http://127.0.0.1:3216/api/wallet/withdraw \
        -H "Authorization: Bearer demo-alice-token" \
        -H "Idempotency-Key: withdraw-race-000$i" \
        -H "Content-Type: application/json" \
        -d '{"amount":80}' &
    done
    wait
    ```

    - Duy nhất 1 request thành công (`200 OK`, `remainingBalance: 20`) và 4 request còn lại bị từ chối với `409 Conflict` (`Insufficient balance`, `balance: 20`).
    - Khi bắn lại 3 request đồng thời dùng cùng khóa `Idempotency-Key: withdraw-race-0001` kèm `{"amount": 80}`, cả 3 đều trả lại đúng kết quả cũ (`200 OK`, `idempotentReplay: true`, `remainingBalance: 20`) mà không trừ thêm tiền.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Tách biệt hoàn toàn **Input DTO**, **Output DTO** với **Database Entity** trên mọi endpoint API, áp dụng thư viện kiểm tra schema theo chế độ strict allowlist (như Zod `.strict()` hoặc Ajv `additionalProperties: false`) để từ chối trường không được phép.
  - Thực thi mọi thao tác thay đổi tài nguyên có số lượng hữu hạn (ví tiền, tồn kho, mã khuyến mãi, đặt chỗ) bằng câu lệnh cập nhật nguyên tử có điều kiện tại tầng database kèm ràng buộc `CHECK` cùng `UNIQUE`, yêu cầu header `Idempotency-Key` và thiết kế máy trạng thái tường minh (state machine) cấm chuyển trạng thái nhảy bước.
- **Tầng Edge:**
  - Cấu hình throttling và rate limiting theo cả định danh người dùng lẫn địa chỉ IP tin cậy tại API Gateway, thiết lập trần kích thước request body cùng tệp tải lên, đồng bộ xác định ranh giới thông điệp HTTP/1.x với HTTP/2 và khóa không cho client ghi đè header trung gian như `X-Forwarded-For` hay `X-Real-IP`.
  - Với API dùng GraphQL, triển khai query allowlist (persisted queries), giới hạn độ sâu truy vấn (depth limiting), giới hạn số lượng hoặc chi phí truy vấn và tắt introspection trên môi trường production.
  - Kết hợp [AWS WAF](../../../aws/output/waf/01_tong_quan.md) (Rate-based rules cùng Bot Control) ở tầng biên để chặn hành vi tự động hóa thu gom hàng hóa, gửi spam hoặc đốt hạn mức dịch vụ trả phí.
- **Tầng Hạ tầng:**
  - Đặt giới hạn rõ ràng cho kích thước Database connection pool, áp dụng query timeout ngắn cùng cơ chế circuit breaker khi gọi dịch vụ bên thứ ba (cổng thanh toán, SMS, nhà cung cấp LLM) nhằm ngăn một nhánh xử lý chậm kéo sập toàn bộ hệ thống.
  - Tách các tác vụ tốn tài nguyên (xuất tệp báo cáo lớn, chuyển đổi media, gửi thông báo hàng loạt) sang hàng đợi bất đồng bộ (queue worker) đi kèm giới hạn số tác vụ đồng thời trên mỗi người dùng, đồng thời theo dõi bất thường tốc độ giao dịch cùng cảnh báo chi phí qua [Amazon CloudWatch](../../../aws/output/cloudwatch/01_tong_quan.md).
- **Tầng CI/CD:**
  - Đưa bộ **integration tests âm tính** vào pipeline kiểm thử bắt buộc trên mỗi Pull Request: tự động gửi thêm các trường cấm (`role`, `isAdmin`, `balance`) vào toàn bộ endpoint `POST`/`PUT`/`PATCH` để xác nhận bị từ chối và kiểm tra response JSON không rò rỉ bất kỳ thuộc tính nội bộ nào.
  - Bổ sung bộ **boundary tests** (số lượng âm, `0`, `limit=1000000`, gọi thẳng bước xác nhận trước bước thanh toán) kết hợp **concurrency tests** bắn đồng thời nhiều request qua `Promise.all` vào database thật trong môi trường CI nhằm phát hiện sớm mọi hồi quy TOCTOU trước khi phát hành.

## 7. Checklist kiểm tra

- **Xác thực đầu vào theo Allowlist Schema (`ASVS 5.0 V2.2.1`, `V2.2.2`, `V15.3.3`):**
  - Mọi endpoint nhận dữ liệu đều kiểm tra tại tầng service tin cậy bằng schema allowlist chặt, từ chối trường không khai báo và tuyệt đối không truyền thẳng `req.body` vào hàm cập nhật model.
- **Phân quyền ở mức từng thuộc tính đối tượng (`ASVS 5.0 V8.2.3`, `V8.1.2`, `V15.3.1`):**
  - Tách rõ quy tắc đọc cùng ghi cho từng trường dữ liệu theo vai trò, ánh xạ toàn bộ response qua Output DTO tối thiểu để chặn hoàn toàn BOPLA ở cả đầu vào lẫn đầu ra.
- **Kiểm soát giới hạn payload cùng cấu trúc truy vấn (`ASVS 5.0 V2.2.1`, `V4.2.1`, `V4.3.1`, `V4.3.2`, `V5.2.1`, `V15.2.2`):**
  - Giới hạn trần cho tham số phân trang (`limit`/`pageSize`), kích thước request body cùng tệp tải lên (`V2.2.1`, `V5.2.1`, `V15.2.2`), bảo đảm xác định ranh giới thông điệp đồng nhất giữa HTTP/1.x với HTTP/2 (`V4.2.1`) và áp dụng depth/cost limiting kèm tắt introspection trên production với GraphQL (`V4.3.1`, `V4.3.2`).
- **Bảo vệ trình tự bước cùng ràng buộc miền nghiệp vụ (`ASVS 5.0 V2.3.1`, `V2.3.2`, `V2.2.3`):**
  - Xác minh thứ tự trạng thái nghiệp vụ ở phía server để cấm bỏ qua bước, kiểm tra tính nhất quán giữa các trường liên quan và chặn mọi giá trị phi lý (số âm, vượt hạn mức giao dịch).
- **Thực thi giao dịch nguyên tử cùng khóa tài nguyên hữu hạn (`ASVS 5.0 V2.3.3`, `V2.3.4`, `V15.4.2`):**
  - Hợp nhất kiểm tra điều kiện với cập nhật trạng thái trong thao tác nguyên tử ở tầng database (`UPDATE ... WHERE balance >= $1` kèm `CHECK`/`UNIQUE` trong transaction), bắt buộc `Idempotency-Key` và không dùng khóa in-memory cho kiến trúc nhiều bản sao.
- **Triển khai chống tự động hóa cùng bảo vệ độ sẵn sàng (`ASVS 5.0 V2.4.1`, `V2.4.2`, `V15.2.2`):**
  - Áp đặt rate limiting và quota dựa trên nguồn định danh tin cậy (`V4.1.3`, `V15.3.4`), đẩy tác vụ tốn tài nguyên sang hàng đợi bất đồng bộ có timeout và giới hạn chi phí cho tích hợp trả phí bên thứ ba.
- **Tự động hóa kiểm thử bảo mật logic trong CI/CD (`ASVS 5.0 V2.2.1`, `V2.3.4`, `V8.2.3`):**
  - Duy trì bộ integration tests âm tính cho Mass Assignment, rò rỉ trường đầu ra, giá trị biên vượt trần và concurrency test bắn request song song vào mọi endpoint tài chính, tồn kho hoặc mã giảm giá.

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A06:2025 Insecure Design](https://owasp.org/Top10/2025/A06_2025-Insecure_Design/)
- [OWASP API Security Top 10:2023 — API3:2023 Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
- [OWASP API Security Top 10:2023 — API4:2023 Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)
- [OWASP API Security Top 10:2023 — API6:2023 Unrestricted Access to Sensitive Business Flows](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/)
- [OWASP ASVS 5.0 — V2 Validation and Business Logic](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)
- [OWASP ASVS 5.0 — V4 API and Web Service](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)
- [OWASP ASVS 5.0 — V5 File Handling](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x14-V5-File-Handling.md)
- [OWASP ASVS 5.0 — V8 Authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)
- [OWASP ASVS 5.0 — V15 Secure Coding and Architecture](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- [PortSwigger Web Security Academy — Race Conditions](https://portswigger.net/web-security/race-conditions)
- [PortSwigger Research — Smashing the State Machine](https://portswigger.net/research/smashing-the-state-machine)
- [CWE-915 — Improperly Controlled Modification of Dynamically-Determined Object Attributes](https://cwe.mitre.org/data/definitions/915.html)
- [CWE-770 — Allocation of Resources Without Limits or Throttling](https://cwe.mitre.org/data/definitions/770.html)
- [CWE-362 — Concurrent Execution using Shared Resource with Improper Synchronization](https://cwe.mitre.org/data/definitions/362.html)
- [CWE-367 — Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)

# Lỗi xác thực

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Ngay cả khi ứng dụng đã có màn hình đăng nhập, token JWT hay mã OTP, chỉ một sai sót trong cách giới hạn tốc độ thử mật khẩu, so sánh chuỗi bí mật hoặc chọn khóa xác minh token cũng đủ giúp kẻ tấn công chiếm tài khoản mà không cần biết mật khẩu hợp lệ.
- **Lỗi xác thực (Authentication Failures)** xảy ra khi ứng dụng triển khai sai một hoặc nhiều bước trong quy trình kiểm tra danh tính, quản lý phiên, xác minh chữ ký token hoặc khôi phục tài khoản.
- Bài học này nối tiếp trực tiếp nền tảng Cookie, Session, JWT, OAuth 2.0 cùng MFA tại [02_authentication.md](../01_web_foundation/02_authentication.md), không lặp lại định nghĩa cơ bản mà đi sâu vào bốn nhóm lỗi hay gặp nhất trong hệ thống sản xuất:
  - **Thiếu kiểm soát đăng nhập tự động:**
    - Endpoint đăng nhập không giới hạn tốc độ thử mật khẩu hiệu quả hoặc dựa vào header dễ giả mạo như `X-Forwarded-For`, tạo điều kiện cho tấn công dò mật khẩu hàng loạt.
  - **Rò rỉ thông tin tồn tại tài khoản (Account Enumeration):**
    - Phản hồi đăng nhập, đăng ký hoặc quên mật khẩu trả thông báo khác nhau hoặc có độ trễ xử lý chênh lệch rõ rệt giữa tài khoản tồn tại với tài khoản không tồn tại.
  - **Xác minh khóa JWT thiếu kiểm duyệt:**
    - Ứng dụng tin vào tham số điều khiển khóa trong header JWT như `kid`, `jku`, `x5u` hoặc không khóa chặt thuật toán xác minh phía server.
  - **Lỗ hổng ở luồng xác thực bổ sung:**
    - Endpoint xác minh mã OTP (One-Time Password) không giới hạn số lần thử sai, không hủy thử thách sau khi dùng, luồng duyệt đẩy MFA dễ bị làm phiền liên tục hoặc tính năng đặt lại mật khẩu dùng câu hỏi bí mật dễ đoán.
- **Ví dụ thực tế nhanh:**
  - Một API đăng nhập có cài giới hạn 5 lần sai mỗi phút theo địa chỉ IP lấy từ header `X-Forwarded-For`.
  - Khi người dùng nhập sai tên tài khoản, API trả về `"User not found"` sau 2 ms, còn khi đúng tên tài khoản nhưng sai mật khẩu, API tốn 70 ms băm mật khẩu rồi trả về `"Wrong password"`.
  - Kẻ gửi request tự động chỉ cần đổi giá trị `X-Forwarded-For` trên từng yêu cầu để không bao giờ chạm giới hạn, đồng thời thu thập danh sách email thật trước khi thử bộ mật khẩu rò rỉ từ sự cố khác.
- **Tác động thực tế khi làm sai:**
  - Chiếm đoạt toàn bộ tài khoản người dùng hoặc quản trị viên (**Account Takeover — ATO**), vô hiệu hóa mọi kiểm soát phân quyền đứng phía sau.
  - Khóa hàng loạt tài khoản khách hàng hợp lệ nếu hệ thống áp dụng cơ chế khóa cứng vĩnh viễn theo tên đăng nhập dễ bị kẻ xấu kích hoạt có chủ đích.
  - Giả mạo danh tính trên toàn bộ hệ thống API khi khóa xác minh JWT bị tráo sang khóa hoặc tệp dữ liệu mà bên ngoài dự đoán được.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A07:2025 – Authentication Failures`), `OWASP API Security Top 10:2023` (`API2:2023 – Broken Authentication`), `OWASP ASVS v5.0.0` (`V6.1.1`, `V6.3.1`–`V6.3.3`, `V6.3.8`, `V6.4.1`–`V6.4.3`, `V6.6.3`, `V6.6.4`, `V9.1.1`–`V9.1.3`, `V9.2.1`–`V9.2.3`, `V10.2.1`, `V10.4.1`, `V10.4.2`, `V15.3.4`), `CWE-287`, `CWE-307`, `CWE-347`, `CWE-384`, `CWE-640`.

## 2. Cơ chế hoạt động

### 2.1 Tấn công đăng nhập tự động

- **Vấn đề cần giải quyết:**
  - Endpoint `POST /api/login` công khai trên Internet luôn là đích đến của các kịch bản gửi yêu cầu tự động tốc độ cao.
  - Nếu hệ thống chỉ đặt một bộ đếm đơn giản hoặc khóa cứng tài khoản cứng nhắc, ứng dụng sẽ bỏ lọt tấn công phân tán hoặc tự làm gián đoạn truy cập của người dùng thật.
- **Cách hoạt động từng bước:**
  - Hệ thống cần phân biệt rõ ba kiểu tấn công tự động phổ biến để thiết kế ngưỡng kiểm soát tương ứng:
    - **Brute-force (Dò vét cạn):**
      - Thử liên tục hàng nghìn mật khẩu khác nhau vào **một tài khoản duy nhất**.
    - **Credential Stuffing (Nhồi thông tin rò rỉ):**
      - Dùng danh sách cặp `email:password` đã bị lộ từ các vụ rò rỉ dữ liệu ở trang web khác để thử đăng nhập hàng loạt vào hệ thống hiện tại, tận dụng thói quen tái sử dụng mật khẩu của người dùng.
    - **Password Spraying (Phun mật khẩu):**
      - Chọn một vài mật khẩu phổ biến rồi thử lần lượt lên **hàng nghìn tài khoản khác nhau** (mỗi tài khoản chỉ thử 1–2 lần) nhằm né bộ đếm khóa theo từng tài khoản.
  - **Bẫy tin header `X-Forwarded-For` chưa kiểm soát:**
    - `X-Forwarded-For` là HTTP header mà Reverse Proxy hoặc Load Balancer thêm vào để ghi lại địa chỉ IP gốc của client.
    - Nếu ứng dụng chạy trực tiếp hoặc không loại bỏ giá trị do client tự chèn từ đầu, bất kỳ client nào cũng gửi được `X-Forwarded-For: 198.51.100.X` với chuỗi IP giả khác nhau trên mỗi request.
    - Bộ đếm **Rate Limiting** (cơ chế giới hạn số lượng request trong một cửa sổ thời gian) lúc này thấy mỗi request đến từ một IP mới và không bao giờ kích hoạt chặn.
    - Ứng dụng chỉ được tin địa chỉ IP lấy từ kết nối TCP trực tiếp (`req.socket.remoteAddress`) hoặc từ header do **Trusted Proxy** (máy chủ proxy nội bộ nằm dưới quyền kiểm soát hạ tầng) ghi đè chắc chắn.
  - **Bẫy khóa cứng tài khoản (Account Lockout DoS):**
    - Nếu hệ thống khóa cứng tài khoản trong 24 giờ sau 5 lần nhập sai, kẻ xấu chỉ cần gửi 5 mật khẩu sai tới danh sách email quản trị viên hoặc khách hàng để vô hiệu hóa toàn bộ người dùng thật.
    - Thay vì khóa cứng hoàn toàn, mô hình phòng thủ chuẩn kết hợp **Progressive Delay** (tăng dần thời gian trì hoãn giữa các lần thử sai như 1 giây, 2 giây, 4 giây, 8 giây), theo dõi đồng thời cả IP tin cậy lẫn tài khoản, yêu cầu thử thách chống bot khi vượt ngưỡng hoặc áp dụng MFA.
- **Ví dụ minh họa cụ thể:**
  - So sánh tác động của hai cấu hình giới hạn trên cùng chuỗi 6 lần thử đăng nhập thất bại liên tiếp cho tài khoản `alice@example.com`:

  | Cách thiết kế bộ đếm | Dấu hiệu bị gửi lặp | Hành vi của máy chủ | Hậu quả kỹ thuật |
  | :--- | :--- | :--- | :--- |
  | Đếm theo `X-Forwarded-For` từ client | Client tự đổi IP giả ở mỗi request | Trả `401` mãi không chặn | Cho phép thử hàng nghìn mật khẩu mỗi phút |
  | Khóa cứng tài khoản 24 giờ sau 5 lần sai | Kẻ xấu thử sai 5 lần vào `alice@example.com` | Trả `423 Locked` kể cả khi Alice gõ đúng mật khẩu | Gây từ chối dịch vụ (DoS) lên người dùng thật |
  | Đếm kép IP tin cậy + tài khoản kèm Progressive Delay | Thử sai liên tiếp trong cửa sổ ngắn | Tăng trễ dần rồi trả `429 Too Many Requests` kèm `Retry-After` ngắn hạn | Kìm hãm tốc độ tự động mà người dùng thật vẫn đăng nhập lại được sau vài giây |

### 2.2 Rò rỉ tồn tại tài khoản

- **Vấn đề cần giải quyết:**
  - Trước khi thực hiện Password Spraying hay gửi email lừa đảo có mục tiêu, kẻ tấn công cần biết địa chỉ email hoặc tên đăng nhập nào thực sự có trong cơ sở dữ liệu.
  - Nhiều ứng dụng vô tình trả lời giúp câu hỏi đó qua nội dung thông báo lỗi hoặc qua thời gian phản hồi nhanh chậm bất thường.
- **Cách hoạt động từng bước:**
  - **Account Enumeration (Liệt kê tài khoản)** là quá trình xác định một định danh người dùng có tồn tại trên hệ thống hay không thông qua dấu hiệu gián tiếp của phản hồi.
  - Hai kênh rò rỉ chính thường gặp tại `POST /api/login`, `POST /api/register` cùng `POST /api/forgot-password`:
    - **Kênh nội dung (Response Discrepancy):**
      - Server trả `"User not found"` khi không tìm thấy tài khoản trong database và trả `"Wrong password"` khi tìm thấy nhưng sai mật khẩu.
      - Hoặc trả mã trạng thái khác nhau (`404 Not Found` đối chiếu `401 Unauthorized`).
    - **Kênh thời gian (Timing Side-Channel):**
      - **Timing Side-Channel** là kênh rò rỉ thông tin dựa trên độ chênh lệch thời gian xử lý của CPU giữa hai nhánh logic.
      - Các hàm băm mật khẩu chậm có chủ đích như `Argon2id`, `bcrypt` hay `scrypt` (đã giải thích tại [04_cryptography.md](../01_web_foundation/04_cryptography.md)) tiêu tốn khoảng 50 ms đến 200 ms cho mỗi lần kiểm tra.
      - Nếu code kiểm tra `if (!user) return 401` rồi thoát ngay mà không chạy hàm băm, request mang tài khoản không tồn tại kết thúc sau 1–2 ms, còn request mang tài khoản có thật tốn hơn 60 ms.
      - Ngay cả khi hai phản hồi cùng trả chuỗi `"Invalid credentials"`, người đo thời gian vẫn phân biệt được tài khoản thật với tỷ lệ chính xác rất cao.
  - **Cách khắc phục triệt để:**
    - Chuẩn hóa cùng một mã HTTP `401` cùng thông báo chung `"Invalid credentials"` cho mọi trường hợp sai tài khoản hoặc sai mật khẩu.
    - Khởi tạo sẵn một giá trị băm giả (**Dummy Hash**) sinh bằng đúng thuật toán và tham số `scrypt`/`Argon2id` của hệ thống.
    - Khi không tìm thấy tài khoản, server vẫn thực hiện phép băm mật khẩu đầu vào đối chiếu với `DUMMY_HASH` rồi so sánh mảng byte bằng **so sánh hằng thời gian (`crypto.timingSafeEqual`)** — hàm luôn duyệt hết toàn bộ byte của hai bộ đệm để không dừng sớm ở byte đầu tiên khác biệt như toán tử `===`.
- **Ví dụ minh họa cụ thể:**
  - So sánh hai phản hồi HTTP thô trên endpoint lỗi khi kiểm thử với tài khoản có thật (`alice@example.com`) cùng tài khoản không tồn tại (`ghost@example.com`):

  ```http
  # Phản hồi 1: Tài khoản không tồn tại — thời gian xử lý ~1.4 ms (lộ cả nội dung lẫn độ trễ)
  HTTP/1.1 401 Unauthorized
  Content-Type: application/json; charset=utf-8

  {"error":"User not found"}

  # Phản hồi 2: Tài khoản có thật nhưng sai mật khẩu — thời gian xử lý ~68.2 ms
  HTTP/1.1 401 Unauthorized
  Content-Type: application/json; charset=utf-8

  {"error":"Wrong password"}
  ```

  - Sau khi áp dụng `DUMMY_HASH` cùng thông báo đồng nhất, cả hai trường hợp đều mất khoảng 65–70 ms và trả chính xác cùng một phản hồi `{"error":"Invalid credentials"}`.

### 2.3 Lỗi xác minh khóa JWT

- **Vấn đề cần giải quyết:**
  - Ở [02_authentication.md](../01_web_foundation/02_authentication.md), bài học đã phân tích hai lỗi cơ bản là chấp nhận `alg: "none"` cùng **Algorithm Confusion** (`RS256` sang `HS256`).
  - Trong thực tế triển khai microservice xoay vòng nhiều cặp khóa ký số, lỗ hổng nghiêm trọng kế tiếp lại xuất hiện ngay tại bước **chọn khóa xác minh từ JWT Header** trước khi hàm `verify()` chạy.
- **Cách hoạt động từng bước:**
  - Header của JWT thường chứa trường `kid` (**Key ID** — định danh chọn đúng khóa công khai trong tập khóa đang lưu hành).
  - Vì toàn bộ phần `Header` do client gửi lên chưa được xác minh chữ ký ở thời điểm đọc `kid`, mọi giá trị trong `header` đều là **Untrusted Input** (dữ liệu không tin cậy).
  - Ba sai lầm nghiêm trọng khi tra cứu khóa xác minh token:
    - **Dùng `kid` để nối đường dẫn tệp hoặc câu truy vấn động (`kid` Injection):**
      - Server viết `path.join(KEY_DIR, header.kid)` rồi gọi `fs.readFileSync()` để nạp khóa xác minh.
      - Khi kết hợp với lỗi không ghim cứng thuật toán (`HS256` vẫn được chấp nhận), chuỗi `kid` chứa ký tự duyệt thư mục (`../../...`) trỏ tới một tệp hệ thống có nội dung đã biết (hoặc tệp rỗng như `/dev/null` trên Linux) sẽ biến nội dung tệp đó thành khóa bí mật HMAC, giúp chữ ký tự tạo khớp tuyệt đối.
    - **Tải khóa từ URL nằm trong header `jku` hoặc `x5u`:**
      - `jku` (JWK Set URL) cùng `x5u` (X.509 URL) là hai trường tùy chọn trong đặc tả JWS cho phép khai báo địa chỉ chứa khóa công khai.
      - Nếu server tự động gửi yêu cầu HTTP ra URL đọc từ `header.jku` mà không khóa vào danh sách nguồn tin cậy cố định của Identity Provider, kẻ gửi token trỏ `jku` về máy chủ do họ kiểm soát, dùng khóa riêng tự sinh để ký token quản trị rồi để server tải đúng khóa công khai tương ứng về xác nhận hợp lệ.
    - **Thiếu kiểm tra ngữ cảnh claim cùng vòng đời mã OAuth:**
      - Bỏ qua kiểm tra `iss` (Issuer — bên phát hành), `aud` (Audience — dịch vụ đích), `exp` (thời điểm hết hạn), `nbf` (thời điểm bắt đầu có hiệu lực) cho phép token cấp cho ứng dụng A mang sang dùng ở ứng dụng B.
      - Tương tự ở tầng OAuth 2.0, nếu máy chủ ủy quyền không so khớp chính xác tuyệt đối `redirect_uri` hoặc không thu hồi `authorization_code` ngay sau lần đổi token đầu tiên (single-use), mã ủy quyền bị rò rỉ vẫn bị tái sử dụng trái phép.
  - **Cách khắc phục triệt để:**
    - Chỉ tra khóa công khai trong một bảng ánh xạ tĩnh (`Map`) được nạp sẵn từ nguồn cấu hình nội bộ hoặc `jwks_uri` tin cậy đã cố định trước (**Static JWKS Allowlist**).
    - Tuyệt đối không đưa `header.kid` vào hệ thống tệp, câu lệnh SQL hay yêu cầu mạng động, đồng thời từ chối ngay nếu `kid` không khớp khóa hợp lệ trong `Map`.
    - Ghim cứng thuật toán cho phép phía server (`header.alg === "RS256"`) và xác minh trọn bộ `iss`, `aud`, `exp`, `nbf`.
- **Ví dụ minh họa cụ thể:**
  - Đối chiếu ba JWT Header sau khi giải mã **Base64URL** *(chuẩn mã hóa chuỗi an toàn cho URL)* để thấy rõ ranh giới tin cậy của `kid` cùng `jku`:

  ```json
  {
    "untrustedKidHeader": {
      "alg": "HS256",
      "typ": "JWT",
      "kid": "../../public/static-banner.txt"
    },
    "untrustedJkuHeader": {
      "alg": "RS256",
      "typ": "JWT",
      "jku": "https://untrusted.example.org/jwks.json",
      "kid": "external-key"
    },
    "trustedHeader": {
      "alg": "RS256",
      "typ": "JWT",
      "kid": "rsa-2026"
    }
  }
  ```

  - Với server lỗi đọc tệp theo `kid` không kiểm duyệt hoặc tải khóa động theo `jku`, `untrustedKidHeader` khiến nội dung tệp tĩnh bị dùng làm khóa HMAC còn `untrustedJkuHeader` ép server tải **JWKS** *(JSON Web Key Set — tập khóa công khai định dạng JSON)* từ miền ngoài.
  - Với server đã vá, bước kiểm tra đầu tiên ghim cứng `header.alg === "RS256"` lập tức loại bỏ `untrustedKidHeader`, bỏ qua hoàn toàn trường `jku`, và bước tra `TRUSTED_JWKS.get(header.kid)` từ chối `untrustedJkuHeader` vì `"external-key"` không tồn tại trong bảng khóa tĩnh nội bộ, chỉ chấp nhận `trustedHeader` có `kid` là `"rsa-2026"`.

### 2.4 Lỗi xác thực đa yếu tố

- **Vấn đề cần giải quyết:**
  - Doanh nghiệp triển khai MFA bằng mã OTP 6 chữ số hoặc thông báo duyệt đăng nhập (Push Notification) để bổ sung lớp bảo vệ thứ hai sau mật khẩu.
  - Tuy nhiên, nếu lớp xác thực thứ hai thiếu giới hạn số lần thử, thiếu hủy mã sau khi dùng hoặc bỏ ngỏ quy trình khôi phục mật khẩu, kẻ tấn công vẫn vượt qua được yếu tố bảo vệ này.
- **Cách hoạt động từng bước:**
  - **Dò mã OTP 6 chữ số do thiếu giới hạn thử sai:**
    - Một mã OTP 6 chữ số chỉ có đúng `1,000,000` tổ hợp (`000000` đến `999999`).
    - Nếu endpoint `POST /api/mfa/verify` không đếm số lần nhập sai theo từng `challengeId` (mã phiên thử thách MFA tạm thời) và không hủy thử thách khi vượt ngưỡng (thường tối đa 3 đến 5 lần sai), script tự động gửi request song song sẽ dò trúng mã trước khi thử thách hết hạn.
  - **Tái sử dụng thử thách MFA hoặc bỏ qua bước xác minh:**
    - Nếu server không xóa `challengeId` ngay sau khi xác minh thành công, cùng một mã OTP vẫn có thể được gửi lại nhiều lần trong thời gian hiệu lực để sinh thêm phiên mới.
    - Một lỗi thiết kế khác là cấp sẵn session đầy quyền ngay sau bước mật khẩu rồi chỉ dựa vào chuyển hướng giao diện sang trang `/mfa`, khiến client có thể gọi thẳng API nghiệp vụ mà không hề gửi mã OTP.
  - **Tấn công làm phiền thông báo đẩy (MFA Push-Bombing / MFA Fatigue):**
    - Khi hệ thống chỉ gửi thông báo có nút "Approve / Deny" lên điện thoại mà không giới hạn tần suất gửi yêu cầu, kẻ đã có mật khẩu của nạn nhân sẽ kích hoạt hàng chục thông báo đẩy liên tục vào ban đêm cho tới khi nạn nhân mệt mỏi bấm nhầm "Approve".
    - Giải pháp chuẩn là giới hạn tốc độ gửi yêu cầu đẩy kết hợp **Number Matching** *(màn hình đăng nhập hiển thị một số ngẫu nhiên 2 chữ số và người dùng phải tự nhập hoặc chọn đúng số đó trên ứng dụng điện thoại)* hoặc chuyển lên **Passkeys / WebAuthn** chống phishing.
  - **Luồng khôi phục mật khẩu yếu hơn luồng đăng nhập:**
    - Nếu tính năng "Quên mật khẩu" dùng câu hỏi bí mật (như tên trường tiểu học hay tên thú cưng — dễ tra cứu trên mạng xã hội), sinh mã đặt lại ngắn dễ đoán hoặc không đặt thời hạn ngắn một lần dùng, kẻ tấn công chỉ cần đi vòng qua khôi phục mật khẩu thay vì đánh vào trang đăng nhập chính.
    - Ba nguyên tắc bắt buộc cho vòng đời yếu tố xác thực gồm:
      - Mật khẩu khởi tạo hoặc mã kích hoạt do hệ thống sinh phải ngẫu nhiên mật mã, hết hạn nhanh sau lần dùng đầu tiên và không được giữ làm mật khẩu lâu dài.
      - Cấm tuyệt đối gợi ý mật khẩu cùng câu hỏi bí mật.
      - Quy trình đặt lại mật khẩu quên phải an toàn và tuyệt đối không cho phép bỏ qua cơ chế MFA đang bật.
- **Ví dụ minh họa cụ thể:**
  - Đối chiếu phản hồi HTTP thực tế trên `POST /api/mfa/verify` khi bản ghi thử thách lưu trạng thái `{ "userId": "u-alice-01", "attempts": 4, "maxAttempts": 5, "expiresAt": 1767225900000 }`:

  ```http
  # Lần thử sai thứ 1–4: tăng biến đếm attempts, giữ thời hạn ngắn 5 phút
  HTTP/1.1 401 Unauthorized
  Content-Type: application/json; charset=utf-8
  Cache-Control: no-store

  {"error":"Invalid OTP"}

  # Lần thử sai thứ 5: xóa vĩnh viễn challengeId khỏi kho lưu trữ, buộc đăng nhập lại từ đầu
  HTTP/1.1 429 Too Many Requests
  Content-Type: application/json; charset=utf-8
  Cache-Control: no-store

  {"error":"MFA challenge revoked due to too many failed attempts"}
  ```

  - Tương tự ở luồng OAuth 2.0, khi ứng dụng đăng ký sẵn `redirect_uri` cố định là `https://app.example.com/callback`, server ủy quyền phải so khớp chuỗi chính xác tuyệt đối:
    - Chấp nhận duy nhất `https://app.example.com/callback` và hủy ngay `authorization_code` sau lần đổi token đầu tiên.
    - Từ chối mọi biến thể như `https://app.example.com/callback.untrusted.example.org` hoặc `https://app.example.com/callback/../open-redirect` vốn dễ lọt qua kiểm tra kiểu `startsWith()`.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Client)"]
        Client["Client / Automated Script<br/>(Untrusted Credentials + Headers)"]
    end

    subgraph Edge["Trust Boundary 1: Edge Layer"]
        WAF["AWS WAF ATP + Trusted Proxy<br/>(Extract Real IP + Block Compromised Creds)"]
    end

    subgraph AppZone["Trust Boundary 2: Auth Service"]
        Limiter["Rate Limiter<br/>(Trusted IP + Account + Progressive Delay)"]
        Login["Constant-Time Login<br/>(Scrypt + DUMMY_HASH + timingSafeEqual)"]
        MfaGate["Bounded MFA Verifier<br/>(Max 5 Attempts + Single-Use Challenge)"]
        JwtGate["Pinned JWT Verifier<br/>(Static JWKS Map + RS256 + Claims Check)"]
    end

    subgraph DataZone["Trust Boundary 3: Identity Store"]
        UserDB["User Hash Store<br/>(Salted Scrypt / Argon2id)"]
        ChallengeStore["MFA Challenge Store<br/>(Short TTL + Atomic Delete)"]
        IdP["Amazon Cognito / KMS<br/>(Managed JWKS + Key Rotation)"]
    end

    Client -->|"1. HTTPS Auth Request"| WAF
    WAF --x|"403 / 429 ATP Block"| Client
    WAF -->|"2. Verified Source IP"| Limiter
    Limiter --x|"429 Retry-After"| Client
    Limiter -->|"3. POST /api/login"| Login
    Login -->|"4. Fetch Hash or DUMMY"| UserDB
    Login --x|"401 Invalid credentials"| Client
    Login -->|"5. Issue MFA challengeId"| ChallengeStore
    Client -->|"6. POST /api/mfa/verify"| MfaGate
    MfaGate -->|"7. Verify + Delete Challenge"| ChallengeStore
    MfaGate --x|"401 / 429 Challenge Revoked"| Client
    Client -->|"8. GET /api/protected (Bearer JWT)"| JwtGate
    JwtGate -.->|"Trusted Public Keys"| IdP
    JwtGate --x|"401 Invalid Token"| Client

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style WAF fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Limiter fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Login fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style MfaGate fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style JwtGate fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style UserDB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style ChallengeStore fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style IdP fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Máy chủ học tập cục bộ chạy tại `http://127.0.0.1:3215` bộc lộ đồng thời ba cấu hình xác thực thiếu chặt chẽ:
    - Endpoint `POST /api/login` dùng trực tiếp header `X-Forwarded-For` để định danh nguồn cho bộ đếm tốc độ, bỏ qua bước băm mật khẩu khi không tìm thấy tài khoản và trả về hai thông báo lỗi phân biệt `"User not found"` với `"Wrong password"`.
    - Endpoint `GET /api/protected` lấy trường `kid` từ JWT Header để ghép đường dẫn đọc tệp khóa cục bộ, đồng thời phân nhánh thuật toán xác minh theo giá trị `header.alg` do client gửi lên.
    - Endpoint `POST /api/mfa/verify` kiểm tra mã OTP 6 chữ số bằng toán tử `===` mà không giới hạn số lần nhập sai và không xóa bản ghi thử thách `challengeId` sau khi kiểm tra.
- **Quy trình kiểm định phòng thủ trên môi trường học tập cục bộ (`http://127.0.0.1:3215`):**
  1. **Kiểm định bộ đếm tốc độ cùng dấu hiệu rò rỉ tài khoản:**
     - Đội QA bảo mật gửi các yêu cầu kiểm thử đăng nhập tới `http://127.0.0.1:3215/api/login` lần lượt với tài khoản mẫu có sẵn (`alice@example.com`) cùng một tài khoản không tồn tại (`unknown@example.com`), kèm đo thời gian phản hồi trên mỗi yêu cầu.
     - Quan sát cho thấy yêu cầu dùng `unknown@example.com` trả về `401` kèm thông báo `"User not found"` trong khoảng 1–2 ms, còn yêu cầu dùng `alice@example.com` sai mật khẩu trả về `"Wrong password"` sau khoảng 50–80 ms.
     - Khi đổi giá trị header `X-Forwarded-For` giữa các yêu cầu kiểm thử liên tiếp trên cùng một máy cục bộ, bộ đếm tốc độ theo IP không tăng lên đúng ngưỡng chặn `429`.
  2. **Kiểm định xác minh khóa JWT:**
     - Đội kiểm thử đối chiếu nhật ký xử lý tại `GET /api/protected` khi gửi token có `header.kid` chứa ký tự điều hướng thư mục hoặc có `header.alg` khác `RS256`.
     - Máy chủ cấu hình sai cho phép hàm đọc tệp truy cập ra ngoài phạm vi khóa định sẵn và chấp nhận nhánh thuật toán không nằm trong danh sách cho phép, đồng thời bỏ qua kiểm tra các trường ngữ cảnh `iss`, `aud`, `exp`, `nbf`.
  3. **Kiểm định giới hạn thử thách MFA:**
     - Sau khi lấy được một `challengeId` hợp lệ trên môi trường cục bộ, kiểm thử viên gửi liên tiếp quá 5 mã OTP sai tới `http://127.0.0.1:3215/api/mfa/verify`.
     - Máy chủ lỗi vẫn trả về thông báo sai mã mà giữ nguyên `challengeId` còn hiệu lực, cho phép tiếp tục kiểm thử không giới hạn số lần trên cùng một thử thách.
- **Vì sao các biện pháp chặn sơ sài vẫn thất bại:**
  - **Đếm Rate Limiting theo `X-Forwarded-For` chưa tin cậy:**
    - Header `X-Forwarded-For` thuộc quyền kiểm soát của bên gửi nếu không có lớp Reverse Proxy tin cậy xóa bỏ giá trị cũ và ghi đè lại từ địa chỉ TCP thực.
    - Chỉ dựa vào header này làm khóa bộ đếm khiến cơ chế giới hạn tốc độ mất hiệu lực hoàn toàn trước các yêu cầu tự thay đổi giá trị header.
  - **Khóa cứng tài khoản cứng nhắc theo tên đăng nhập:**
    - Nếu hệ thống khóa cố định tài khoản trong nhiều giờ chỉ sau vài lần nhập sai, bất kỳ bên ngoài nào biết danh sách email người dùng đều có thể gửi vài yêu cầu sai để kích hoạt từ chối dịch vụ (Denial of Service — DoS) lên tài khoản hợp lệ.
  - **Dùng toán tử `===` so sánh secret cùng bỏ qua Dummy Hash:**
    - Toán tử `===` dừng kiểm tra ngay tại ký tự đầu tiên khác biệt và nhánh `if (!user) return` bỏ qua hoàn toàn chi phí CPU của hàm băm `scrypt`, tạo ra độ lệch thời gian rõ ràng giúp phân biệt tài khoản tồn tại với tài khoản không tồn tại ngay cả khi nội dung thông báo lỗi đã giống nhau.
  - **Kiểm tra `header.kid` bằng danh sách đen ký tự thay vì bảng khóa tĩnh:**
    - Lọc sơ sài chuỗi `../` dễ bị bỏ sót các biến thể mã hóa đường dẫn hoặc ký tự phân tách hệ điều hành, trong khi tra cứu trên một `Map` tĩnh định sẵn loại bỏ hoàn toàn thao tác đọc tệp động khỏi luồng xác minh JWT.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js 24 LTS ESM — chạy học tập cục bộ tại `127.0.0.1:3215`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { json } from "node:stream/consumers";

const KEY_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "auth-vuln-keys-"));
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
fs.writeFileSync(path.join(KEY_DIR, "rsa-2026.pem"), publicKey.export({ type: "spki", format: "pem" }));
const hashPwd = (pwd, salt) => crypto.scryptSync(pwd, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
const aliceSalt = crypto.randomBytes(16).toString("hex");
const users = new Map([["alice@example.com", { id: "u-alice-01", salt: aliceSalt, hash: hashPwd("CorrectHorseBatteryStaple2026", aliceSalt) }]]);
const loginAttemptsByIp = new Map(), mfaChallenges = new Map();
const b64u = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
const sendJson = (res, status, data) => res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" }).end(JSON.stringify(data));
const signDemoJwt = (sub) => {
  const input = `${b64u({ alg: "RS256", typ: "JWT", kid: "rsa-2026.pem" })}.${b64u({ sub, role: "member", iat: Math.floor(Date.now() / 1000) })}`;
  return `${input}.${crypto.sign("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url")}`;
};

// Lỗi 2: Đọc tệp khóa theo header.kid chưa kiểm duyệt và phân nhánh theo header.alg
const verifyJwtVulnerable = (token) => {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;
  try {
    const header = JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
    if (typeof header.kid !== "string" || !header.kid) return null;
    const keyMaterial = fs.readFileSync(path.join(KEY_DIR, header.kid), "utf8");
    if (header.alg === "HS256") return s === crypto.createHmac("sha256", keyMaterial).update(`${h}.${p}`).digest("base64url") ? payload : null;
    if (header.alg === "RS256") return crypto.verify("RSA-SHA256", Buffer.from(`${h}.${p}`), keyMaterial, Buffer.from(s, "base64url")) ? payload : null;
  } catch { return null; }
  return null;
};

const server = http.createServer(async (req, res) => {
  if (req.url === "/api/login" && req.method === "POST") {
    // Lỗi 1: Tin X-Forwarded-For, thoát sớm không băm mật khẩu và phân biệt thông báo lỗi
    const clientIp = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown");
    const count = (loginAttemptsByIp.get(clientIp) || 0) + 1;
    loginAttemptsByIp.set(clientIp, count);
    if (count > 5) return sendJson(res, 429, { error: "Too many login attempts" });
    const body = await json(req).catch(() => ({}));
    const user = users.get(String(body?.email || "").toLowerCase());
    if (!user) return sendJson(res, 401, { error: "User not found" });
    if (hashPwd(String(body?.password || ""), user.salt) !== user.hash) return sendJson(res, 401, { error: "Wrong password" });
    const challengeId = crypto.randomUUID();
    mfaChallenges.set(challengeId, { userId: user.id, otp: String(crypto.randomInt(100000, 1000000)) });
    return sendJson(res, 200, { status: "mfa_required", challengeId });
  }
  if (req.url === "/api/mfa/verify" && req.method === "POST") {
    const body = await json(req).catch(() => ({}));
    const challenge = mfaChallenges.get(String(body?.challengeId || ""));
    // Lỗi 3: Không giới hạn lần thử OTP, so sánh bằng !== và không hủy thử thách sau khi dùng
    if (!challenge || challenge.otp !== String(body?.otp || "")) return sendJson(res, 401, { error: "Invalid OTP" });
    return sendJson(res, 200, { status: "authenticated", accessToken: signDemoJwt(challenge.userId) });
  }
  if (req.url === "/api/protected" && req.method === "GET") {
    const auth = req.headers.authorization || "";
    const claims = auth.startsWith("Bearer ") ? verifyJwtVulnerable(auth.slice(7).trim()) : null;
    return claims ? sendJson(res, 200, { subject: claims.sub }) : sendJson(res, 401, { error: "Unauthorized" });
  }
  return sendJson(res, 404, { error: "Not found" });
});
server.listen(3215, "127.0.0.1", () => console.log("Vulnerable auth demo on http://127.0.0.1:3215"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 tại `POST /api/login`:**
    - Dòng `req.headers["x-forwarded-for"]` dùng trực tiếp dữ liệu header chưa được kiểm chứng làm khóa đếm, khiến client chỉ cần đổi giá trị header là vượt qua ngưỡng 5 lần thử.
    - Nhánh `if (!user)` trả `"User not found"` ngay lập tức mà bỏ qua `scryptSync`, trong khi tài khoản tồn tại phải chạy `scryptSync` rồi mới trả `"Wrong password"`, gây rò rỉ tồn tại tài khoản qua cả nội dung phản hồi lẫn độ chênh thời gian.
    - Toán tử `!==` so sánh chuỗi băm không đảm bảo hằng thời gian.
  - **Lỗi 2 tại `GET /api/protected`:**
    - Dòng `path.join(KEY_DIR, header.kid)` ghép trực tiếp dữ liệu không tin cậy từ JWT Header vào thao tác đọc hệ thống tệp `fs.readFileSync`.
    - Hàm `verifyJwtVulnerable` không ghim danh sách thuật toán xác minh mà rẽ nhánh theo `header.alg` (chấp nhận cả `HS256` bằng chính dữ liệu tệp vừa đọc) và bỏ qua hoàn toàn kiểm tra `iss`, `aud`, `exp`, `nbf`.
  - **Lỗi 3 tại `POST /api/mfa/verify`:**
    - Không lưu biến đếm số lần thử sai và không đặt thời gian hết hạn trên bản ghi `mfaChallenges`.
    - So sánh mã OTP bằng toán tử `!==` và không gọi `mfaChallenges.delete(challengeId)` sau khi vượt ngưỡng hoặc sau khi xác minh thành công, cho phép thử lại mã OTP liên tục hoặc tái sử dụng cùng một thử thách.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js 24 LTS ESM — chạy học tập cục bộ tại `127.0.0.1:3215`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";
import { json } from "node:stream/consumers";

const CFG = { iss: "https://auth.example.com", aud: "api://profile-service", kid: "rsa-2026", ipWinMs: 300_000, ipMax: 20, mfaTtlMs: 300_000, maxOtp: 5 };
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
const TRUSTED_JWKS = new Map([[CFG.kid, publicKey]]);
const deriveHash = (pwd, salt) => crypto.scryptSync(pwd, salt, 64, { N: 16384, r: 8, p: 1 });
const DUMMY_SALT = crypto.randomBytes(16).toString("hex"), DUMMY_HASH = deriveHash("dummy-benchmark-secret-value", DUMMY_SALT);
const aliceSalt = crypto.randomBytes(16).toString("hex");
const users = new Map([["alice@example.com", { id: "u-alice-01", salt: aliceSalt, hash: deriveHash("CorrectHorseBatteryStaple2026", aliceSalt) }]]);
const ipBuckets = new Map(), accountBackoff = new Map(), mfaChallenges = new Map();

const safeEq = (a, b) => a.length === b.length && crypto.timingSafeEqual(a, b);
const b64u = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
const fromB64u = (s) => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));
const isPlainObj = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const sendJson = (res, status, data, extra = {}) => res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra }).end(JSON.stringify(data));
const readObjectBody = async (req) => { const b = await json(req); if (!isPlainObj(b)) throw 0; return b; };

const checkIpRateLimit = (trustedIp, now) => {
  const b = ipBuckets.get(trustedIp);
  const next = !b || now >= b.resetAt ? { count: 1, resetAt: now + CFG.ipWinMs } : { count: b.count + 1, resetAt: b.resetAt };
  ipBuckets.set(trustedIp, next);
  return next.count > CFG.ipMax ? Math.max(1, Math.ceil((next.resetAt - now) / 1000)) : 0;
};
const getAccountDelay = (key, now) => { const s = accountBackoff.get(key); return s && now < s.nextAllowedAt ? Math.max(1, Math.ceil((s.nextAllowedAt - now) / 1000)) : 0; };
const recordAccountFailure = (key, now) => {
  const failures = (accountBackoff.get(key)?.failures || 0) + 1;
  accountBackoff.set(key, { failures, nextAllowedAt: now + (failures >= 3 ? Math.min(30_000, 1000 * 2 ** (failures - 3)) : 0) });
};
const signJwtRS256 = (sub) => {
  const now = Math.floor(Date.now() / 1000);
  const input = `${b64u({ alg: "RS256", typ: "JWT", kid: CFG.kid })}.${b64u({ iss: CFG.iss, aud: CFG.aud, sub, role: "member", iat: now, nbf: now, exp: now + 900, jti: crypto.randomUUID() })}`;
  return `${input}.${crypto.sign("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url")}`;
};

// Vá 2: Ghim cứng RS256 + typ, chỉ tra khóa trong TRUSTED_JWKS tĩnh và kiểm tra đủ iss/aud/exp/nbf
const verifyJwtPinnedRS256 = (token) => {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((x) => !x)) return null;
  const [h, p, s] = parts;
  try {
    const header = fromB64u(h), payload = fromB64u(p);
    if (!isPlainObj(header) || !isPlainObj(payload)) return null;
    if (header.alg !== "RS256" || header.typ !== "JWT" || typeof header.kid !== "string" || !TRUSTED_JWKS.has(header.kid)) return null;
    if (!crypto.verify("RSA-SHA256", Buffer.from(`${h}.${p}`), TRUSTED_JWKS.get(header.kid), Buffer.from(s, "base64url"))) return null;
    const now = Math.floor(Date.now() / 1000);
    return payload.iss === CFG.iss && payload.aud === CFG.aud && typeof payload.exp === "number" && now < payload.exp && typeof payload.nbf === "number" && now >= payload.nbf && typeof payload.sub === "string" && payload.sub ? payload : null;
  } catch { return null; }
};

const server = http.createServer(async (req, res) => {
  if (req.url === "/api/login" && req.method === "POST") {
    // Vá 1: Dùng req.socket.remoteAddress (bỏ qua X-Forwarded-For), Progressive Delay cùng DUMMY_HASH hằng thời gian
    const now = Date.now(), ipRetry = checkIpRateLimit(req.socket.remoteAddress || "unknown", now);
    if (ipRetry > 0) return sendJson(res, 429, { error: "Too many requests" }, { "Retry-After": String(ipRetry) });
    let body;
    try { body = await readObjectBody(req); } catch { return sendJson(res, 400, { error: "Invalid JSON body" }); }
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "", accountKey = email || "_empty_";
    const accRetry = getAccountDelay(accountKey, now);
    if (accRetry > 0) return sendJson(res, 429, { error: "Too many failed attempts" }, { "Retry-After": String(accRetry) });
    const user = users.get(email);
    const computed = deriveHash(typeof body.password === "string" ? body.password : "", user ? user.salt : DUMMY_SALT);
    const matched = safeEq(computed, user ? user.hash : DUMMY_HASH);
    if (!user || !matched) { recordAccountFailure(accountKey, now); return sendJson(res, 401, { error: "Invalid credentials" }); }
    accountBackoff.delete(accountKey);
    const challengeId = crypto.randomBytes(24).toString("base64url");
    mfaChallenges.set(challengeId, { userId: user.id, otp: String(crypto.randomInt(100000, 1000000)), attempts: 0, expiresAt: now + CFG.mfaTtlMs });
    return sendJson(res, 200, { status: "mfa_required", challengeId });
  }
  if (req.url === "/api/mfa/verify" && req.method === "POST") {
    let body;
    try { body = await readObjectBody(req); } catch { return sendJson(res, 400, { error: "Invalid JSON body" }); }
    const challengeId = typeof body.challengeId === "string" ? body.challengeId : "";
    const otp = typeof body.otp === "string" ? body.otp.trim() : "", challenge = mfaChallenges.get(challengeId);
    // Vá 3: Kiểm tra TTL, giới hạn tối đa 5 lần thử OTP bằng timingSafeEqual và hủy thử thách ngay
    if (!challenge || Date.now() > challenge.expiresAt) { mfaChallenges.delete(challengeId); return sendJson(res, 401, { error: "Invalid or expired challenge" }); }
    if (!/^\d{6}$/.test(otp) || !safeEq(Buffer.from(otp, "utf8"), Buffer.from(challenge.otp, "utf8"))) {
      if (++challenge.attempts >= CFG.maxOtp) { mfaChallenges.delete(challengeId); return sendJson(res, 429, { error: "MFA challenge revoked" }); }
      return sendJson(res, 401, { error: "Invalid OTP" });
    }
    mfaChallenges.delete(challengeId);
    return sendJson(res, 200, { status: "authenticated", accessToken: signJwtRS256(challenge.userId) });
  }
  if (req.url === "/api/protected" && req.method === "GET") {
    const auth = req.headers.authorization || "";
    const claims = auth.startsWith("Bearer ") ? verifyJwtPinnedRS256(auth.slice(7).trim()) : null;
    return claims ? sendJson(res, 200, { subject: claims.sub }) : sendJson(res, 401, { error: "Invalid or expired token" });
  }
  return sendJson(res, 404, { error: "Not found" });
});
server.listen(3215, "127.0.0.1", () => console.log("Hardened auth demo on http://127.0.0.1:3215"));
```

- **Giải thích thay đổi:**
  - **Khắc phục Lỗi 1 tại `POST /api/login`:**
    - Đọc địa chỉ IP trực tiếp từ `req.socket.remoteAddress`, loại bỏ hoàn toàn khả năng vô hiệu hóa rate limiter bằng header `X-Forwarded-For` chưa tin cậy.
    - Kết hợp giới hạn theo IP tin cậy (`checkIpRateLimit`) với bộ đếm thất bại theo tài khoản sử dụng **Progressive Delay** (tăng trễ từ 1 giây lên tối đa 30 giây kèm header `Retry-After`) nhằm kìm hãm thử sai tự động mà không khóa cứng vĩnh viễn tài khoản của người dùng hợp lệ.
    - Luôn thực thi `crypto.scryptSync` với `DUMMY_SALT` cùng `DUMMY_HASH` ngay cả khi tài khoản không tồn tại, so sánh bằng `crypto.timingSafeEqual` rồi trả duy nhất mã `401` kèm thông báo `"Invalid credentials"`.
  - **Khắc phục Lỗi 2 tại `GET /api/protected`:**
    - Loại bỏ hoàn toàn thao tác đọc tệp `fs.readFileSync` theo `header.kid`, thay bằng tra cứu trên `TRUSTED_JWKS` (`Map` tĩnh định sẵn trong bộ nhớ) gắn cố định với bên phát hành `iss` và từ chối mọi `kid` lạ.
    - Ghim cứng `header.alg === "RS256"` cùng `header.typ === "JWT"`, xác minh chữ ký bất đối xứng trước khi đọc claims, kiểm tra khung hiệu lực `nbf`/`exp`, đối chiếu dịch vụ đích `aud` và tách bạch mục đích sử dụng giữa Access Token dùng cho phân quyền với ID Token dùng cho xác thực.
  - **Khắc phục Lỗi 3 tại `POST /api/mfa/verify`:**
    - Ràng buộc thời hạn `expiresAt` (5 phút) cùng giới hạn cứng `maxOtp = 5` trên từng `challengeId`.
    - So sánh mã OTP bằng `crypto.timingSafeEqual` và gọi `mfaChallenges.delete(challengeId)` ngay khi xác minh thành công lẫn ngay khi chạm lần thử sai thứ 5 để triệt tiêu tái sử dụng thử thách.
  - **Lưu ý bổ sung cho môi trường production:**
    - Bản mẫu rút gọn dùng `node:stream/consumers` để tập trung trực tiếp vào logic xác thực thay vì phần boilerplate đọc luồng.
    - Khi triển khai thực tế cần đặt lớp giới hạn kích thước body tại middleware (như `express.json({ limit: "4kb" })`) hoặc cấu hình Reverse Proxy (`client_max_body_size`) để tránh cạn bộ nhớ do request quá lớn, đồng thời gửi OTP qua kênh ngoài băng tin cậy hoặc thay bằng TOTP/WebAuthn.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Tuân thủ chính sách mật khẩu hiện đại, cấm mọi tài khoản mặc định trong bản phát hành và ưu tiên triển khai MFA chống phishing bằng **WebAuthn / Passkeys**.
  - Đồng bộ mức bảo vệ cho mọi luồng xác thực bổ sung gồm OTP, duyệt đẩy MFA cùng khôi phục tài khoản:
    - Giới hạn số lần thử sai mã OTP và áp dụng **Number Matching** chống push-bombing.
    - Sinh mật khẩu khởi tạo hoặc mã kích hoạt ngẫu nhiên hết hạn nhanh một lần dùng, loại bỏ câu hỏi bí mật cùng gợi ý mật khẩu và đảm bảo luồng đặt lại mật khẩu quên tuyệt đối không bypass MFA đang bật.
  - Với ứng dụng tích hợp OAuth 2.0, bắt buộc **PKCE phương thức `S256`** kèm tham số `state`, kiểm tra khớp chính xác tuyệt đối `redirect_uri` và thu hồi ngay `authorization_code` sau lần đổi token đầu tiên.
- **Tầng Edge:**
  - Triển khai [AWS WAF](../../../aws/output/waf/01_tong_quan.md) trên CloudFront kết hợp Managed Rule Group **Account Takeover Prevention (`AWSManagedRulesATPRuleSet`)** để kiểm tra thông tin đăng nhập đối chiếu kho credential đã bị rò rỉ (compromised credentials), phát hiện lưu lượng đăng nhập bất thường bằng Request Inspection kết hợp Response Inspection và tự động chặn Credential Stuffing trước khi gói tin chạm tới backend.
  - Cấu hình rõ ranh giới **Trusted Proxy** tại CloudFront, ALB hoặc API Gateway để chỉ trích xuất IP nguồn của người dùng từ lớp biên đáng tin cậy (không cho phép client chèn đè `X-Forwarded-For`) phục vụ chính xác cho cả Rate Limiting lẫn ghi nhận nhật ký bảo mật.
- **Tầng Hạ tầng:**
  - Ưu tiên sử dụng dịch vụ quản lý danh tính được vận hành chuyên sâu như [Amazon Cognito](../../../aws/output/cognito/01_tong_quan.md) User Pools (tích hợp sẵn phát hiện credential lộ, bảo vệ thích ứng chống đăng nhập bất thường, phân phối `jwks_uri` xoay khóa tự động, hỗ trợ MFA cùng Passkeys) thay vì tự viết lại toàn bộ hệ thống định danh.
  - Lưu trữ khóa riêng ký JWT trong [AWS KMS](../../../aws/output/kms/01_tong_quan.md) hoặc [AWS Secrets Manager](../../../aws/output/secrets_manager/01_tong_quan.md) theo chu kỳ luân chuyển định kỳ, đồng thời đẩy sự kiện đăng nhập thất bại hàng loạt và thu hồi thử thách MFA sang [Amazon CloudWatch](../../../aws/output/cloudwatch/01_tong_quan.md) để cảnh báo sớm.
- **Tầng CI/CD:**
  - Thiết lập custom Semgrep rule trên Pull Request nhằm chặn các mẫu lỗi đặc trưng: đọc `req.headers["x-forwarded-for"]` trực tiếp vào bộ đếm rate limit, truyền `header.kid` vào `fs.readFileSync` hay `path.join`, gọi hàm xác minh JWT không ghim `algorithms`, hoặc so sánh chuỗi bí mật bằng `===`.
  - Bổ sung bộ integration test tự động kiểm chứng đủ bốn hành vi phòng thủ: thông báo lỗi đăng nhập đồng nhất cho mọi nhánh thất bại, bộ đếm tốc độ không bị vô hiệu hóa khi thay `X-Forwarded-For`, JWT mang `kid` ngoài `TRUSTED_JWKS` hoặc `alg: "HS256"` bị từ chối `401`, và thử thách MFA bị xóa vĩnh viễn sau lần thử sai thứ 5.

## 7. Checklist kiểm tra

- **Chống tấn công đăng nhập tự động an toàn (`ASVS 5.0 V6.1.1`, `V6.3.1`, `V15.3.4`):**
  - Endpoint đăng nhập áp dụng kiểm soát chống Credential Stuffing cùng Brute-force bằng bộ đếm theo IP nguồn từ hạ tầng proxy tin cậy kết hợp tài khoản kèm progressive delay, không khóa cứng tài khoản dài hạn gây DoS và không tin `X-Forwarded-For` chưa kiểm chứng.
- **Loại bỏ tài khoản mặc định cùng triển khai MFA mạnh (`ASVS 5.0 V6.3.2`, `V6.3.3`):**
  - Không tồn tại tài khoản hoặc mật khẩu mặc định trong hệ thống triển khai, đồng thời cung cấp MFA với ưu tiên phương thức chống phishing như WebAuthn / Passkeys cho tài khoản nhạy cảm và quản trị.
- **Chống Account Enumeration đồng nhất cả nội dung lẫn thời gian (`ASVS 5.0 V6.3.8`):**
  - Toàn bộ endpoint đăng nhập, đăng ký và quên mật khẩu trả mã trạng thái cùng thông báo lỗi đồng nhất, luôn chạy hàm băm với `DUMMY_HASH` khi không tìm thấy tài khoản và so sánh chuỗi bí mật bằng `crypto.timingSafeEqual`.
- **Bảo vệ vòng đời xác thực cùng khôi phục tài khoản (`ASVS 5.0 V6.4.1`, `V6.4.2`, `V6.4.3`):**
  - Mật khẩu khởi tạo hoặc mã kích hoạt do hệ thống sinh phải tạo bằng CSPRNG, hết hạn nhanh sau một lần dùng và không được giữ làm mật khẩu lâu dài (`V6.4.1`), loại bỏ hoàn toàn gợi ý mật khẩu cùng câu hỏi bí mật (`V6.4.2`), đồng thời quy trình đặt lại mật khẩu quên tuyệt đối không cho phép bỏ qua MFA đã bật (`V6.4.3`).
- **Giới hạn thử sai OTP cùng chống MFA Push-Bombing (`ASVS 5.0 V6.6.3`, `V6.6.4`):**
  - Giới hạn số lần nhập sai mã OTP hoặc mã xác minh ngoài băng (tối đa 5 lần) rồi hủy ngay thử thách `challengeId` khi vượt ngưỡng hoặc ngay sau khi xác minh thành công (`V6.6.3`), kết hợp giới hạn tần suất hoặc Number Matching cho thông báo duyệt đẩy MFA (`V6.6.4`).
- **Xác minh khóa JWT bằng danh sách tĩnh cố định (`ASVS 5.0 V9.1.1`–`V9.1.3`, `V9.2.1`–`V9.2.3`):**
  - Xác minh chữ ký trước khi tin claims (`V9.1.1`), ghim cứng thuật toán phía server (`RS256` / `ES256` / `EdDSA`, `V9.1.2`), chỉ nạp khóa công khai từ tập JWKS tin cậy gắn cố định theo `iss` và cấm đọc tệp theo `kid` hay tải khóa từ `jku`/`x5u` (`V9.1.3`), đồng thời kiểm tra `nbf`/`exp` (`V9.2.1`), xác minh đúng loại token qua `typ` tách bạch Access Token cho phân quyền với ID Token cho xác thực (`V9.2.2`) và đối chiếu `aud` (`V9.2.3`).
- **Khóa chặt luồng OAuth 2.0 chống đánh cắp mã ủy quyền (`ASVS 5.0 V10.2.1`, `V10.4.1`, `V10.4.2`):**
  - Bắt buộc dùng Authorization Code kèm PKCE phương thức `S256` cùng tham số `state`, kiểm tra `redirect_uri` theo so khớp chuỗi chính xác tuyệt đối và thu hồi mã ủy quyền ngay sau lần trao đổi token đầu tiên.

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A07:2025 Authentication Failures](https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/)
- [OWASP API Security Top 10:2023 — API2:2023 Broken Authentication](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/)
- [OWASP ASVS v5.0.0 — Chapter V6: Authentication](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [OWASP ASVS v5.0.0 — Chapter V9: Self-contained Tokens](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x18-V9-Self-contained-Tokens.md)
- [OWASP ASVS v5.0.0 — Chapter V10: OAuth and OIDC](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x19-V10-OAuth-and-OIDC.md)
- [OWASP ASVS v5.0.0 — Chapter V15: Secure Coding and Architecture](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md)
- [AWS WAF Developer Guide — Account Takeover Prevention (ATP) Rule Group](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-atp.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [CWE-287 — Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-307 — Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)
- [CWE-347 — Improper Verification of Cryptographic Signature](https://cwe.mitre.org/data/definitions/347.html)
- [CWE-384 — Session Fixation](https://cwe.mitre.org/data/definitions/384.html)
- [CWE-640 — Weak Password Recovery Mechanism for Forgotten Password](https://cwe.mitre.org/data/definitions/640.html)

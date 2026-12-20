# Nền tảng mật mã

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Mật mã ứng dụng chia thành 4 công cụ hoàn toàn riêng biệt là **Encoding**, **Hashing**, **Encryption** cùng **Signing / MAC** — chọn nhầm công cụ (như dùng `Base64` để giấu dữ liệu hoặc dùng `SHA-256` để lưu mật khẩu) sẽ làm mất sạch khả năng bảo vệ dù chương trình vẫn chạy không hề báo lỗi.
- **Ví dụ thực tế so sánh 4 công cụ trên cùng 1 chuỗi đầu vào `"XinChao2026!"`** (tính trực tiếp bằng module `node:crypto` của Node.js):

| Công cụ | Dùng khóa bí mật | Đảo ngược được | Đầu ra thật từ `"XinChao2026!"` | Mục đích sử dụng đúng |
| :--- | :--- | :--- | :--- | :--- |
| **Encoding** (`Base64`) | Không | Có (ai cũng đổi lại được) | `WGluQ2hhbzIwMjYh` | Chuyển định dạng văn bản để truyền trên HTTP, không bảo mật |
| **Hashing** (`SHA-256`) | Không | Không (một chiều) | `b197a9c91386cfc8...beedd2f97fe` | Kiểm tra tệp tải về có bị hỏng không (không dùng băm mật khẩu) |
| **Encryption** (`AES-256-GCM`) | Có (khóa 256-bit) | Có (nếu có đúng khóa) | `b3da0a35f586310ffc4f5b2b` *(kèm Nonce + Auth Tag)* | Giấu nội dung bí mật như số thẻ, giấy tờ, bản sao lưu |
| **MAC / Signing** (`HMAC-SHA256`) | Có (khóa chia sẻ) | Không ẩn nội dung | `7b9cc576376fc148...95de357b4429` | Chứng minh đúng người gửi và nội dung chưa bị sửa |

- **Nguyên tắc không tự phát minh mật mã:**
  - Tuyệt đối không tự viết công thức mã hóa hay tự chế cách ghép khối dữ liệu, mà luôn dùng thư viện chuẩn đã được kiểm định (`node:crypto`, OpenSSL, dịch vụ KMS) đúng theo tham số khuyến nghị.
- **Tác động thực tế khi làm sai:**
  - Nếu file backup bảng người dùng bị lộ, mật khẩu băm bằng hàm nhanh như `SHA-256` sẽ bị dò ngược hàng loạt trên card đồ họa (GPU) trong thời gian rất ngắn.
  - Tái sử dụng `nonce` của `AES-256-GCM`, dùng chế độ lỗi thời `AES-ECB` hay so sánh chữ ký Webhook bằng `===` cho phép kẻ tấn công đọc trộm bản mã hoặc giả mạo giao dịch thanh toán thành công.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A04:2025` — Cryptographic Failures), `OWASP ASVS 5.0` (`V6.2`, `V11.1`–`V11.6`), `NIST SP 800-38D`, `NIST FIPS 203`, `NIST FIPS 204`, `NIST FIPS 205`, `RFC 5869`, `RFC 8032`, `CWE-208`, `CWE-327`, `CWE-328`, `CWE-330`, `CWE-916`.

## 2. Cơ chế hoạt động

### 2.1 Băm mật khẩu

- **Vấn đề cần giải quyết kèm ví dụ bảng database trực quan:**
  - Giả sử hai người dùng **Alice** và **Bob** vô tình cùng đặt mật khẩu yếu là `"123456"`. Đối chiếu chuyện xảy ra trong bảng `users` giữa cách lưu sai với cách lưu đúng:

| Tài khoản | Cách lưu sai (`SHA-256` không salt) | Cách lưu đúng (`Argon2id` kèm Salt ngẫu nhiên 16 byte) |
| :--- | :--- | :--- |
| **Alice** (`"123456"`) | `8d969eef6ecad3c29a3a629280e686cf...` | Salt `1122...ff00` → Hash `UzahWSR0rdKnCiOJ-ljPBm5gvwv5nyAYZlmqx7DtykE` |
| **Bob** (`"123456"`) | `8d969eef6ecad3c29a3a629280e686cf...` | Salt `ffee...1100` → Hash `V8ISvxmat8FO-ZvMX2qJiM9aokA9le2soJyMvqDEC6E` |

  - Với `SHA-256` không salt, hai dòng lưu ra chuỗi giống hệt nhau nên kẻ tấn công nhìn phát biết ngay Alice cùng Bob dùng chung mật khẩu, đồng thời tra ngược bảng băm dựng sẵn (**rainbow table**) hoặc chạy GPU thử hàng tỷ mật khẩu mỗi giây.
- **Vai trò của Salt cùng Pepper:**
  - **Salt *(muối ngẫu nhiên)*:**
    - Chuỗi ngẫu nhiên tối thiểu 16 byte sinh riêng cho từng tài khoản bằng bộ sinh số ngẫu nhiên mật mã (**CSPRNG** — `crypto.randomBytes(16)`), lưu công khai ngay cạnh bản băm.
    - Nhờ mỗi user có salt riêng, hai người đặt cùng mật khẩu vẫn ra hai bản băm khác hẳn nhau và toàn bộ bảng tra cứu sẵn bị vô hiệu hóa.
  - **Pepper *(chuỗi bí mật tách khỏi database)*:**
    - Chuỗi bí mật cấp ứng dụng lưu riêng trong KMS hoặc Secrets Manager (không lưu trong bảng `users`), đưa vào tham số `secret` của `Argon2id`.
    - Ngay cả khi kẻ tấn công lấy trộm được trọn file backup database, hắn vẫn không thể tự dò mật khẩu ngoại tuyến vì thiếu chuỗi pepper nằm ở tầng quản lý khóa.
- **Thứ tự ưu tiên 4 thuật toán theo OWASP Password Storage Cheat Sheet:**
  1. **`Argon2id` (Ưu tiên số 1):**
     - Thiết kế cố tình chạy chậm đồng thời đòi cấp phát nhiều RAM nên GPU không thể chạy song song hàng tỷ phép thử cùng lúc.
     - Cấu hình tối thiểu theo OWASP: bộ nhớ `m = 19456 KiB` (19 MiB), số vòng `t = 2` (`passes`), độ song song `p = 1` (`parallelism`).
     - Từ **Node.js v24.7.0**, module `node:crypto` tích hợp sẵn `crypto.argon2()` không cần cài thêm gói ngoài.
     - Trên hệ thống đang chạy **Node.js 22 LTS**, dùng gói native `argon2` đã kiểm định hoặc dùng `crypto.scrypt` tích hợp sẵn.
  2. **`scrypt` (Ưu tiên số 2 khi chưa dùng được `Argon2id`):**
     - Tích hợp sẵn trong `node:crypto`, tham số tối thiểu $N = 2^{17}, r = 8, p = 1$ (tiêu thụ 128 MiB RAM, cần cấu hình tùy chọn `maxmem` tương ứng trong Node.js).
  3. **`bcrypt` (Duy trì tương thích hệ thống cũ):**
     - Đặt work factor tối thiểu `10` (thường dùng `12`).
     - **Ví dụ cụ thể về giới hạn 72 byte:**
       - `bcrypt` tự động cắt bỏ mọi ký tự sau byte thứ 72.
       - Nếu người dùng đặt mật khẩu dài 80 ký tự theo phong cách passphrase mới, mật khẩu A kết thúc bằng `...11111111` với mật khẩu B giống hệt 72 ký tự đầu nhưng kết thúc bằng `...99999999` sẽ bị `bcrypt` coi là **trùng khớp nhau**.
  4. **`PBKDF2` (Chỉ dùng khi bắt buộc chuẩn FIPS-140):**
     - Tối thiểu `600,000` vòng lặp cho `PBKDF2-HMAC-SHA256` hoặc tối thiểu `220,000` vòng lặp cho `PBKDF2-HMAC-SHA512`.
- Cấm tuyệt đối dùng `MD5`, `SHA-1`, `SHA-256` hay `SHA-512` trần để lưu mật khẩu.

### 2.2 Mã hóa đối xứng

- **Vấn đề cần giải quyết:**
  - Cần mã hóa dữ liệu nhạy cảm dung lượng lớn (số tài khoản ngân hàng, hồ sơ cá nhân, tệp đính kèm) bằng một khóa bí mật dùng chung với tốc độ cao, đồng thời phát hiện ngay nếu bản mã bị ai đó sửa lén trong database.
- **Cách hoạt động của chuẩn AEAD với `AES-256-GCM`:**
  - **AEAD** *(Authenticated Encryption with Associated Data)* là mã hóa hai chiều có gắn sẵn mã kiểm tra toàn vẹn, gồm đúng 4 thành phần:
    - **Khóa 256-bit (32 byte):**
      - Khóa bí mật sinh từ CSPRNG hoặc KMS để mã hóa cùng giải mã.
    - **Nonce / IV 96-bit (12 byte):**
      - Giá trị ngẫu nhiên sinh mới duy nhất cho từng lần mã hóa (`crypto.randomBytes(12)`), lưu công khai kèm bản mã để dùng khi giải mã.
    - **Auth Tag 128-bit (16 byte):**
      - Mã kiểm tra toàn vẹn tạo ra sau khi mã hóa. Nếu kẻ tấn công sửa dù chỉ 1 byte trong bản mã, bước giải mã lập tức báo lỗi và từ chối trả dữ liệu.
    - **AAD *(Additional Authenticated Data)*:**
      - Thông tin ngữ cảnh đi kèm (không mã hóa nhưng được đưa vào tính Auth Tag).
      - **Ví dụ cụ thể về AAD:**
        - Giả sử bảng `payment_cards` mã hóa số thẻ của mọi khách hàng bằng chung một khóa.
        - Nếu thiếu AAD, kẻ tấn công có quyền ghi database có thể chép nguyên ô bản mã số thẻ của User B dán sang dòng của User A, rồi đăng nhập bằng tài khoản User A để ứng dụng tự giải mã hộ số thẻ của User B.
        - Khi gắn `{ userId, keyId }` vào AAD, bản mã của User B dán sang dòng của User A sẽ lệch AAD nên bị từ chối giải mã ngay.
- **Vì sao cấm hai chế độ mã hóa cũ:**
  - **`AES-ECB`:**
    - Chia văn bản thành từng khối 16 byte rồi mã hóa từng khối độc lập theo đúng 1 công thức.
    - Hai khối 16 byte giống nhau (ví dụ hai vùng màu giống nhau trên ảnh hoặc hai bản ghi cùng chuỗi trạng thái) luôn cho ra hai khối bản mã giống hệt nhau, làm lộ quy luật dữ liệu gốc.
  - **`AES-CBC` trần không gắn MAC:**
    - Không kiểm tra toàn vẹn trước khi giải mã, khiến kẻ tấn công có thể sửa thử từng byte bản mã rồi dựa vào thông báo lỗi padding khác nhau để đoán dần từng byte dữ liệu gốc (**Padding Oracle Attack**).
- **Giới hạn an toàn vòng đời khóa theo `NIST SP 800-38D`:**
  - Khi dùng 96-bit nonce ngẫu nhiên, giới hạn tối đa là $2^{32}$ phép mã hóa trên cùng một khóa để tránh nguy cơ trùng lặp nonce.
  - Cần xoay khóa trước ngưỡng này hoặc cấp khóa DEK riêng cho từng bản ghi bằng Envelope Encryption hay `HKDF`.

### 2.3 Mật mã bất đối xứng

- **Vấn đề cần giải quyết:**
  - Khi cần ký token (JWT) hoặc xác minh chứng chỉ trên Internet, bạn muốn bất kỳ máy chủ hay trình duyệt nào cũng kiểm tra được chữ ký của bạn nhưng tuyệt đối không thể tự giả mạo chữ ký đó.
- **Cách hoạt động:**
  - Dùng cặp khóa tách biệt: **Private Key** giữ kín tuyệt đối để ký số hoặc mở khóa, còn **Public Key** công bố rộng rãi để mọi bên xác minh chữ ký hoặc đóng gói khóa gửi tới bạn.
- **Lựa chọn thuật toán đúng chuẩn hiện nay:**
  - **`Ed25519` (`RFC 8032`):**
    - Tốc độ ký cùng xác minh nhanh, khóa gọn 32 byte, quá trình ký mang tính tất định nên tránh được lỗi lộ Private Key nếu bộ sinh số ngẫu nhiên gặp sự cố.
  - **`ECDSA` (`P-256` / `P-384`):**
    - Phổ biến trong JWT (`ES256`, `ES384`), chứng chỉ TLS cùng các cụm HSM đạt chuẩn FIPS.
  - **`RSA-PSS`** (ký số) cùng **`RSA-OAEP`** kèm `SHA-256` (đóng gói khóa):
    - Cấm tuyệt đối lược đồ mã hóa cũ **`PKCS#1 v1.5`** vì dễ bị dò giải mã từng phần qua phản hồi lỗi padding.
    - Bắt buộc độ dài khóa tối thiểu **`3072` bit** để đạt ngưỡng an toàn 128-bit theo **NIST SP 800-57** cùng **OWASP ASVS 5.0 `V11.2.3`** (khóa `2048` bit chỉ đạt 112-bit, chỉ giữ tạm cho tương thích hệ thống cũ).
- **Lý do không dùng RSA mã hóa trực tiếp tệp lớn:**
  - Thuật toán RSA chạy rất chậm và chỉ mã hóa được khối dữ liệu nhỏ hơn độ dài khóa (vài trăm byte).
  - Trong thực tế, ứng dụng luôn mã hóa dữ liệu bằng `AES-256-GCM` rồi chỉ dùng khóa bất đối xứng hoặc KMS đóng gói đúng khóa AES 32 byte đó.

### 2.4 Mã xác thực HMAC

- **Vấn đề cần giải quyết kèm ví dụ Webhook thanh toán:**
  - Khi khách hàng thanh toán xong, cổng thanh toán gửi request `POST /webhooks/payment` chứa `{"orderId":"1001","status":"paid"}` tới backend của bạn.
  - Nếu không xác thực nguồn gốc, bất kỳ ai cũng có thể gửi một gói JSON giả báo "đã trả tiền" để lừa hệ thống tự động giao hàng.
  - Với **`HMAC-SHA256`**, đối tác cùng backend giữ chung một khóa bí mật `webhookSecret`.
  - Đối tác gửi kèm chữ ký trong header `X-Signature`, còn backend tự tính lại `HMAC-SHA256` trên raw body nhận được rồi đối chiếu xem có khớp hay không.
- **Vì sao không tự viết `SHA256(secret + body)`:**
  - Cách nối chuỗi trực tiếp trên `SHA-256` dễ dính **Length Extension Attack**, cho phép kẻ không biết `secret` vẫn nối thêm dữ liệu giả vào phía sau `body` rồi tự tính ra mã băm hợp lệ.
  - `HMAC` dùng cấu trúc băm lồng hai lớp nên chặn hoàn toàn lỗ hổng nối dài này.
- **Ví dụ dễ hiểu về Timing Attack khi so sánh chữ ký bằng `===`:**
  - Giả sử chữ ký đúng là `"9a4f..."`.
  - Khi server so sánh chuỗi bằng `===` với chuỗi giả `"0000..."`, máy tính thấy ngay ký tự đầu tiên (`"0"` khác `"9"`) nên lập tức dừng lại trả `false`.
  - Khi kẻ tấn công gửi `"9000..."`, ký tự đầu tiên khớp (`"9"` bằng `"9"`) nên máy tính phải kiểm tra tiếp sang ký tự thứ hai mới dừng, làm thời gian xử lý chậm hơn vài nano giây.
  - Lặp lại hàng nghìn lần trên mạng độ trễ thấp, kẻ tấn công đo thời gian trả lời để dò dần từng ký tự đúng.
  - Hàm **`crypto.timingSafeEqual(expectedBuf, actualBuf)`** luôn so sánh hết toàn bộ 32 byte bất kể sai ở đầu hay cuối, loại bỏ chênh lệch thời gian.

### 2.5 Dẫn xuất khóa HKDF

- **Vấn đề cần giải quyết kèm ví dụ cụ thể:**
  - Ứng dụng thường chỉ nạp 1 khóa chủ `MASTER_KEY` từ kho quản lý secret, nhưng cần dùng cho hai việc khác nhau: mã hóa dữ liệu khách hàng (`AES-256-GCM`) và ký Webhook (`HMAC-SHA256`).
  - Dùng chung đúng 1 khóa cho hai mục đích khác nhau làm tăng bề mặt rủi ro khi một thành phần bị lộ hoặc phát sinh xung đột giữa các thuật toán.
- **Cách hoạt động của `HKDF` (`RFC 5869`) qua 2 pha:**
  - **Pha 1 (`Extract`):**
    - Kết hợp khóa chủ ban đầu với `salt` để trích xuất ra khóa trung gian có độ ngẫu nhiên đồng đều.
  - **Pha 2 (`Expand`):**
    - Sinh ra nhiều khóa con độc lập dựa theo chuỗi nhãn ngữ cảnh **`info`**.
    - Ví dụ cụ thể: truyền `info = "pii-encryption-v1"` thu được khóa chuyên mã hóa **PII** *(Personally Identifiable Information — dữ liệu định danh cá nhân)*, còn truyền `info = "webhook-signing-v1"` thu được khóa chuyên ký Webhook hoàn toàn khác biệt và không thể suy ra nhau.
- **Giới hạn áp dụng bắt buộc:**
  - `HKDF` chỉ dùng cho khóa đầu vào đã có độ ngẫu nhiên cao (tối thiểu 128–256 bit), tuyệt đối **không dùng `HKDF` thay cho `Argon2id` để băm mật khẩu người dùng**.

### 2.6 Envelope Encryption

- **Vấn đề cần giải quyết kèm ví dụ tệp hợp đồng 50 MB với AWS KMS:**
  - API `Encrypt` trực tiếp của AWS KMS chỉ chấp nhận tối đa **4 KiB** dữ liệu và việc truyền 50 MB qua mạng tới KMS gây chậm trễ lớn.
- **Cách hoạt động của Envelope Encryption *(mã hóa phong bì)* qua 2 lớp khóa:**
  1. Backend gọi KMS yêu cầu `GenerateDataKey`. KMS dùng khóa chủ **KEK** *(Key Encryption Key — nằm vĩnh viễn trong phần cứng HSM, không bao giờ rời khỏi KMS)* sinh ra một khóa dữ liệu **DEK** *(Data Encryption Key — AES-256 dài 32 byte)* và trả về hai bản: `Plaintext DEK` cùng `Encrypted DEK`.
  2. Backend dùng `Plaintext DEK` mã hóa toàn bộ tệp hợp đồng 50 MB ngay trên RAM bằng `AES-256-GCM` với tốc độ rất cao.
  3. Backend lưu `Encrypted DEK` ngay cạnh bản mã 50 MB (kèm `Nonce`, `Auth Tag`, `keyId`) rồi xóa ngay `Plaintext DEK` khỏi RAM.
  4. Khi cần đọc lại tệp, Backend chỉ cần gửi vài trăm byte `Encrypted DEK` lên KMS giải mã lại thành `Plaintext DEK`, rồi tự giải mã tệp 50 MB cục bộ.

```mermaid
flowchart LR
    subgraph AppZone["Trusted App Zone (Backend Service)"]
        Plain["Plaintext Data<br/>(File 50 MB / PII)"]
        Enc["AES-256-GCM Engine<br/>(Random 96-bit Nonce + AAD)"]
        Zero["Xóa Plaintext DEK<br/>khỏi bộ nhớ RAM"]
    end

    subgraph DataZone["Isolated Data Zone"]
        KMS["KMS / HSM<br/>(Master Key KEK)"]
        DB["Database / Object Store<br/>(Ciphertext + Nonce + Tag + Encrypted DEK + keyId)"]
    end

    Enc -.->|"1. GenerateDataKey"| KMS
    KMS -->|"2. Plaintext DEK + Encrypted DEK"| Enc
    Plain -->|"3. Dữ liệu đầu vào"| Enc
    Enc -->|"4. Lưu bản mã + Encrypted DEK"| DB
    Enc -->|"5. Hủy DEK tạm"| Zero

    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Plain fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Enc fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Zero fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style KMS fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.7 Mật mã hậu lượng tử

- **Vấn đề cần giải quyết:**
  - Dữ liệu nhạy cảm có tuổi thọ bí mật kéo dài 10–20 năm (hồ sơ y tế, hợp đồng tài chính) có thể bị kẻ tấn công lưu trữ ở dạng mã hóa ngay hôm nay để chờ máy tính lượng tử trong tương lai phá vỡ `RSA` hoặc `ECDH` (*harvest now, decrypt later*).
- **Ba chuẩn Post-Quantum Cryptography (PQC) chính thức của NIST:**
  - **`NIST FIPS 203` (`ML-KEM`):**
    - Chuẩn đóng gói khóa hậu lượng tử, đã được tích hợp vào trao đổi khóa lai `X25519MLKEM768` của TLS 1.3 (`RFC 10024` ở `01_http.md`).
  - **`NIST FIPS 204` (`ML-DSA`):**
    - Chuẩn chữ ký số hậu lượng tử khuyến nghị chính.
  - **`NIST FIPS 205` (`SLH-DSA`):**
    - Chuẩn chữ ký số hậu lượng tử dựa trên hàm băm đóng vai trò lớp dự phòng độc lập.
- **Tư duy Crypto-Agility *(linh hoạt nâng cấp thuật toán)*:**
  - Luôn lưu kèm 3 trường mô tả `algorithm`, `version`, `keyId` trong mọi bản băm cùng bản mã để đội ngũ có thể nâng cấp thuật toán mới và xoay khóa dần theo từng bản ghi mà không làm gián đoạn hệ thống.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Ứng dụng lưu mật khẩu bằng `SHA-256` không salt, dùng cố định `STATIC_IV = Buffer.alloc(12, 0)` cho `AES-256-GCM`, kiểm tra chữ ký Webhook bằng `===` và sinh token bằng `Math.random()`.
- **Trình tự phân tích khai thác từng bước trên môi trường cục bộ:**
  1. **Dò mật khẩu băm bằng `SHA-256` không salt:**
     - **Bước 1:**
       - Từ bản sao bảng người dùng bị rò rỉ, kẻ tấn công thấy ngay những tài khoản trùng chuỗi băm đang dùng cùng mật khẩu.
     - **Bước 2:**
       - Chạy từ điển mật khẩu phổ biến trên GPU với tốc độ hàng tỷ lượt `SHA-256` mỗi giây, bẻ khóa hàng loạt tài khoản trong vài phút — trong khi `Argon2id` bắt buộc tốn 19 MiB RAM cho mỗi lần thử nên làm tốc độ dò giảm hàng triệu lần.
  2. **Tái sử dụng Nonce trong `AES-256-GCM`:**
     - **Bước 1:**
       - `AES-GCM` tạo ra một dòng khóa bí mật $K_s$ từ cặp `(Key, Nonce)` rồi tính bản mã bằng phép XOR với văn bản gốc: $C = P \oplus K_s$.
     - **Bước 2:**
       - Khi hệ thống mã hóa hai bản tin $P_1$ và $P_2$ bằng cùng một `Key` cùng đúng một `Nonce` cố định, kẻ tấn công lấy hai bản mã XOR với nhau khiến dòng khóa $K_s$ tự triệt tiêu hoàn toàn: $C_1 \oplus C_2 = (P_1 \oplus K_s) \oplus (P_2 \oplus K_s) = P_1 \oplus P_2$.
     - **Bước 3:**
       - Nếu kẻ tấn công biết một đoạn văn bản quen thuộc của $P_1$ (như phần mở đầu JSON), hắn suy ra ngay phần nội dung tương ứng của $P_2$.
       - Nghiêm trọng hơn, chỉ cần hai bản mã dùng chung một nonce GCM, kẻ tấn công còn tính ngược được khóa tạo Auth Tag nội bộ của GCM, từ đó tự làm giả Auth Tag hợp lệ cho dữ liệu giả mạo tùy ý dưới khóa đó.
  3. **Timing Attack khi so sánh chữ ký HMAC bằng `===`:**
     - **Bước 1:**
       - Kẻ tấn công gửi lặp lại hàng nghìn request lên mạng cục bộ độ trễ thấp (`127.0.0.1`) với từng giá trị ký tự đầu của chữ ký (`0...` đến `f...`).
     - **Bước 2:**
       - Phép `===` dừng ngay tại ký tự đầu nếu sai nhưng đi sang ký tự thứ hai nếu đúng, tạo độ trễ lớn hơn vài nano giây ở ký tự khớp.
     - **Bước 3:**
       - Sau khi tìm ra ký tự 1, kẻ tấn công lặp lại quy trình cho ký tự 2, 3 cho tới khi khôi phục trọn chữ ký hợp lệ.
  4. **Dự đoán token sinh bằng `Math.random()`:**
     - **Bước 1:**
       - `Math.random()` được thiết kế tối ưu cho tốc độ tính toán đồ họa chứ không phải bảo mật mật mã.
     - **Bước 2:**
       - Chỉ cần thu thập vài mã token liên tiếp (ví dụ tự bấm "Quên mật khẩu" cho tài khoản của chính mình vài lần), kẻ tấn công có thể khôi phục trạng thái bộ sinh số giả ngẫu nhiên nội bộ của tiến trình Node.js rồi tính trước token đặt lại mật khẩu cấp cho nạn nhân ngay sau đó.
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - **Thay bằng `SHA256(secret + body)` thay vì `HMAC-SHA256`:**
    - Kẻ tấn công vẫn lợi dụng Length Extension Attack để nối thêm tham số phía sau `body` mà không cần biết `secret`.
  - **Dùng `Date.now()` hoặc biến đếm trong RAM làm `nonce` cho `AES-256-GCM`:**
    - Hai request xử lý trong cùng 1 mili giây hoặc sau khi server khởi động lại sẽ tạo ra `nonce` trùng lặp, phá hỏng hoàn toàn độ an toàn của GCM.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — `node:crypto`):**

```javascript
import crypto from "node:crypto";

const STATIC_IV = Buffer.alloc(12, 0);

// Lỗi 1: Băm mật khẩu bằng SHA-256 trần không salt
export function hashPasswordInsecure(password) {
  return crypto.createHash("sha256").update(password).digest("hex");
}

// Lỗi 2: Tái sử dụng IV cố định toàn số 0 trong AES-256-GCM và thiếu AAD
export function encryptSecretInsecure(plaintext, keyBuffer) {
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, STATIC_IV);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return {
    iv: STATIC_IV.toString("base64url"),
    authTag: cipher.getAuthTag().toString("base64url"),
    ciphertext: ciphertext.toString("base64url")
  };
}

// Lỗi 3: So sánh chữ ký HMAC bằng === không hằng thời gian
export function verifyWebhookInsecure(payload, providedSigHex, secret) {
  const expected = crypto.createHmac("sha256", secret).update(payload).digest("hex");
  return providedSigHex === expected;
}

// Lỗi 4: Sinh token bảo mật bằng Math.random() có thể dự đoán
export function generateTokenInsecure() {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (`hashPasswordInsecure`):**
    - Dùng `SHA-256` không có salt và không tốn RAM/vòng lặp nên mật khẩu dễ bị đối chiếu rainbow table cùng dò ngược tốc độ cao trên GPU.
  - **Lỗi 2 (`encryptSecretInsecure`):**
    - Gắn cố định `STATIC_IV = Buffer.alloc(12, 0)` chắc chắn gây trùng nonce làm lộ $P_1 \oplus P_2$ cùng mất khả năng chống giả mạo Auth Tag, đồng thời thiếu AAD và `keyId`.
  - **Lỗi 3 (`verifyWebhookInsecure`):**
    - Phép so sánh `===` dừng sớm ở ký tự sai đầu tiên, gây chênh lệch thời gian phản hồi.
  - **Lỗi 4 (`generateTokenInsecure`):**
    - Dựa vào `Math.random()` thay vì nguồn CSPRNG của hệ điều hành.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — dùng `crypto.argon2` gốc từ Node.js v24.7.0+):**

```javascript
import crypto from "node:crypto";
import { promisify } from "node:util";

const argon2Async = promisify(crypto.argon2);

// Vá 1: Tham số Argon2id tối thiểu theo OWASP
// Trên Node.js 22 LTS (chưa có crypto.argon2), dùng gói `argon2` hoặc `crypto.scrypt` (N=131072, r=8, p=1)
const ARGON2_DEFAULTS = {
  algorithm: "argon2id",
  memory: 19456,
  passes: 2,
  parallelism: 1,
  tagLength: 32
};

export async function hashPassword(password, pepperBuffer) {
  const nonce = crypto.randomBytes(16);
  const params = { message: password, nonce, ...ARGON2_DEFAULTS };
  delete params.algorithm;
  if (pepperBuffer) params.secret = pepperBuffer;

  const derived = await argon2Async(ARGON2_DEFAULTS.algorithm, params);
  return {
    ...ARGON2_DEFAULTS,
    version: 1,
    nonce: nonce.toString("base64url"),
    hash: derived.toString("base64url")
  };
}

export async function verifyPassword(storedRecord, candidatePassword, pepperBuffer) {
  const validInt = (n) => Number.isInteger(n) && n > 0;
  if (
    !storedRecord ||
    storedRecord.algorithm !== "argon2id" ||
    typeof storedRecord.nonce !== "string" ||
    typeof storedRecord.hash !== "string" ||
    !validInt(storedRecord.memory) ||
    !validInt(storedRecord.passes) ||
    !validInt(storedRecord.parallelism) ||
    !validInt(storedRecord.tagLength)
  ) {
    return false;
  }

  const nonce = Buffer.from(storedRecord.nonce, "base64url");
  const expectedHash = Buffer.from(storedRecord.hash, "base64url");
  if (nonce.length < 16 || expectedHash.length !== storedRecord.tagLength) return false;

  const params = {
    message: candidatePassword,
    nonce,
    memory: storedRecord.memory,
    passes: storedRecord.passes,
    parallelism: storedRecord.parallelism,
    tagLength: storedRecord.tagLength
  };
  if (pepperBuffer) params.secret = pepperBuffer;

  const actualHash = await argon2Async(storedRecord.algorithm, params);
  return actualHash.length === expectedHash.length && crypto.timingSafeEqual(expectedHash, actualHash);
}

// Vá 2: Tách khóa riêng từng mục đích bằng HKDF (RFC 5869) từ khóa gốc có entropy cao
export function derivePurposeKey(masterKeyBuffer, saltBuffer, contextInfo) {
  if (!Buffer.isBuffer(masterKeyBuffer) || masterKeyBuffer.length < 16) {
    throw new Error("HKDF requires a master key Buffer of at least 16 bytes");
  }
  return Buffer.from(
    crypto.hkdfSync("sha256", masterKeyBuffer, saltBuffer, Buffer.from(contextInfo, "utf8"), 32)
  );
}

// Vá 3: AES-256-GCM với 96-bit nonce ngẫu nhiên duy nhất, AAD cùng metadata keyId
export function encryptAesGcm(plaintext, keyBuffer, keyId, aadContext = {}) {
  if (!Buffer.isBuffer(keyBuffer) || keyBuffer.length !== 32) {
    throw new Error("AES-256-GCM requires a 32-byte key");
  }
  const version = 1;
  const nonce = crypto.randomBytes(12);
  // Đặt ...aadContext trước để ngữ cảnh ngoài không ghi đè metadata bảo vệ bản mã
  const aad = Buffer.from(JSON.stringify({ ...aadContext, algorithm: "aes-256-gcm", version, keyId }), "utf8");

  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);

  return {
    algorithm: "aes-256-gcm",
    version,
    keyId,
    nonce: nonce.toString("base64url"),
    authTag: cipher.getAuthTag().toString("base64url"),
    ciphertext: ciphertext.toString("base64url")
  };
}

export function decryptAesGcm(envelope, keyBuffer, aadContext = {}) {
  if (!Buffer.isBuffer(keyBuffer) || keyBuffer.length !== 32) {
    throw new Error("AES-256-GCM requires a 32-byte key");
  }
  if (
    !envelope ||
    envelope.algorithm !== "aes-256-gcm" ||
    envelope.version !== 1 ||
    typeof envelope.keyId !== "string" ||
    typeof envelope.nonce !== "string" ||
    typeof envelope.authTag !== "string" ||
    typeof envelope.ciphertext !== "string"
  ) {
    throw new Error("Unsupported or malformed ciphertext envelope");
  }
  const nonce = Buffer.from(envelope.nonce, "base64url");
  const authTag = Buffer.from(envelope.authTag, "base64url");
  if (nonce.length !== 12 || authTag.length !== 16) {
    throw new Error("Invalid GCM nonce or authentication tag length");
  }

  const aad = Buffer.from(
    JSON.stringify({ ...aadContext, algorithm: envelope.algorithm, version: envelope.version, keyId: envelope.keyId }),
    "utf8"
  );
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuffer, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  return Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64url")), decipher.final()]).toString("utf8");
}

// Vá 4: Xác minh HMAC-SHA256 hằng thời gian bằng crypto.timingSafeEqual
export function verifyWebhookHmac(payload, providedSigHex, hmacKeyBuffer) {
  if (typeof providedSigHex !== "string" || !/^[0-9a-f]{64}$/i.test(providedSigHex)) return false;
  const expectedBuf = crypto.createHmac("sha256", hmacKeyBuffer).update(payload).digest();
  const actualBuf = Buffer.from(providedSigHex, "hex");
  return expectedBuf.length === actualBuf.length && crypto.timingSafeEqual(expectedBuf, actualBuf);
}

// Vá 5: Sinh token 256-bit bằng CSPRNG của hệ điều hành
export function generateSecureToken() {
  return crypto.randomBytes(32).toString("base64url");
}
```

- **Giải thích thay đổi:**
  - **Băm mật khẩu bằng `Argon2id` (`hashPassword` cùng `verifyPassword`):**
    - Dùng `crypto.argon2` bất đồng bộ (không chặn event loop) đạt chuẩn OWASP (`memory: 19456`, `passes: 2`, `parallelism: 1`), salt ngẫu nhiên 16 byte, hỗ trợ pepper, lưu đủ metadata phục vụ Crypto-Agility và đối chiếu bằng `crypto.timingSafeEqual`.
  - **Tách khóa bằng `HKDF` (`derivePurposeKey`):**
    - Kiểm tra khóa chủ tối thiểu 16 byte và tách khóa mã hóa riêng khỏi khóa ký Webhook theo nhãn `contextInfo`.
  - **Mã hóa `AES-256-GCM` có AAD (`encryptAesGcm` cùng `decryptAesGcm`):**
    - Sinh mới 96-bit `nonce` bằng `crypto.randomBytes(12)` ở mỗi lần mã hóa, đặt `...aadContext` trước metadata để không bị ghi đè `algorithm`/`version`/`keyId`, đồng thời kiểm tra chặt độ dài khóa 32 byte, `nonce` 12 byte, `authTag` 16 byte cùng kiểu chuỗi của `keyId` trước khi giải mã.
  - **Chống Timing Attack cùng CSPRNG (`verifyWebhookHmac` cùng `generateSecureToken`):**
    - Kiểm tra đúng 64 ký tự hex rồi so sánh hằng thời gian bằng `crypto.timingSafeEqual`, và sinh token 256-bit bằng `crypto.randomBytes(32)`.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Thiết kế Crypto-Agility ngay từ đầu bằng cách lưu kèm `algorithm`, `version`, `keyId` trong mọi bản băm cùng bản mã để xoay khóa hoặc nâng cấp thuật toán dần theo từng bản ghi.
  - Gom toàn bộ thao tác mật mã vào một module nội bộ duy nhất đã được kiểm toán thay vì để từng developer tự gọi `createCipheriv` hay `createHash` rải rác trong codebase.
- **Tầng Edge:**
  - Bật TLS 1.3 (`RFC 8446`) có khóa lai hậu lượng tử `X25519MLKEM768` (`RFC 10024`) ở tầng CDN/Reverse Proxy để chống nguy cơ thu thập dữ liệu hôm nay giải mã về sau.
  - Kiểm tra chữ ký `HMAC-SHA256` kèm ngưỡng cửa sổ thời gian `timestamp` (ví dụ tối đa 5 phút) ngay tại API Gateway/Edge để chặn phát lại Webhook cũ.
- **Tầng Hạ tầng:**
  - Dùng [AWS KMS](../../../aws/output/kms/01_tong_quan.md) bảo vệ tập trung khóa chủ (KEK) trong cụm HSM chuẩn FIPS 140-3 Security Level 3, cấp phát Data Key theo mô hình Envelope Encryption và bật xoay khóa tự động hằng năm.
  - Lưu trữ tập trung pepper, khóa HMAC Webhook cùng mật khẩu database trong [AWS Secrets Manager](../../../aws/output/secrets_manager/01_tong_quan.md) có lịch xoay vòng định kỳ thay vì để khóa tĩnh trong tệp cấu hình.
- **Tầng CI/CD:**
  - Chạy Gitleaks cùng TruffleHog trên pre-commit và CI để chặn private key, khóa cứng hoặc pepper bị đẩy nhầm vào lịch sử Git.
  - Thêm Semgrep rule phát hiện sớm `createHash("md5")`, `createHash("sha1")`, `aes-*-ecb`, IV cố định trong `createCipheriv`, dùng `Math.random()` trong module bảo mật cùng so sánh HMAC bằng `===`.

## 7. Checklist kiểm tra

- **Kiểm kê mật mã cùng lộ trình hậu lượng tử (`ASVS 5.0 V11.1`):**
  - Có danh mục quản trị vòng đời khóa, chứng chỉ cùng thuật toán đang dùng và lộ trình chuyển dần sang PQC (`FIPS 203`/`204`/`205`) cho dữ liệu bí mật dài hạn.
- **Thư viện chuẩn cùng Crypto-Agility (`ASVS 5.0 V11.2`):**
  - Toàn bộ thao tác dùng thư viện chuẩn đã kiểm định (`node:crypto`/KMS), đạt tối thiểu 128 bit an toàn, bản mã lưu đủ `keyId`/`version`/`algorithm` và xử lý lỗi giải mã theo nguyên tắc fail-closed.
- **Băm mật khẩu đúng chuẩn (`ASVS 5.0 V6.2`, `V11.4`):**
  - Dùng `Argon2id` (tối thiểu `19456 KiB`, `t = 2`, `p = 1`) với salt ngẫu nhiên tối thiểu 16 byte riêng từng tài khoản (hoặc `scrypt` trên Node.js 22 LTS), cấm `MD5`/`SHA-1`/`SHA-256` trần.
- **Mã hóa đối xứng AEAD an toàn (`ASVS 5.0 V11.3`, `NIST SP 800-38D`):**
  - Chỉ dùng `AES-256-GCM` (hoặc `ChaCha20-Poly1305`) kèm 96-bit nonce ngẫu nhiên duy nhất cho từng lần mã hóa, gắn AAD và xoay khóa trước ngưỡng $2^{32}$ phép mã hóa, cấm `AES-ECB` cùng `AES-CBC` thiếu MAC.
- **Chữ ký số cùng đóng gói khóa bất đối xứng (`ASVS 5.0 V11.2.3`, `V11.3`, `V11.6`, `RFC 8032`):**
  - Dùng `Ed25519`, `ECDSA` (`P-256`/`P-384`) hoặc `RSA-PSS` cho chữ ký số (`V11.6`), dùng `RSA-OAEP` cho đóng gói khóa (`V11.3`) với khóa RSA tối thiểu **`3072` bit** đạt ngưỡng 128-bit theo NIST SP 800-57 (khóa `2048` bit chỉ đạt 112-bit cho tương thích tạm thời), cấm `PKCS#1 v1.5`.
- **HMAC cùng so sánh hằng thời gian (`ASVS 5.0 V11.2`, `V11.4`):**
  - Dùng `HMAC-SHA256` xác thực thông điệp thay cho `SHA256(secret + msg)` và luôn đối chiếu chữ ký bí mật bằng `crypto.timingSafeEqual`.
- **Tách khóa HKDF cùng Envelope Encryption (`ASVS 5.0 V11.1`, `V11.4`, `RFC 5869`):**
  - Dùng `HKDF` tách khóa theo ngữ cảnh `info` từ khóa chủ có entropy cao và dùng Envelope Encryption kết hợp KMS/HSM khi mã hóa dữ liệu dung lượng lớn.
- **Nguồn ngẫu nhiên CSPRNG (`ASVS 5.0 V11.5`):**
  - Mọi token bí mật, salt, nonce cùng khóa đối xứng sinh bằng CSPRNG (`crypto.randomBytes`), cấm `Math.random()` và không dùng UUID tiêu chuẩn thay thế CSPRNG cho token bí mật.

### Tài liệu tham khảo

- [NIST SP 800-38D — Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — Stateless Hash-Based Digital Signature Standard (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869)
- [RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [Node.js Documentation — Crypto Module](https://nodejs.org/api/crypto.html)
- [CWE-208 — Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)
- [CWE-327 — Use of a Broken or Risky Cryptographic Algorithm](https://cwe.mitre.org/data/definitions/327.html)
- [CWE-328 — Use of Weak Hash](https://cwe.mitre.org/data/definitions/328.html)
- [CWE-330 — Use of Insufficiently Random Values](https://cwe.mitre.org/data/definitions/330.html)
- [CWE-916 — Use of Password Hash With Insufficient Computational Effort](https://cwe.mitre.org/data/definitions/916.html)

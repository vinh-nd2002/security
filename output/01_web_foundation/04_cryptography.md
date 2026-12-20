# Nền tảng mật mã

---

## 1. Khái niệm

- **Mật mã ứng dụng (Applied Cryptography)** cung cấp các nguyên thủy toán học nhằm bảo đảm tính bí mật (confidentiality), tính toàn vẹn (integrity), tính xác thực nguồn gốc (authenticity) cùng tính chống chối bỏ (non-repudiation) cho dữ liệu khi truyền tải lẫn khi lưu trữ.
- Lỗi lựa chọn thuật toán lỗi thời, tái sử dụng nonce, quản lý khóa yếu hoặc băm mật khẩu thiếu chi phí tính toán thuộc nhóm `A04:2025 – Cryptographic Failures` trong **OWASP Top 10:2025**, đối chiếu trực tiếp tới **OWASP ASVS 5.0** (`V6.2`, `V11.1`–`V11.6`), các chuẩn `NIST SP 800-38D`, `NIST FIPS 203` (`ML-KEM`), `NIST FIPS 204` (`ML-DSA`), `NIST FIPS 205` (`SLH-DSA`), `RFC 5869`, `RFC 8032` cùng các mã `CWE-208` (chênh lệch thời gian xử lý), `CWE-327` (dùng thuật toán mật mã yếu), `CWE-328` (dùng hàm băm yếu), `CWE-330` (sinh số ngẫu nhiên yếu) và `CWE-916` (băm mật khẩu thiếu chi phí tính toán).
- **Phân biệt bốn khái niệm cốt lõi:**
  - **Encoding (`Base64`, `Base64URL`, `Hex`):**
    - Biến đổi biểu diễn dữ liệu để truyền an toàn trên giao thức văn bản, không dùng khóa bí mật, ai cũng giải mã ngược ngay lập tức nên hoàn toàn không có tác dụng bảo mật.
  - **Hashing (`SHA-256`, `Argon2id`):**
    - Hàm một chiều nén dữ liệu đầu vào bất kỳ thành chuỗi tóm lược độ dài cố định mà không thể giải ngược thành bản gốc.
    - Hàm băm nhanh (`SHA-256`, `SHA-512`) dùng để kiểm tra toàn vẹn tệp, còn lưu trữ mật khẩu bắt buộc dùng hàm băm chậm tốn bộ nhớ (`Argon2id`, `scrypt`).
  - **Encryption (`AES-256-GCM`):**
    - Quá trình hai chiều dùng khóa bí mật chuyển bản rõ (plaintext) thành bản mã (ciphertext) để bảo vệ tính bí mật, chỉ bên nắm khóa hợp lệ mới giải mã lại được.
  - **Signing cùng MAC (`ECDSA`, `Ed25519`, `HMAC-SHA256`):**
    - Xác thực tính toàn vẹn cùng nguồn gốc dữ liệu mà không ẩn nội dung.
    - `HMAC` dùng khóa bí mật chia sẻ đối xứng giữa hai bên, còn chữ ký số (`ECDSA`, `Ed25519`) dùng private key để ký cùng public key để mọi bên thứ ba xác minh độc lập.
- **Nguyên tắc không tự phát minh mật mã:**
  - Tuyệt đối không tự thiết kế thuật toán, tự viết cơ chế padding hay chế độ ghép khối mật mã, luôn sử dụng thư viện chuẩn đã được kiểm định (`node:crypto`, OpenSSL, dịch vụ KMS) theo đúng tham số khuyến nghị (`ASVS 5.0 V11.2`).
- **Hiểu đơn giản là:** Mỗi bài toán mật mã ứng dụng đòi hỏi đúng một loại công cụ chuyên biệt, dùng sai vai trò (như băm mật khẩu bằng `SHA-256` trần hay tái sử dụng IV của `AES-GCM`) khiến dữ liệu mất hoàn toàn khả năng bảo vệ dù chương trình vẫn chạy không báo lỗi.
- **Tác động thực tế:**
  - Khi bảng người dùng bị rò rỉ, mật khẩu băm bằng hàm nhanh bị bẻ khóa hàng loạt trên GPU trong thời gian ngắn (`CWE-916`).
  - Tái sử dụng nonce trong `AES-256-GCM`, dùng `AES-ECB` hoặc so sánh chữ ký HMAC không hằng thời gian cho phép kẻ tấn công giải mã trái phép dữ liệu nhạy cảm hoặc giả mạo webhook hợp lệ (`CWE-327`, `CWE-208`).

## 2. Cơ chế hoạt động

### 2.1 Băm mật khẩu

- Lưu trữ mật khẩu an toàn yêu cầu kết hợp hàm băm chậm tốn bộ nhớ với **Salt** cùng tùy chọn **Pepper** theo **OWASP Password Storage Cheat Sheet** (`ASVS 5.0 V6.2`, `V11.4`).
- **Salt cùng Pepper:**
  - **Salt:**
    - Chuỗi ngẫu nhiên tối thiểu 16 byte sinh riêng cho từng tài khoản bằng CSPRNG (`crypto.randomBytes(16)`), lưu công khai kèm bản băm để chặn rainbow table và khiến hai tài khoản dùng chung mật khẩu vẫn cho ra hai chuỗi băm khác nhau.
  - **Pepper:**
    - Chuỗi bí mật ở cấp ứng dụng lưu tách biệt hoàn toàn khỏi database (trong HSM/KMS hoặc Secrets Manager), đưa vào tham số `secret` của Argon2 hoặc tính HMAC trước khi băm để ngay cả khi bảng người dùng bị sao chép thì kẻ tấn công vẫn không thể bẻ khóa ngoại tuyến nếu chưa chiếm được lớp quản lý secret.
- **Thứ tự ưu tiên thuật toán theo OWASP Password Storage Cheat Sheet:**
  1. **`Argon2id` (Ưu tiên số 1):**
     - Kết hợp khả năng chống tấn công phần cứng GPU/ASIC nhờ tiêu thụ bộ nhớ lớn với khả năng chống side-channel.
     - Cấu hình tối thiểu theo OWASP: bộ nhớ `m = 19456 KiB` (19 MiB), số vòng `t = 2` (`passes`), độ song song `p = 1` (`parallelism`).
     - Từ **Node.js v24.7.0**, module `node:crypto` hỗ trợ gốc `crypto.argon2()` cùng `crypto.argon2Sync()` không cần cài gói ngoài.
     - Trên hệ thống đang chạy **Node.js 22 LTS**, dùng gói native `argon2` đã kiểm định hoặc sử dụng `crypto.scrypt` tích hợp sẵn.
  2. **`scrypt` (Ưu tiên số 2 khi không dùng được `Argon2id`):**
     - Tích hợp sẵn trong `node:crypto`, cấu hình tối thiểu là $N = 2^{17}, r = 8, p = 1$ (tiêu thụ 128 MiB RAM, cần cấu hình tùy chọn `maxmem` tương ứng trong Node.js).
  3. **`bcrypt` (Duy trì tương thích hệ thống cũ):**
     - Đặt work factor tối thiểu là `10` (thường dùng `12`).
     - Cảnh báo quan trọng: `bcrypt` tự động cắt bỏ phần mật khẩu vượt quá **72 byte**, dễ gây bất nhất khi áp dụng passphrase dài theo `NIST SP 800-63-4`.
  4. **`PBKDF2` (Chỉ dùng khi bắt buộc tuân thủ chứng nhận FIPS-140):**
     - Tối thiểu `600,000` vòng lặp với `PBKDF2-HMAC-SHA256` hoặc tối thiểu `220,000` vòng lặp với `PBKDF2-HMAC-SHA512`.
- Cấm tuyệt đối dùng `MD5`, `SHA-1`, `SHA-256` hoặc `SHA-512` trần để lưu mật khẩu vì tốc độ thực thi quá nhanh trên GPU (`CWE-328`, `CWE-916`).

### 2.2 Mã hóa đối xứng

- **Mã hóa đối xứng** dùng chung một khóa bí mật cho cả thao tác mã hóa lẫn giải mã, phù hợp bảo vệ dữ liệu dung lượng lớn với tốc độ cao (`ASVS 5.0 V11.3`).
- **Chuẩn AEAD với `AES-256-GCM` (`NIST SP 800-38D`):**
  - Cung cấp đồng thời tính bí mật (mã hóa) lẫn tính toàn vẹn xác thực (Authenticated Encryption with Associated Data) trong một bước duy nhất:
    - **Khóa 256-bit:**
      - Sinh từ CSPRNG hoặc KMS để đạt độ an toàn mã hóa đối xứng chuẩn công nghiệp.
    - **Nonce / IV 96-bit (12 byte):**
      - Bắt buộc duy nhất tuyệt đối cho từng phép mã hóa dùng cùng một khóa (`crypto.randomBytes(12)`), lưu công khai kèm ciphertext.
    - **Auth Tag 128-bit (16 byte):**
      - Mã xác thực toàn vẹn đầu ra, bắt buộc kiểm tra hợp lệ trước khi trả bản rõ.
    - **AAD (Additional Authenticated Data):**
      - Dữ liệu ngữ cảnh không mã hóa (như `tenantId`, `recordId`, `keyId`, `version`) được đưa vào tính Auth Tag nhằm ngăn kẻ tấn công tráo bản mã của bản ghi này sang bản ghi khác.
  - **Giới hạn vòng đời khóa theo `NIST SP 800-38D`:**
    - Với nonce 96-bit sinh ngẫu nhiên, giới hạn an toàn tối đa là $2^{32}$ phép mã hóa trên cùng một khóa để giữ xác suất trùng lặp nonce ở mức cực thấp.
    - Phải xoay khóa trước ngưỡng này hoặc dùng khóa DEK riêng cho từng bản ghi thông qua Envelope Encryption hoặc `HKDF`.
- **Các chế độ bị cấm (`CWE-327`):**
  - **`AES-ECB`:**
    - Mã hóa độc lập từng khối 16 byte giống nhau ra bản mã giống nhau, làm lộ hoàn toàn quy luật dữ liệu gốc.
  - **`AES-CBC` không có MAC:**
    - Dễ bị khai thác **Padding Oracle Attack** cho phép giải mã toàn bộ bản rõ thông qua phản hồi lỗi padding mà không cần khóa.

### 2.3 Mật mã bất đối xứng

- **Mật mã bất đối xứng** sử dụng cặp khóa tách biệt (`private key` giữ kín, `public key` công khai) phục vụ chữ ký số cùng xác thực khóa công khai (`ASVS 5.0 V11.6` — Public Key Cryptography) và đóng gói khóa (key wrapping — `ASVS 5.0 V11.3`), không dùng mã hóa trực tiếp dữ liệu lớn.
- **Thuật toán chữ ký số khuyến nghị:**
  - **`Ed25519` (`RFC 8032`):**
    - Tốc độ nhanh, kích thước khóa nhỏ gọn (32 byte), quá trình ký mang tính tất định (deterministic) nên tránh được rủi ro lộ private key do lỗi bộ sinh số ngẫu nhiên khi ký.
  - **`ECDSA` (`P-256` / `P-384`):**
    - Hỗ trợ rộng rãi trong chuẩn JWT (`ES256`, `ES384`), chứng chỉ TLS cùng các thiết bị HSM đạt chuẩn FIPS.
  - **`RSA-PSS`:**
    - Lược đồ chữ ký RSA hiện đại sử dụng padding xác suất an toàn, bắt buộc độ dài khóa tối thiểu **`3072` bit** để đạt ngưỡng an toàn 128-bit theo **NIST SP 800-57** cùng **OWASP ASVS 5.0 `V11.2.3`** (khóa `2048` bit chỉ đạt 112-bit, chỉ giữ tạm cho tương thích hệ thống cũ).
- **Đóng gói khóa (Key Wrapping):**
  - Chỉ sử dụng **`RSA-OAEP`** (kèm hàm băm `SHA-256`) với khóa tối thiểu **`3072` bit** để đạt mức an toàn 128-bit (`2048` bit chỉ đạt 112-bit cho tương thích ngắn hạn).
  - Cấm tuyệt đối lược đồ mã hóa cũ **`PKCS#1 v1.5`** do dễ bị tấn công Bleichenbacher padding oracle (`CWE-327`).

### 2.4 Mã xác thực HMAC

- **`HMAC-SHA256`** là mã xác thực thông điệp dùng khóa đối xứng, ứng dụng phổ biến để xác minh tính toàn vẹn của Webhook, yêu cầu gọi API nội bộ cùng cookie có chữ ký (`ASVS 5.0 V11.4`).
- **Lý do dùng HMAC thay vì `SHA256(secret + message)`:**
  - Các hàm băm họ Merkle-Damgård như `SHA-256` dễ dính **Length Extension Attack**, cho phép bên không biết `secret` vẫn nối thêm dữ liệu vào cuối `message` rồi tính được hash hợp lệ.
  - Cấu trúc băm lồng hai lớp của `HMAC` loại bỏ hoàn toàn lỗ hổng nối dài thông điệp này.
- **So sánh hằng thời gian (`CWE-208`):**
  - Luôn đối chiếu hai buffer chữ ký đã chuẩn hóa độ dài bằng **`crypto.timingSafeEqual(expectedBuf, actualBuf)`**, không dùng `===` vì toán tử chuỗi dừng sớm tại byte khác nhau đầu tiên.

### 2.5 Dẫn xuất khóa HKDF

- **HKDF (`RFC 5869`)** là hàm dẫn xuất khóa dựa trên HMAC gồm hai pha nối tiếp:
  - **Extract:**
    - Gom độ ngẫu nhiên từ vật liệu khóa gốc (Input Keying Material) kết hợp `salt` để tạo khóa giả ngẫu nhiên đồng đều (`PRK`).
  - **Expand:**
    - Sinh ra một hoặc nhiều khóa con độc lập dựa trên chuỗi ngữ cảnh **`info`** (ví dụ `"pii-encryption-v1"` tách riêng khỏi `"webhook-signing-v1"`), ngăn việc tái sử dụng cùng một khóa cho hai thuật toán khác nhau.
- **Ranh giới áp dụng:**
  - HKDF chỉ dành cho khóa gốc đã có entropy mật mã cao (tối thiểu 128–256 bit), tuyệt đối không dùng HKDF thay cho `Argon2id`/`scrypt` để băm mật khẩu người dùng.

### 2.6 Envelope Encryption

- Trong hệ thống thực tế, gửi trực tiếp hàng megabyte dữ liệu qua mạng tới KMS gây chậm trễ lớn và đụng giới hạn kích thước API (ví dụ 4 KiB của AWS KMS `Encrypt`).
- **Envelope Encryption** giải quyết bằng kiến trúc hai lớp khóa:
  - **KEK (Key Encryption Key / Master Key):**
    - Lưu vĩnh viễn bên trong cụm phần cứng HSM của KMS, không bao giờ xuất ra ngoài dưới dạng văn bản thuần.
  - **DEK (Data Encryption Key):**
    - Khóa `AES-256` sinh riêng bởi KMS gồm bản rõ tạm thời dùng mã hóa dữ liệu cục bộ bằng `AES-256-GCM` kèm bản mã hóa (**Encrypted DEK**).
  - Sau khi mã hóa xong, ứng dụng hủy ngay Plaintext DEK khỏi RAM rồi lưu **Encrypted DEK** đi kèm `Ciphertext`, `Nonce`, `Auth Tag` cùng `keyId` trong database.

```mermaid
flowchart LR
    subgraph AppZone["Trusted App Zone (Backend Service)"]
        Plain["Plaintext Data<br/>(PII / Secret Payload)"]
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

- **Nguy cơ Harvest Now Decrypt Later (HNDL):**
  - Dữ liệu mã hóa có giá trị bảo mật kéo dài nhiều năm (hồ sơ tài chính, y tế, bí mật kinh doanh) có thể bị thu thập ngay từ hiện tại để chờ máy tính lượng tử đủ năng lực phá vỡ các thuật toán trao đổi khóa bất đối xứng cổ điển (`RSA`, `ECDH`).
- **Ba chuẩn Post-Quantum Cryptography (PQC) chính thức của NIST:**
  - **`NIST FIPS 203` (`ML-KEM`):**
    - Cơ chế đóng gói khóa dựa trên mạng lưới (Module-Lattice), được tích hợp ngay vào trao đổi khóa lai `X25519MLKEM768` của TLS 1.3 theo `RFC 10024` (đã trình bày ở `01_http.md`).
  - **`NIST FIPS 204` (`ML-DSA`):**
    - Chuẩn chữ ký số hậu lượng tử ưu tiên dựa trên mạng lưới.
  - **`NIST FIPS 205` (`SLH-DSA`):**
    - Chuẩn chữ ký số phi trạng thái dựa hoàn toàn trên hàm băm, đóng vai trò lớp dự phòng độc lập về cơ sở toán học.
- **Nguyên tắc Crypto-Agility (`ASVS 5.0 V11.1`, `V11.2`):**
  - Mọi dữ liệu mã hóa cùng bản băm mật khẩu bắt buộc lưu kèm siêu dữ liệu tự mô tả gồm `keyId`, `version` cùng `algorithm`, giúp đội phát triển nâng cấp sang thuật toán mới và xoay khóa dần dần mà không cần ngắt dịch vụ hay ghi cứng giả định về độ dài khóa.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Dịch vụ cục bộ lưu mật khẩu bằng `SHA-256` không salt, dùng IV cố định toàn byte `0` cho `AES-256-GCM`, kiểm tra chữ ký webhook bằng toán tử `===` và sinh token đặt lại mật khẩu từ `Math.random()`.
- **Trình tự phân tích rủi ro trên môi trường cục bộ:**
  1. **Dò ngược mật khẩu băm bằng `SHA-256` không salt (`CWE-328`, `CWE-916`):**
     - Hai tài khoản có mật khẩu trùng nhau sinh ra hai chuỗi `SHA-256` y hệt nhau trong bảng người dùng.
     - Trên phần cứng GPU phổ thông, tốc độ thử `SHA-256` đạt hàng tỷ lượt mỗi giây nên từ điển mật khẩu lộ bị đối chiếu xong gần như tức thì, trái ngược hoàn toàn với `Argon2id` vốn ép mỗi lần thử phải cấp phát 19 MiB RAM.
  2. **Tái sử dụng Nonce trong `AES-256-GCM` (`CWE-327`):**
     - `AES-GCM` sinh dòng khóa $K_s$ từ cặp `(Key, Nonce)` rồi mã hóa bản rõ theo phép $C = P \oplus K_s$.
     - Khi mã hóa hai bản tin $P_1, P_2$ bằng cùng một `Key` cùng một `Nonce` (ví dụ `Buffer.alloc(12, 0)`), phép XOR hai bản mã loại bỏ hoàn toàn dòng khóa: $C_1 \oplus C_2 = (P_1 \oplus K_s) \oplus (P_2 \oplus K_s) = P_1 \oplus P_2$, làm lộ cấu trúc bản rõ qua kỹ thuật crib-dragging.
     - Nghiêm trọng hơn, chỉ cần hai bản mã dùng chung một nonce GCM, kẻ tấn công giải được đa thức trên trường hữu hạn để khôi phục khóa xác thực **GHASH** ($H$), từ đó tự tạo Auth Tag hợp lệ cho bản mã giả mạo tùy ý dưới khóa đó.
  3. **Timing Attack khi so sánh HMAC bằng `===` (`CWE-208`):**
     - Toán tử `===` dừng kiểm tra ngay tại ký tự đầu tiên không khớp, tạo độ chênh lệch thời gian cỡ nano giây tỉ lệ thuận với số byte khớp ở đầu chuỗi.
     - Qua phân tích thống kê hàng nghìn yêu cầu trên mạng nội bộ độ trễ thấp (`127.0.0.1`), bên tấn công có thể dò từng byte chữ ký đúng cho đến khi ghép đủ chữ ký hợp lệ.
  4. **Dự đoán token sinh từ `Math.random()` (`CWE-330`):**
     - `Math.random()` dùng bộ sinh giả ngẫu nhiên `xorshift128+` tối ưu cho tốc độ chứ không phải bảo mật.
     - Sau khi quan sát một vài đầu ra liên tiếp sinh bởi cùng tiến trình Node.js, trạng thái nội bộ có thể bị suy ngược để tính trước mã phiên hoặc token đặt lại mật khẩu của người dùng kế tiếp.
- **Kỹ thuật vượt bộ lọc yếu:**
  - **Dùng `SHA256(secret + message)` thay cho `HMAC-SHA256`:**
    - Phép nối chuỗi trực tiếp trên hàm băm Merkle-Damgård vẫn tồn tại nguy cơ Length Extension Attack cho phép nối thêm tham số phía sau payload mà không cần biết `secret`.
  - **Chỉ đổi sang `AES-256-GCM` nhưng dùng IV lấy từ timestamp hoặc biến đếm không bền vững:**
    - Hai request xử lý trong cùng một mili giây hoặc sau khi tiến trình khởi động lại sẽ tạo ra hai nonce trùng nhau, phá vỡ hoàn toàn tính bảo mật lẫn toàn vẹn của GCM.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — `node:crypto`):**

```javascript
import crypto from "node:crypto";

const STATIC_IV = Buffer.alloc(12, 0);

// Lỗi 1: Băm mật khẩu bằng SHA-256 trần không salt (CWE-328, CWE-916)
export function hashPasswordInsecure(password) {
  return crypto.createHash("sha256").update(password).digest("hex");
}

// Lỗi 2: Tái sử dụng IV cố định toàn số 0 trong AES-256-GCM và thiếu AAD (CWE-327)
export function encryptSecretInsecure(plaintext, keyBuffer) {
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, STATIC_IV);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    iv: STATIC_IV.toString("base64url"),
    authTag: authTag.toString("base64url"),
    ciphertext: ciphertext.toString("base64url")
  };
}

// Lỗi 3: So sánh chữ ký HMAC bằng toán tử === không hằng thời gian (CWE-208)
export function verifyWebhookInsecure(payload, providedSigHex, secret) {
  const expectedSigHex = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("hex");
  return providedSigHex === expectedSigHex;
}

// Lỗi 4: Sinh token bảo mật bằng Math.random() có thể dự đoán (CWE-330)
export function generateTokenInsecure() {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}
```

- **Nguyên nhân gây lỗi:**
  - Hàm `hashPasswordInsecure` dùng `SHA-256` không có salt và không có chi phí bộ nhớ/vòng lặp, khiến mật khẩu dễ bị đối chiếu rainbow table cùng dò ngược tốc độ cao trên GPU.
  - Hàm `encryptSecretInsecure` cố định `STATIC_IV = Buffer.alloc(12, 0)` cho mọi phép mã hóa `AES-256-GCM`, chắc chắn gây tái sử dụng nonce làm lộ $P_1 \oplus P_2$ lẫn khóa GHASH, đồng thời không gắn AAD cùng siêu dữ liệu `keyId`.
  - Hàm `verifyWebhookInsecure` dùng `===` gây chênh lệch thời gian xử lý giữa tiền tố đúng với tiền tố sai.
  - Hàm `generateTokenInsecure` phụ thuộc hoàn toàn vào `Math.random()` thay vì nguồn CSPRNG của hệ điều hành.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — dùng `crypto.argon2` gốc từ Node.js v24.7.0+):**

```javascript
import crypto from "node:crypto";
import { promisify } from "node:util";

const argon2Async = promisify(crypto.argon2);

// Tham số Argon2id tối thiểu theo OWASP Password Storage Cheat Sheet
// Lưu ý: Trên Node.js 22 LTS (chưa có crypto.argon2), dùng gói `argon2` hoặc `crypto.scrypt` (N=131072, r=8, p=1)
const ARGON2_DEFAULTS = {
  algorithm: "argon2id",
  memory: 19456,
  passes: 2,
  parallelism: 1,
  tagLength: 32
};

export async function hashPassword(password, pepperBuffer) {
  const nonce = crypto.randomBytes(16);
  const params = {
    message: password,
    nonce,
    memory: ARGON2_DEFAULTS.memory,
    passes: ARGON2_DEFAULTS.passes,
    parallelism: ARGON2_DEFAULTS.parallelism,
    tagLength: ARGON2_DEFAULTS.tagLength
  };
  if (pepperBuffer) {
    params.secret = pepperBuffer;
  }

  const derived = await argon2Async(ARGON2_DEFAULTS.algorithm, params);
  return {
    algorithm: ARGON2_DEFAULTS.algorithm,
    version: 1,
    memory: ARGON2_DEFAULTS.memory,
    passes: ARGON2_DEFAULTS.passes,
    parallelism: ARGON2_DEFAULTS.parallelism,
    tagLength: ARGON2_DEFAULTS.tagLength,
    nonce: nonce.toString("base64url"),
    hash: derived.toString("base64url")
  };
}

export async function verifyPassword(storedRecord, candidatePassword, pepperBuffer) {
  if (
    !storedRecord ||
    storedRecord.algorithm !== "argon2id" ||
    typeof storedRecord.nonce !== "string" ||
    typeof storedRecord.hash !== "string" ||
    !Number.isInteger(storedRecord.memory) ||
    storedRecord.memory <= 0 ||
    !Number.isInteger(storedRecord.passes) ||
    storedRecord.passes <= 0 ||
    !Number.isInteger(storedRecord.parallelism) ||
    storedRecord.parallelism <= 0 ||
    !Number.isInteger(storedRecord.tagLength) ||
    storedRecord.tagLength <= 0
  ) {
    return false;
  }

  const nonce = Buffer.from(storedRecord.nonce, "base64url");
  const expectedHash = Buffer.from(storedRecord.hash, "base64url");
  if (nonce.length < 16 || expectedHash.length !== storedRecord.tagLength) {
    return false;
  }

  const params = {
    message: candidatePassword,
    nonce,
    memory: storedRecord.memory,
    passes: storedRecord.passes,
    parallelism: storedRecord.parallelism,
    tagLength: storedRecord.tagLength
  };
  if (pepperBuffer) {
    params.secret = pepperBuffer;
  }

  const actualHash = await argon2Async(storedRecord.algorithm, params);
  if (actualHash.length !== expectedHash.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedHash, actualHash);
}

// Dẫn xuất khóa chuyên biệt theo ngữ cảnh bằng HKDF (RFC 5869) từ khóa gốc có entropy cao
export function derivePurposeKey(masterKeyBuffer, saltBuffer, contextInfo) {
  if (!Buffer.isBuffer(masterKeyBuffer) || masterKeyBuffer.length < 16) {
    throw new Error("HKDF requires a master key Buffer of at least 16 bytes");
  }
  const derived = crypto.hkdfSync(
    "sha256",
    masterKeyBuffer,
    saltBuffer,
    Buffer.from(contextInfo, "utf8"),
    32
  );
  return Buffer.from(derived);
}

// Mã hóa AEAD bằng AES-256-GCM kèm 96-bit nonce ngẫu nhiên duy nhất, AAD và siêu dữ liệu keyId
export function encryptAesGcm(plaintext, keyBuffer, keyId, aadContext = {}) {
  if (!Buffer.isBuffer(keyBuffer) || keyBuffer.length !== 32) {
    throw new Error("AES-256-GCM requires a 32-byte key");
  }
  const version = 1;
  const nonce = crypto.randomBytes(12);
  // Đặt ...aadContext trước để ngữ cảnh ngoài không thể ghi đè metadata định danh bản mã
  const aad = Buffer.from(
    JSON.stringify({ ...aadContext, algorithm: "aes-256-gcm", version, keyId }),
    "utf8"
  );

  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, nonce, {
    authTagLength: 16
  });
  cipher.setAAD(aad);

  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    algorithm: "aes-256-gcm",
    version,
    keyId,
    nonce: nonce.toString("base64url"),
    authTag: authTag.toString("base64url"),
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
  const ciphertext = Buffer.from(envelope.ciphertext, "base64url");
  const aad = Buffer.from(
    JSON.stringify({
      ...aadContext,
      algorithm: envelope.algorithm,
      version: envelope.version,
      keyId: envelope.keyId
    }),
    "utf8"
  );

  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuffer, nonce, {
    authTagLength: 16
  });
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

// Xác minh HMAC-SHA256 bằng hàm so sánh hằng thời gian timingSafeEqual
export function verifyWebhookHmac(payload, providedSigHex, hmacKeyBuffer) {
  if (typeof providedSigHex !== "string" || !/^[0-9a-f]{64}$/i.test(providedSigHex)) {
    return false;
  }
  const expectedBuf = crypto.createHmac("sha256", hmacKeyBuffer).update(payload).digest();
  const actualBuf = Buffer.from(providedSigHex, "hex");
  if (expectedBuf.length !== actualBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

// Sinh token 256-bit bằng CSPRNG của hệ điều hành
export function generateSecureToken() {
  return crypto.randomBytes(32).toString("base64url");
}
```

- **Giải thích thay đổi:**
  - Hàm `hashPassword` cùng `verifyPassword` sử dụng `crypto.argon2` (phiên bản `argon2id` bất đồng bộ để không khóa event loop) theo đúng ngưỡng tối thiểu OWASP (`memory: 19456`, `passes: 2`, `parallelism: 1`), salt ngẫu nhiên 16 byte, hỗ trợ tùy chọn `pepper`, lưu cấu trúc tự mô tả phục vụ Crypto-Agility và đối chiếu bằng `crypto.timingSafeEqual`.
  - Hàm `derivePurposeKey` dùng `crypto.hkdfSync` tách biệt khóa mã hóa dữ liệu khỏi khóa ký webhook theo chuỗi ngữ cảnh `contextInfo`.
  - Hàm `encryptAesGcm` sinh mới 96-bit `nonce` bằng `crypto.randomBytes(12)` ở mỗi lần gọi, ràng buộc `keyId`, `version` cùng ngữ cảnh bản ghi (`tenantId`, `recordId`) vào `AAD` và xác thực toàn vẹn 128-bit `authTag` trong `decryptAesGcm`.
  - Hàm `verifyWebhookHmac` kiểm tra định dạng hex hợp lệ, xác nhận đồng nhất độ dài buffer rồi so sánh hằng thời gian bằng `crypto.timingSafeEqual`, còn `generateSecureToken` sinh 256 bit entropy bằng `crypto.randomBytes(32)`.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Triển khai Crypto-Agility ngay từ thiết kế schema lưu trữ bằng cách gắn rõ `algorithm`, `version`, `keyId` trong mọi bản băm cùng bản mã, cho phép xoay vòng khóa hoặc nâng cấp thuật toán theo từng bản ghi mà không gây gián đoạn.
  - Chuẩn hóa toàn bộ thao tác mật mã qua một module nội bộ duy nhất đã được kiểm toán thay vì để từng developer tự gọi `createCipheriv` hay `createHash` rải rác khắp codebase.
- **Tầng Edge:**
  - Bật TLS 1.3 (`RFC 8446`) kết hợp cơ chế thỏa thuận khóa lai hậu lượng tử `X25519MLKEM768` (`RFC 10024`) ở tầng CDN/Reverse Proxy để bảo vệ dữ liệu đang truyền trước nguy cơ thu thập giải mã về sau.
  - Kiểm tra chữ ký `HMAC-SHA256` kèm ngưỡng cửa sổ thời gian `timestamp` (ví dụ tối đa 5 phút) ngay ở lớp API Gateway/Edge để chặn tấn công phát lại webhook.
- **Tầng Hạ tầng:**
  - Dùng [AWS KMS](../../../aws/output/kms/01_tong_quan.md) quản lý tập trung khóa chủ (KEK) bên trong cụm HSM đạt chuẩn FIPS 140-3 Security Level 3, cấp phát Data Key theo mô hình Envelope Encryption cùng bật xoay khóa tự động hằng năm.
  - Lưu trữ tập trung pepper, khóa HMAC webhook cùng mật khẩu database trong [AWS Secrets Manager](../../../aws/output/secrets_manager/01_tong_quan.md) với chính sách xoay vòng định kỳ thay vì để khóa tĩnh trong biến môi trường hoặc tệp cấu hình.
- **Tầng CI/CD:**
  - Chạy Gitleaks cùng TruffleHog trên pre-commit và CI để chặn tuyệt đối private key, chuỗi khóa cứng hoặc pepper bị đẩy nhầm vào lịch sử Git.
  - Bổ sung bộ Semgrep rule phát hiện sớm `createHash("md5")`, `createHash("sha1")`, `aes-*-ecb`, IV cố định trong `createCipheriv`, sử dụng `Math.random()` trong module bảo mật cùng so sánh chữ ký HMAC bằng `===`.

## 7. Checklist kiểm tra

- **Kiểm kê mật mã cùng lộ trình hậu lượng tử (`ASVS 5.0 V11.1`):**
  - Có danh mục quản lý vòng đời khóa, chứng chỉ, thuật toán đang dùng và kế hoạch di chuyển sang các chuẩn PQC (`FIPS 203`/`204`/`205`) cho dữ liệu có tuổi thọ bí mật dài.
- **Thư viện chuẩn cùng Crypto-Agility (`ASVS 5.0 V11.2`):**
  - Toàn bộ thao tác dùng thư viện chuẩn đã kiểm định (`node:crypto`/KMS), đạt tối thiểu 128 bit an toàn, bản mã lưu đủ `keyId`/`version`/`algorithm` và xử lý lỗi giải mã theo cơ chế fail-closed.
- **Băm mật khẩu đúng chuẩn (`ASVS 5.0 V6.2`, `V11.4`):**
  - Dùng `Argon2id` (tối thiểu `19456 KiB`, `t = 2`, `p = 1`) với salt ngẫu nhiên tối thiểu 16 byte riêng từng tài khoản (hoặc `scrypt` trên Node.js 22 LTS), tuyệt đối không dùng `MD5`/`SHA-1`/`SHA-256` trần.
- **Mã hóa đối xứng AEAD an toàn (`ASVS 5.0 V11.3`, `NIST SP 800-38D`):**
  - Chỉ dùng `AES-256-GCM` (hoặc `ChaCha20-Poly1305`) kèm 96-bit nonce ngẫu nhiên duy nhất mỗi lần mã hóa, gắn AAD và xoay khóa trước ngưỡng $2^{32}$ phép mã hóa, cấm `AES-ECB` cùng `AES-CBC` thiếu MAC.
- **Chữ ký số cùng đóng gói khóa bất đối xứng (`ASVS 5.0 V11.2.3`, `V11.3`, `V11.6`, `RFC 8032`):**
  - Dùng `Ed25519`, `ECDSA` (`P-256`/`P-384`) hoặc `RSA-PSS` cho chữ ký số cùng xác thực khóa công khai (`V11.6`), dùng `RSA-OAEP` cho đóng gói khóa (`V11.3`) với khóa RSA tối thiểu **`3072` bit** để đạt ngưỡng 128-bit an toàn theo NIST SP 800-57 (khóa `2048` bit chỉ đạt 112-bit cho tương thích hệ thống cũ), cấm `PKCS#1 v1.5`.
- **HMAC cùng so sánh hằng thời gian (`ASVS 5.0 V11.2`, `V11.4`):**
  - Dùng `HMAC-SHA256` cho xác thực thông điệp thay cho `SHA256(secret + msg)` và luôn đối chiếu chữ ký bí mật qua `crypto.timingSafeEqual`.
- **Tách khóa HKDF cùng Envelope Encryption (`ASVS 5.0 V11.1`, `V11.4`, `RFC 5869`):**
  - Dùng `HKDF` tách khóa theo ngữ cảnh `info` từ master key có entropy cao và dùng Envelope Encryption kết hợp KMS/HSM khi bảo vệ dữ liệu lớn.
- **Nguồn ngẫu nhiên CSPRNG (`ASVS 5.0 V11.5`):**
  - Mọi token bí mật, salt, nonce cùng khóa đối xứng đều sinh bằng CSPRNG (`crypto.randomBytes`), tuyệt đối cấm `Math.random()` và không dùng UUID tiêu chuẩn thay thế CSPRNG cho token bí mật.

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

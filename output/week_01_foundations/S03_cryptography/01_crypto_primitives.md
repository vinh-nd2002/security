# Nguyên thủy mật mã ứng dụng

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Mật mã ứng dụng cung cấp bốn nhóm công cụ toán học độc lập — `Encoding`, `Hashing`, `Encryption` và `MAC` hoặc `Digital Signature` — mỗi nhóm giải quyết đúng một bài toán khác nhau về định dạng, dấu vân tay, bí mật hoặc xác thực nguồn gửi.
- **Lý do sự cố mật mã vẫn xảy ra trong ứng dụng hiện đại:**
  - Phần lớn lỗ hổng mật mã không đến từ việc thuật toán chuẩn như `AES` hay `SHA-256` bị bẻ gãy về toán học.
  - Rủi ro phát sinh do lập trình viên nhầm lẫn giữa bốn nhóm công cụ (dùng `Base64` để che bí mật, dùng `SHA-256` trần làm xác thực nguồn gửi) hoặc cấu hình sai chế độ (`AES-ECB`, tái sử dụng `nonce`, so sánh chữ ký bằng `===`).
- **Giải thích các thuật ngữ nền tảng khi xuất hiện lần đầu:**
  - **Encoding** *(mã hóa định dạng)*:
    - Biến đổi chuỗi byte sang tập ký tự an toàn để truyền tải qua HTTP hoặc JSON mà không dùng khóa bí mật, nên bất kỳ ai cũng khôi phục nguyên bản ngay lập tức.
  - **Hashing** *(hàm băm mật mã)*:
    - Nén dữ liệu độ dài bất kỳ thành dấu vân tay cố định (ví dụ 256 bit) theo đúng một chiều, không thể giải ngược lại dữ liệu gốc.
  - **Avalanche Effect** *(hiệu ứng tuyết lở)*:
    - Đặc tính của hàm băm tốt khiến việc đổi đúng 1 bit ở đầu vào làm đảo ngẫu nhiên xấp xỉ 50% số bit đầu ra, ngăn suy đoán sự tương đồng giữa hai tệp.
  - **Symmetric Encryption** *(mã hóa đối xứng)*:
    - Dùng chung duy nhất một khóa bí mật cho cả bước mã hóa lẫn bước giải mã, đạt tốc độ rất cao cho tệp lớn.
  - **Asymmetric Encryption** *(mã hóa bất đối xứng)*:
    - Tách cặp khóa gồm `Public Key` công bố rộng rãi và `Private Key` cất kín, giải quyết bài toán trao đổi khóa qua mạng mở và tạo chữ ký số.
  - **AEAD** *(Authenticated Encryption with Associated Data)*:
    - Chế độ mã hóa hiện đại kết hợp bảo vệ bí mật với **Auth Tag** *(thẻ xác thực toàn vẹn 16 byte)* và **AAD** *(Additional Authenticated Data — dữ liệu ngữ cảnh đi kèm được bảo vệ toàn vẹn nhưng không mã hóa)*.
  - **Nonce** *(Number used once)* cùng **IV** *(Initialization Vector)*:
    - Chuỗi khởi tạo công khai sinh mới mỗi lần mã hóa để cùng một bản rõ luôn tạo bản mã khác nhau.
  - **Length Extension Attack** *(tấn công nối dài)*:
    - Lỗi khai thác cấu trúc khối nối tiếp Merkle-Damgard của `SHA-256`/`SHA-512` khi ứng dụng tự viết `SHA256(secret + message)`, cho phép kẻ tấn công nối thêm dữ liệu hợp lệ mà không biết `secret`.
  - **HMAC** *(Hash-based Message Authentication Code)*:
    - Cơ chế tính mã xác thực bằng cách băm lồng hai lớp có đệm khóa theo `RFC 2104`, miễn nhiễm hoàn toàn với `Length Extension Attack`.
  - **Constant-Time Comparison** *(so sánh thời gian hằng số)*:
    - Thuật toán duyệt đủ mọi byte trước khi trả kết quả để thời gian chạy không tiết lộ vị trí byte sai đầu tiên.
  - **ECDHE** *(Elliptic-Curve Diffie-Hellman Ephemeral)* cùng **Forward Secrecy** *(tính bí mật chuyển tiếp)*:
    - Giao thức thỏa thuận khóa phiên tạm thời qua kênh công khai rồi hủy ngay khóa tạm sau phiên, bảo đảm lưu lượng cũ không bị giải mã kể cả khi khóa dài hạn bị lộ sau này.
  - **Digital Signature** *(chữ ký số)*:
    - Dùng `Private Key` ký trên bản băm thông điệp để mọi bên giữ `Public Key` đều xác minh được nguồn phát hành mà không thể tự giả mạo chữ ký (**Non-repudiation** — tính chống chối bỏ).
- **Đối chiếu bốn công cụ bằng dữ liệu thật trên `DocShare` (`doc:1042:secret`):**

| Công cụ | Thuật toán mẫu | Cần khóa | Đảo ngược được | Kết quả thực tế trên `doc:1042:secret` | Bài toán giải quyết trên `DocShare` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Encoding` | `Base64` | Không | Có (bất kỳ ai) | `ZG9jOjEwNDI6c2VjcmV0` | Đính kèm tệp nhị phân vào JSON API |
| `Hashing` | `SHA-256` | Không | Không | `a7b7c454f89d2f5a...476a2b83946a6d23` | Tạo checksum kiểm tra tệp tải lên không hỏng |
| `Encryption` | `AES-256-GCM` | Có (32 byte) | Có (chỉ chủ khóa) | `ct: a060cf64...fe1`, `tag: ff88b206...57d3` | Giữ bí mật và toàn vẹn ghi chú nội bộ |
| `MAC` | `HMAC-SHA256` | Có (khóa chung) | Không | `d746089df3da7a4a...bf370d0802ed6e1` | Xác thực gói webhook giữa hai dịch vụ |

- **Ví dụ thực tế trên `DocShare`:**
  - Nếu kỹ sư lưu khóa API tích hợp bằng `Base64` trong bảng `settings` vì nghĩ chuỗi ký tự đã biến dạng là an toàn, bất kỳ ai đọc được bản sao lưu database chỉ cần chạy `Buffer.from(val, "base64").toString()` là lấy ngay khóa gốc.
- **Tác động thực tế khi làm sai:**
  - Rò rỉ nội dung hợp đồng mật, bị tráo đổi cột bản mã giữa hai tài khoản khác nhau hoặc bị giả mạo sự kiện webhook thanh toán.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A04:2025` — Cryptographic Failures), `OWASP ASVS v5.0.0` (`v5.0.0-11.2.1` `L2`, `v5.0.0-11.2.3` `L2`, `v5.0.0-11.2.4` `L3`, `v5.0.0-11.3.1`–`11.3.4`, `v5.0.0-11.4.1`, `v5.0.0-11.4.3`, `v5.0.0-11.6.1`), `OWASP WSTG v4.2` (`WSTG-v42-CRYP-04`), `CWE-327`, `CWE-328`, `CWE-323`, `CWE-353`, `CWE-208`.

## 2. Cơ chế hoạt động

### 2.1 Mã hóa đối xứng

- **Vấn đề cần giải quyết:**
  - Mã hóa nhanh tài liệu dung lượng lớn và ghi chú nhạy cảm trong database của `DocShare`, đồng thời phát hiện lập tức nếu bản mã bị sửa dù chỉ 1 bit hoặc bị chuyển nhầm sang bản ghi của người dùng khác.
- **So sánh ba chế độ hoạt động phổ biến của `AES-256`:**
  - **`AES-256-ECB` (Electronic Codebook — CẤM DÙNG theo `v5.0.0-11.3.1` `L1`):**
    - Chia dữ liệu thành từng khối 16 byte và mã hóa độc lập bằng đúng một khóa mà không có `IV`.
    - Ví dụ trên `DocShare`: nếu hai khối bản rõ liên tiếp đều là chuỗi 16 byte `"DOCSHARE_SECRET!"` lặp lại, `AES-ECB` xuất ra đúng hai khối bản mã 16 byte giống hệt nhau, làm lộ trực tiếp cấu trúc lặp của ảnh hoặc các tài khoản có giá trị trường giống nhau trong database.
  - **`AES-256-CBC` (Cipher Block Chaining — thiếu xác thực toàn vẹn):**
    - Trộn XOR từng khối bản rõ với khối bản mã đứng trước (khối đầu tiên trộn với `IV` ngẫu nhiên) để xóa mẫu lặp của `ECB`.
    - Tuy nhiên, `CBC` thuần túy không tạo `Auth Tag` nên dễ bị tấn công sửa bit (`CBC Bit-Flipping`) và lỗi suy đoán đệm `PKCS#7` (`Padding Oracle`) nếu lập trình viên không ghép thêm `HMAC` đúng thứ tự `Encrypt-then-MAC`.
  - **`AES-256-GCM` cùng `ChaCha20-Poly1305` (Chuẩn `AEAD` khuyến nghị theo `v5.0.0-11.3.2` `L1` và `v5.0.0-11.3.3` `L2`):**
    - `AES-256-GCM` mã hóa ở chế độ bộ đếm (không cần đệm) tận dụng tập lệnh phần cứng `AES-NI` trên CPU máy chủ và tự sinh `Auth Tag` 16 byte bảo vệ cả bản mã lẫn `AAD`.
    - `ChaCha20-Poly1305` và biến thể `XChaCha20-Poly1305` (dùng `nonce` mở rộng 24 byte = 192 bit) đạt hiệu năng vượt trội trên thiết bị di động không có tăng tốc phần cứng AES.
- **Hai quy tắc sống còn với `AES-256-GCM`:**
  - **Không bao giờ tái sử dụng `nonce` trên cùng một khóa (`v5.0.0-11.3.4` `L3`):**
    - Trùng `(key, nonce)` khiến hai bản tin dùng chung luồng khóa (lộ `P1 XOR P2`) và làm kẻ tấn công khôi phục được khóa xác thực `GHASH` để tự tạo `Auth Tag` giả cho mọi bản mã mới.
  - **Giới hạn $2^{32}$ phép mã hóa theo `NIST SP 800-38D`:**
    - Với `nonce` ngẫu nhiên 96 bit (12 byte), theo nghịch lý ngày sinh, sau $2^{32}$ (khoảng 4,29 tỷ) lần gọi trên cùng một khóa, xác suất đụng độ `nonce` chạm ngưỡng $2^{-32}$. Hệ thống lưu lượng cao bắt buộc xoay khóa định kỳ hoặc cấp `DEK` riêng cho từng tệp.
- **Cơ chế ràng buộc ngữ cảnh bằng `AAD` trên `DocShare`:**
  - Khi mã hóa cột `encrypted_note` trong bảng `documents`, `DocShare` truyền chuỗi `docshare:v1:${userId}:${docId}` vào `cipher.setAAD(...)`.
  - `AAD` không nằm trong bản mã nhưng tham gia trực tiếp vào phép tính `Auth Tag`. Khi một bản ghi bị sao chép từ `user_10` sang hàng của `user_11`, hàm giải mã cung cấp `AAD` chứa `user_11` nên `Auth Tag` lập tức không khớp và ném lỗi.

### 2.2 Mã hóa bất đối xứng

- **Vấn đề cần giải quyết:**
  - Hai hệ thống chưa từng gặp nhau trước đó (như trình duyệt khách hàng mới mở `DocShare` lần đầu) cần thỏa thuận bí mật chung qua Internet công khai hoặc xác minh danh tính máy chủ.
- **Các thuật toán đạt ngưỡng tối thiểu 128 bit an toàn (`v5.0.0-11.2.3` `L2` và `v5.0.0-11.6.1` `L2`):**
  - **`RSA-3072` trở lên:**
    - Cấm `RSA-1024` và không dùng mới `RSA-2048` cho hệ thống dài hạn. Bắt buộc dùng đệm **`OAEP`** cho mã hóa và **`PSS`** cho chữ ký, cấm đệm **`PKCS#1 v1.5`** theo `v5.0.0-11.3.1` (`L1`).
  - **`ECDSA P-256` cùng `Ed25519` (`RFC 8032`):**
    - Khóa chỉ dài 256 bit nhưng đạt độ an toàn tương đương `RSA-3072`, tốc độ ký và xác minh nhanh hơn hàng chục lần.
  - **`ECDHE` (`v5.0.0-11.6.2` `L3`):**
    - Hai bên sinh cặp khóa đường cong elliptic tạm thời cho riêng phiên hiện tại, trao đổi `Public Key` để tự tính ra cùng một bí mật chung rồi xóa khóa tạm, bảo đảm `Forward Secrecy`.
- **Kiến trúc Mã hóa lai (`Hybrid Encryption`):**
  - Thuật toán bất đối xứng chậm gấp hàng nghìn lần `AES-GCM` và chỉ mã hóa được khối dữ liệu nhỏ hơn độ dài khóa.
  - Do đó `DocShare` luôn mã hóa nội dung tệp bằng khóa đối xứng ngẫu nhiên `AES-256-GCM` rồi chỉ bọc khóa 32 byte đó bằng `Public Key` của bên nhận (tương tự cơ chế TLS và Envelope Encryption).

### 2.3 Hàm băm mật mã

- **Vấn đề cần giải quyết:**
  - Tạo dấu vân tay ngắn cố định cho tệp dung lượng lớn (kiểm tra trùng lặp, kiểm tra tải tệp không hỏng, làm đầu vào cho chữ ký số).
- **Ba tính chất bảo mật bắt buộc của hàm băm (`v5.0.0-11.4.1` `L1` và `v5.0.0-11.4.3` `L2`):**
  - **Pre-image resistance *(kháng tìm ngược)*:**
    - Có giá trị băm $H(m)$ không thể tính ngược lại $m$.
  - **Second pre-image resistance:**
    - Có $m_1$ không thể tìm $m_2 \neq m_1$ có $H(m_2) = H(m_1)$.
  - **Collision resistance *(kháng va chạm — yêu cầu tối thiểu 256 bit đầu ra)*:**
    - Không thể tìm bất kỳ cặp $(m_1, m_2)$ khác nhau nào cho cùng giá trị băm.
- **Lý do cấm `MD5` cùng `SHA-1`:**
  - Cả `MD5` (128 bit) và `SHA-1` (160 bit — đã bị tấn công thực tế `SHAttered` năm 2017) đều đã mất tính kháng va chạm, cho phép tạo hai tệp PDF nội dung trái ngược nhau nhưng cùng một mã băm.
  - Luôn chọn **`SHA-256`**, **`SHA-384`**, **`SHA-512`**, **`SHA-3`** hoặc **`BLAKE3`** cho các bài toán băm dữ liệu nói chung (riêng lưu trữ mật khẩu người dùng bắt buộc dùng hàm băm chậm chuyên dụng như `Argon2id` hay `scrypt` ở bài kế tiếp).

### 2.4 Mã xác thực thông điệp HMAC

- **Vấn đề cần giải quyết:**
  - Hàm băm trần như `SHA-256(body)` chỉ phát hiện lỗi truyền tải ngẫu nhiên chứ không chống được kẻ tấn công sửa đồng thời cả `body` lẫn giá trị băm.
- **Bẫy tự chế `SHA256(secret + message)` (`Length Extension Attack`):**
  - Các hàm băm dòng `SHA-2` (`SHA-256`, `SHA-512`) xử lý đầu vào theo từng khối 512/1024 bit và xuất trực tiếp trạng thái thanh ghi nội bộ làm kết quả cuối cùng.
  - Khi nhận được `message` và `digest = SHA256(secret || message)`, kẻ tấn công nạp chính `digest` làm trạng thái ban đầu rồi băm nối tiếp phần đệm và `&role=admin` để tạo ra chữ ký hợp lệ mới mà hoàn toàn không biết `secret`.
- **Cơ chế của `HMAC-SHA256` cùng so sánh thời gian hằng số:**
  - `HMAC` tính theo công thức hai lớp `H((K' XOR opad) || H((K' XOR ipad) || rawBody))`, giấu kín trạng thái băm bên trong nên miễn nhiễm hoàn toàn với `Length Extension Attack`.
  - Khi kiểm tra chữ ký nhận được, bắt buộc tính trên **`rawBody`** *(chuỗi byte thô trước khi `JSON.parse` làm thay đổi thứ tự khóa hoặc khoảng trắng)* và đối chiếu bằng **`crypto.timingSafeEqual`** (`v5.0.0-11.2.4` `L3`), vì toán tử `===` thoát sớm tại byte sai đầu tiên gây rò rỉ từng byte chữ ký qua độ trễ (**Timing Attack**, `CWE-208`).

### 2.5 Chữ ký số

- **Phân biệt dứt khoát giữa `HMAC` với `Digital Signature`:**
  - **`HMAC` (Khóa đối xứng chung):**
    - Cả hai bên gửi và nhận đều giữ cùng một `secret` nên cả hai đều tự ký được thông điệp hợp lệ. Nhanh và lý tưởng cho webhook song phương giữa `DocShare` với cổng thanh toán, nhưng **không có tính chống chối bỏ** vì bên nhận có thể tự tạo gói tin giả rồi đổ lỗi cho bên gửi.
  - **`Digital Signature` (`Ed25519`, `ECDSA P-256`, `RSA-PSS`):**
    - Chỉ duy nhất dịch vụ giữ `Private Key` mới ký được gói cập nhật hoặc JWT phát hành bởi `DocShare`, trong khi hàng trăm microservice hay khách hàng chỉ giữ `Public Key` để xác minh mà không bao giờ tự ký giả được.
- **Nguyên tắc không tự phát minh mật mã (`v5.0.0-11.2.1` `L2`):**
  - Mọi cài đặt đều dùng thư viện chuẩn đã được kiểm định cộng đồng (`node:crypto`, `libsodium`, WebCrypto, Java JCA, Go `crypto/*`, Python `cryptography`) thay vì tự lập trình chế độ khối hay hàm padding.
- **Cây quyết định chọn nguyên thủy mật mã trên `DocShare`:**

```mermaid
flowchart LR
    Q["Bài toán bảo mật trên DocShare"] --> C1{"Cần khôi phục lại dữ liệu gốc"}
    C1 -->|"Có"| C2{"Hai bên đã có chung khóa bí mật"}
    C2 -->|"Có"| SYM["AES-256-GCM hoặc<br/>XChaCha20-Poly1305"]
    C2 -->|"Chưa"| HYB["Mã hóa lai<br/>ECDHE hoặc RSA-OAEP + AES-GCM"]
    C1 -->|"Không"| C3{"Cần chứng minh nguồn phát hành"}
    C3 -->|"Không"| HASH["SHA-256 hoặc SHA-3<br/>(Dấu vân tay toàn vẹn tệp)"]
    C3 -->|"Có"| C4{"Bên xác minh có cần tự tạo mã"}
    C4 -->|"Có (2 bên tin cậy)"| HMAC["HMAC-SHA256 trên rawBody<br/>+ timingSafeEqual"]
    C4 -->|"Không (Nhiều bên kiểm chứng)"| SIG["Chữ ký số<br/>Ed25519 hoặc ECDSA P-256"]

    classDef app fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    classDef dec fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    classDef ctl fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    classDef dat fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    class Q app
    class C1,C2,C3,C4 dec
    class SYM,HYB,HMAC,SIG ctl
    class HASH dat
    linkStyle default stroke:#1565C0,stroke-width:2px
```

## 3. Kịch bản khai thác

- **Điều kiện phát sinh trên `DocShare` cục bộ (`http://127.0.0.1:3000`):**
  - Dịch vụ lưu ghi chú mật trong bảng `documents` dùng `AES-256-ECB` (hoặc `AES-256-GCM` không gắn `AAD`), đồng thời endpoint nhận webhook `/api/webhooks/billing` xác minh nguồn gửi bằng `SHA256(secret + rawBody)` và toán tử `===`.
- **Diễn biến khai thác hai lỗ hổng:**
  1. **Tráo đổi bản mã giữa hai tài khoản (`Ciphertext Cut-and-Paste` khi thiếu `AAD`):**
     - Mọi dòng trong bảng `documents` dùng chung một khóa `DEK` mà không ràng buộc `userId` và `docId` vào `Auth Tag`.
     - Khi bản mã `encrypted_note` của tài khoản nạn nhân `user_10` bị sao chép đè vào dòng tài liệu thuộc quyền `user_11` (thông qua quyền ghi gián tiếp hoặc lỗi phân quyền đồng bộ), `user_11` gọi API xem ghi chú của chính mình và nhận nguyên bản rõ của `user_10` vì phép giải mã vẫn hợp lệ.
  2. **Giả mạo payload webhook (`Length Extension`) kèm rò rỉ byte qua thời gian (`CWE-208`):**
     - Công thức `SHA256(secret + rawBody)` cho phép nối thêm trường dữ liệu mới vào cuối payload rồi tính lại digest hợp lệ bằng trạng thái đầu ra của bản băm cũ mà không cần biết `secret`.
     - Song song đó, phép so sánh `receivedHex === expected` trả `false` nhanh hơn khi byte đầu sai so với khi 10 byte đầu đúng, tạo kênh đo thời gian đoán dần từng byte chữ ký.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên `DocShare` (Node.js ESM):**

```javascript
import crypto from "node:crypto";

export function encryptNoteInsecure(plaintext, key) {
  // Lỗi 1 (CWE-327 / CWE-353): Dùng AES-256-ECB làm lộ mẫu khối 16 byte và thiếu Auth Tag + AAD
  const cipher = crypto.createCipheriv("aes-256-ecb", key, null);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]).toString("base64");
}

export function verifyWebhookInsecure(rawBody, receivedHex, secret) {
  // Lỗi 2 (Length Extension + CWE-208): Tự nối SHA-256(secret + body) và so sánh bằng ===
  const expected = crypto.createHash("sha256").update(secret).update(rawBody).digest("hex");
  return receivedHex === expected;
}
```

- **Giải thích từng điểm gây lỗi:**
  - `encryptNoteInsecure` sử dụng `aes-256-ecb` không có `nonce`, không có `Auth Tag` và không có `AAD`, khiến hai khối giống nhau tạo bản mã y hệt nhau và bản mã bị sửa hay tráo sang người dùng khác vẫn giải mã bình thường.
  - `verifyWebhookInsecure` tự dựng cơ chế xác thực bằng `SHA-256` nối tiền tố dính `Length Extension Attack` và dùng `===` gây rò rỉ thời gian.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM):**

```javascript
import crypto from "node:crypto";

const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

// Dùng mảng JSON cố định thứ tự để tránh xung đột dấu phân cách (ví dụ userId chứa ":")
const buildNoteAad = (ctx) => Buffer.from(JSON.stringify(["docshare", "v1", ctx.userId, ctx.docId]), "utf8");

export function encryptNoteSafe(plaintext, key, ctx) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new TypeError("AES-256-GCM requires a 32-byte key Buffer");
  }
  // Vá 1: Sinh nonce ngẫu nhiên 12 byte mới cho mỗi lần mã hóa (v5.0.0-11.3.4)
  const iv = crypto.randomBytes(GCM_IV_BYTES);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: GCM_TAG_BYTES });
  // Vá 2: Ràng buộc bản mã với đúng userId và docId bằng AAD
  cipher.setAAD(buildNoteAad(ctx));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return {
    iv: iv.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    authTag: cipher.getAuthTag().toString("base64"),
  };
}

export function decryptNoteSafe(payload, key, ctx) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new TypeError("AES-256-GCM requires a 32-byte key Buffer");
  }
  const iv = Buffer.from(payload.iv, "base64");
  const authTag = Buffer.from(payload.authTag, "base64");
  // Vá 3: Kiểm tra chính xác độ dài nonce 12 byte và Auth Tag 16 byte để chặn hạ cấp cắt cụt tag
  if (iv.length !== GCM_IV_BYTES || authTag.length !== GCM_TAG_BYTES) {
    throw new Error("Invalid GCM nonce or authentication tag length");
  }
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: GCM_TAG_BYTES });
  decipher.setAAD(buildNoteAad(ctx));
  decipher.setAuthTag(authTag);
  return Buffer.concat([
    decipher.update(Buffer.from(payload.ciphertext, "base64")),
    decipher.final(),
  ]).toString("utf8");
}

export function verifyWebhookSafe(rawBody, receivedHex, secret) {
  // Vá 3: Dùng HMAC-SHA256 trên rawBody kèm kiểm tra hex hợp lệ, độ dài và timingSafeEqual
  if (typeof receivedHex !== "string" || !/^[0-9a-f]{64}$/i.test(receivedHex)) {
    return false;
  }
  const expected = crypto.createHmac("sha256", secret).update(rawBody).digest();
  const received = Buffer.from(receivedHex, "hex");
  return received.length === expected.length && crypto.timingSafeEqual(received, expected);
}
```

- **Giải thích thay đổi:**
  - Chuyển sang `aes-256-gcm` với `iv` 12 byte sinh mới qua CSPRNG mỗi lời gọi kết hợp `setAAD` buộc mọi sửa đổi trên bản mã hoặc thay đổi `userId`/`docId` đều thất bại ở bước xác minh `Auth Tag`.
  - Dùng `crypto.createHmac("sha256", secret)` trên `rawBody` gốc, đối chiếu định dạng hex 64 ký tự (32 byte) rồi so sánh bằng `crypto.timingSafeEqual` loại bỏ hoàn toàn cả `Length Extension Attack` lẫn rò rỉ thời gian.

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
const buildNoteAad = (ctx) => Buffer.from(JSON.stringify(["docshare", "v1", ctx.userId, ctx.docId]), "utf8");

function encryptNoteSafe(plaintext, key, ctx) {
  const iv = crypto.randomBytes(GCM_IV_BYTES);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: GCM_TAG_BYTES });
  cipher.setAAD(buildNoteAad(ctx));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return {
    iv: iv.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    authTag: cipher.getAuthTag().toString("base64"),
  };
}

function decryptNoteSafe(payload, key, ctx) {
  const iv = Buffer.from(payload.iv, "base64");
  const authTag = Buffer.from(payload.authTag, "base64");
  if (iv.length !== GCM_IV_BYTES || authTag.length !== GCM_TAG_BYTES) {
    throw new Error("Invalid GCM nonce or authentication tag length");
  }
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: GCM_TAG_BYTES });
  decipher.setAAD(buildNoteAad(ctx));
  decipher.setAuthTag(authTag);
  return Buffer.concat([
    decipher.update(Buffer.from(payload.ciphertext, "base64")),
    decipher.final(),
  ]).toString("utf8");
}

function verifyWebhookSafe(rawBody, receivedHex, secret) {
  if (typeof receivedHex !== "string" || !/^[0-9a-f]{64}$/i.test(receivedHex)) return false;
  const expected = crypto.createHmac("sha256", secret).update(rawBody).digest();
  const received = Buffer.from(receivedHex, "hex");
  return received.length === expected.length && crypto.timingSafeEqual(received, expected);
}

describe("DocShare crypto primitives", () => {
  const key = crypto.randomBytes(32);
  const ctx = { userId: "user_10", docId: "doc_1042" };

  it("mã hóa cùng một bản rõ hai lần tạo bản mã khác nhau và giải mã khớp", () => {
    const first = encryptNoteSafe("internal-note", key, ctx);
    const second = encryptNoteSafe("internal-note", key, ctx);
    assert.notEqual(first.ciphertext, second.ciphertext);
    assert.equal(decryptNoteSafe(first, key, ctx), "internal-note");
  });

  it("từ chối giải mã khi sửa bản mã, đổi userId trong AAD hoặc cắt cụt Auth Tag còn 4 byte", () => {
    const encrypted = encryptNoteSafe("internal-note", key, ctx);
    const bytes = Buffer.from(encrypted.ciphertext, "base64");
    bytes[0] ^= 0x01;
    assert.throws(() => decryptNoteSafe({ ...encrypted, ciphertext: bytes.toString("base64") }, key, ctx));
    assert.throws(() => decryptNoteSafe(encrypted, key, { userId: "user_11", docId: "doc_1042" }));
    const truncatedTag = Buffer.from(encrypted.authTag, "base64").subarray(0, 4).toString("base64");
    assert.throws(() => decryptNoteSafe({ ...encrypted, authTag: truncatedTag }, key, ctx));
  });

  it("xác minh HMAC chấp nhận chữ ký đúng và từ chối chữ ký sai hoặc lệch độ dài", () => {
    const secret = "webhook-shared-secret";
    const body = Buffer.from('{"event":"document.shared","docId":"doc_1042"}');
    const validSig = crypto.createHmac("sha256", secret).update(body).digest("hex");
    assert.equal(verifyWebhookSafe(body, validSig, secret), true);
    assert.equal(verifyWebhookSafe(body, "0".repeat(64), secret), false);
    assert.equal(verifyWebhookSafe(body, "short", secret), false);
  });
});
```

- **Ý nghĩa hồi quy:**
  - Chạy bộ test này trên pipeline bảo đảm mọi thay đổi sau này ở lớp mật mã không vô tình tắt `AAD`, cố định `nonce` hoặc thay `timingSafeEqual` bằng `===`.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Gom toàn bộ thao tác mã hóa và xác minh MAC vào một module nội bộ ép buộc `AES-256-GCM`, sinh `nonce` mới trong từng lần gọi, bắt buộc truyền `AAD` và dùng `timingSafeEqual`.
- **Tầng Edge:**
  - Bắt buộc `TLS 1.3` tại reverse proxy, từ chối gói webhook thiếu header chữ ký hoặc quá kích thước cho phép và áp dụng rate limiting.
- **Tầng Hạ tầng:**
  - Lưu khóa bí mật tập trung trên KMS hoặc Vault, theo dõi số lượng phép mã hóa và tự động xoay khóa trước ngưỡng $2^{32}$ của `AES-GCM`.
- **Tầng CI/CD:**
  - Chạy luật `Semgrep` chặn mọi lời gọi `aes-*-ecb`, `createHash("md5")`, `createHash("sha1")` và cảnh báo khi gọi `createCipheriv` mà không thiết lập `setAAD`.

## 8. Checklist kiểm tra

- Đối chiếu trực tiếp theo `OWASP ASVS v5.0.0` (`V11`) cùng `OWASP WSTG v4.2` (`WSTG-v42-CRYP-04`):
  - Chỉ sử dụng thư viện mật mã đã được kiểm định (`node:crypto`, `libsodium`, WebCrypto), không tự viết thuật toán (`v5.0.0-11.2.1` `L2`).
  - Toàn bộ nguyên thủy đạt tối thiểu 128 bit an toàn (`AES-256-GCM`, `Ed25519`, `ECDSA P-256`, `RSA-3072`) (`v5.0.0-11.2.3` `L2`, `v5.0.0-11.6.1` `L2`).
  - Cấm tuyệt đối chế độ `ECB` cùng đệm `PKCS#1 v1.5` (`v5.0.0-11.3.1` `L1`, `CWE-327`).
  - Chỉ dùng thuật toán `AEAD` đã phê duyệt (`AES-256-GCM`, `ChaCha20-Poly1305`) bảo vệ đồng thời bí mật lẫn toàn vẹn (`v5.0.0-11.3.2` `L1`, `v5.0.0-11.3.3` `L2`, `CWE-353`).
  - Sinh `nonce` duy nhất cho từng cặp `(key, data)` bằng CSPRNG và giám sát giới hạn $2^{32}$ theo `NIST SP 800-38D` (`v5.0.0-11.3.4` `L3`, `CWE-323`).
  - Chỉ dùng hàm băm tối thiểu 256 bit (`SHA-256`, `SHA-3`) cho chữ ký và toàn vẹn, loại bỏ hoàn toàn `MD5` và `SHA-1` (`v5.0.0-11.4.1` `L1`, `v5.0.0-11.4.3` `L2`, `CWE-328`).
  - Mọi phép so sánh chữ ký hoặc `HMAC` đều chạy thời gian hằng số không ngắn mạch (`v5.0.0-11.2.4` `L3`, `CWE-208`).

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn cho `DocShare` (độc lập với bài chọn nguyên thủy trong `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: Ràng buộc đa ngữ cảnh bằng AAD cho AES-256-GCM

- **Mục tiêu:**
  - Triển khai `AAD` cho nhiều trường ngữ cảnh (`tenantId`, `userId`, `docId`, `schemaVersion`) nhằm chặn hoàn toàn tấn công sao chép bản mã giữa các hàng dữ liệu.
- **Bối cảnh dữ liệu:**
  - Bảng `documents` đa khách hàng của `DocShare` lưu `encrypted_note` gồm `{ iv, ciphertext, authTag }` dạng Base64. Nếu chỉ ràng buộc `docId`, kẻ tấn công vẫn có thể tráo đổi giữa các phiên bản schema hoặc giữa hai tenant có cùng mã tài liệu cục bộ.
- **Yêu cầu thực hiện:**
  1. Xây dựng hàm `sealTenantNote(plaintext, key, meta)` và `openTenantNote(record, key, meta)` dùng `AES-256-GCM` với chuỗi `AAD` chuẩn hóa JSON hoặc phân tách cố định chứa đủ 4 trường ngữ cảnh.
  2. Viết bộ test `node:test` chứng minh việc thay đổi bất kỳ trường nào trong 4 trường ngữ cảnh đều khiến `openTenantNote` ném ngoại lệ.
- **Tiêu chí tự kiểm chứng:**
  - Lệnh `node --test` đạt 100% pass cho nhánh hợp lệ và 4 nhánh lệch ngữ cảnh.

<details>
<summary>Gợi ý lời giải</summary>

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

function buildCanonicalAad({ version, tenantId, userId, docId }) {
  // Dùng JSON cố định thứ tự trường để tránh nhập nhằng dấu phân cách (ví dụ tenantId chứa dấu ":")
  return Buffer.from(JSON.stringify([version, tenantId, userId, docId]), "utf8");
}

function sealTenantNote(plaintext, key, meta) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  cipher.setAAD(buildCanonicalAad(meta));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return {
    iv: iv.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    authTag: cipher.getAuthTag().toString("base64"),
  };
}

function openTenantNote(record, key, meta) {
  const iv = Buffer.from(record.iv, "base64");
  const authTag = Buffer.from(record.authTag, "base64");
  if (iv.length !== 12 || authTag.length !== 16) {
    throw new Error("Invalid GCM nonce or tag length");
  }
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  decipher.setAAD(buildCanonicalAad(meta));
  decipher.setAuthTag(authTag);
  return Buffer.concat([
    decipher.update(Buffer.from(record.ciphertext, "base64")),
    decipher.final(),
  ]).toString("utf8");
}

describe("DocShare multi-tenant AAD binding", () => {
  const key = crypto.randomBytes(32);
  const meta = { version: 1, tenantId: "acme", userId: "u10", docId: "d42" };

  it("giải mã thành công khi đủ bốn trường ngữ cảnh khớp", () => {
    const sealed = sealTenantNote("hop-dong-noi-bo", key, meta);
    assert.equal(openTenantNote(sealed, key, meta), "hop-dong-noi-bo");
  });

  it("từ chối giải mã khi thay đổi bất kỳ trường ngữ cảnh nào", () => {
    const sealed = sealTenantNote("hop-dong-noi-bo", key, meta);
    assert.throws(() => openTenantNote(sealed, key, { ...meta, version: 2 }));
    assert.throws(() => openTenantNote(sealed, key, { ...meta, tenantId: "beta" }));
    assert.throws(() => openTenantNote(sealed, key, { ...meta, userId: "u11" }));
    assert.throws(() => openTenantNote(sealed, key, { ...meta, docId: "d43" }));
  });
});
```

</details>

### 9.2 Bài tập 2: Xác minh HMAC Webhook kèm chống phát lại

- **Mục tiêu:**
  - Kết hợp `HMAC-SHA256`, `crypto.timingSafeEqual` và ràng buộc dấu thời gian (`timestamp`) trong cửa sổ 5 phút để chống đồng thời giả mạo lẫn tấn công phát lại (**Replay Attack**).
- **Bối cảnh dữ liệu:**
  - Webhook nội bộ gửi hai header `X-DocShare-Timestamp` (giây Unix) và `X-DocShare-Signature` tính theo công thức `HMAC_SHA256(secret, "<timestamp>.<rawBody>")`.
- **Yêu cầu thực hiện:**
  1. Cài đặt hàm `verifySignedWebhook({ rawBody, timestampSec, signatureHex, secret, nowSec })` từ chối yêu cầu lệch quá `300` giây và xác minh chữ ký thời gian hằng số.
  2. Viết unit test `node:test` kiểm chứng gói hợp lệ, gói bị sửa `timestampSec` để kéo dài tuổi thọ, gói quá hạn 6 phút và chữ ký sai độ dài.
- **Tiêu chí tự kiểm chứng:**
  - Lệnh `node --test` đạt 100% pass và không ném `RangeError` từ `timingSafeEqual` khi chữ ký có độ dài bất thường.

<details>
<summary>Gợi ý lời giải</summary>

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

const MAX_SKEW_SEC = 300;

function signWebhook(rawBody, timestampSec, secret) {
  return crypto
    .createHmac("sha256", secret)
    .update(`${timestampSec}.`)
    .update(rawBody)
    .digest("hex");
}

function verifySignedWebhook({ rawBody, timestampSec, signatureHex, secret, nowSec }) {
  if (!Number.isSafeInteger(timestampSec) || Math.abs(nowSec - timestampSec) > MAX_SKEW_SEC) {
    return false;
  }
  if (typeof signatureHex !== "string" || !/^[0-9a-f]{64}$/i.test(signatureHex)) {
    return false;
  }
  const expected = Buffer.from(signWebhook(rawBody, timestampSec, secret), "hex");
  const received = Buffer.from(signatureHex, "hex");
  return received.length === expected.length && crypto.timingSafeEqual(received, expected);
}

describe("DocShare anti-replay HMAC webhook", () => {
  const secret = "whsec_docshare_demo_only";
  const body = Buffer.from('{"event":"invoice.paid","amount":500}');
  const now = 1_770_000_500;

  it("chấp nhận gói hợp lệ trong cửa sổ 5 phút", () => {
    const sig = signWebhook(body, now - 60, secret);
    assert.equal(verifySignedWebhook({ rawBody: body, timestampSec: now - 60, signatureHex: sig, secret, nowSec: now }), true);
  });

  it("chặn gói quá hạn, gói sửa timestamp và chữ ký sai độ dài", () => {
    const oldSig = signWebhook(body, now - 360, secret);
    assert.equal(verifySignedWebhook({ rawBody: body, timestampSec: now - 360, signatureHex: oldSig, secret, nowSec: now }), false);
    assert.equal(verifySignedWebhook({ rawBody: body, timestampSec: now, signatureHex: oldSig, secret, nowSec: now }), false);
    assert.equal(verifySignedWebhook({ rawBody: body, timestampSec: now, signatureHex: "abcd", secret, nowSec: now }), false);
  });
});
```

</details>

### 9.3 Bài tập 3: Tính toán chu kỳ xoay khóa cho nonce AES-GCM

- **Mục tiêu:**
  - Vận dụng định mức `NIST SP 800-38D` tính chu kỳ xoay khóa an toàn trên hệ thống lưu lượng cao và chọn giải pháp kiến trúc phù hợp.
- **Bối cảnh dữ liệu:**
  - Cụm lưu trữ `DocShare` thực hiện trung bình `500` phép mã hóa tệp mỗi giây bằng chung một khóa `AES-256-GCM` với `nonce` ngẫu nhiên 96 bit.
- **Yêu cầu thực hiện:**
  1. Tính chính xác số ngày vận hành cho tới khi chạm giới hạn $2^{32}$ phép mã hóa theo `NIST SP 800-38D`.
  2. Đề xuất hai thay đổi kiến trúc ở tầng quản lý khóa hoặc nguyên thủy `AEAD` để loại bỏ giới hạn chu kỳ ngắn này.
- **Tiêu chí tự kiểm chứng:**
  - Tính ra đúng số ngày làm tròn xuống (kèm số phép mã hóa mỗi ngày) và nêu rõ lý do toán học của hai phương án kiến trúc.

<details>
<summary>Gợi ý lời giải</summary>

- **Phép tính định lượng theo `NIST SP 800-38D`:**
  - Giới hạn số phép gọi tối đa với `nonce` ngẫu nhiên 96 bit là $2^{32} = 4.294.967.296$ lần.
  - Lưu lượng mỗi ngày của `DocShare`: $500 \times 86.400 = 43.200.000$ phép mã hóa/ngày.
  - Thời gian chạm trần:
    $$\frac{4.294.967.296}{43.200.000} \approx 99,42 \text{ ngày}$$
  - Để có biên an toàn trước cao điểm lưu lượng, đội vận hành bắt buộc xoay khóa định kỳ tối đa mỗi **30 đến 60 ngày** nếu tiếp tục dùng chung một khóa.
- **Hai phương án kiến trúc triệt để:**
  1. **Envelope Encryption sinh `DEK` riêng cho từng tệp (khuyến nghị số 1):**
     - Mỗi tệp nhận một khóa `DEK` 256 bit mới hoàn toàn rồi bọc `DEK` bằng `KEK` trong KMS, nên mỗi `DEK` chỉ mã hóa đúng 1 tệp và không bao giờ chạm giới hạn $2^{32}$.
  2. **Chuyển sang `XChaCha20-Poly1305` (nonce 192 bit):**
     - Không gian `nonce` tăng từ $2^{96}$ lên $2^{192}$, nâng giới hạn nghịch lý ngày sinh lên mức xấp xỉ $2^{72}$ phép mã hóa an toàn với `nonce` ngẫu nhiên.

</details>

### Tài liệu tham khảo

- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [libsodium Documentation](https://doc.libsodium.org/)
- [NIST SP 800-38D: Recommendation for Block Cipher Modes of Operation (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [OWASP ASVS v5.0.0 Repository](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/)

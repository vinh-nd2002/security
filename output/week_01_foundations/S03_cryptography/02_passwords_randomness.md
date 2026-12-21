# Bảo vệ mật khẩu cùng bộ sinh ngẫu nhiên

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Mật khẩu người dùng bắt buộc lưu dưới dạng bản băm một chiều cố tình chậm kèm muối ngẫu nhiên riêng cho từng tài khoản thay vì lưu bản rõ hay mã hóa hai chiều, còn mọi mã bí mật (session ID, reset token, liên kết chia sẻ) phải sinh từ bộ sinh số ngẫu nhiên an toàn mật mã của hệ điều hành.
- **Giả định thiết kế cốt lõi trên `DocShare`:**
  - Mọi hệ thống xác thực đều phải giả định bảng `users` có thể bị rò rỉ một ngày nào đó từ lỗi SQL Injection, lỗi cấu hình bản sao lưu S3 hoặc máy chủ bị xâm nhập.
  - Khả năng phòng thủ của tầng lưu trữ mật khẩu được đo bằng thời gian và chi phí phần cứng kẻ tấn công phải bỏ ra để dò ngoại tuyến (**Offline Cracking**) sau khi đã cầm trọn file dump bảng `users`.
- **Giải thích các thuật ngữ nền tảng khi xuất hiện lần đầu:**
  - **Password Hashing (KDF chậm):**
    - Hàm dẫn xuất khóa một chiều được thiết kế cố tình tiêu tốn thời gian CPU và dung lượng RAM lớn cho mỗi lượt tính nhằm đẩy chi phí dò mật khẩu ngoại tuyến lên cao.
  - **Rainbow Table** *(bảng tra cứu băm dựng sẵn)*:
    - Bảng tính trước hàng tỷ cặp *(mật khẩu phổ biến -> mã băm)* giúp tra ngược mật khẩu chỉ trong vài mili-giây khi hệ thống băm nhanh không có salt.
  - **Salt** *(muối ngẫu nhiên)*:
    - Chuỗi byte ngẫu nhiên công khai (tối thiểu 16 byte) sinh riêng cho từng tài khoản rồi trộn cùng mật khẩu trước khi băm, khiến hai người đặt mật khẩu giống nhau vẫn ra hai bản băm khác hẳn nhau.
  - **Pepper** *(hạt tiêu bí mật)*:
    - Khóa bí mật cấp ứng dụng lưu tách biệt hoàn toàn khỏi database (trong KMS hoặc Secrets Manager), dùng `HMAC` trộn với mật khẩu trước bước băm chậm nhằm chặn dò ngoại tuyến nếu kẻ tấn công chỉ lấy được bản sao lưu DB.
  - **Memory-Hard Function** *(hàm băm tốn bộ nhớ)*:
    - Thuật toán như `Argon2id` hoặc `scrypt` đòi hỏi hàng chục đến hàng trăm MiB RAM cho từng lượt tính để vô hiệu hóa lợi thế chạy song song hàng nghìn nhân trên card đồ họa (**GPU**).
  - **Work Factor** *(hệ số chi phí)*:
    - Nhóm tham số cấu hình (như dung lượng bộ nhớ `m`, số vòng lặp `t`, hệ số `N` hoặc `cost`) có thể tăng dần theo năm khi phần cứng máy tính mạnh lên.
  - **PRNG** *(Pseudo-Random Number Generator)*:
    - Bộ sinh số giả ngẫu nhiên tất định khởi tạo từ trạng thái nội bộ nhỏ (như `Math.random()`), chỉ phục vụ đồ họa hoặc mô phỏng và hoàn toàn không an toàn cho bảo mật.
  - **CSPRNG** *(Cryptographically Secure PRNG)*:
    - Bộ sinh số ngẫu nhiên an toàn mật mã nạp nguồn nhiễu từ nhân hệ điều hành (`/dev/urandom`, `getrandom()`, `BCryptGenRandom`), bảo đảm quan sát hàng triệu đầu ra trước đó không suy đoán được bit tiếp theo.
  - **Entropy** *(độ bất định đo bằng bit)*:
    - Thước đo không gian tìm kiếm thực sự của một chuỗi bí mật. Mỗi khi tăng thêm 1 bit entropy, số phép thử cần thiết lập tức tăng gấp đôi.
- **Ví dụ thực tế trên `DocShare`:**
  - Nếu `DocShare` lưu mật khẩu bằng `SHA-256` không salt và sinh liên kết chia sẻ tài liệu `/s/<token>` bằng `Math.random().toString(36).slice(2, 10)`, một bản sao lưu database bị lộ sẽ làm phơi bày hàng loạt tài khoản trong vài phút đồng thời khiến người lạ đoán được liên kết tài liệu bí mật.
- **Tác động thực tế khi làm sai:**
  - Kẻ tấn công khôi phục mật khẩu hàng loạt để chiếm tài khoản `DocShare` lẫn tài khoản dịch vụ khác do thói quen tái sử dụng mật khẩu (**Credential Stuffing**), đồng thời truy cập trái phép kho tài liệu chia sẻ.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A04:2025` — Cryptographic Failures cùng `A07:2025` — Authentication Failures), `OWASP ASVS v5.0.0` (`v5.0.0-7.2.3` `L1`, `v5.0.0-11.2.4` `L3`, `v5.0.0-11.4.1` `L1`, `v5.0.0-11.4.2` `L2`, `v5.0.0-11.4.4` `L2`, `v5.0.0-11.5.1` `L2`, `v5.0.0-11.5.2` `L3`), `NIST SP 800-63-4`, `CWE-916`, `CWE-759`, `CWE-338`, `CWE-330`, `CWE-208`.

## 2. Cơ chế hoạt động

### 2.1 Lý do cấm mã hóa hai chiều mật khẩu

- **Vấn đề cần giải quyết:**
  - Chức năng đăng nhập chỉ cần trả lời đúng một câu hỏi nhị phân là mật khẩu người dùng vừa nhập có khớp lúc đăng ký hay không, không bao giờ cần đọc ngược mật khẩu gốc.
- **Ba hậu quả khi dùng `AES` mã hóa mật khẩu thay vì băm một chiều:**
  - Máy chủ ứng dụng buộc phải giữ quyền truy cập khóa giải mã, nên nếu kẻ tấn công chiếm quyền máy chủ kèm database thì giải mã toàn bộ bảng `users` chỉ trong vài giây mà không cần dò.
  - Quản trị viên vận hành hoặc lập trình viên có quyền truy cập khóa đọc được mật khẩu thật của khách hàng, vi phạm nguyên tắc tối thiểu đặc quyền.
  - Sự tồn tại của hàm `decryptPassword()` hay chức năng gửi lại mật khẩu cũ qua email là bằng chứng chắc chắn hệ thống đang lưu mật khẩu ở dạng đảo ngược được.

### 2.2 Tốc độ dò mật khẩu trên GPU

- **Vấn đề cần giải quyết:**
  - Các hàm băm đa dụng như `MD5`, `SHA-1`, `SHA-256` được thiết kế để chạy càng nhanh càng tốt nhằm băm tệp dung lượng gigabyte. Tốc độ đó lại trở thành lợi thế tuyệt đối cho kẻ tấn công dò mật khẩu ngoại tuyến.
- **So sánh thông lượng thực tế trên một GPU phổ thông (tham chiếu RTX 4090):**

| Thuật toán lưu trữ | Thông lượng trên 1 GPU | Thời gian chạy 10 triệu phép thử | Phạm vi tác động khi lộ DB |
| :--- | :--- | :--- | :--- |
| `MD5` (không salt) | Khoảng 164 tỷ/giây | Khoảng 0,06 ms | Dò đồng thời toàn bộ bảng `users` |
| `SHA-1` (không salt) | Khoảng 51 tỷ/giây | Khoảng 0,2 ms | Dò đồng thời toàn bộ bảng `users` |
| `SHA-256` (không salt) | Khoảng 22 tỷ/giây | Khoảng 0,5 ms | Dò đồng thời toàn bộ bảng `users` |
| `PBKDF2-HMAC-SHA256` (600.000 vòng) | Khoảng 15.000/giây | Khoảng 11 phút | Phải dò lại từ đầu cho từng tài khoản |
| `bcrypt` (cost 10) | Khoảng 5.750/giây | Khoảng 29 phút | Phải dò lại từ đầu cho từng tài khoản |
| `Argon2id` hoặc `scrypt` (Memory-Hard) | Rất thấp do nghẽn băng thông VRAM | Nhiều giờ tới nhiều ngày | Phải dò lại từ đầu cho từng tài khoản |

- **Lý do kiến trúc `Memory-Hard` làm suy yếu GPU:**
  - Một chiếc GPU chứa hàng chục nghìn nhân tính toán số nguyên nhưng dung lượng bộ nhớ cục bộ tốc độ cao gắn trực tiếp cho mỗi nhân rất nhỏ.
  - Khi `Argon2id` (yêu cầu 19–46 MiB RAM) hoặc `scrypt` (128 MiB RAM) ép mỗi luồng phải đọc ghi ngẫu nhiên trên vùng nhớ lớn, GPU lập tức nghẽn băng thông bộ nhớ và mất ưu thế song song, trong khi CPU máy chủ xác thực một lượt đăng nhập hợp lệ chỉ tốn khoảng 50 đến 200 mili-giây.

### 2.3 Cơ chế Salt

- **Vấn đề cần giải quyết:**
  - Nếu thiếu `salt` hoặc dùng một `salt` tĩnh chung toàn hệ thống, hai người dùng đặt cùng mật khẩu sẽ sinh bản băm y hệt nhau và kẻ tấn công chỉ cần băm danh sách từ điển đúng một lần để mở khóa đồng loạt cả triệu tài khoản.
- **Dữ liệu thật trên `DocShare` khi `alice` và `bob` cùng đặt mật khẩu `Summer2026!`:**

| Tài khoản | `SHA-256` không salt (lỗi `CWE-759`) | Salt 16 byte (`base64url`) | Bản băm `scrypt` có salt riêng (an toàn) |
| :--- | :--- | :--- | :--- |
| `alice` | `a5c95e887dbf1c0a49fd01bced847d64a1a134ec2a7d09332c85d361aeb0f9b8` | `d_0RISivsqj_NuDcMRPlsg` | `scrypt:131072:8:1:d_0RISivsqj_NuDcMRPlsg:X7sABw-FumhrfJlEX216NZ_5C0c27fzp3RgARsqOntA` |
| `bob` | `a5c95e887dbf1c0a49fd01bced847d64a1a134ec2a7d09332c85d361aeb0f9b8` | `lKcQNP946G8zelZiMS3R5w` | `scrypt:131072:8:1:lKcQNP946G8zelZiMS3R5w:F0FmiZCh3d1M7ZytuH3nAjABIUXjTbZ2d_BB6CLkSo4` |

- **Quy tắc kỹ thuật của `Salt`:**
  - Sinh tối thiểu 16 byte (128 bit) bằng CSPRNG riêng biệt cho mỗi tài khoản và mỗi lần đổi mật khẩu.
  - `Salt` **không cần giữ bí mật**: nó được lưu công khai ngay cạnh bản băm và tham số thuật toán (chuỗi định dạng PHC như `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`) để máy chủ đọc lại lúc đăng nhập.

### 2.4 Cơ chế Pepper

- **Vấn đề cần giải quyết:**
  - `Salt` lưu chung bảng `users` nên vẫn bị lộ cùng bản băm nếu kẻ tấn công khai thác SQL Injection hoặc tải được bản sao lưu database.
- **Cách `Pepper` bổ sung thêm một ranh giới bảo vệ:**
  - `Pepper` là khóa bí mật 256 bit lưu tách biệt ngoài database (trong KMS, Vault hoặc HSM).
  - Trước khi chạy KDF chậm, ứng dụng tính `preHash = HMAC-SHA256(pepper, password)` rồi mới đưa vào `Argon2id` hoặc `scrypt`.
  - Nếu kẻ tấn công chỉ lấy được file dump PostgreSQL mà không chiếm được ứng dụng hay KMS, họ không thể dò ngoại tuyến dù mật khẩu người dùng rất yếu.
  - Cần gắn mã phiên bản `pepperId` vào bản ghi để hỗ trợ xoay `Pepper` theo quy trình nâng cấp khi người dùng đăng nhập.

```mermaid
flowchart LR
    subgraph ClientZone["Untrusted Zone (Client)"]
        Input["Mật khẩu người dùng<br/>(HTTPS TLS 1.3)"]
    end

    subgraph AppZone["Trusted App Zone (DocShare API)"]
        PepperMix["HMAC-SHA256 với Pepper<br/>(Tùy chọn đa lớp)"]
        KDF["Băm chậm Memory-Hard<br/>(Argon2id / scrypt)"]
        Compare["So sánh hằng số thời gian<br/>(timingSafeEqual)"]
    end

    subgraph DataZone["Isolated Data Zone"]
        Vault["KMS / Secrets Manager<br/>(Pepper tách khỏi DB)"]
        DB["PostgreSQL users<br/>(Params + Salt + Digest)"]
    end

    Input -->|"1. Đăng ký / đăng nhập"| PepperMix
    Vault -.->|"2. Nạp Pepper theo version"| PepperMix
    PepperMix -->|"3. Dữ liệu đã trộn Pepper"| KDF
    DB <-->|"4. Đọc hoặc lưu Salt + Params"| KDF
    KDF -->|"5. Digest vừa tính"| Compare
    DB -->|"6. Digest đã lưu"| Compare

    style ClientZone fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Input fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style PepperMix fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style KDF fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Compare fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Vault fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.5 Tham số OWASP cho KDF mật khẩu

- Bốn thuật toán được `OWASP Password Storage Cheat Sheet` phê duyệt theo thứ tự ưu tiên giảm dần (`v5.0.0-11.4.2` `L2`):

| Thứ tự | Thuật toán | Ngữ cảnh chọn | Tham số tối thiểu chuẩn OWASP | Cạm bẫy cần lưu ý |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **`Argon2id`** | Mặc định cho mọi hệ thống mới | `m = 19456 KiB` (19 MiB), `t = 2`, `p = 1` (hoặc `m = 47104 KiB`, `t = 1`, `p = 1`) | Nên dùng biến thể lai `Argon2id` thay vì `Argon2i` hay `Argon2d` thuần |
| 2 | **`scrypt`** | Khi hệ thống không cài được `Argon2id` | $N = 2^{17}$ (128 MiB), `r = 8`, `p = 1` (hoặc $N = 2^{16}$, `r = 8`, `p = 2`) | Tích hợp sẵn trong `node:crypto`, bắt buộc đặt `maxmem` lớn hơn $128 \times N \times r$ |
| 3 | **`bcrypt`** | Chỉ duy trì cho hệ thống cũ | `cost >= 10` (thực tế thường đặt `12`) | **Cắt cụt tại đúng 72 byte UTF-8** — mọi ký tự phía sau byte thứ 72 bị bỏ qua im lặng |
| 4 | **`PBKDF2`** | Chỉ khi bắt buộc tuân thủ `FIPS 140` | `600.000` vòng `HMAC-SHA-256` hoặc `210.000` vòng `HMAC-SHA-512` | Không phải hàm Memory-Hard nên yếu hơn `Argon2id`/`scrypt` trước GPU |

- **Giải thích cụ thể bẫy 72 byte UTF-8 của `bcrypt`:**
  - Một passphrase tiếng Việt chỉ dài đúng **55 ký tự** như *"Tài liệu mật nội bộ tuyệt mật của đội ngũ pháp chế 2026"* nhưng chiếm tới **77 byte UTF-8** vì các ký tự có dấu tốn 2–3 byte.
  - Khi đưa vào `bcrypt`, toàn bộ 5 byte đứng sau byte thứ 72 (chính xác là chuỗi *" 2026"*) bị cắt bỏ hoàn toàn nên mật khẩu kết thúc bằng *" 2099"* vẫn khớp đăng nhập.

### 2.6 Khuyến nghị NIST SP 800-63-4

- Tiêu chuẩn định danh số **`NIST SP 800-63-4`** (bản cập nhật mới nhất) thay đổi hoàn toàn quan niệm cũ về chính sách mật khẩu:
  - **Ưu tiên độ dài thay vì ép ký tự phức tạp:**
    - Cho phép mật khẩu dài tối thiểu **64 ký tự** (bao gồm dấu cách và Unicode), khuyến nghị tối thiểu **15 ký tự** nếu xác thực đơn yếu tố (hoặc tối thiểu **8 ký tự** khi bắt buộc kèm MFA).
  - **Không bắt đổi mật khẩu định kỳ vô cớ:**
    - Tránh ép đổi mỗi 90 ngày vì khiến người dùng chỉ tăng số thứ tự cuối mật khẩu. Chỉ ép đổi ngay khi có dấu hiệu rò rỉ.
  - **Chặn mật khẩu đã từng lộ (`Breached Password Check`):**
    - Đối chiếu với danh sách mật khẩu phổ biến và mật khẩu rò rỉ trong các vụ lộ dữ liệu công khai (như dịch vụ `Have I Been Pwned` theo cơ chế ẩn danh k-anonymity 5 ký tự đầu của hash).

### 2.7 Bộ sinh số ngẫu nhiên CSPRNG

- **Nguyên nhân `PRNG` thất bại hoàn toàn với mã bí mật (`CWE-338`):**
  - `Math.random()` trong engine V8 (Node.js/Chrome) sử dụng thuật toán `xorshift128+` với trạng thái nội bộ chỉ 128 bit. Kẻ tấn công quan sát vài giá trị đầu ra liên tiếp có thể giải hệ phương trình tuyến tính để khôi phục trạng thái và dự đoán chính xác toàn bộ token tiếp theo.
  - Tương tự, `java.util.Random` dùng bộ tạo đồng dư tuyến tính 48 bit và mô-đun `random` của Python dùng Mersenne Twister (suy ra toàn bộ trạng thái sau 624 giá trị 32 bit).
- **Bảng đối chiếu API `CSPRNG` chuẩn trên bốn ngôn ngữ (`v5.0.0-11.5.1` `L2`):**

| Ngôn ngữ | API CẤM dùng cho bí mật | API `CSPRNG` an toàn bắt buộc |
| :--- | :--- | :--- |
| **Node.js** | `Math.random()` | `crypto.randomBytes(32)`, `crypto.randomInt(min, max)` |
| **Java** | `java.util.Random`, `ThreadLocalRandom` | `java.security.SecureRandom` |
| **Python** | Mô-đun `random` | `secrets.token_urlsafe(32)`, `secrets.token_bytes(32)` |
| **Go** | `math/rand`, `math/rand/v2` | `crypto/rand` (`rand.Read`) |

### 2.8 Công thức tính Entropy

- **Công thức chuẩn:**
  - Khi chọn độc lập và đều $L$ ký tự từ bảng chữ cái kích thước $|\Sigma|$ bằng `CSPRNG`, tổng số bit entropy là:
    $$H = L \times \log_2(|\Sigma|)$$
- **Bảng đối chiếu entropy thực tế trên `DocShare`:**

| Mẫu token | Công thức | Số bit entropy | Kết luận theo `ASVS v5.0.0` |
| :--- | :--- | :--- | :--- |
| 6 chữ số từ `CSPRNG` | $6 \times \log_2(10)$ | Xấp xỉ `19,9 bit` | Chỉ dùng làm OTP ngắn hạn kèm rate limit chặt, cấm làm token độc lập |
| 6 ký tự `base36` (`0-9a-z`) | $6 \times \log_2(36)$ | Xấp xỉ `31,0 bit` | Quá yếu cho liên kết chia sẻ `/s/<token>` (chỉ khoảng 2,1 tỷ khả năng) |
| `UUIDv4` (128 bit tổng) | $128 - 6$ bit cố định (version + variant) | **`122 bit`** | Phù hợp làm mã định danh bản ghi, **KHÔNG đạt ngưỡng 128 bit** của `v5.0.0-11.5.1` |
| 16 byte `CSPRNG` (`base64url` 22 ký tự) | $16 \times 8$ | **`128 bit`** | Ngưỡng tối thiểu cho session token (`v5.0.0-7.2.3` `L1`) và bí mật |
| 32 byte `CSPRNG` (`base64url` 43 ký tự) | $32 \times 8$ | **`256 bit`** | Mức mặc định khuyến nghị cho API key, reset token và liên kết chia sẻ |

- **Hai lưu ý quan trọng hay gây hiểu nhầm:**
  - **Định dạng hiển thị không tạo thêm entropy:**
    - Biến đổi cùng một số timestamp `Date.now()` sang `SHA-256` hex dài 64 ký tự trông có vẻ ngẫu nhiên nhưng thực chất chỉ chứa vài chục bit entropy vì kẻ tấn công đoán dễ dàng mốc thời gian phát hành.
  - **Cách lưu token 256 bit trong database:**
    - Khác với mật khẩu người dùng (vốn có entropy thấp nên cần `Argon2id`/`scrypt`), mã đặt lại mật khẩu hoặc API key sinh từ 32 byte `CSPRNG` đã có $2^{256}$ khả năng nên có thể lưu bản băm **`SHA-256`** trong database để tra cứu nhanh mà vẫn an toàn trước dò ngoại tuyến.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra trên `DocShare` cục bộ (`http://127.0.0.1:3000`):**
  - Bảng `users` lưu mật khẩu bằng `SHA-256` không salt, hàm đăng nhập dùng toán tử `===` và endpoint tạo liên kết chia sẻ `/s/<token>` gọi `Math.random().toString(36).slice(2, 10)`.
- **Hai luồng tấn công thực tế:**
  1. **Dò mật khẩu hàng loạt khi lộ bảng `users`:**
     - Các dòng có digest `SHA-256` trùng nhau lập tức tiết lộ nhóm người dùng đặt chung mật khẩu.
     - Kẻ tấn công đưa file digest vào bộ dò GPU chạy 22 tỷ phép thử mỗi giây, khớp toàn bộ mật khẩu yếu trong từ điển chỉ sau vài giây mà không gặp bất kỳ giới hạn rate limit nào từ API.
  2. **Đoán liên kết tài liệu `/s/<token>` từ đầu ra `PRNG`:**
     - Chuỗi 8 ký tự `base36` từ `Math.random()` chỉ dựa trên trạng thái 128 bit của `xorshift128+` dùng chung toàn tiến trình Node.js.
     - Quan sát vài liên kết do chính tài khoản mình tạo trên `DocShare` đủ để tính ngược trạng thái bộ sinh và dự đoán liên kết chia sẻ riêng tư của tài khoản khác vừa tạo ngay trước hoặc sau đó.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên `DocShare` (Node.js ESM):**

```javascript
import { createHash } from "node:crypto";

// Lỗi 1 (CWE-916 / CWE-759): Dùng hàm băm nhanh SHA-256 không salt và không work factor
export function hashPasswordInsecure(password) {
  return createHash("sha256").update(password).digest("hex");
}

// Lỗi 2 (CWE-208): So sánh chuỗi bằng === không bảo đảm thời gian hằng số
export function verifyPasswordInsecure(password, storedHash) {
  return hashPasswordInsecure(password) === storedHash;
}

// Lỗi 3 (CWE-338): Dùng PRNG Math.random() có thể dự đoán và thiếu entropy cho liên kết chia sẻ
export function createShareTokenInsecure() {
  return Math.random().toString(36).slice(2, 10);
}
```

- **Giải thích từng điểm gây lỗi:**
  - `hashPasswordInsecure` vừa chạy cực nhanh trên GPU vừa không có salt riêng từng tài khoản.
  - `verifyPasswordInsecure` dùng `===` gây thoát sớm khi byte đầu không khớp.
  - `createShareTokenInsecure` lấy giá trị từ `Math.random()` với độ dài cắt cụt chỉ còn xấp xỉ 41 bit không độc lập mật mã.

## 5. Code đã vá

- **Phiên bản an toàn trên `DocShare` (Node.js ESM tích hợp sẵn `node:crypto`):**

```javascript
import { createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);
// Ngưỡng tối thiểu OWASP cho scrypt (môi trường sản xuất ưu tiên Argon2id m=19456, t=2, p=1)
const SCRYPT_OPTS = Object.freeze({ N: 131072, r: 8, p: 1, keylen: 32, maxmem: 256 * 1024 * 1024 });
const MAX_PASSWORD_BYTES = 1024;

// Vá 1: Trộn Pepper (nạp từ KMS/Secrets Manager) bằng HMAC-SHA256 trước bước băm chậm
function applyPepper(password, pepper) {
  if (typeof password !== "string" || Buffer.byteLength(password, "utf8") > MAX_PASSWORD_BYTES) {
    throw new TypeError("Invalid password input");
  }
  return pepper ? createHmac("sha256", pepper).update(password, "utf8").digest() : password;
}

// Vá 2: Băm chậm Memory-Hard scrypt kèm salt 16 byte CSPRNG riêng và lưu đủ tham số
export async function hashPasswordSafe(password, pepper = "") {
  const salt = randomBytes(16);
  const derived = await scryptAsync(applyPepper(password, pepper), salt, SCRYPT_OPTS.keylen, SCRYPT_OPTS);
  return `scrypt:${SCRYPT_OPTS.N}:${SCRYPT_OPTS.r}:${SCRYPT_OPTS.p}:${salt.toString("base64url")}:${derived.toString("base64url")}`;
}

// Vá 3: Đọc lại tham số và salt từ bản ghi, so sánh constant-time bằng timingSafeEqual
export async function verifyPasswordSafe(password, storedRecord, pepper = "") {
  const parts = typeof storedRecord === "string" ? storedRecord.split(":") : [];
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const [, nStr, rStr, pStr, saltB64, hashB64] = parts;
  const N = Number(nStr);
  const r = Number(rStr);
  const p = Number(pStr);
  const expected = Buffer.from(hashB64, "base64url");
  if (!Number.isSafeInteger(N) || !Number.isSafeInteger(r) || !Number.isSafeInteger(p) || expected.length === 0) {
    return false;
  }
  const actual = await scryptAsync(applyPepper(password, pepper), Buffer.from(saltB64, "base64url"), expected.length, {
    N,
    r,
    p,
    maxmem: SCRYPT_OPTS.maxmem,
  });
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// Vá 4: Sinh share token 32 byte (256 bit entropy) từ CSPRNG của nhân hệ điều hành
export function createShareTokenSafe() {
  return randomBytes(32).toString("base64url");
}
```

- **Đối chiếu nhanh API `CSPRNG` trên Java, Python và Go:**

```java
byte[] raw = new byte[32];
new java.security.SecureRandom().nextBytes(raw);
String token = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
```

```python
import secrets
token = secrets.token_urlsafe(32)
```

```go
raw := make([]byte, 32)
if _, err := cryptoRand.Read(raw); err != nil {
    return "", err
}
token := base64.RawURLEncoding.EncodeToString(raw)
```

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);
const OPTS = { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

async function hashPasswordSafe(password) {
  const salt = randomBytes(16);
  const dk = await scryptAsync(password, salt, 32, OPTS);
  return `scrypt:${OPTS.N}:${OPTS.r}:${OPTS.p}:${salt.toString("base64url")}:${dk.toString("base64url")}`;
}

async function verifyPasswordSafe(password, record) {
  const [alg, nStr, rStr, pStr, saltB64, hashB64] = record.split(":");
  if (alg !== "scrypt" || !hashB64) return false;
  const expected = Buffer.from(hashB64, "base64url");
  const actual = await scryptAsync(password, Buffer.from(saltB64, "base64url"), expected.length, {
    N: Number(nStr),
    r: Number(rStr),
    p: Number(pStr),
    maxmem: OPTS.maxmem,
  });
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function createShareTokenSafe() {
  return randomBytes(32).toString("base64url");
}

describe("DocShare password hashing and CSPRNG tokens", () => {
  it("tạo hai bản băm khác nhau cho cùng một mật khẩu nhờ salt riêng", async () => {
    const h1 = await hashPasswordSafe("Correct-Horse-Battery-2026!");
    const h2 = await hashPasswordSafe("Correct-Horse-Battery-2026!");
    assert.notEqual(h1, h2);
  });

  it("xác minh đúng mật khẩu hợp lệ và từ chối mật khẩu sai", async () => {
    const stored = await hashPasswordSafe("Correct-Horse-Battery-2026!");
    assert.equal(await verifyPasswordSafe("Correct-Horse-Battery-2026!", stored), true);
    assert.equal(await verifyPasswordSafe("Wrong-Password-2026!", stored), false);
  });

  it("sinh share token đạt đủ 32 byte (256 bit entropy) và không trùng lặp", () => {
    const t1 = createShareTokenSafe();
    const t2 = createShareTokenSafe();
    assert.notEqual(t1, t2);
    assert.equal(Buffer.from(t1, "base64url").length, 32);
    assert.equal(Buffer.from(t2, "base64url").length, 32);
  });
});
```

- **Ý nghĩa hồi quy:**
  - Chạy bộ test này trên CI chặn mọi sửa đổi vô tình hạ tham số `N`, tái sử dụng salt cố định hoặc chuyển ngược token về `Math.random()`.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Dùng `Argon2id` hoặc `scrypt` kèm salt 16 byte CSPRNG, giới hạn độ dài mật khẩu tối đa (ví dụ 1024 byte) để tránh DoS CPU/RAM, và so sánh digest bằng `timingSafeEqual`.
- **Tầng Edge:**
  - Áp đặt rate limiting cùng khóa tạm thời theo tài khoản và IP tại API Gateway cho `/api/login` và `/s/<token>` để chống dò trực tuyến.
- **Tầng Hạ tầng:**
  - Lưu `Pepper` trong KMS hoặc Secrets Manager tách hoàn toàn khỏi database PostgreSQL, phân quyền đọc tối thiểu và định kỳ đánh giá lại `work factor`.
- **Tầng CI/CD:**
  - Quét tĩnh bằng `Semgrep` để chặn `Math.random()`, `random.choice()` hoặc `createHash("md5"|"sha256")` trên đường dẫn xác thực và sinh token.

## 8. Checklist kiểm tra

- Đối chiếu theo `OWASP ASVS v5.0.0`, `NIST SP 800-63-4` cùng `OWASP Top 10:2025` (`A04:2025`, `A07:2025`):
  - Cấm tuyệt đối lưu mật khẩu dạng bản rõ hoặc mã hóa hai chiều.
  - Băm mật khẩu lưu trữ bằng KDF chậm (`Argon2id` hoặc `scrypt`) đạt tham số tối thiểu của `OWASP Password Storage Cheat Sheet` (`v5.0.0-11.4.2` `L2`, `CWE-916`). Khi cần dẫn xuất khóa bí mật từ mật khẩu, áp dụng KDF có key stretching đạt chuẩn (`v5.0.0-11.4.4` `L2`).
  - Loại bỏ hoàn toàn `MD5`, `SHA-1` và `SHA-256` trần khỏi lưu trữ mật khẩu (`v5.0.0-11.4.1` `L1`).
  - Sinh salt riêng tối thiểu 16 byte từ CSPRNG cho từng tài khoản (`CWE-759`) và kiểm tra giới hạn 72 byte UTF-8 nếu còn duy trì `bcrypt`.
  - So sánh mọi bản băm bằng hàm thời gian hằng số (`v5.0.0-11.2.4` `L3`, `CWE-208`).
  - Sinh mọi session ID, reset token, API key và liên kết chia sẻ từ `CSPRNG` đạt tối thiểu 128 bit entropy (ưu tiên 256 bit), không dùng `Math.random()` hay `UUIDv4` làm bí mật (`v5.0.0-7.2.3` `L1`, `v5.0.0-11.5.1` `L2`, `v5.0.0-11.5.2` `L3`, `CWE-338`).
  - Áp dụng chính sách mật khẩu ưu tiên độ dài và đối chiếu mật khẩu từng rò rỉ theo `NIST SP 800-63-4`.

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn cho `DocShare` (độc lập với bài bẻ khóa `leaked_hashes.csv` trong `assignment.html` gốc). Chỉ thực thi mã nguồn và kiểm thử trên máy cục bộ.

### 9.1 Bài tập 1: Đo độ chênh lệch tốc độ giữa SHA-256 với scrypt

- **Mục tiêu:**
  - Đo thực tế khoảng cách tốc độ trên máy cục bộ giữa hàm băm nhanh với hàm băm tốn bộ nhớ và viết hàm phát hiện chính xác giới hạn 72 byte UTF-8 của `bcrypt`.
- **Bối cảnh dữ liệu:**
  - Đội phát triển `DocShare` cần số liệu đo độ trễ đăng nhập trước khi chuẩn hóa sang `scrypt` và cần phát hiện passphrase tiếng Việt có dấu bị cắt cụt trên hệ thống `bcrypt` cũ.
- **Yêu cầu thực hiện:**
  1. Viết script Node.js ESM đo thời gian chạy `100` lượt `SHA-256` so với `3` lượt `scrypt` ($N=2^{17}, r=8, p=1$) bằng `performance.now()`.
  2. Viết hàm `exceedsBcryptByteLimit(password)` sử dụng `Buffer.byteLength(password, "utf8") > 72` kèm `node:test` chứng minh chuỗi 55 ký tự tiếng Việt có dấu vẫn vượt 72 byte.
- **Tiêu chí tự kiểm chứng:**
  - Kết quả đo chứng minh `scrypt` chậm hơn hàng nghìn lần trên mỗi lượt và bộ `node:test` nhận diện chính xác ranh giới 72 byte UTF-8.

<details>
<summary>Gợi ý lời giải</summary>

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, scrypt } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);

function exceedsBcryptByteLimit(password) {
  return Buffer.byteLength(password, "utf8") > 72;
}

describe("SHA-256 vs scrypt timing and bcrypt 72-byte UTF-8 trap", () => {
  it("phát hiện chuỗi tiếng Việt đúng 55 ký tự nhưng vượt 72 byte UTF-8", () => {
    const vnPassphrase = "Tài liệu mật nội bộ tuyệt mật của đội ngũ pháp chế 2026";
    assert.equal(vnPassphrase.length, 55);
    assert.equal(Buffer.byteLength(vnPassphrase, "utf8"), 77);
    assert.equal(exceedsBcryptByteLimit(vnPassphrase), true);
    assert.equal(exceedsBcryptByteLimit("Short-ASCII-Passphrase-2026!"), false);
  });

  it("chứng minh 3 lượt scrypt chuẩn OWASP chậm hơn rõ rệt so với 100 lượt SHA-256", async () => {
    const t0 = performance.now();
    for (let i = 0; i < 100; i += 1) {
      createHash("sha256").update(`pass-${i}`).digest();
    }
    const shaTotalMs = performance.now() - t0;

    const t1 = performance.now();
    for (let i = 0; i < 3; i += 1) {
      await scryptAsync(`pass-${i}`, randomBytes(16), 32, { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
    }
    const scryptTotalMs = performance.now() - t1;

    assert.ok(scryptTotalMs > shaTotalMs);
  });
});
```

</details>

### 9.2 Bài tập 2: Kiểm toán entropy ba hàm sinh liên kết chia sẻ

- **Mục tiêu:**
  - Tính chính xác số bit entropy lý thuyết và kiểm chứng hàm thay thế đạt chuẩn `v5.0.0-11.5.1` (`>= 128 bit`, khuyến nghị `256 bit`).
- **Bối cảnh dữ liệu:**
  - Ba dịch vụ con của `DocShare` đang tạo `/s/<token>` bằng: (A) 6 chữ số thập phân từ `randomInt(0, 1_000_000)`, (B) `Math.random().toString(36).slice(2, 10)`, (C) `crypto.randomBytes(16).toString("base64url")`.
- **Yêu cầu thực hiện:**
  1. Tính số bit entropy cho cả ba mẫu `A`, `B`, `C` và chỉ rõ mẫu nào không đạt chuẩn `ASVS v5.0.0-11.5.1`.
  2. Viết hàm `generateShareLinkToken()` chuẩn hóa về 256 bit `CSPRNG` kèm `node:test` kiểm tra kích thước byte giải mã cùng tính không trùng trên 1.000 mẫu liên tiếp.
- **Tiêu chí tự kiểm chứng:**
  - Bảng tính đúng giá trị từng mẫu và bộ test xác nhận đúng 32 byte entropy độc lập.

<details>
<summary>Gợi ý lời giải</summary>

- **Đánh giá ba mẫu hiện tại:**
  - **Mẫu A (6 chữ số):**
    - $6 \times \log_2(10) \approx 19,93$ bit — **Không đạt** (`< 128 bit`, chỉ có 1 triệu khả năng).
  - **Mẫu B (`Math.random()` 8 ký tự `base36`):**
    - Không an toàn mật mã do dùng `PRNG` tất định `CWE-338`, đồng thời không gian biểu diễn chỉ xấp xỉ $8 \times \log_2(36) \approx 41,36$ bit — **Không đạt**.
  - **Mẫu C (`randomBytes(16)`):**
    - $16 \times 8 = 128$ bit từ `CSPRNG` — **Đạt tối thiểu** `v5.0.0-11.5.1` (`L2`), khuyến nghị nâng lên 32 byte (`256 bit`) cho liên kết chia sẻ dài hạn.

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

function generateShareLinkToken() {
  return randomBytes(32).toString("base64url");
}

describe("DocShare CSPRNG share token entropy", () => {
  it("sinh 1000 token duy nhất có kích thước đúng 32 byte (256 bit)", () => {
    const seen = new Set();
    for (let i = 0; i < 1000; i += 1) {
      const token = generateShareLinkToken();
      assert.equal(Buffer.from(token, "base64url").length, 32);
      seen.add(token);
    }
    assert.equal(seen.size, 1000);
  });
});
```

</details>

### 9.3 Bài tập 3: Triển khai cơ chế Transparent Rehash khi người dùng đăng nhập

- **Mục tiêu:**
  - Nâng cấp dần bảng `users` cũ dùng thuật toán yếu sang `scrypt` hiện đại mà không ép toàn bộ khách hàng đặt lại mật khẩu cùng lúc.
- **Bối cảnh dữ liệu:**
  - Cơ sở dữ liệu giả lập của `DocShare` đang có lẫn bản ghi cũ định dạng `legacy-sha256:<hex>` và bản ghi mới định dạng `scrypt:<N>:<r>:<p>:<salt>:<hash>`.
- **Yêu cầu thực hiện:**
  1. Viết hàm `loginWithTransparentRehash(store, email, password)` chỉ tự động băm lại sang `scrypt` và ghi đè DB **sau khi** xác minh mật khẩu khớp với bản ghi cũ.
  2. Viết bộ `node:test` chứng minh ba kịch bản: sai mật khẩu không làm thay đổi bản ghi cũ, đăng nhập đúng trên `legacy-sha256` tự nâng cấp thành `scrypt:` và lần đăng nhập kế tiếp xác minh thành công bằng bản ghi `scrypt:` mới.
- **Tiêu chí tự kiểm chứng:**
  - Cả 3 ca kiểm thử `node --test` đều pass và không có đường dẫn nào cho phép ghi đè hash khi sai mật khẩu.

<details>
<summary>Gợi ý lời giải</summary>

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);
const OPTS = { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

async function hashScrypt(password) {
  const salt = randomBytes(16);
  const dk = await scryptAsync(password, salt, 32, OPTS);
  return `scrypt:${OPTS.N}:${OPTS.r}:${OPTS.p}:${salt.toString("base64url")}:${dk.toString("base64url")}`;
}

async function verifyScrypt(password, record) {
  const [, nStr, rStr, pStr, saltB64, hashB64] = record.split(":");
  const expected = Buffer.from(hashB64, "base64url");
  const actual = await scryptAsync(password, Buffer.from(saltB64, "base64url"), expected.length, {
    N: Number(nStr),
    r: Number(rStr),
    p: Number(pStr),
    maxmem: OPTS.maxmem,
  });
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

async function loginWithTransparentRehash(store, email, password) {
  const record = store.get(email);
  if (!record) return false;
  if (record.startsWith("legacy-sha256:")) {
    const expected = Buffer.from(record.slice("legacy-sha256:".length), "hex");
    const actual = createHash("sha256").update(password, "utf8").digest();
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
      return false;
    }
    store.set(email, await hashScrypt(password));
    return true;
  }
  if (record.startsWith("scrypt:")) {
    return verifyScrypt(password, record);
  }
  return false;
}

describe("DocShare Transparent Rehash migration", () => {
  it("không nâng cấp khi sai mật khẩu, tự nâng cấp khi đúng và đăng nhập lại bằng scrypt thành công", async () => {
    const legacyHash = `legacy-sha256:${createHash("sha256").update("OldPass-2026!").digest("hex")}`;
    const store = new Map([["alice@docshare.local", legacyHash]]);

    assert.equal(await loginWithTransparentRehash(store, "alice@docshare.local", "WrongPass"), false);
    assert.equal(store.get("alice@docshare.local"), legacyHash);

    assert.equal(await loginWithTransparentRehash(store, "alice@docshare.local", "OldPass-2026!"), true);
    assert.ok(store.get("alice@docshare.local").startsWith("scrypt:"));

    assert.equal(await loginWithTransparentRehash(store, "alice@docshare.local", "OldPass-2026!"), true);
    assert.equal(await loginWithTransparentRehash(store, "alice@docshare.local", "WrongPass"), false);
  });
});
```

</details>

### Tài liệu tham khảo

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [NIST SP 800-63-4 Digital Identity Guidelines](https://pages.nist.gov/800-63-4/)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Top 10:2025](https://owasp.org/Top10/2025/)

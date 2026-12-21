# Nhận diện lỗi dùng sai mật mã trong mã nguồn

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Chọn đúng cái tên `AES-256` hay `SHA-256` vẫn tạo ra lỗ hổng nghiêm trọng nếu dòng code gọi API dùng sai chế độ khối, cố định `IV`, tái sử dụng `nonce`, đặt cứng khóa hoặc quên xác thực toàn vẹn bản mã.
- **Lý do kiểm toán mã nguồn mật mã là kỹ năng bắt buộc của AppSec Engineer:**
  - Nhiều lỗ hổng mật mã trong ứng dụng thật đến từ các giá trị mặc định nguy hiểm (**Insecure Defaults**) của thư viện chuẩn (như `Cipher.getInstance("AES")` trong Java tự chọn chế độ `ECB`) hoặc thói quen sao chép mẫu code thiếu kiểm chứng từ tài liệu cũ.
- **Giải thích các thuật ngữ nền tảng khi xuất hiện lần đầu:**
  - **CBC Bit-Flipping** *(lật bit bản mã trên chế độ CBC)*:
    - Kỹ thuật sửa byte trên `IV` hoặc khối bản mã $C_{i-1}$ để làm biến đổi chính xác từng ký tự mong muốn trong khối bản rõ $P_i$ sau khi giải mã mà hoàn toàn không cần biết khóa bí mật.
  - **Padding Oracle** *(kênh suy đoán đệm `PKCS#7`)*:
    - Tình huống máy chủ trả thông báo lỗi hoặc thời gian phản hồi khác nhau giữa lỗi đệm giải mã sai với lỗi dữ liệu nghiệp vụ, giúp kẻ tấn công giải mã từng byte bản rõ chỉ qua tối đa 256 yêu cầu mỗi byte.
  - **Keystream Reuse** *(trùng lặp luồng khóa)*:
    - Khi hai thông điệp dùng chung `(key, nonce)` trên chế độ bộ đếm (`AES-CTR`, `AES-GCM`, `ChaCha20`), bộ mã sinh ra cùng một luồng khóa nên phép XOR hai bản mã trực tiếp làm lộ `P1 XOR P2`.
  - **Timing Side-Channel** *(kênh rò rỉ thời gian)*:
    - Phép so sánh chuỗi `===` hoặc `.equals()` thoát ngay ở byte sai đầu tiên khiến thời gian thực thi tỉ lệ thuận với độ dài tiền tố trùng khớp.
  - **Encrypt-then-MAC** *(mã hóa trước rồi tính MAC sau)*:
    - Thứ tự chuẩn bắt buộc khi ghép mã hóa với `MAC` thủ công: tính `HMAC` trên toàn bộ `(IV || Ciphertext)` và kiểm tra `HMAC` thành công trước khi cho phép giải mã.
  - **Cryptographic Agility** *(tính linh hoạt mật mã)*:
    - Thiết kế cho phép thay đổi thuật toán, độ dài khóa hoặc phiên bản khóa qua cấu hình và metadata mà không phải viết lại mã nghiệp vụ.
- **Ví dụ thực tế trên `DocShare`:**
  - `DocShare` lưu cookie phân quyền đã mã hóa bằng `AES-256-CBC` với `IV` cố định toàn số `0` và không kèm thẻ xác thực. Kẻ tấn công không biết khóa `AES` nhưng vẫn lật chính xác byte `IV` để biến chuỗi `"role=user;uid=07"` thành `"role=admn;uid=07"` trên cookie của chính mình.
- **Tác động thực tế khi làm sai:**
  - Leo thang đặc quyền qua giả mạo dữ liệu mã hóa, giải mã trái phép toàn bộ cookie phiên qua Padding Oracle hoặc làm lộ nội dung bản tin mật qua trùng luồng khóa.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A04:2025` — Cryptographic Failures), `OWASP ASVS v5.0.0` (`v5.0.0-11.2.1`–`11.2.5`, `v5.0.0-11.3.1`–`11.3.5`, `v5.0.0-11.4.1`, `v5.0.0-11.4.2`, `v5.0.0-11.5.1`, `v5.0.0-12.3.2`, `v5.0.0-13.3.1`), `OWASP WSTG v4.2` (`WSTG-v42-CRYP-02`, `WSTG-v42-CRYP-04`), `NIST SP 800-131A Rev. 2`, `CWE-327`, `CWE-328`, `CWE-321`, `CWE-329`, `CWE-323`, `CWE-338`, `CWE-295`, `CWE-916`, `CWE-759`, `CWE-353`, `CWE-649`, `CWE-326`, `CWE-208`.

## 2. Cơ chế hoạt động

### 2.1 Danh mục mười mẫu dùng sai mật mã kèm mã CWE lá

- Khi kiểm toán mã nguồn đa ngôn ngữ (Node.js, Java, Python, Go), kỹ sư AppSec luôn tra đối chiếu chính xác 10 mẫu dùng sai mật mã với mã `CWE` lá cụ thể và yêu cầu `ASVS v5.0.0` tương ứng (theo lộ trình loại bỏ thuật toán cũ của `NIST SP 800-131A Rev. 2`):

| STT | Mẫu dùng sai mật mã | Mã `CWE` lá chuẩn | `ASVS v5.0.0` vi phạm | Dấu hiệu nhận diện trong code | Cách khắc phục chuẩn |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Thuật toán hoặc chế độ khối yếu | `CWE-327` | `v5.0.0-11.3.1` (`L1`) | `DES`, `3DES`, `RC4`, `aes-256-ecb`, Java `Cipher.getInstance("AES")` | Chuyển sang `AES-256-GCM` hoặc `ChaCha20-Poly1305` |
| 2 | Hàm băm bị gãy va chạm | `CWE-328` | `v5.0.0-11.4.1` (`L1`) | `MD5`, `SHA-1` cho chữ ký, toàn vẹn tệp hoặc ký liên kết | Dùng `SHA-256`/`SHA-3` hoặc `HMAC-SHA256` |
| 3 | Khóa bí mật đặt cứng trong mã nguồn | `CWE-321` | `v5.0.0-13.3.1` (`L2`) | Hằng số key hoặc fallback `process.env.KEY \|\| "default"` | Nạp runtime Fail-Closed từ KMS hoặc Vault |
| 4 | `IV` tĩnh không ngẫu nhiên cho `CBC` | `CWE-329` | `v5.0.0-11.3.4` (`L3`) | `Buffer.alloc(16, 0)`, lấy `IV` bằng chính khóa hay `userId` | Sinh mới bằng CSPRNG cho mỗi bản tin hoặc đổi sang AEAD |
| 5 | Tái sử dụng `Nonce` trên `CTR`/`GCM` | `CWE-323` | `v5.0.0-11.3.4` (`L3`) | Biến `nonce` khai báo ngoài hàm hoặc bộ đếm reset sau restart | Sinh mới 12 byte CSPRNG bên trong mỗi lần mã hóa |
| 6 | Bộ sinh số giả ngẫu nhiên yếu (`PRNG`) | `CWE-338` | `v5.0.0-11.5.1` (`L2`) | `Math.random()`, `java.util.Random`, Python `random`, Go `math/rand` | Dùng `crypto.randomBytes`, `SecureRandom`, `secrets`, `crypto/rand` |
| 7 | Tắt xác minh chứng chỉ TLS phía client | `CWE-295` | `v5.0.0-12.3.2` (`L2`) | `rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify: true` | Bật xác minh mặc định và nạp tường minh Private CA |
| 8 | Băm mật khẩu nhanh hoặc thiếu salt | `CWE-916`, `CWE-759` | `v5.0.0-11.4.2` (`L2`) | `sha256(password)`, không có salt riêng từng tài khoản | Dùng `Argon2id` hoặc `scrypt` kèm salt 16 byte CSPRNG |
| 9 | Mã hóa thiếu xác thực toàn vẹn | `CWE-353`, `CWE-649` | `v5.0.0-11.3.3` (`L2`), `v5.0.0-11.2.5` (`L3`) | `AES-CBC`/`AES-CTR` gửi ra client không gắn MAC hoặc lỗi padding lộ rõ | Dùng AEAD (`AES-256-GCM`) hoặc Encrypt-then-MAC (`v5.0.0-11.3.5`) |
| 10 | Độ dài khóa quá ngắn hoặc so sánh thường | `CWE-326`, `CWE-208` | `v5.0.0-11.2.3` (`L2`), `v5.0.0-11.2.4` (`L3`) | `RSA-1024`, khóa đối xứng dưới 128 bit, so sánh MAC bằng `===` | Dùng `RSA-3072`/`Ed25519`/`AES-256` kèm `timingSafeEqual` |

### 2.2 Toán học đứng sau CBC Bit-Flipping cùng Padding Oracle

- **Vấn đề cần giải quyết:**
  - Hiểu vì sao một chuỗi mã hóa `AES-256-CBC` trông hoàn toàn ngẫu nhiên vẫn có thể bị chỉnh sửa nội dung chính xác theo ý muốn của kẻ tấn công.
- **Phép biến đổi trực tiếp của `CBC Bit-Flipping`:**
  - Khi giải mã khối đầu tiên $C_1$ của `AES-CBC`, công thức giải mã là:
    $$P_1 = D_K(C_1) \oplus IV$$
  - Nếu kẻ tấn công giữ nguyên $C_1$ nhưng sửa $IV$ thành $IV' = IV \oplus \Delta$, máy chủ sẽ giải mã ra bản rõ mới:
    $$P_1' = D_K(C_1) \oplus IV' = P_1 \oplus \Delta$$
  - **Ví dụ thực tế bằng từng byte trên `DocShare`:**
    - Giả sử bản rõ khối 1 dài 16 byte là `"role=user;uid=07"`, trong đó 4 byte tại vị trí chỉ số `5..8` là `"user"` (`0x75 0x73 0x65 0x72`).
    - Kẻ tấn công muốn đổi thành `"admn"` (`0x61 0x64 0x6d 0x6e`). Chỉ cần tính $\Delta_j = \text{ord}(\text{"user"}[j]) \oplus \text{ord}(\text{"admn"}[j])$ rồi XOR trực tiếp $\Delta_j$ vào byte thứ `5..8` của `IV`:
      - Vị trí 5: `'u'` (`0x75`) $\oplus$ `'a'` (`0x61`) = `0x14`
      - Vị trí 6: `'s'` (`0x73`) $\oplus$ `'d'` (`0x64`) = `0x17`
      - Vị trí 7: `'e'` (`0x65`) $\oplus$ `'m'` (`0x6d`) = `0x08`
      - Vị trí 8: `'r'` (`0x72`) $\oplus$ `'n'` (`0x6e`) = `0x1c`
    - Máy chủ giải mã bằng khóa bí mật thật và thu được đúng chuỗi `"role=admn;uid=07"` mà không hề hay biết dữ liệu đã bị sửa.
- **Cơ chế `Padding Oracle` (`WSTG-v42-CRYP-02`, `v5.0.0-11.2.5` `L3`):**
  - `AES-CBC` phải đệm khối cuối theo `PKCS#7` (ví dụ thiếu 3 byte thì đệm `0x03 0x03 0x03`).
  - Nếu máy chủ trả `500 Internal Server Error` khi đệm `PKCS#7` sai nhưng trả `400 Bad Request` khi đệm đúng mà JSON sai cú pháp, kẻ tấn công chỉ cần thử lần lượt `0x00` đến `0xFF` (tối đa 256 lần) trên byte cuối khối trước để ép byte cuối khối hiện tại giải mã ra `0x01`, từ đó giải phương trình tìm ngược toàn bộ bản rõ từng byte một.

### 2.3 Toán học đứng sau lỗi tái sử dụng Nonce

- **Cơ chế trùng luồng khóa trên `AES-CTR` cùng `AES-GCM` (`CWE-323`):**
  - Cả `AES-CTR` và `AES-GCM` đều dùng cặp `(key, nonce)` để sinh một luồng khóa giả ngẫu nhiên $KS = E_K(\text{nonce} \parallel \text{counter})$ rồi mã hóa bằng phép XOR:
    $$C_1 = P_1 \oplus KS, \quad C_2 = P_2 \oplus KS$$
  - Nếu dùng chung một `nonce` cho hai bản tin trên cùng khóa $K$, khi XOR hai bản mã với nhau, luồng khóa $KS$ bị triệt tiêu hoàn toàn:
    $$C_1 \oplus C_2 = (P_1 \oplus KS) \oplus (P_2 \oplus KS) = P_1 \oplus P_2$$
  - Khi kẻ tấn công biết (hoặc đoán được) phần đầu của $P_1$ (ví dụ tiêu đề JSON `{"doc":"public"`), phép tính $P_2 = (C_1 \oplus C_2) \oplus P_1$ lập tức khôi phục nguyên bản rõ $P_2$. Riêng với `AES-GCM`, trùng `nonce` còn làm lộ phương trình đa thức `GHASH` giúp kẻ tấn công tính ra khóa xác thực $H$ và giả mạo `Auth Tag` cho mọi bản mã tùy ý (**Forbidden Attack**).

```mermaid
flowchart LR
    subgraph Unsafe["Cấu hình sai (A04:2025)"]
        CBC["AES-CBC thiếu MAC<br/>(CWE-353 / CWE-329)"]
        CTR["AES-CTR / GCM<br/>(Tái sử dụng Nonce CWE-323)"]
        LossInt["CBC Bit-Flipping và<br/>Padding Oracle"]
        LossConf["C1 XOR C2 = P1 XOR P2<br/>(Mất bí mật và GHASH)"]
    end

    subgraph Safe["Cấu hình AEAD (ASVS v5.0.0 V11)"]
        CSPRNG["CSPRNG mỗi lần gọi<br/>(12-byte Nonce mới)"]
        GCM["AES-256-GCM<br/>(AuthTag 16 byte + AAD)"]
        Verify["Xác minh AuthTag trước<br/>+ Lỗi phản hồi đồng nhất"]
    end

    CBC -->|"Sửa byte IV hoặc khối trước"| LossInt
    CTR -->|"Dùng chung Key và Nonce"| LossConf
    CSPRNG -->|"Cấp Nonce duy nhất"| GCM
    GCM -->|"Đóng gói Nonce + Tag + Ciphertext"| Verify
    Verify --x|"Từ chối mọi sai lệch"| LossInt

    style Unsafe fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Safe fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style CBC fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style CTR fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style LossInt fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style LossConf fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style CSPRNG fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style GCM fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Verify fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.4 Bộ năm câu hỏi kiểm duyệt mã mật mã

- Khi review một Pull Request có đụng tới `crypto`, `javax.crypto`, `hashlib`, `cryptography` hay `crypto/*`, kiểm tra lần lượt năm câu hỏi sau:
  1. **Thư viện chuẩn (`v5.0.0-11.2.1` `L2`):**
     - Mã nguồn có dùng thư viện mật mã chính thống hay tự cài đặt thủ công phép trộn/đệm?
  2. **Thuật toán cùng độ dài khóa (`v5.0.0-11.2.3`, `11.3.1`, `11.4.1`):**
     - Có loại bỏ hoàn toàn `ECB`, `DES`, `3DES`, `RC4`, `MD5`, `SHA-1`, `PKCS#1 v1.5` và khóa dưới 128 bit an toàn không?
  3. **Tính duy nhất của `IV`/`Nonce` (`v5.0.0-11.3.4`):**
     - Giá trị này có sinh mới từ `CSPRNG` ngay bên trong từng lời gọi mã hóa thay vì đặt hằng số hay biến cấp module không?
  4. **Toàn vẹn cùng xử lý lỗi (`v5.0.0-11.3.3`, `11.2.4`, `11.2.5`):**
     - Bản mã có dùng `AEAD` (hoặc `Encrypt-then-MAC`), trả thông báo lỗi đồng nhất chống `Padding Oracle` và so sánh MAC bằng hàm thời gian hằng số không?
  5. **Quản trị khóa cùng TLS (`v5.0.0-13.3.1`, `12.3.2`):**
     - Khóa có nạp runtime từ KMS/Vault thay vì hardcode, và mọi kết nối TLS client có giữ nguyên xác minh chứng chỉ không?

## 3. Kịch bản khai thác

- **Điều kiện phát sinh trên `DocShare` cục bộ (`http://127.0.0.1:3000`):**
  - Cookie phiên lưu dạng `base64url(iv || aes256cbc(key, iv, "role=user;uid=07"))` không kèm `HMAC`, hoặc hàm mã hóa ghi chú dùng `AES-256-CTR` với biến `const FIXED_NONCE = Buffer.alloc(16, 1)` đặt ở cấp module.
- **Hậu quả thực tế:**
  - Với cookie `AES-CBC` thiếu xác thực: kẻ tấn công lật 4 byte tại vị trí `5..8` của `iv` và gửi lại cookie đã sửa, khiến `DocShare` giải mã ra chuỗi quyền mới mà không phát sinh ngoại lệ nào.
  - Với `AES-CTR` dùng chung `nonce`: bất kỳ bản ghi nào mà kẻ tấn công biết trước văn bản gốc đều cho phép suy thẳng ra luồng khóa $KS = C_1 \oplus P_1$ và giải mã tức thì mọi bản ghi mật khác đã mã hóa cùng `nonce`.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên `DocShare` (Node.js ESM):**

```javascript
import crypto from "node:crypto";

// Lỗi 1 (CWE-321): Đặt cứng bí mật tạo khóa ngay trong mã nguồn
const STATIC_KEY = crypto.createHash("sha256").update("docshare-static-secret").digest();
// Lỗi 2 (CWE-329): IV cố định toàn số 0 dùng chung mọi phiên
const FIXED_IV = Buffer.alloc(16, 0);

export function encryptSessionInsecure(payloadText) {
  // Lỗi 3 (CWE-353): Dùng AES-CBC thiếu xác thực toàn vẹn (Auth Tag hoặc HMAC)
  const cipher = crypto.createCipheriv("aes-256-cbc", STATIC_KEY, FIXED_IV);
  return Buffer.concat([cipher.update(payloadText, "utf8"), cipher.final()]).toString("base64url");
}

export function decryptSessionInsecure(token) {
  const decipher = crypto.createDecipheriv("aes-256-cbc", STATIC_KEY, FIXED_IV);
  return Buffer.concat([
    decipher.update(Buffer.from(token, "base64url")),
    decipher.final(),
  ]).toString("utf8");
}
```

- **Đối chiếu các mẫu lỗi phổ biến trên Java, Python cùng Go:**
  - **Java (`CWE-327` — `AES` mặc định thành `AES/ECB/PKCS5Padding`):**

```java
Cipher cipher = Cipher.getInstance("AES");
```

  - **Python (`CWE-338` — dùng `random` không an toàn mật mã sinh OTP):**

```python
import random
otp = "".join(random.choices("0123456789", k=6))
```

  - **Go (`CWE-328` — dùng `MD5` tạo chữ ký liên kết tải tệp):**

```go
sum := md5.Sum([]byte(secret + docID))
```

## 5. Code đã vá

- **Phiên bản an toàn trên `DocShare` (Node.js ESM):**

```javascript
import crypto from "node:crypto";

const NONCE_BYTES = 12;
const AUTH_TAG_BYTES = 16;

export function encryptSessionSafe(payloadText, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new TypeError("Key must be a 32-byte Buffer loaded from KMS or Vault");
  }
  // Vá 1 (v5.0.0-11.3.4): Sinh mới 12-byte nonce bằng CSPRNG trong từng lời gọi
  const nonce = crypto.randomBytes(NONCE_BYTES);
  // Vá 2 (v5.0.0-11.3.2 / 11.3.3): Chuyển sang AES-256-GCM bảo vệ bí mật cùng toàn vẹn
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce, { authTagLength: AUTH_TAG_BYTES });
  const ciphertext = Buffer.concat([cipher.update(payloadText, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([nonce, authTag, ciphertext]).toString("base64url");
}

export function decryptSessionSafe(token, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new TypeError("Key must be a 32-byte Buffer loaded from KMS or Vault");
  }
  if (typeof token !== "string") {
    throw new Error("Invalid encrypted session");
  }
  const raw = Buffer.from(token, "base64url");
  if (raw.length < NONCE_BYTES + AUTH_TAG_BYTES) {
    throw new Error("Invalid encrypted session");
  }
  const nonce = raw.subarray(0, NONCE_BYTES);
  const authTag = raw.subarray(NONCE_BYTES, NONCE_BYTES + AUTH_TAG_BYTES);
  const ciphertext = raw.subarray(NONCE_BYTES + AUTH_TAG_BYTES);
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: AUTH_TAG_BYTES });
    // Vá 3: Xác minh authTag trước khi trả dữ liệu
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  } catch {
    // Vá 4 (v5.0.0-11.2.5): Trả một thông báo lỗi đồng nhất chống Padding Oracle
    throw new Error("Invalid encrypted session");
  }
}
```

- **Đối chiếu bản vá chuẩn trên Java, Python cùng Go:**
  - **Java (`AES/GCM/NoPadding` kèm `SecureRandom`):**

```java
byte[] nonce = new byte[12];
new SecureRandom().nextBytes(nonce);
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(128, nonce));
```

  - **Python (`AESGCM` kèm `os.urandom(12)` và `secrets`):**

```python
import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

otp = "".join(secrets.choice("0123456789") for _ in range(6))
nonce = os.urandom(12)
sealed = nonce + AESGCM(key_bytes).encrypt(nonce, b"role=user;uid=07", None)
```

  - **Go (`cipher.NewGCM` kèm `crypto/rand` và `crypto/hmac`):**

```go
block, err := aes.NewCipher(keyBytes)
if err != nil {
    return nil, err
}
gcm, err := cipher.NewGCM(block)
if err != nil {
    return nil, err
}
nonce := make([]byte, gcm.NonceSize())
if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
    return nil, err
}
sealed := gcm.Seal(nonce, nonce, plaintext, nil)
```

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

const NONCE_BYTES = 12;
const AUTH_TAG_BYTES = 16;

function encryptSessionSafe(payloadText, key) {
  const nonce = crypto.randomBytes(NONCE_BYTES);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce, { authTagLength: AUTH_TAG_BYTES });
  const ciphertext = Buffer.concat([cipher.update(payloadText, "utf8"), cipher.final()]);
  return Buffer.concat([nonce, cipher.getAuthTag(), ciphertext]).toString("base64url");
}

function decryptSessionSafe(token, key) {
  if (typeof token !== "string") throw new Error("Invalid encrypted session");
  const raw = Buffer.from(token, "base64url");
  if (raw.length < NONCE_BYTES + AUTH_TAG_BYTES) throw new Error("Invalid encrypted session");
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, raw.subarray(0, NONCE_BYTES), {
      authTagLength: AUTH_TAG_BYTES,
    });
    decipher.setAuthTag(raw.subarray(NONCE_BYTES, NONCE_BYTES + AUTH_TAG_BYTES));
    return Buffer.concat([decipher.update(raw.subarray(NONCE_BYTES + AUTH_TAG_BYTES)), decipher.final()]).toString("utf8");
  } catch {
    throw new Error("Invalid encrypted session");
  }
}

describe("DocShare AEAD session protection", () => {
  const key = crypto.randomBytes(32);

  it("tạo nonce ngẫu nhiên khác nhau mỗi lần gọi và giải mã khớp nguyên bản", () => {
    const t1 = encryptSessionSafe("role=user;uid=07", key);
    const t2 = encryptSessionSafe("role=user;uid=07", key);
    assert.notEqual(t1, t2);
    assert.equal(decryptSessionSafe(t1, key), "role=user;uid=07");
  });

  it("từ chối bằng thông báo lỗi đồng nhất khi 1 bit ở nonce, tag hoặc ciphertext bị đảo", () => {
    const raw = Buffer.from(encryptSessionSafe("role=user;uid=07", key), "base64url");
    for (const index of [0, NONCE_BYTES, raw.length - 1]) {
      const mutated = Buffer.from(raw);
      mutated[index] ^= 0x01;
      assert.throws(() => decryptSessionSafe(mutated.toString("base64url"), key), /^Error: Invalid encrypted session$/);
    }
  });
});
```

- **Ý nghĩa hồi quy:**
  - Bộ test chạy tự động trên CI xác nhận mọi biến đổi 1 bit đều bị chặn với thông báo lỗi đồng nhất và không bao giờ dùng chung `nonce`.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Đóng gói mọi phép toán mật mã vào một thư viện nội bộ duy nhất mặc định `AES-256-GCM`, sinh `nonce` mới qua `CSPRNG` và so sánh MAC bằng `timingSafeEqual`.
- **Tầng Edge:**
  - Ép `TLS 1.3`, đặt cờ `HttpOnly`, `Secure`, `SameSite` cho cookie phiên và áp dụng rate limit chặn dò Padding Oracle.
- **Tầng Hạ tầng:**
  - Quản lý tập trung và xoay vòng khóa trong KMS hoặc Vault tách biệt theo mục đích sử dụng.
- **Tầng CI/CD:**
  - Chạy bộ luật `Semgrep` phát hiện đủ 10 mẫu dùng sai mật mã đa ngôn ngữ trên mọi Pull Request trước khi hợp nhất.

## 8. Checklist kiểm tra

- Đối chiếu theo `OWASP ASVS v5.0.0` (`V11`, `V12`, `V13`) cùng `OWASP WSTG v4.2` (`WSTG-v42-CRYP-02`, `WSTG-v42-CRYP-04`):
  - Dùng thư viện mật mã chính thống, không tự cài đặt thủ công (`v5.0.0-11.2.1` `L2`).
  - Loại bỏ `DES`, `3DES`, `RC4`, `ECB`, `PKCS#1 v1.5`, `MD5`, `SHA-1` cùng khóa dưới 128 bit an toàn (`v5.0.0-11.2.3` `L2`, `v5.0.0-11.3.1` `L1`, `v5.0.0-11.4.1` `L1`, `CWE-327`, `CWE-328`, `CWE-326`).
  - Dùng `AEAD` (`AES-256-GCM`) hoặc `Encrypt-then-MAC` với lỗi phản hồi đồng nhất chống Padding Oracle (`v5.0.0-11.3.2` `L1`, `v5.0.0-11.3.3` `L2`, `v5.0.0-11.3.5` `L3`, `v5.0.0-11.2.5` `L3`, `CWE-353`).
  - Sinh mới `IV` hoặc `nonce` bằng `CSPRNG` cho từng bản tin (`v5.0.0-11.3.4` `L3`, `CWE-329`, `CWE-323`).
  - Sinh token và khóa bằng `CSPRNG` (`v5.0.0-11.5.1` `L2`, `CWE-338`) và băm mật khẩu bằng `Argon2id`/`scrypt` (`v5.0.0-11.4.2` `L2`, `CWE-916`, `CWE-759`).
  - Nạp khóa từ KMS/Vault (`v5.0.0-13.3.1` `L2`, `CWE-321`), so sánh MAC bằng hàm thời gian hằng số (`v5.0.0-11.2.4` `L3`, `CWE-208`) và giữ bật xác minh chứng chỉ TLS (`v5.0.0-12.3.2` `L2`, `CWE-295`).

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn cho `DocShare` (độc lập với 10 tệp `snippet-01.js`..`snippet-10.js` trong `assignment.html` gốc). Chỉ thực thi mã nguồn và kiểm thử trên máy cục bộ.

### 9.1 Bài tập 1: Chứng minh bằng mã chạy thật CBC Bit-Flipping cùng Nonce Reuse

- **Mục tiêu:**
  - Tự tay chạy mã kiểm chứng toán học trên `node:test` để thấy rõ `AES-CBC` thiếu MAC bị lật `"role=user;uid=07"` thành `"role=admn;uid=07"`, `AES-CTR` trùng `nonce` lộ `P1 XOR P2`, và `AES-256-GCM` chặn ngay lập tức.
- **Bối cảnh dữ liệu:**
  - Môi trường kiểm thử cục bộ của `DocShare` mô phỏng ba chế độ `AES-256-CBC` (thiếu MAC), `AES-256-CTR` (trùng nonce) và `AES-256-GCM` (an toàn).
- **Yêu cầu thực hiện:**
  1. Viết ca kiểm thử `node:test` thực hiện XOR 4 byte trên `IV` của bản mã `AES-256-CBC` để đổi `"user"` thành `"admn"` mà không đụng tới `key`.
  2. Viết ca kiểm thử thứ hai xác nhận trên `AES-256-CTR` dùng chung `(key, nonce)` thì `xorBuffers(c1, c2)` bằng chính xác `xorBuffers(p1, p2)`, và ca thứ ba xác nhận `AES-256-GCM` ném ngoại lệ ngay khi lật 1 bit.
- **Tiêu chí tự kiểm chứng:**
  - Chạy `node --test` thấy cả ba ca kiểm thử pass, khẳng định dứt khoát bằng số liệu thực tế lý do phải dùng `AEAD`.

<details>
<summary>Gợi ý lời giải</summary>

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

function xorBuffers(a, b) {
  const len = Math.min(a.length, b.length);
  const out = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

describe("Mathematical proof of CBC Bit-Flipping, CTR Nonce Reuse and GCM defense", () => {
  const key = crypto.randomBytes(32);

  it("chứng minh CBC thiếu MAC cho phép lật role=user thành role=admn qua IV", () => {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
    const ct = Buffer.concat([cipher.update("role=user;uid=07", "utf8"), cipher.final()]);

    // Kẻ tấn công chỉ sửa 4 byte vị trí 5..8 của IV mà không cần biết key
    const forgedIv = Buffer.from(iv);
    const delta = xorBuffers(Buffer.from("user", "utf8"), Buffer.from("admn", "utf8"));
    for (let i = 0; i < 4; i += 1) {
      forgedIv[5 + i] ^= delta[i];
    }

    const decipher = crypto.createDecipheriv("aes-256-cbc", key, forgedIv);
    const tamperedPlaintext = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
    assert.equal(tamperedPlaintext, "role=admn;uid=07");
  });

  it("chứng minh CTR trùng nonce khiến C1 XOR C2 bằng đúng P1 XOR P2", () => {
    const reusedNonce = crypto.randomBytes(16);
    const p1 = Buffer.from("DOCSHARE-PLAN-01", "utf8");
    const p2 = Buffer.from("SECRET-KEY-99887", "utf8");

    const c1 = Buffer.concat([crypto.createCipheriv("aes-256-ctr", key, reusedNonce).update(p1)]);
    const c2 = Buffer.concat([crypto.createCipheriv("aes-256-ctr", key, reusedNonce).update(p2)]);

    assert.deepEqual(xorBuffers(c1, c2), xorBuffers(p1, p2));
    // Khi biết P1, lập tức giải mã ra nguyên vẹn P2 mà không cần key
    assert.deepEqual(xorBuffers(xorBuffers(c1, c2), p1), p2);
  });

  it("chứng minh AES-256-GCM từ chối ngay khi lật 1 bit trên nonce hoặc ciphertext", () => {
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
    const ct = Buffer.concat([cipher.update("role=user;uid=07", "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();

    const tamperedCt = Buffer.from(ct);
    tamperedCt[5] ^= 0x14;

    assert.throws(() => {
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
      decipher.setAuthTag(tag);
      Buffer.concat([decipher.update(tamperedCt), decipher.final()]);
    });
  });
});
```

</details>

### 9.2 Bài tập 2: Kiểm toán bốn Pull Request mật mã đa ngôn ngữ

- **Mục tiêu:**
  - Vận dụng danh mục 10 mẫu và bộ 5 câu hỏi review để gắn chính xác mã `CWE` lá, `ASVS v5.0.0` và viết đoạn code vá cho Go, Java, Python cùng Node.js.
- **Bối cảnh dữ liệu:**
  - Bốn Pull Request gửi vào các microservice của `DocShare`:
    1. **Go:**
       - Ký liên kết tải tệp bằng `md5.Sum([]byte(secret + docID))`.
    2. **Java:**
       - Mã hóa cột ghi chú bằng `Cipher.getInstance("AES")` dùng khóa tĩnh `new SecretKeySpec("1234567890123456".getBytes(), "AES")`.
    3. **Python:**
       - Sinh mã OTP 6 số xác nhận chia sẻ bằng `"".join(random.choices("0123456789", k=6))`.
    4. **Node.js:**
       - Xác minh chữ ký webhook bằng `receivedHex === expectedHex`.
- **Yêu cầu thực hiện:**
  1. Gắn chính xác mã `CWE` lá và mã `ASVS v5.0.0` cho từng PR (1 đến 4).
  2. Viết đoạn code đã vá tương ứng cho cả bốn ngôn ngữ.
- **Tiêu chí tự kiểm chứng:**
  - Mỗi PR xác định đúng mã `CWE` lá cụ thể (không ghi chung chung `CWE-310`) và bản vá dùng đúng thư viện chuẩn của từng ngôn ngữ.

<details>
<summary>Gợi ý lời giải</summary>

1. **PR 1 (Go — `CWE-328`, `v5.0.0-11.4.1` `L1`, `v5.0.0-11.2.4` `L3`):**
   - Dùng `MD5` ghép tiền tố vừa gãy va chạm vừa dính Length Extension. Thay bằng `HMAC-SHA256` và `hmac.Equal`:

```go
mac := hmac.New(sha256.New, signingKey)
mac.Write([]byte(docID))
expected := mac.Sum(nil)
valid := hmac.Equal(receivedMac, expected)
```

2. **PR 2 (Java — `CWE-327` và `CWE-321`, `v5.0.0-11.3.1` `L1`, `v5.0.0-13.3.1` `L2`):**
   - `Cipher.getInstance("AES")` tự mặc định `ECB` và khóa đang đặt cứng. Nạp khóa 32 byte từ KMS/Vault, dùng `AES/GCM/NoPadding` với `SecureRandom` 12 byte nonce:

```java
byte[] nonce = new byte[12];
new SecureRandom().nextBytes(nonce);
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, keyFromKms, new GCMParameterSpec(128, nonce));
```

3. **PR 3 (Python — `CWE-338`, `v5.0.0-11.5.1` `L2`):**
   - Mô-đun `random` dùng Mersenne Twister có thể dự đoán. Thay bằng mô-đun `secrets`:

```python
import secrets
otp = f"{secrets.randbelow(1_000_000):06d}"
```

4. **PR 4 (Node.js — `CWE-208`, `v5.0.0-11.2.4` `L3`):**
   - Toán tử `===` gây lệch thời gian theo độ dài tiền tố trùng. Thay bằng `crypto.timingSafeEqual` trên hai `Buffer` đã xác minh định dạng và cùng độ dài:

```javascript
import crypto from "node:crypto";

function verifySignatureHex(receivedHex, expectedHex) {
  const hex64 = /^[0-9a-f]{64}$/i;
  if (typeof receivedHex !== "string" || typeof expectedHex !== "string") return false;
  if (!hex64.test(receivedHex) || !hex64.test(expectedHex)) return false;
  const received = Buffer.from(receivedHex, "hex");
  const expected = Buffer.from(expectedHex, "hex");
  return received.length === expected.length && crypto.timingSafeEqual(received, expected);
}
```

</details>

### Tài liệu tham khảo

- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [NIST SP 800-131A Rev. 2 — Transitioning the Use of Cryptographic Algorithms and Key Lengths](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)
- [NIST SP 800-38D — Recommendation for Block Cipher Modes of Operation: GCM and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Top 10:2025](https://owasp.org/Top10/2025/)

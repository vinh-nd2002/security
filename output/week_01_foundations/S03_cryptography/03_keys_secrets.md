# Quản trị khóa mật mã

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Thuật toán mã hóa mạnh như `AES-256-GCM` sẽ hoàn toàn vô nghĩa nếu khóa giải mã hoặc API key bị lưu tĩnh trong mã nguồn, lớp image container, biến môi trường dễ rò rỉ hoặc nhật ký ứng dụng.
- **Bản chất của bài toán bảo vệ bí mật:**
  - Mật mã hóa không xóa bỏ rủi ro rò rỉ mà thu gọn toàn bộ khối dữ liệu gigabyte về một vật liệu nhỏ (khóa 32 byte) dễ kiểm soát hơn, với điều kiện khóa đó được quản trị nghiêm ngặt theo toàn bộ vòng đời từ lúc sinh ra cho đến khi hủy.
- **Giải thích các thuật ngữ nền tảng khi xuất hiện lần đầu:**
  - **Key Lifecycle** *(vòng đời khóa)*:
    - Toàn bộ các trạng thái của một khóa mật mã từ lúc khởi tạo, kích hoạt, ngừng mã hóa mới, thu hồi khẩn cấp cho đến lúc hủy bỏ hoàn toàn theo `NIST SP 800-57`.
  - **One Key One Purpose** *(một khóa đúng một mục đích)*:
    - Nguyên tắc tách riêng khóa cho từng tác vụ (khóa mã hóa tệp, khóa ký phiên, khóa HMAC webhook) và tách tuyệt đối theo môi trường (`dev`, `staging`, `prod`) để cô lập phạm vi thiệt hại khi có rò rỉ.
  - **Cryptoperiod** *(thời hạn hiệu lực khóa)*:
    - Khoảng thời gian tối đa một khóa được phép dùng để mã hóa dữ liệu mới trước khi xoay sang phiên bản kế tiếp nhằm giới hạn lượng bản mã chịu rủi ro.
  - **Crypto Agility** *(tính linh hoạt mật mã)*:
    - Khả năng nâng cấp thuật toán hoặc xoay vòng khóa thông qua metadata (`keyId`) và cấu hình mà không phải sửa logic nghiệp vụ hay gây gián đoạn dịch vụ.
  - **KMS** *(Key Management Service)*:
    - Dịch vụ quản trị khóa tập trung thực hiện thao tác mật mã qua API IAM sao cho khóa chủ không bao giờ rời khỏi ranh giới dịch vụ.
  - **HSM** *(Hardware Security Module)*:
    - Thiết bị phần cứng chuyên dụng chống can thiệp vật lý đạt chuẩn `FIPS 140-3`, lưu và thực thi phép toán khóa ngay trong chip phần cứng.
  - **Secrets Vault** *(kho quản trị bí mật ứng dụng)*:
    - Hệ thống lưu trữ tập trung mật khẩu database, API key, chứng chỉ và hỗ trợ cấp động ngắn hạn kèm xoay vòng tự động (như HashiCorp Vault hoặc AWS Secrets Manager).
  - **Envelope Encryption** *(mã hóa phong bì hai tầng)*:
    - Cơ chế dùng **DEK** *(Data Encryption Key)* ngẫu nhiên mã hóa dữ liệu cục bộ, sau đó bọc `DEK` bằng **KEK** *(Key Encryption Key)* nằm cố định trong `KMS`.
  - **Fallback Secret** *(khóa mặc định dự phòng)*:
    - Chuỗi bí mật đặt cứng sau toán tử `||` khi thiếu biến môi trường — một lỗi **Fail-Open** nghiêm trọng cho phép bất kỳ ai đọc mã nguồn tự ký token hợp lệ.
  - **Secret Scanning** *(quét rò rỉ bí mật)* cùng **Pre-commit Hook** *(kịch bản kiểm tra trước khi tạo commit)*:
    - Cơ chế tự động phát hiện và chặn khóa bí mật trước khi chúng đi vào lịch sử Git hoặc kho lưu trữ chung.
- **Ví dụ thực tế trên `DocShare`:**
  - Nhóm phát triển mã hóa hợp đồng PDF bằng `AES-256-GCM`, nhưng lại viết `const SECRET = process.env.DOC_KEY || "docshare-dev-key"` và commit nhầm tệp `.env` lên nhánh thử nghiệm rồi xóa ở commit sau.
  - Mọi bản clone Git, bộ đệm CI và tầng build container đều còn giữ bí mật đó, làm sụp đổ hoàn toàn lớp bảo vệ dữ liệu dù thuật toán `AES-256-GCM` rất mạnh.
- **Tác động thực tế khi làm sai:**
  - Kẻ tấn công đọc mã nguồn, lịch sử Git, image hoặc log sẽ giải mã toàn bộ tài liệu khách hàng, chiếm quyền database hoặc tự ký liên kết tải tệp hợp lệ.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A04:2025` — Cryptographic Failures cùng `A02:2025` — Security Misconfiguration), `NIST SP 800-57 Part 1 Rev. 5`, `OWASP ASVS v5.0.0` (`v5.0.0-11.1.1` `L2`, `v5.0.0-11.1.2` `L2`, `v5.0.0-11.2.2` `L2`, `v5.0.0-13.1.4` `L3`, `v5.0.0-13.3.1` `L2`/`L3`, `v5.0.0-13.3.2` `L2`, `v5.0.0-13.3.3` `L3`, `v5.0.0-13.3.4` `L3`), `CWE-798`, `CWE-321`, `CWE-320`, `CWE-522`.

## 2. Cơ chế hoạt động

### 2.1 Vòng đời khóa mật mã

- **Vấn đề cần giải quyết:**
  - Một khóa dùng vĩnh viễn và dùng chung nhiều tính năng không thể xoay vòng an toàn mà không làm hỏng dữ liệu cũ đang lưu trên hệ thống.
- **Năm trạng thái chuẩn theo `NIST SP 800-57 Part 1 Rev. 5` (`v5.0.0-11.1.1` `L2`):**
  1. **`Pre-activation`:**
     - Khóa đã được sinh bằng `CSPRNG` bên trong KMS/HSM nhưng chưa kích hoạt cấp phép sử dụng.
  2. **`Active`:**
     - Khóa đang dùng đồng thời để mã hóa dữ liệu mới và giải mã dữ liệu cũ trong suốt `Cryptoperiod`.
  3. **`Deactivated`:**
     - Hết hạn `Cryptoperiod` nên khóa ngừng mã hóa dữ liệu mới, chỉ giữ tạm để giải mã bản ghi cũ trong giai đoạn chuyển đổi sang khóa mới.
  4. **`Compromised`:**
     - Có dấu hiệu nghi ngờ rò rỉ nên phải ngừng tin cậy ngay lập tức và tiến hành xoay khóa khẩn cấp.
  5. **`Destroyed`:**
     - Xóa hoàn toàn vật liệu khóa. Kỹ thuật **Crypto-Shredding** tận dụng bước này để vô hiệu hóa đồng loạt mọi bản sao lưu đã mã hóa của một khách hàng rời bỏ hệ thống mà không cần chỉnh sửa từng bản backup.

```mermaid
stateDiagram-v2
    [*] --> PreActivation
    PreActivation --> Active: Kich hoat khoa
    Active --> Deactivated: Het Cryptoperiod
    Active --> Compromised: Nghi ngo lo khoa
    Deactivated --> Compromised: Phat hien lo ban cu
    Deactivated --> Destroyed: Hoan tat giai ma lai
    Compromised --> Destroyed: Thu hoi khan cap
    Destroyed --> [*]
```

- **Quy tắc thực thi xoay khóa không gián đoạn (`v5.0.0-11.2.2` `L2`):**
  - Mọi bản mã lưu trữ đều gắn kèm trường `keyId` dạng minh bạch (ví dụ `{"keyId": "docs-kek-v2", "iv": "...", "authTag": "...", "ciphertext": "..."}`).
  - Khi cần xoay sang `docs-kek-v3`, `DocShare` mã hóa toàn bộ dữ liệu mới bằng `v3` nhưng vẫn đọc trường `keyId` để giải mã trơn tru các bản ghi cũ thuộc `v2` trong lúc tiến trình nền mã hóa lại dần.

### 2.2 Phân loại công cụ quản trị khóa

| Công cụ | Bản chất kỹ thuật | Phạm vi sử dụng chuẩn trên `DocShare` |
| :--- | :--- | :--- |
| **`HSM`** | Phần cứng chuyên dụng chống mở nắp vật lý (`FIPS 140-3`), khóa sinh và chạy ngay trong mạch bảo mật | Hạ tầng yêu cầu `ASVS L3` (`v5.0.0-13.3.1`, `v5.0.0-13.3.3`), Root CA nội bộ, thanh toán tài chính |
| **`KMS`** | Dịch vụ quản trị khóa vận hành trên cụm `HSM`, truy cập qua API phân quyền IAM có audit log đầy đủ | Lưu `KEK`, thực hiện `Envelope Encryption`, mã hóa S3/EBS/RDS |
| **`Secrets Vault`** | Kho quản trị bí mật động cấp runtime có chính sách phân quyền, lease ngắn hạn và xoay tự động | Mật khẩu PostgreSQL động, API key cổng thanh toán, khóa webhook đối tác |

- **Xác thực vào kho bí mật không dùng khóa tĩnh (`Secret Zero Problem`):**
  - Thay vì đặt khóa tĩnh `AWS_ACCESS_KEY_ID` hay `VAULT_TOKEN` trên máy chủ, `DocShare` sử dụng định danh nền tảng cấp ngắn hạn (**IAM Role**, **EKS Pod Identity** hoặc **OIDC Federation**) để tự động đổi lấy phiên truy cập kho bí mật.
  - Xem chi tiết kiến trúc dịch vụ gốc tại [AWS KMS](../../../../aws/output/kms/01_tong_quan.md) và [AWS Secrets Manager](../../../../aws/output/secrets_manager/01_tong_quan.md).

### 2.3 Cơ chế Envelope Encryption

- **Vấn đề cần giải quyết:**
  - API của `KMS` giới hạn dung lượng dữ liệu đầu vào (thường chỉ 4 KB) và tốn độ trễ mạng cho từng lệnh gọi nên không thể gửi nguyên tệp PDF 500 MB lên KMS để mã hóa.
- **Chu trình hoạt động 4 bước trên `DocShare`:**
  1. Khi tải lên một tệp 500 MB, `DocShare API` gọi `KMS.GenerateDataKey(kekId="kek-v1", context={docId})` để nhận cặp `{ plaintextDek (32 byte), wrappedDek }`.
  2. Ứng dụng dùng `plaintextDek` mã hóa tệp cục bộ bằng `AES-256-GCM` với `nonce` 12 byte mới và gắn `docId` làm `AAD`.
  3. Trong khối `finally`, ứng dụng ghi đè toàn bộ byte `0` lên vùng nhớ `plaintextDek` (`plaintextDek.fill(0)`) rồi lưu bản mã tệp kèm `wrappedDek`, `keyId`, `iv`, `authTag`.
  4. Khi xoay khóa chủ từ `kek-v1` sang `kek-v2`, KMS chỉ thực hiện thao tác **`ReEncrypt` (`re-wrap`)** trực tiếp trên chuỗi `wrappedDek` dài vài chục byte mà không phải đọc hay mã hóa lại hàng terabyte dữ liệu gốc.

```mermaid
flowchart LR
    subgraph App["DocShare API (Private App)"]
        File["Tệp 500 MB<br/>(Plaintext)"]
        LocalEnc["AES-256-GCM cục bộ<br/>(Dùng DEK 32 byte)"]
        Zeroize["Ghi đè 0 lên DEK trong RAM"]
    end

    subgraph KMSZone["KMS (Isolated Zone)"]
        KEK["KEK v1 / KEK v2<br/>(Không bao giờ rời KMS)"]
    end

    subgraph Storage["Object Storage"]
        Bundle["Bản mã tệp + Wrapped DEK<br/>+ keyId + iv + authTag"]
    end

    KMSZone -->|"1. Cấp DEK + Wrapped DEK"| LocalEnc
    File -->|"2. Mã hóa tại ứng dụng"| LocalEnc
    LocalEnc -->|"3. Xóa bản rõ DEK"| Zeroize
    LocalEnc -->|"4. Lưu kèm metadata"| Bundle
    KEK -.->|"5. Xoay KEK chỉ re-wrap DEK"| Bundle

    style App fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style KMSZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Storage fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style File fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style LocalEnc fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Zeroize fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style KEK fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Bundle fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.4 Năm kênh rò rỉ bí mật phổ biến

- **1. Mã nguồn và lịch sử Git (`CWE-798`, `CWE-321`):**
  - Xóa khóa bằng một commit mới hoàn toàn không xóa nó khỏi kho Git vì commit cũ vẫn lưu trọn vẹn trong đồ thị lịch sử (`git log -p`), bộ đệm CI và mọi bản clone của đồng nghiệp.
- **2. Tầng build container image:**
  - Truyền bí mật qua `ARG API_KEY=...`, `ENV` hoặc `COPY .env .` trong `Dockerfile` ghi thẳng giá trị vào siêu dữ liệu lớp image. Bất kỳ ai có quyền pull image chạy `docker history --no-trunc <image>` đều đọc được nguyên bản rõ.
- **3. Giới hạn an toàn của biến môi trường (`process.env`):**
  - Biến môi trường tốt hơn ghi tĩnh vào Git nhưng vẫn tồn tại ba bề mặt rò rỉ: mọi tiến trình con (như `pdftoppm`) tự động kế thừa toàn bộ biến môi trường cha, mọi tiến trình cùng user đọc được `/proc/<pid>/environ`, và trang debug hoặc crash dump thường in sạch `env`.
- **4. Kubernetes `Secret` mặc định (`CWE-522`):**
  - Mặc định Kubernetes chỉ bọc giá trị `Secret` bằng `Base64` (giải mã tức thì bằng `base64 -d`) và lưu dạng bản rõ trong cơ sở dữ liệu cụm `etcd` nếu quản trị viên chưa kích hoạt `EncryptionConfiguration` gắn `KMS` provider.
- **5. Nhật ký ứng dụng cùng báo lỗi tập trung:**
  - In nguyên đối tượng cấu hình, chuỗi kết nối `postgres://user:pass@host/db` hoặc header `Authorization` vào hệ thống log làm phơi bày bí mật cho mọi nhân sự có quyền đọc log.

### 2.5 Cơ chế hoạt động của Secret Scanning

- **Ba tầng tín hiệu phát hiện của `Gitleaks` cùng `TruffleHog`:**
  1. **Pattern Matching (Regex theo chữ ký nhà cung cấp):**
     - Nhận diện chính xác cấu trúc tiền tố chuẩn như `AKIA[0-9A-Z]{16}`, `ghp_`, `sk_live_` hoặc khóa riêng `-----BEGIN PRIVATE KEY-----`.
  2. **Shannon Entropy *(đo độ ngẫu nhiên của chuỗi)*:**
     - Tính độ bất định bit/ký tự để bắt các khóa tự sinh không theo tiền tố chuẩn (chẳng hạn chuỗi 32 byte hex hoặc `base64url` gán vào biến `secret`/`token`).
  3. **Live Verification (`TruffleHog`):**
     - Thử xác minh trạng thái sống của khóa qua API công khai của nhà cung cấp (chỉ gọi read-only) để xếp mức ưu tiên khẩn cấp nhất cho bí mật đang còn hiệu lực.
- **Áp dụng ba lớp chặn trong vòng đời phát triển:**
  - **Máy lập trình viên:**
    - `Pre-commit Hook` chặn commit chứa bí mật trước khi kịp rời khỏi máy cục bộ.
  - **Cổng Git cùng CI/CD:**
    - Bật Push Protection trên GitHub/GitLab kèm job `Gitleaks`/`TruffleHog` trên mọi Pull Request.
  - **Quét lịch sử toàn kho:**
    - Rà soát định kỳ các nhánh cũ và bổ sung bước kiểm duyệt thủ công cho bí mật dạng từ ngữ thông thường có entropy thấp.

## 3. Kịch bản khai thác

- **Điều kiện phát sinh trên `DocShare` cục bộ (`http://127.0.0.1:3000`):**
  - Dịch vụ có dòng dự phòng `const SIGNING_KEY = process.env.SIGNING_KEY || "docshare-dev-key"` và tái sử dụng cùng khóa đó cho cả mã hóa tệp lẫn ký URL tải xuống.
- **Diễn biến khai thác:**
  1. Khi triển khai lên môi trường mới, kỹ sư quên cấu hình biến `SIGNING_KEY` trong Helm chart. Thay vì báo lỗi và dừng khởi chạy (**Fail-Closed**), dịch vụ âm thầm nhận chuỗi `"docshare-dev-key"` (**Fail-Open**).
  2. Bất kỳ ai từng thấy mã nguồn hoặc đoán được khóa mặc định đều tự tính được chữ ký `HMAC` hợp lệ cho mọi `docId` và tải toàn bộ hợp đồng trên `DocShare`, đồng thời giải mã luôn mọi tệp đã mã hóa bằng chính khóa đó do vi phạm nguyên tắc `One Key One Purpose`.
- **Sai lầm khi xử lý sự cố lộ khóa lên Git:**
  - Nhiều đội ngũ ưu tiên dùng `git rebase` hoặc `git filter-repo` xóa lịch sử trước khi thu hồi khóa. Trong khoảng thời gian xóa lịch sử đó, kẻ tấn công đã tải bản sao vẫn tiếp tục khai thác khóa đang hoạt động. Thứ tự bắt buộc luôn là **thu hồi và xoay khóa trước, dọn lịch sử sau**.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên `DocShare` (Node.js ESM):**

```javascript
import crypto from "node:crypto";

// Lỗi 1 (CWE-798 / Fail-Open Fallback): Âm thầm rơi về chuỗi tĩnh nếu thiếu biến môi trường
const MASTER_SECRET = process.env.SIGNING_KEY || "docshare-dev-key";

export function encryptFileInsecure(plainBuffer) {
  // Lỗi 2 (CWE-321): Dẫn xuất khóa trực tiếp từ chuỗi dự phòng tĩnh và không gắn keyId
  const key = crypto.createHash("sha256").update(MASTER_SECRET).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
  return {
    iv: iv.toString("base64"),
    authTag: cipher.getAuthTag().toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

export function signDownloadPathInsecure(docId, expiresAt) {
  // Lỗi 3 (Vi phạm One Key One Purpose): Dùng chung đúng MASTER_SECRET cho cả ký URL
  return crypto
    .createHmac("sha256", MASTER_SECRET)
    .update(`${docId}:${expiresAt}`)
    .digest("hex");
}
```

- **Giải thích điểm gây lỗi:**
  - Nhánh dự phòng `|| "docshare-dev-key"` làm hệ thống khởi chạy Fail-Open bằng khóa công khai trong Git.
  - Dùng chung một khóa cho hai chức năng khác nhau và không lưu `keyId` khiến hệ thống không thể cô lập thiệt hại hay xoay khóa không gián đoạn.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM):**

```javascript
import crypto from "node:crypto";

const MIN_KEY_BYTES = 32;
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

// Vá 1 (Fail-Closed): Nạp khóa bắt buộc từ SecretProvider, chặn cả chuỗi hex lẻ ký tự lẫn khóa ngắn dưới 32 byte
export async function loadRequiredKey(secretProvider, secretName) {
  const rawHex = await secretProvider.getSecret(secretName);
  if (typeof rawHex !== "string" || !/^(?:[0-9a-f]{2})+$/i.test(rawHex.trim())) {
    throw new Error(`Missing or malformed secret: ${secretName}`);
  }
  const keyBuffer = Buffer.from(rawHex.trim(), "hex");
  if (keyBuffer.length < MIN_KEY_BYTES) {
    throw new Error(`Secret ${secretName} must be at least ${MIN_KEY_BYTES} bytes`);
  }
  return keyBuffer;
}

// Vá 2 (Envelope Encryption + One Key One Purpose + Crypto Agility với keyId)
export async function encryptDocumentEnvelope(plainBuffer, docId, kmsClient, kekId) {
  const { plaintextDek, wrappedDek } = await kmsClient.generateDataKey(kekId, { docId });
  try {
    const iv = crypto.randomBytes(GCM_IV_BYTES);
    const cipher = crypto.createCipheriv("aes-256-gcm", plaintextDek, iv, { authTagLength: GCM_TAG_BYTES });
    cipher.setAAD(Buffer.from(docId, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
    return {
      keyId: kekId,
      wrappedDek: wrappedDek.toString("base64"),
      iv: iv.toString("base64"),
      authTag: cipher.getAuthTag().toString("base64"),
      ciphertext: ciphertext.toString("base64"),
    };
  } finally {
    plaintextDek.fill(0);
  }
}

export async function decryptDocumentEnvelope(envelope, docId, kmsClient) {
  const iv = Buffer.from(envelope.iv, "base64");
  const authTag = Buffer.from(envelope.authTag, "base64");
  if (iv.length !== GCM_IV_BYTES || authTag.length !== GCM_TAG_BYTES) {
    throw new Error("Invalid GCM nonce or authentication tag length");
  }
  const plaintextDek = await kmsClient.decryptDataKey(
    envelope.keyId,
    Buffer.from(envelope.wrappedDek, "base64"),
    { docId },
  );
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", plaintextDek, iv, { authTagLength: GCM_TAG_BYTES });
    decipher.setAAD(Buffer.from(docId, "utf8"));
    decipher.setAuthTag(authTag);
    return Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64")),
      decipher.final(),
    ]);
  } finally {
    plaintextDek.fill(0);
  }
}

export function signDownloadPath(docId, expiresAt, signingKeyBuffer, signingKeyId) {
  const signature = crypto
    .createHmac("sha256", signingKeyBuffer)
    .update(`${signingKeyId}:${docId}:${expiresAt}`)
    .digest("hex");
  return { keyId: signingKeyId, signature };
}
```

- **Giải thích thay đổi:**
  - `loadRequiredKey` thực thi Fail-Closed, ngăn khởi động ứng dụng khi thiếu bí mật hoặc khóa dưới 256 bit.
  - Khóa bọc tệp (`KEK` trong KMS) tách biệt hoàn toàn với khóa ký URL (`signingKeyBuffer`), mọi bản mã lưu `keyId` cùng `wrappedDek` và xóa sạch `plaintextDek` ngay trong `finally`.

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

const MIN_KEY_BYTES = 32;
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

async function loadRequiredKey(provider, name) {
  const hex = await provider.getSecret(name);
  if (typeof hex !== "string" || !/^(?:[0-9a-f]{2})+$/i.test(hex.trim())) {
    throw new Error(`Missing or malformed secret: ${name}`);
  }
  const buf = Buffer.from(hex.trim(), "hex");
  if (buf.length < MIN_KEY_BYTES) {
    throw new Error(`Secret ${name} too short`);
  }
  return buf;
}

function createMockKms() {
  const keks = new Map([["kek-v1", crypto.randomBytes(32)]]);
  return {
    async generateDataKey(kekId, ctx) {
      const kek = keks.get(kekId);
      const plaintextDek = crypto.randomBytes(32);
      const iv = crypto.randomBytes(GCM_IV_BYTES);
      const c = crypto.createCipheriv("aes-256-gcm", kek, iv, { authTagLength: GCM_TAG_BYTES });
      c.setAAD(Buffer.from(ctx.docId, "utf8"));
      const wrapped = Buffer.concat([iv, c.update(plaintextDek), c.final(), c.getAuthTag()]);
      return { plaintextDek, wrappedDek: wrapped };
    },
    async decryptDataKey(kekId, wrappedDek, ctx) {
      const kek = keks.get(kekId);
      if (!Buffer.isBuffer(wrappedDek) || wrappedDek.length < GCM_IV_BYTES + GCM_TAG_BYTES + 1) {
        throw new Error("Malformed wrapped DEK");
      }
      const iv = wrappedDek.subarray(0, GCM_IV_BYTES);
      const tag = wrappedDek.subarray(wrappedDek.length - GCM_TAG_BYTES);
      const body = wrappedDek.subarray(GCM_IV_BYTES, wrappedDek.length - GCM_TAG_BYTES);
      const d = crypto.createDecipheriv("aes-256-gcm", kek, iv, { authTagLength: GCM_TAG_BYTES });
      d.setAAD(Buffer.from(ctx.docId, "utf8"));
      d.setAuthTag(tag);
      return Buffer.concat([d.update(body), d.final()]);
    },
  };
}

describe("DocShare key lifecycle and envelope controls", () => {
  it("từ chối Fail-Closed khi thiếu bí mật, sai hex, chuỗi hex lẻ hoặc ngắn dưới 32 byte", async () => {
    const provider = {
      async getSecret(name) {
        if (name === "short") return "abcd";
        if (name === "oddhex") return "a".repeat(65);
        if (name === "badhex") return "not-hex-value";
        return "";
      },
    };
    await assert.rejects(() => loadRequiredKey(provider, "missing"), /Missing or malformed/);
    await assert.rejects(() => loadRequiredKey(provider, "badhex"), /Missing or malformed/);
    await assert.rejects(() => loadRequiredKey(provider, "oddhex"), /Missing or malformed/);
    await assert.rejects(() => loadRequiredKey(provider, "short"), /too short/);
  });

  it("bọc và mở khóa DEK đúng ngữ cảnh docId, từ chối khi sai docId", async () => {
    const kms = createMockKms();
    const { plaintextDek, wrappedDek } = await kms.generateDataKey("kek-v1", { docId: "doc-42" });
    const expected = Buffer.from(plaintextDek);
    plaintextDek.fill(0);
    assert.deepEqual(await kms.decryptDataKey("kek-v1", wrappedDek, { docId: "doc-42" }), expected);
    await assert.rejects(() => kms.decryptDataKey("kek-v1", wrappedDek, { docId: "doc-99" }));
  });
});
```

- **Ý nghĩa hồi quy:**
  - Ngăn chặn các thay đổi cấu hình sau này đưa lại `Fallback Secret` hoặc bỏ kiểm tra ngữ cảnh `docId` khi mở khóa `DEK`.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Nạp khóa Fail-Closed, tách khóa theo mục đích và môi trường, gắn `keyId` vào bản mã và xóa bản rõ `DEK` trong khối `finally`.
- **Tầng Edge:**
  - Tắt mọi endpoint chẩn đoán lộ biến môi trường và che toàn bộ bí mật trong log gateway.
- **Tầng Hạ tầng:**
  - Lưu khóa chủ trong `KMS`/`HSM`, quản trị bí mật động bằng `Secrets Vault` hoặc `AWS Secrets Manager`, xác thực qua Workload Identity (OIDC/IAM Role) và bật `EncryptionConfiguration` cho `etcd`.
- **Tầng CI/CD:**
  - Bật `Pre-commit Hook`, Git Push Protection và bước quét `Gitleaks`/`TruffleHog` trên mọi Pull Request, đồng thời cấm `ARG`/`ENV` chứa bí mật trong `Dockerfile`.

## 8. Checklist kiểm tra

- Đối chiếu theo `OWASP ASVS v5.0.0`, `NIST SP 800-57 Part 1 Rev. 5` và `OWASP Top 10:2025` (`A04:2025`, `A02:2025`):
  - Tài liệu hóa đầy đủ chính sách quản trị vòng đời khóa theo `NIST SP 800-57` và không dùng chung khóa sai phạm vi (`v5.0.0-11.1.1` `L2`).
  - Duy trì danh mục kiểm kê toàn bộ khóa, thuật toán, chứng chỉ cùng phạm vi được phép dùng (`v5.0.0-11.1.2` `L2`).
  - Thiết kế hệ thống hỗ trợ `Crypto Agility` kèm `keyId` để thay khóa và mã hóa lại dữ liệu không gián đoạn (`v5.0.0-11.2.2` `L2`).
  - Tài liệu hóa danh sách bí mật trọng yếu cùng lịch xoay vòng định kỳ (`v5.0.0-13.1.4` `L3`).
  - Dùng giải pháp quản lý bí mật chuyên dụng (`Vault`/`KMS`/`HSM`), cấm lưu bí mật trong mã nguồn hoặc build artifact (`v5.0.0-13.3.1` `L2`, bắt buộc `HSM` cho `L3`, `CWE-798`, `CWE-321`).
  - Cấp quyền đọc bí mật theo nguyên tắc Least Privilege (`v5.0.0-13.3.2` `L2`).
  - Thực thi thao tác khóa chủ bên trong mô-đun bảo mật cô lập (`v5.0.0-13.3.3` `L3`) và cấu hình hết hạn kèm xoay vòng tự động (`v5.0.0-13.3.4` `L3`).

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn cho `DocShare` (độc lập với bài săn bí mật trên `nodejs-goof` và `docshare-config.yml` trong `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên máy cục bộ.

### 9.1 Bài tập 1: Triển khai thao tác xoay khóa KEK bằng reWrapDek

- **Mục tiêu:**
  - Cài đặt thực tế thao tác xoay `KEK` từ `kek-v1` sang `kek-v2` trên `MockKMS` và chứng minh bản mã tệp giữ nguyên hoàn toàn trong khi vẫn giải mã thành công sau khi thu hồi `kek-v1`.
- **Bối cảnh dữ liệu:**
  - Kho tệp `DocShare` đang lưu bản ghi `{ keyId: "kek-v1", wrappedDek, iv, authTag, ciphertext }` và cần di chuyển sang `kek-v2` do `kek-v1` hết `Cryptoperiod`.
- **Yêu cầu thực hiện:**
  1. Bổ sung phương thức `reWrapDek(oldKekId, newKekId, wrappedDek, ctx)` và `revokeKey(kekId)` cho `MockKMS`.
  2. Viết bộ `node:test` chứng minh sau khi gọi `reWrapDek` và `revokeKey("kek-v1")`, trường `ciphertext` giữ nguyên 100%, giải mã bằng bản ghi cũ thất bại còn bản ghi mới giải mã ra nguyên văn tệp gốc.
- **Tiêu chí tự kiểm chứng:**
  - Lệnh `node --test` chạy xanh 100%.

<details>
<summary>Gợi ý lời giải</summary>

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

function createRotatableMockKms() {
  const keks = new Map([
    ["kek-v1", crypto.randomBytes(32)],
    ["kek-v2", crypto.randomBytes(32)],
  ]);

  function wrap(kekId, dek, docId) {
    const kek = keks.get(kekId);
    if (!kek) throw new Error(`Key unavailable: ${kekId}`);
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", kek, iv, { authTagLength: 16 });
    c.setAAD(Buffer.from(docId, "utf8"));
    return Buffer.concat([iv, c.update(dek), c.final(), c.getAuthTag()]);
  }

  function unwrap(kekId, wrapped, docId) {
    const kek = keks.get(kekId);
    if (!kek) throw new Error(`Key unavailable: ${kekId}`);
    if (!Buffer.isBuffer(wrapped) || wrapped.length < 29) {
      throw new Error("Malformed wrapped DEK");
    }
    const iv = wrapped.subarray(0, 12);
    const tag = wrapped.subarray(wrapped.length - 16);
    const body = wrapped.subarray(12, wrapped.length - 16);
    const d = crypto.createDecipheriv("aes-256-gcm", kek, iv, { authTagLength: 16 });
    d.setAAD(Buffer.from(docId, "utf8"));
    d.setAuthTag(tag);
    return Buffer.concat([d.update(body), d.final()]);
  }

  return {
    generateDataKey(kekId, docId) {
      const plaintextDek = crypto.randomBytes(32);
      return { plaintextDek, wrappedDek: wrap(kekId, plaintextDek, docId) };
    },
    decryptDataKey(kekId, wrapped, docId) {
      return unwrap(kekId, wrapped, docId);
    },
    reWrapDek(oldKekId, newKekId, wrapped, docId) {
      const dek = unwrap(oldKekId, wrapped, docId);
      try {
        return wrap(newKekId, dek, docId);
      } finally {
        dek.fill(0);
      }
    },
    revokeKey(kekId) {
      keks.delete(kekId);
    },
  };
}

describe("Envelope Encryption KEK rotation via reWrapDek", () => {
  it("xoay từ kek-v1 sang kek-v2 không đổi ciphertext và vẫn giải mã sau khi hủy kek-v1", () => {
    const kms = createRotatableMockKms();
    const docId = "contract-2026-09";
    const plaintext = Buffer.from("Noi dung hop dong bao mat DocShare");

    const { plaintextDek, wrappedDek } = kms.generateDataKey("kek-v1", docId);
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", plaintextDek, iv, { authTagLength: 16 });
    c.setAAD(Buffer.from(docId, "utf8"));
    const ciphertext = Buffer.concat([c.update(plaintext), c.final()]);
    const authTag = c.getAuthTag();
    plaintextDek.fill(0);

    const recordV1 = { keyId: "kek-v1", wrappedDek, iv, authTag, ciphertext };
    const newWrapped = kms.reWrapDek("kek-v1", "kek-v2", recordV1.wrappedDek, docId);
    const recordV2 = { ...recordV1, keyId: "kek-v2", wrappedDek: newWrapped };

    kms.revokeKey("kek-v1");

    assert.equal(recordV2.ciphertext, recordV1.ciphertext);
    assert.throws(() => kms.decryptDataKey(recordV1.keyId, recordV1.wrappedDek, docId), /Key unavailable/);

    const dekV2 = kms.decryptDataKey(recordV2.keyId, recordV2.wrappedDek, docId);
    const d = crypto.createDecipheriv("aes-256-gcm", dekV2, recordV2.iv, { authTagLength: 16 });
    d.setAAD(Buffer.from(docId, "utf8"));
    d.setAuthTag(recordV2.authTag);
    const recovered = Buffer.concat([d.update(recordV2.ciphertext), d.final()]);
    dekV2.fill(0);

    assert.deepEqual(recovered, plaintext);
  });
});
```

</details>

### 9.2 Bài tập 2: Sửa lỗi rò rỉ bí mật trong Dockerfile cùng Kubernetes

- **Mục tiêu:**
  - Khắc phục kênh rò rỉ bí mật qua tầng build image, `etcd` chưa mã hóa và bổ sung quy tắc `Gitleaks` chặn khóa nội bộ `ds_live_`.
- **Bối cảnh dữ liệu:**
  - Một dịch vụ của `DocShare` dùng `ARG NPM_TOKEN` trong `Dockerfile`, lưu mật khẩu DB trong Kubernetes `Secret` chưa bật mã hóa `etcd` và chưa có luật chặn tiền tố khóa riêng `ds_live_`.
- **Yêu cầu thực hiện:**
  1. Viết lại bước cài gói trong `Dockerfile` bằng BuildKit `--mount=type=secret` để khóa không xuất hiện trong `docker history`.
  2. Viết cấu hình `EncryptionConfiguration` mẫu cho Kubernetes `etcd` dùng `kms` provider v2 và một file `.gitleaks.toml` nhận diện khóa `ds_live_[A-Za-z0-9]{24,}`.
- **Tiêu chí tự kiểm chứng:**
  - File cấu hình Kubernetes YAML hợp lệ cú pháp và luật `.gitleaks.toml` khớp chính xác định dạng khóa tùy chỉnh của `DocShare`.

<details>
<summary>Gợi ý lời giải</summary>

- **1. `Dockerfile` dùng BuildKit secret mount (không lưu vết vào image layer):**

```dockerfile
# syntax=docker/dockerfile:1.7
FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci --omit=dev
```

- **2. Kubernetes `EncryptionConfiguration` mã hóa `Secret` trong `etcd` bằng KMS v2:**

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - kms:
          apiVersion: v2
          name: docshare-kms-provider
          endpoint: unix:///var/run/kmsplugin/socket.sock
          timeout: 3s
      - identity: {}
```

- **3. Quy tắc tùy chỉnh trong `.gitleaks.toml`:**

```toml
title = "DocShare Secret Scanning Rules"

[[rules]]
id = "docshare-live-api-key"
description = "DocShare production API key prefix"
regex = '''ds_live_[A-Za-z0-9]{24,}'''
entropy = 3.5
tags = ["key", "docshare"]
```

</details>

### 9.3 Bài tập 3: Lập quy trình ứng cứu năm bước khi lộ khóa lên Git

- **Mục tiêu:**
  - Xây dựng đúng thứ tự ưu tiên khi xử lý sự cố đẩy nhầm khóa sản xuất lên kho Git dùng chung.
- **Bối cảnh dữ liệu:**
  - Kỹ sư phát hiện khóa tích hợp `ds_live_...` của `DocShare` đã bị đẩy lên nhánh `main` từ ba ngày trước dù đã có commit xóa tệp cấu hình ngay sau đó.
- **Yêu cầu thực hiện:**
  1. Liệt kê đúng trình tự năm bước ứng cứu kèm hành động cụ thể ở mỗi bước.
  2. Giải thích rõ vì sao bước xóa lịch sử Git (`git filter-repo`) tuyệt đối không được đứng ở vị trí số 1.
- **Tiêu chí tự kiểm chứng:**
  - Quy trình ưu tiên cắt đứt ngay khả năng sử dụng khóa cũ, có kiểm toán log truy cập và bổ sung chốt chặn ngăn tái phạm.

<details>
<summary>Gợi ý lời giải</summary>

- **Trình tự năm bước chuẩn ứng cứu sự cố lộ bí mật:**
  1. **Thu hồi (Revoke) ngay lập tức khóa bị lộ và phát hành (Rotate) khóa mới:**
     - Thực hiện đầu tiên trong vòng vài phút vì phải mặc định khóa đã bị bot quét hoặc sao chép sang bản clone khác, bởi dọn lịch sử Git không làm vô hiệu hóa bản sao kẻ tấn công đã tải về.
  2. **Cập nhật khóa mới vào KMS hoặc Secrets Manager và triển khai dịch vụ:**
     - Đảm bảo luồng vận hành chuyển hẳn sang khóa mới và xác nhận khóa cũ trả lỗi `401`/`403`.
  3. **Kiểm toán nhật ký truy cập (Audit Logs / CloudTrail):**
     - Rà soát toàn bộ lời gọi API sử dụng khóa cũ từ mốc thời điểm commit bị đẩy lên cho đến thời điểm thu hồi để đánh giá dữ liệu đã bị đọc hoặc thay đổi trái phép.
  4. **Dọn lịch sử Git và làm sạch bộ đệm:**
     - Dùng `git filter-repo` loại bỏ chuỗi bí mật khỏi toàn bộ commit cũ, đẩy lại nhánh và liên hệ quản trị nền tảng Git dọn các commit mồ côi cũng như bộ đệm CI.
  5. **Gia cố chốt chặn phòng ngừa tái diễn:**
     - Bật `Pre-commit Hook` (`gitleaks protect --staged`), kích hoạt Git Push Protection và kiểm tra lại cơ chế cấp quyền động (OIDC/IAM Role) để loại bỏ nhu cầu tạo khóa tĩnh.

</details>

### Tài liệu tham khảo

- [NIST SP 800-57 Part 1 Rev. 5: Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [HashiCorp Vault Documentation](https://developer.hashicorp.com/vault/docs)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)

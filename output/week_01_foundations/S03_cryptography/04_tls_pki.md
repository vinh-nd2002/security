# Bảo mật đường truyền TLS

---

## 1. Khái niệm

- **Hiểu đơn giản là:** **TLS** *(Transport Layer Security)* xây dựng một đường hầm mã hóa có xác thực danh tính máy chủ giữa client với server, bảo đảm dữ liệu truyền qua mạng công khai hoặc mạng nội bộ không bị nghe lén, không bị sửa đổi và không bị gửi nhầm sang máy chủ giả mạo.
- **Ba bảo đảm cốt lõi của TLS:**
  - **Confidentiality** *(tính bí mật)*:
    - Toàn bộ HTTP header, cookie phiên và nội dung tệp tải lên được mã hóa bằng thuật toán đối xứng hiện đại như `AES-256-GCM` hoặc `ChaCha20-Poly1305`.
  - **Integrity** *(tính toàn vẹn)*:
    - Mọi bản ghi TLS đều mang thẻ xác thực **AEAD** *(Authenticated Encryption with Associated Data)* nên bất kỳ 1 bit nào bị sửa trên đường truyền đều làm kết nối bị ngắt ngay lập tức.
  - **Server Authentication** *(xác thực danh tính máy chủ)*:
    - Trình duyệt hoặc HTTP client xác minh chứng chỉ số theo hạ tầng **PKI** *(Public Key Infrastructure)* do **CA** *(Certificate Authority — tổ chức chứng thực số)* ký để chắc chắn mình đang nói chuyện đúng với `docshare.local` chứ không phải kẻ trung gian.
- **Giải thích các thuật ngữ nền tảng khi xuất hiện lần đầu:**
  - **TLS Handshake** *(bắt tay TLS)* cùng **1-RTT** *(1 Round-Trip Time)*:
    - Quá trình khởi tạo kết nối để hai bên thống nhất phiên bản giao thức, bộ thuật toán và khóa phiên. `TLS 1.3` rút gọn bước này xuống còn đúng **1 vòng khứ hồi mạng** thay vì 2 vòng như `TLS 1.2`, giảm rõ rệt độ trễ mở trang.
  - **Cipher Suite** *(bộ thuật toán mã hóa)*:
    - Danh sách thuật toán dùng trong phiên TLS (chẳng hạn `TLS_AES_256_GCM_SHA384`).
  - **Forward Secrecy** *(tính bí mật chuyển tiếp)*:
    - Cơ chế tạo cặp khóa trao đổi tạm thời (`ECDHE`) riêng cho từng phiên rồi xóa ngay sau khi bắt tay. Kể cả khi `Private Key` của chứng chỉ máy chủ bị đánh cắp nhiều năm sau, kẻ tấn công từng ghi lại toàn bộ gói mạng cũ vẫn không giải mã được.
  - **Post-Quantum Key Exchange (`X25519MLKEM768`)**:
    - Nhóm trao đổi khóa lai theo `RFC 10024` kết hợp `X25519` cổ điển với thuật toán hậu lượng tử `ML-KEM-768` nhằm chống kịch bản **Harvest Now, Decrypt Later** *(ghi lưu lượng mã hóa từ hôm nay chờ máy tính lượng tử giải mã trong tương lai)*.
  - **Chain of Trust** *(chuỗi tin cậy)*:
    - Chuỗi chữ ký số nối từ chứng chỉ lá (`Leaf Certificate`) qua chứng chỉ trung gian (`Intermediate CA`) về chứng chỉ gốc (`Root CA`) cài sẵn trong hệ điều hành hoặc trình duyệt.
  - **SNI** *(Server Name Indication)* cùng **SAN** *(Subject Alternative Name)*:
    - `SNI` là trường tên miền client gửi ngay trong `ClientHello` để máy chủ dùng chung 1 địa chỉ IP biết cần chọn đúng chứng chỉ của miền nào, còn `SAN` là danh sách tên miền hoặc IP hợp lệ ghi bên trong chứng chỉ (đã thay thế hoàn toàn trường `CN` cũ).
  - **ACME** *(Automatic Certificate Management Environment)*:
    - Giao thức cấp và gia hạn chứng chỉ tự động (do Let's Encrypt tiên phong), tránh sự cố hết hạn chứng chỉ thủ công.
  - **CRL**, **OCSP** cùng **OCSP Stapling**:
    - Ba cơ chế kiểm tra một chứng chỉ có bị thu hồi trước hạn hay chưa.
  - **MITM** *(Man-in-the-Middle)* cùng **SSL Stripping**:
    - `MITM` là tình huống kẻ tấn công đứng chen giữa đường truyền mạng để đọc hoặc sửa gói tin, còn `SSL Stripping` là kỹ thuật chặn chuyển hướng `HTTP -> HTTPS` để giữ nạn nhân ở kênh bản rõ.
- **Ví dụ thực tế trên `DocShare`:**
  - Người dùng truy cập `https://docshare.local` qua TLS 1.3 kèm chứng chỉ công khai, trong khi `DocShare API` gọi nội bộ sang `https://thumbnail-worker.local:8443` bằng TLS dùng Private CA nội bộ để bảo vệ API key và tệp hợp đồng trên mạng cụm.
- **Tác động thực tế khi làm sai:**
  - Để bật `TLS 1.0`/`1.1` hoặc bộ mã hóa không có `Forward Secrecy` tạo nguy cơ hạ cấp giao thức hoặc giải mã ngược dữ liệu cũ.
  - Đặt `rejectUnauthorized: false` ở client nội bộ làm mất trắng bước xác thực máy chủ, khiến kẻ tấn công trong mạng chặn đọc nguyên bản rõ dù URL vẫn hiện `https://`.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A04:2025` — Cryptographic Failures cùng `A02:2025` — Security Misconfiguration), `OWASP ASVS v5.0.0` (`v5.0.0-12.1.1` `L1`, `v5.0.0-12.1.2` `L2`/`L3`, `v5.0.0-12.1.4` `L3`, `v5.0.0-12.2.1` `L1`, `v5.0.0-12.2.2` `L1`, `v5.0.0-12.3.1` `L2`, `v5.0.0-12.3.2` `L2`, `v5.0.0-12.3.4` `L2`, `v5.0.0-3.4.1` `L1`/`L2`), `OWASP WSTG v4.2` (`WSTG-v42-CRYP-01`, `WSTG-v42-CONF-07`), `CWE-295`, `CWE-297`, `CWE-326`, `CWE-327`, `CWE-319`.

## 2. Cơ chế hoạt động

### 2.1 Bắt tay TLS 1.3

- **Cải tiến nền tảng của `TLS 1.3` (`RFC 8446`):**
  - Client gửi `ClientHello` đính kèm ngay `SNI`, danh sách bộ mã hóa và khóa công khai tạm thời (`key_share` của `X25519` hoặc `X25519MLKEM768`).
  - Ngay trong lượt trả lời đầu tiên, máy chủ chọn khóa tạm của mình, tính được khóa phiên ngay lập tức và **mã hóa luôn cả `Certificate` lẫn `CertificateVerify`** trước khi gửi về client.
  - Tổng thời gian thiết lập chỉ còn **1-RTT**, đồng thời `TLS 1.3` loại bỏ triệt để mọi thành phần lịch sử dễ gây lỗi: không còn `RSA` key transport tĩnh, không còn chế độ `CBC`, không còn `RC4`/`3DES`/`SHA-1` và không còn nén ở tầng TLS.

```mermaid
sequenceDiagram
    participant Client as DocShare Client
    participant Server as DocShare Server
    Client->>Server: ClientHello (TLS 1.3, SNI, key_share X25519MLKEM768)
    Server-->>Client: ServerHello (key_share, cipher suite AEAD)
    Server-->>Client: EncryptedExtensions + Certificate + CertificateVerify + Finished
    Client->>Server: Finished (hoàn tất xác minh 4 tiêu chí PKI)
    Client->>Server: Dữ liệu ứng dụng mã hóa AEAD (1-RTT)
    Server-->>Client: Phản hồi ứng dụng mã hóa AEAD
```

- **Bộ `Cipher Suite` tinh gọn trong `TLS 1.3`:**
  - `TLS 1.3` tách thuật toán trao đổi khóa và chữ ký số ra khỏi tên `Cipher Suite`, chỉ giữ lại thuần túy thuật toán `AEAD` kèm hàm băm `HKDF`:
    - `TLS_AES_256_GCM_SHA384`
    - `TLS_CHACHA20_POLY1305_SHA256`
    - `TLS_AES_128_GCM_SHA256`
  - Mọi phiên `TLS 1.3` mặc định bắt buộc có `Forward Secrecy`.
- **Trao đổi khóa lai hậu lượng tử `X25519MLKEM768` (`RFC 10024`):**
  - Khóa chung của phiên được kết hợp từ cả hai bí mật trao đổi (`X25519` và `ML-KEM-768`), bảo đảm kết nối vẫn an toàn miễn là ít nhất một trong hai bài toán toán học chưa bị phá vỡ. Trình duyệt hiện đại (Chrome, Firefox, Safari) cùng OpenSSL 3.5+ đã hỗ trợ mặc định nhóm lai này.

### 2.2 Hạ tầng PKI

- **Cấu trúc chuỗi tin cậy ba tầng (`Chain of Trust`):**
  - **`Root CA`:**
    - Giữ khóa riêng hoàn toàn ngoại tuyến trong `HSM`, chứng chỉ công khai được tích hợp sẵn trong kho tin cậy hệ điều hành và trình duyệt.
  - **`Intermediate CA`:**
    - Được `Root CA` ký ủy quyền để phát hành chứng chỉ hằng ngày cho khách hàng. Nếu một `Intermediate CA` gặp sự cố có thể thu hồi riêng mà không ảnh hưởng toàn bộ `Root CA`.
  - **`Leaf Certificate`:**
    - Chứng chỉ cấp cho tên miền `docshare.local`. Máy chủ web bắt buộc gửi tệp chuỗi đầy đủ (`fullchain.pem` gồm `Leaf + Intermediate`) vì trình duyệt không lưu sẵn `Intermediate CA`.
- **Bốn bước xác minh bắt buộc phía client trước khi gửi bất kỳ byte HTTP nào (`v5.0.0-12.3.2` `L2`):**
  1. **Xác minh chữ ký toàn chuỗi (`Chain Validation`):**
     - Chữ ký của `Leaf` khớp với khóa công khai `Intermediate`, chữ ký `Intermediate` khớp tới một `Root CA` nằm trong kho tin cậy.
  2. **Kiểm tra thời hạn (`Validity Period`):**
     - Thời gian hiện tại nằm giữa `NotBefore` và `NotAfter`.
  3. **Đối chiếu tên miền (`Hostname Verification`, `CWE-297`):**
     - Tên miền client đang gọi phải khớp chính xác một mục trong phần mở rộng **`SAN`** *(trường `Common Name — CN` cũ đã bị trình duyệt và chuẩn hiện đại loại bỏ)*.
  4. **Kiểm tra thu hồi (`Revocation Check`):**
     - Xác nhận chứng chỉ chưa bị CA hủy trước hạn do lộ khóa riêng.
- **Tự động cấp chứng chỉ cùng ba cơ chế kiểm tra thu hồi:**
  - Dùng `ACME` hoặc [AWS Certificate Manager](../../../../aws/output/acm/01_tong_quan.md) để tự động gia hạn chứng chỉ ngắn hạn (90 ngày hoặc ngắn hơn), giảm hẳn rủi ro quên gia hạn và rút ngắn thời gian tồn tại nếu lộ khóa.
  - **`CRL`** *(Certificate Revocation List)* tải cả tệp danh sách thu hồi lớn dễ chậm. **`OCSP`** *(Online Certificate Status Protocol)* hỏi trực tiếp CA từng phiên làm tăng độ trễ và lộ lịch sử duyệt web của người dùng cho CA. **`OCSP Stapling`** (`v5.0.0-12.1.4` `L3`) khắc phục cả hai nhược điểm bằng cách để chính máy chủ `DocShare` định kỳ lấy phản hồi OCSP có chữ ký CA rồi kẹp luôn vào gói bắt tay TLS.

### 2.3 Hồ sơ cấu hình TLSRef

- Bộ khuyến nghị **`TLSRef`** *(kế thừa trực tiếp chuẩn Mozilla Server Side TLS)* phân chia cấu hình máy chủ thành ba mức rõ ràng:
  - **`Modern`:**
    - Chỉ bật duy nhất `TLS 1.3`, dành cho API nội bộ hoặc dịch vụ nơi tổ chức kiểm soát toàn bộ client hiện đại.
  - **`Intermediate` (Mặc định khuyến nghị cho `DocShare` công khai):**
    - Bật `TLS 1.2` và `TLS 1.3` (ưu tiên `TLS 1.3` theo `v5.0.0-12.1.1` `L1`), chỉ cho phép các bộ mã hóa `ECDHE` kết hợp `AEAD` (`AES-GCM`, `ChaCha20-Poly1305`) đảm bảo `Forward Secrecy`.
  - **`Old`:**
    - Chỉ giữ tạm cho thiết bị công nghiệp rất cũ, tuyệt đối không dùng cho dịch vụ web mới.
- **Loại bỏ giao thức lỗi thời (`RFC 8996`) cùng `HSTS` (`v5.0.0-3.4.1` `L1`/`L2`):**
  - Tắt hoàn toàn `SSLv3`, `TLS 1.0` và `TLS 1.1`.
  - Gửi kèm header `Strict-Transport-Security: max-age=63072000; includeSubDomains` trên mọi phản hồi HTTPS để trình duyệt tự động nâng cấp mọi liên kết về HTTPS ngay từ máy người dùng, triệt tiêu `SSL Stripping`.

### 2.4 Năm tấn công TLS lịch sử

| Tên tấn công | Lỗ hổng cấu hình hoặc cài đặt cũ | Biện pháp triệt tiêu chuẩn theo `TLSRef` |
| :--- | :--- | :--- |
| **POODLE** | Bật `SSLv3` kèm chế độ đệm `CBC` dễ bị khai thác Padding Oracle | Tắt hoàn toàn `SSLv3`, chỉ chạy `TLS 1.2` và `TLS 1.3` |
| **BEAST** | Bật `TLS 1.0` dùng `CBC` với `IV` nối chuỗi có thể dự đoán | Tắt `TLS 1.0` và `TLS 1.1`, chuyển sang `AEAD` (`GCM`/`ChaCha20`) |
| **Heartbleed** | Lỗi tràn bộ nhớ đọc (`CVE-2014-0160`) trong OpenSSL cũ làm lộ `Private Key` | Cập nhật định kỳ thư viện OpenSSL/BoringSSL và thu hồi xoay chứng chỉ khi gặp lỗ hổng |
| **ROBOT** | Dùng trao đổi khóa `RSA` tĩnh thiếu `Forward Secrecy` kèm đệm `PKCS#1 v1.5` | Tắt hoàn toàn `RSA` key transport, ép dùng `ECDHE` |
| **CRIME** / **BREACH** | Bật nén dữ liệu tầng TLS (`CRIME`) hoặc nén HTTP phản chiếu đầu vào cạnh bí mật (`BREACH`) | Tắt TLS compression (mặc định tắt trong `TLS 1.3`) và tách bí mật khỏi phản hồi nén động |

### 2.5 Kiểm tra cấu hình TLS bằng dòng lệnh

- Sử dụng `openssl s_client` trên môi trường cục bộ `127.0.0.1` để kiểm tra giao thức, `SNI`, `Cipher Suite`, chuỗi chứng chỉ và mã xác minh:

```bash
# Kiểm tra bắt tay TLS 1.3 kèm SNI, đối chiếu hostname SAN và chuỗi chứng chỉ trên môi trường cục bộ
openssl s_client -connect 127.0.0.1:8443 -servername docshare.local -verify_hostname docshare.local -tls1_3 -showcerts </dev/null
```

- **Bốn dòng quan trọng cần đọc trong đầu ra `openssl s_client`:**
  - `Certificate chain` hiển thị đủ `0 s:CN=docshare.local` *(Leaf)* và `1 s:CN=DocShare Intermediate CA` *(Intermediate)*.
  - `Protocol  : TLSv1.3` xác nhận hỗ trợ phiên bản mới nhất.
  - `Cipher    : TLS_AES_256_GCM_SHA384` xác nhận dùng `AEAD`.
  - `Verify return code: 0 (ok)` xác nhận chuỗi chứng chỉ nối hợp lệ về CA tin cậy (nếu báo mã `20` hoặc `21` nghĩa là thiếu chứng chỉ trung gian hoặc CA chưa được tin cậy).
- Trên môi trường có ủy quyền, kết hợp chạy **`testssl.sh`** (`./testssl.sh https://127.0.0.1:8443`) để tự động kiểm tra giao thức cũ, danh sách cipher yếu, lỗi lịch sử và header `HSTS`.

## 3. Kịch bản khai thác

- **Điều kiện phát sinh trên `DocShare` cục bộ (`127.0.0.1`):**
  - Dịch vụ `DocShare API` gọi sang `https://thumbnail-worker.local:8443` dùng chứng chỉ ký bởi CA nội bộ. Khi gặp lỗi `UNABLE_TO_VERIFY_LEAF_SIGNATURE` trong lúc phát triển, lập trình viên thêm `rejectUnauthorized: false` (hoặc đặt biến môi trường `NODE_TLS_REJECT_UNAUTHORIZED=0`) rồi đưa thẳng lên sản xuất.
- **Diễn biến tấn công `MITM` nội bộ (`CWE-295`):**
  1. Kẻ tấn công chiếm được một pod hoặc nút mạng trung gian trong cụm, chiếm đường đi lưu lượng tới `thumbnail-worker.local:8443` và tự phát hành một chứng chỉ tự ký bất kỳ.
  2. Vì `DocShare API` đã tắt kiểm tra chứng chỉ, bước bắt tay TLS vẫn hoàn tất bình thường với chứng chỉ giả mạo mà không phát sinh bất kỳ cảnh báo nào.
  3. Toàn bộ API key nội bộ và nội dung hợp đồng PDF gửi đi được giải mã thành bản rõ tại điểm trung gian rồi chuyển tiếp sang worker thật.
- **Cách triệt tiêu dứt điểm:**
  - Khôi phục `rejectUnauthorized: true` và cấu hình rõ tệp `Private CA` nội bộ (`ca: fs.readFileSync("/etc/ssl/docshare-ca.pem")`) theo `v5.0.0-12.3.4` (`L2`), giúp client chỉ tin đúng chứng chỉ cấp bởi CA nội bộ khớp `SAN` và hủy bắt tay ngay khi gặp chứng chỉ giả.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên bốn ngôn ngữ (`CWE-295`):**
  - **Node.js ESM (`rejectUnauthorized: false` hoặc `NODE_TLS_REJECT_UNAUTHORIZED=0`):**

```javascript
import https from "node:https";

// Lỗi 1 (CWE-295): Vô hiệu hóa xác minh chứng chỉ khiến client tin mọi chứng chỉ giả
const insecureAgent = new https.Agent({ rejectUnauthorized: false });

export function fetchThumbnailInsecure(docId) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: "thumbnail-worker.local",
        port: 8443,
        path: `/render/${encodeURIComponent(docId)}`,
        agent: insecureAgent,
      },
      (res) => resolve(res.statusCode),
    );
    req.on("error", reject);
    req.end();
  });
}
```

  - **Python (`requests` với `verify=False`):**

```python
import requests
# Lỗi 2 (CWE-295): verify=False bỏ qua toàn bộ kiểm tra chuỗi CA và tên miền SAN
response = requests.get("https://thumbnail-worker.local:8443/health", verify=False, timeout=5)
```

  - **Go (`InsecureSkipVerify: true`):**

```go
package main

import (
	"crypto/tls"
	"net/http"
)

// Lỗi 3 (CWE-295): InsecureSkipVerify tắt hoàn toàn xác thực chứng chỉ trên HTTP client
var insecureClient = &http.Client{
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
}
```

  - **Java (`X509TrustManager` rỗng):**

```java
import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;

// Lỗi 4 (CWE-295): TrustManager rỗng không kiểm tra bất kỳ chữ ký hay thời hạn chứng chỉ nào
X509TrustManager trustAll = new X509TrustManager() {
    public void checkClientTrusted(X509Certificate[] c, String a) {}
    public void checkServerTrusted(X509Certificate[] c, String a) {}
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
};
```

## 5. Code đã vá

- **Node.js ESM (`rejectUnauthorized: true`, khóa `TLSv1.2+`, nạp `Private CA` tường minh):**

```javascript
import fs from "node:fs";
import https from "node:https";

const ALLOWED_MIN_VERSIONS = new Set(["TLSv1.2", "TLSv1.3"]);

export function buildInternalTlsOptions({ caPem, minVersion = "TLSv1.2", env = process.env }) {
  // Vá 1: Chặn biến môi trường tắt xác minh TLS trên toàn tiến trình Node.js
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === "0") {
    throw new Error("NODE_TLS_REJECT_UNAUTHORIZED=0 is forbidden");
  }
  // Vá 2: Bắt buộc nạp tệp Private CA PEM hợp lệ theo v5.0.0-12.3.4
  if (typeof caPem !== "string" || !caPem.includes("BEGIN CERTIFICATE")) {
    throw new Error("A valid internal CA PEM certificate is required");
  }
  // Vá 3: Cấm hạ cấp xuống dưới TLS 1.2 theo v5.0.0-12.1.1
  if (!ALLOWED_MIN_VERSIONS.has(minVersion)) {
    throw new Error(`Unsupported minimum TLS version: ${minVersion}`);
  }
  // Vá 4: Luôn bật xác minh chuỗi tin cậy cùng tên miền SAN theo v5.0.0-12.3.2
  return { ca: caPem, minVersion, rejectUnauthorized: true };
}

export function createInternalWorkerAgent(caPath = "/etc/ssl/docshare-ca.pem") {
  return new https.Agent(buildInternalTlsOptions({ caPem: fs.readFileSync(caPath, "utf8") }));
}
```

- **Nginx theo hồ sơ `TLSRef Intermediate`:**

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name docshare.local;

    ssl_certificate     /etc/ssl/docshare/fullchain.pem;
    ssl_certificate_key /etc/ssl/docshare/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;
    ssl_stapling on;
    ssl_stapling_verify on;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
}
```

- **Đối chiếu nhanh trên Python, Go cùng Java:**
  - **Python:**
    - Truyền trực tiếp đường dẫn CA vào `verify="/etc/ssl/docshare-ca.pem"`.
  - **Go:**
    - Tạo `pool := x509.NewCertPool()`, gọi `pool.AppendCertsFromPEM(caPem)` rồi gán `RootCAs: pool`, `MinVersion: tls.VersionTLS12` và giữ `InsecureSkipVerify: false`.
  - **Java:**
    - Nạp chứng chỉ Private CA vào một `KeyStore` riêng để dựng `TrustManagerFactory` và giữ kiểm tra tên miền (`HTTPS` endpoint identification).

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const ALLOWED_MIN_VERSIONS = new Set(["TLSv1.2", "TLSv1.3"]);

function buildInternalTlsOptions({ caPem, minVersion = "TLSv1.2", env = {} }) {
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === "0") {
    throw new Error("NODE_TLS_REJECT_UNAUTHORIZED=0 is forbidden");
  }
  if (typeof caPem !== "string" || !caPem.includes("BEGIN CERTIFICATE")) {
    throw new Error("A valid internal CA PEM certificate is required");
  }
  if (!ALLOWED_MIN_VERSIONS.has(minVersion)) {
    throw new Error(`Unsupported minimum TLS version: ${minVersion}`);
  }
  return { ca: caPem, minVersion, rejectUnauthorized: true };
}

const SAMPLE_CA = "-----BEGIN CERTIFICATE-----\nMIIB_DOCSHARE_CA\n-----END CERTIFICATE-----";

describe("DocShare internal TLS client configuration", () => {
  it("tạo cấu hình an toàn với Private CA hợp lệ và TLS 1.3", () => {
    const opts = buildInternalTlsOptions({ caPem: SAMPLE_CA, minVersion: "TLSv1.3" });
    assert.equal(opts.rejectUnauthorized, true);
    assert.equal(opts.minVersion, "TLSv1.3");
  });

  it("chặn NODE_TLS_REJECT_UNAUTHORIZED=0, TLS 1.1 và thiếu CA", () => {
    assert.throws(() => buildInternalTlsOptions({ caPem: SAMPLE_CA, env: { NODE_TLS_REJECT_UNAUTHORIZED: "0" } }));
    assert.throws(() => buildInternalTlsOptions({ caPem: SAMPLE_CA, minVersion: "TLSv1.1" }));
    assert.throws(() => buildInternalTlsOptions({ caPem: "" }));
  });
});
```

- **Ý nghĩa hồi quy:**
  - Chặn tự động trong CI nếu có thay đổi vô tình hạ `minVersion` xuống `TLSv1.1` hoặc chèn `NODE_TLS_REJECT_UNAUTHORIZED=0` vào cấu hình chạy dịch vụ.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Bật xác minh chứng chỉ ở mọi HTTP client, nạp tường minh Private CA cho kết nối nội bộ và khóa phiên bản tối thiểu `TLS 1.2`.
- **Tầng Edge:**
  - Cấu hình Reverse Proxy/Load Balancer theo hồ sơ `TLSRef Intermediate` hoặc `Modern`, ép chuyển hướng HTTP sang HTTPS và bật `HSTS` kèm `OCSP Stapling`.
- **Tầng Hạ tầng:**
  - Tự động cấp phát và xoay vòng chứng chỉ bằng `ACME` hoặc [AWS Certificate Manager](../../../../aws/output/acm/01_tong_quan.md), đồng thời triển khai **mTLS** *(xác thực TLS hai chiều)* giữa các microservice trọng yếu.
- **Tầng CI/CD:**
  - Dùng `Semgrep` chặn ngay các mẫu `rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify: true` và quét định kỳ TLS staging bằng `testssl.sh`.

## 8. Checklist kiểm tra

- Đối chiếu trực tiếp theo `OWASP ASVS v5.0.0` (`V12`, `V3.4`) cùng `OWASP WSTG v4.2` (`WSTG-v42-CRYP-01`, `WSTG-v42-CONF-07`):
  - Chỉ bật `TLS 1.2` và `TLS 1.3`, ưu tiên `TLS 1.3`, tắt hoàn toàn `SSLv3`, `TLS 1.0`, `TLS 1.1` (`v5.0.0-12.1.1` `L1`).
  - Chỉ cho phép các bộ mã hóa `AEAD` hỗ trợ `Forward Secrecy`, cấm `CBC`, `RC4`, `3DES` và `RSA` key transport (`v5.0.0-12.1.2` `L2`/`L3`).
  - Mọi kết nối công khai bắt buộc đi qua HTTPS kèm chứng chỉ từ CA công khai đáng tin cậy và header `HSTS` tối thiểu 1 năm (`v5.0.0-12.2.1` `L1`, `v5.0.0-12.2.2` `L1`, `v5.0.0-3.4.1` `L1`/`L2`).
  - Mã hóa TLS cho cả kết nối nội bộ sang database, worker, monitoring và API đối tác (`v5.0.0-12.3.1` `L2`).
  - Mọi TLS client bắt buộc xác minh đầy đủ chuỗi tin cậy và `SAN`, chỉ tin đúng Private CA nội bộ cho dịch vụ nội bộ (`v5.0.0-12.3.2` `L2`, `v5.0.0-12.3.4` `L2`, `CWE-295`).
  - Bật kiểm tra thu hồi chứng chỉ như `OCSP Stapling` cho hệ thống mức cao (`v5.0.0-12.1.4` `L3`) và tự động hóa gia hạn chứng chỉ ngắn hạn.

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn cho `DocShare` (độc lập với bài kiểm tra máy chủ TLS trong `assignment.html` gốc). Chỉ thực thi lệnh trên `127.0.0.1`, `localhost` hoặc cấu hình giả lập cục bộ.

### 9.1 Bài tập 1: Gia cố cấu hình Nginx TLS yếu

- **Mục tiêu:**
  - Chỉ ra toàn bộ sai sót trong một cấu hình Nginx TLS cũ, ánh xạ sang lỗ hổng lịch sử và viết lại bản đạt chuẩn `TLSRef Intermediate`.
- **Bối cảnh dữ liệu:**
  - Một máy chủ Nginx thử nghiệm của `DocShare` đang dùng cấu hình:
    `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;`, `ssl_ciphers ALL:!aNULL:RC4+RSA:3DES:AES128-SHA;`, chỉ nạp `cert.pem` thay vì `fullchain.pem` và chưa có `Strict-Transport-Security`.
- **Yêu cầu thực hiện:**
  1. Liệt kê 4 điểm yếu trong cấu hình trên kèm tên tấn công lịch sử hoặc mã `ASVS v5.0.0` vi phạm tương ứng.
  2. Viết lại đầy đủ khối `server {}` Nginx đạt chuẩn `TLSRef Intermediate`.
- **Tiêu chí tự kiểm chứng:**
  - Cấu hình mới chỉ bật `TLSv1.2 TLSv1.3`, dùng `ECDHE` + `AEAD`, gửi đủ `fullchain.pem`, bật `HSTS` tối thiểu 2 năm và `OCSP Stapling`.

<details>
<summary>Gợi ý lời giải</summary>

- **Bốn lỗi kỹ thuật cần sửa:**
  1. `TLSv1` và `TLSv1.1` đã bị loại bỏ theo `RFC 8996`, vi phạm `v5.0.0-12.1.1` (`L1`) và dễ dính `BEAST`.
  2. `RC4+RSA`, `3DES`, `AES128-SHA` là bộ mã hóa yếu, dùng `CBC` + `SHA-1` và thiếu `Forward Secrecy` (`ROBOT`), vi phạm `v5.0.0-12.1.2` (`L2`).
  3. Chỉ cấu hình `cert.pem` thiếu `Intermediate CA` làm các client nghiêm ngặt không nối được chuỗi tin cậy.
  4. Thiếu `Strict-Transport-Security` vi phạm `v5.0.0-3.4.1` (`L1`/`L2`) và để hở rủi ro `SSL Stripping`.

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name docshare.local;

    ssl_certificate     /etc/ssl/docshare/fullchain.pem;
    ssl_certificate_key /etc/ssl/docshare/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;
    ssl_stapling on;
    ssl_stapling_verify on;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
}
```

</details>

### 9.2 Bài tập 2: Vá lỗi CWE-295 trên ba ngôn ngữ với Private CA nội bộ

- **Mục tiêu:**
  - Chuyển ba HTTP client (Node.js, Python, Go) từ trạng thái tắt xác minh chứng chỉ sang tin cậy tường minh tệp `/etc/ssl/docshare-ca.pem`.
- **Bối cảnh dữ liệu:**
  - Ba microservice nội bộ của `DocShare` gọi tới `https://worker.docshare.local:8443/health` hiện đều tắt kiểm tra chứng chỉ để bỏ qua lỗi Private CA.
- **Yêu cầu thực hiện:**
  1. Viết bản vá đầy đủ cho cả ba ngôn ngữ Node.js, Python và Go sử dụng `/etc/ssl/docshare-ca.pem` và khóa tối thiểu `TLS 1.2`.
  2. Giải thích vì sao bản vá này chặn được chứng chỉ tự ký của kẻ tấn công nhưng vẫn cho phép kết nối mượt tới `worker.docshare.local`.
- **Tiêu chí tự kiểm chứng:**
  - Không còn bất kỳ cờ `rejectUnauthorized: false`, `verify=False` hay `InsecureSkipVerify: true` nào ở cả ba ngôn ngữ.

<details>
<summary>Gợi ý lời giải</summary>

- **Node.js ESM:**

```javascript
import fs from "node:fs";
import https from "node:https";

const agent = new https.Agent({
  ca: fs.readFileSync("/etc/ssl/docshare-ca.pem", "utf8"),
  minVersion: "TLSv1.2",
  rejectUnauthorized: true,
});
```

- **Python (`requests`):**

```python
import requests

response = requests.get(
    "https://worker.docshare.local:8443/health",
    verify="/etc/ssl/docshare-ca.pem",
    timeout=5,
)
```

- **Go (`net/http` + `crypto/x509`):**

```go
caPem, err := os.ReadFile("/etc/ssl/docshare-ca.pem")
if err != nil {
    return err
}
pool := x509.NewCertPool()
if !pool.AppendCertsFromPEM(caPem) {
    return errors.New("invalid internal CA PEM")
}
client := &http.Client{
    Transport: &http.Transport{
        TLSClientConfig: &tls.Config{
            RootCAs:            pool,
            MinVersion:         tls.VersionTLS12,
            InsecureSkipVerify: false,
        },
    },
}
```

- **Lý do an toàn:**
  - Client chỉ coi `docshare-ca.pem` là gốc tin cậy và vẫn kiểm tra trọn vẹn chữ ký, thời hạn và tên miền `SAN` khớp `worker.docshare.local`. Mọi chứng chỉ tự ký ngoài CA nội bộ đều bị từ chối ngay trong pha bắt tay TLS.

</details>

### 9.3 Bài tập 3: Chẩn đoán hai lỗi độc lập từ kết quả openssl s_client

- **Mục tiêu:**
  - Đọc hiểu đầu ra `openssl s_client` để phân biệt lỗi thiếu chứng chỉ trung gian với lỗi lệch `SAN`.
- **Bối cảnh dữ liệu:**
  - Chạy lệnh `openssl s_client -connect 127.0.0.1:8443 -servername api.docshare.local -showcerts </dev/null` trả về:
    - `Certificate chain` chỉ có đúng mục `0 s:CN=docshare.local`
    - `X509v3 Subject Alternative Name: DNS:docshare.local`
    - `Verify return code: 21 (unable to verify the first certificate)`
- **Yêu cầu thực hiện:**
  1. Giải thích hai lỗi độc lập đang cùng tồn tại trên cấu hình máy chủ này.
  2. Trình bày hai hành động cụ thể ở khâu cấp chứng chỉ và khâu cấu hình Nginx để `Verify return code` về `0 (ok)` và client chấp nhận `https://api.docshare.local`.
- **Tiêu chí tự kiểm chứng:**
  - Phân tích đúng ý nghĩa mã `21` (thiếu `Intermediate CA`) lẫn lỗi hostname mismatch (`SAN` thiếu `api.docshare.local`).

<details>
<summary>Gợi ý lời giải</summary>

1. **Hai lỗi độc lập trong kết quả kiểm tra:**
   - **Lỗi 1 — Thiếu chứng chỉ trung gian (`Verify return code: 21`):**
     - `Certificate chain` chỉ có đúng 1 chứng chỉ lá (`0 s:...`), khiến client không có chứng chỉ `Intermediate CA` để nối chuỗi chữ ký về `Root CA`.
   - **Lỗi 2 — Sai lệch `SAN` (`CWE-297`):**
     - Client gửi `SNI` là `api.docshare.local`, nhưng phần mở rộng `SAN` của chứng chỉ chỉ khai báo `DNS:docshare.local` (không có `DNS:api.docshare.local` hay `DNS:*.docshare.local`), nên bước kiểm tra tên miền thất bại.
2. **Cách khắc phục dứt điểm:**
   - **Bước 1 (Phát hành lại chứng chỉ):**
     - Yêu cầu CA cấp lại chứng chỉ với phần mở rộng `SAN` chứa đủ `DNS:docshare.local, DNS:api.docshare.local`.
   - **Bước 2 (Cấu hình chuỗi đầy đủ trên máy chủ):**
     - Ghép tệp `cat leaf.pem intermediate.pem > fullchain.pem`, trỏ `ssl_certificate /etc/ssl/docshare/fullchain.pem;` trong Nginx rồi chạy lại `openssl s_client -connect 127.0.0.1:8443 -servername api.docshare.local -verify_hostname api.docshare.local -CAfile /etc/ssl/docshare-ca.pem </dev/null` để xác nhận đồng thời `Verified peername: api.docshare.local` và `Verify return code: 0 (ok)`.

</details>

### Tài liệu tham khảo

- [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 8996 — Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996)
- [RFC 10024 — Hybrid Key Exchange in TLS 1.3 (X25519MLKEM768)](https://www.rfc-editor.org/rfc/rfc10024)
- [TLSRef SSL Configuration Generator](https://configurator.tlsref.org/)
- [TLSRef Server Side TLS Guidelines](https://docs.tlsref.org/)
- [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)

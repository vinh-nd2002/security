# Bẫy framework trên 4 ngôn ngữ

> [!NOTE]
> Tổng hợp các bẫy bảo mật đặc thù và danh mục 10 Crypto Misuse CWEs phục vụ Session 3, Session 4 cùng Session 16 trên 4 hệ sinh thái: **Node.js / TypeScript**, **Java**, **Python**, **Go**.

---

## 1. Mười mẫu Crypto Misuse phổ biến (`S03-M05`)

| Mẫu lỗi | Dấu hiệu trong code | CWE chính xác | Cách sửa chuẩn |
| :--- | :--- | :--- | :--- |
| Thuật toán hoặc mode yếu | DES, 3DES, RC4, AES-ECB; Java `Cipher.getInstance("AES")` mặc định là ECB | `CWE-327` | `AES-256-GCM` hoặc `ChaCha20-Poly1305` |
| Hàm băm yếu | MD5, SHA-1 cho chữ ký, kiểm toàn vẹn hoặc link ký | `CWE-328` | `SHA-256` trở lên; dùng `HMAC-SHA256` khi có bí mật |
| Khóa hardcode | Chuỗi khóa hoặc hex literal trong code / file config Git | `CWE-321` | Nạp từ KMS / Vault lúc chạy |
| IV cố định ở CBC | `Buffer.alloc(16)`, IV trùng key hoặc trùng ID bản ghi | `CWE-329` | Sinh IV ngẫu nhiên mới mỗi lần mã hóa hoặc dùng AEAD |
| Tái sử dụng Nonce | Tạo 1 GCM nonce lúc khởi động app hoặc counter reset sau deploy | `CWE-323` | Sinh 12-byte nonce ngẫu nhiên mới trong mỗi lần gọi mã hóa |
| Sinh số ngẫu nhiên yếu | `Math.random()`, `java.util.Random`, Python `random` cho token/key | `CWE-338` | `crypto.randomBytes`, `SecureRandom`, `secrets`, `crypto/rand` |
| Tắt kiểm chứng chỉ TLS | `rejectUnauthorized: false`, `verify=False`, trust-all `TrustManager` | `CWE-295` | Bật xác minh mặc định; chỉ tin CA nội bộ tường minh |
| Băm mật khẩu nhanh / thiếu salt | `sha256(password)`, `md5(salt + password)` | `CWE-916` / `CWE-759` | `Argon2id`, `scrypt` hoặc `bcrypt` |
| Mã hóa không toàn vẹn | AES-CBC hoặc AES-CTR gửi ra client không có MAC (dễ CBC bit-flipping) | `CWE-649` / `CWE-353` | AEAD (`AES-GCM`) hoặc Encrypt-then-MAC |
| Khóa quá ngắn / so sánh timing | RSA-1024 (`NIST SP 800-131A`), so sánh MAC bằng `===` / `.equals()` | `CWE-326` / `CWE-208` | RSA-3072 / ECDSA P-256 / Ed25519; dùng `timingSafeEqual` |

---

## 2. Bẫy đặc thù Node.js

- **Injection — ORM Escape Hatches:**
  - ``sequelize.query(`SELECT ... ${input}`)``, `sequelize.literal(input)`, truyền thẳng `req.body` vào `Model.findAll({ where: req.body })` mở cửa lọc tùy ý.
  - Express `qs` parser biến query `email[$ne]=1` hoặc JSON body `{"password": {"$ne": ""}}` thành đối tượng toán tử MongoDB (`CWE-943`); phải ép kiểu `typeof === "string"` và bật Mongoose `sanitizeFilter`.
- **Command Execution:**
  - `child_process.exec(cmd)` luôn gọi shell; ngay cả `execFile` trên Windows vẫn nguy hiểm nếu chạy file `.bat`/`.cmd` (`shell: false` không chặn tham số chèn lệnh trên batch script).
  - Thiếu dấu `--` khi truyền input vào `git`, `tar`, `curl` gây Argument Injection (`CWE-88`).
- **Prototype Pollution (`CWE-1321`):**
  - Merge đệ quy object không lọc `__proto__`, `constructor`, `prototype`; dùng `Object.create(null)` hoặc `Map` kèm `Object.hasOwn()`.
- **Web — Express:**
  - Quên `app.disable("x-powered-by")`, thiếu giới hạn body `express.json({ limit: "100kb" })`, truyền `req.body` vào `Object.assign(user, req.body)` (Mass Assignment).

---

## 3. Bẫy đặc thù Java

- **Spring Boot Misconfiguration:**
  - `management.endpoints.web.exposure.include=*` mở công khai `/actuator/heapdump` cùng `/actuator/env` làm lộ mật khẩu và khóa trong RAM.
  - `@Transactional` mặc định chỉ rollback với `RuntimeException` (unchecked), **không** rollback với checked `Exception` trừ khi khai báo `rollbackFor = Exception.class`.
- **SQL — HQL — JPQL:**
  - Nối chuỗi vào `Statement.executeQuery` hoặc `entityManager.createQuery("FROM User WHERE email = '" + email + "'")` thay vì `PreparedStatement` / named parameter `:email`.
- **Crypto — Serialization — XML:**
  - `Cipher.getInstance("AES")` ngầm chọn **ECB mode**; phải ghi rõ `"AES/GCM/NoPadding"`.
  - `ObjectInputStream.readObject()` trên dữ liệu không tin cậy gây RCE (`CWE-502`).
  - `DocumentBuilderFactory` mặc định bật DTD/External Entities gây XXE (`CWE-611`); phải tắt `disallow-doctype-decl`.

---

## 4. Bẫy đặc thù Python

- **Injection — Execution:**
  - Nối chuỗi `f"SELECT ... {x}"` vào `cursor.execute()` thay vì tuple tham số `(%s,)` / `(?,)`.
  - Django ORM escape hatches: `.raw()`, `.extra()`, `RawSQL()`.
  - `subprocess.run(cmd, shell=True)` hoặc `os.system()`; luôn dùng `subprocess.run(["ping", "-c", "1", "--", host], shell=False)`.
- **Deserialization — Templates — YAML:**
  - `pickle.loads()` trên dữ liệu từ mạng/cookie/Redis gây RCE trực tiếp.
  - `yaml.load(data)` thiếu `SafeLoader` → luôn dùng `yaml.safe_load()`.
  - Jinja2 / Flask `render_template_string(user_input)` gây SSTI (`CWE-1336`); luôn tách template tĩnh khỏi biến dữ liệu.
- **TLS — Randomness:**
  - `requests.get(url, verify=False)` tắt xác minh chứng chỉ; `random.choice()` tạo token thay vì `secrets.token_urlsafe(32)`.

---

## 5. Bẫy đặc thù Go

- **SQL — Templates:**
  - `fmt.Sprintf` ghép SQL rồi truyền vào `db.Query(q)` thay vì `db.Query("SELECT ... WHERE id = $1", id)`.
  - Dùng nhầm `text/template` thay vì `html/template` khi render HTML gây XSS (`CWE-79`).
- **Path Traversal — HTTP:**
  - `filepath.Join(baseDir, userPath)` vẫn cho phép thoát ra ngoài nếu không gọi `filepath.Clean` và kiểm tra tiền tố `strings.HasPrefix(resolved, baseDir + string(os.PathSeparator))` (hoặc dùng `os.Root` từ Go 1.24+).
  - `http.Client` mặc định tự động đi theo tới 10 redirect (nguy hiểm cho SSRF) và không đặt `Timeout` (gây treo goroutine/DoS).
  - `tls.Config{InsecureSkipVerify: true}` tắt xác minh chứng chỉ TLS.
- **Concurrency:**
  - Truy cập đồng thời bản đồ/số dư chia sẻ giữa các goroutine không có mutex hoặc không ràng buộc nguyên tử ở tầng database gây Race Condition (`CWE-367`).

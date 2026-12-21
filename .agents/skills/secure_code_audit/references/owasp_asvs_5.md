# Checklist OWASP ASVS 5.0

> [!NOTE]
> Tham chiếu trực tiếp phiên bản chính thức [OWASP ASVS v5.0.0](https://asvs.owasp.org/) (phát hành 30/05/2025, repo gốc [github.com/OWASP/ASVS](https://github.com/OWASP/ASVS) tag `v5.0.0`). Khi trích dẫn luôn viết rõ phiên bản dạng `v5.0.0-X.Y.Z` để tránh nhầm với cấu trúc chương đã thay đổi của bản 4.0.3.

---

## 1. Cấp độ kiểm chứng ASVS 5.0

- **Level 1 (~20% yêu cầu):**
  - Mức nền tối thiểu cho mọi ứng dụng web/API — thiết lập lớp phòng thủ đầu tiên chống các tấn công phổ biến nhất.
- **Level 2 (~50% bổ sung, L1 + L2 đạt ~70%):**
  - Mức tiêu chuẩn cho hầu hết ứng dụng xử lý dữ liệu người dùng, SaaS, B2B, thương mại điện tử.
- **Level 3 (~30% còn lại):**
  - Mức phòng thủ đa lớp nghiêm ngặt nhất cho ngân hàng, y tế, hạ tầng trọng yếu.
- **Lưu ý mục tài liệu hóa (Documentation requirements):**
  - Nhiều chương của ASVS 5.0 mở đầu bằng yêu cầu ghi nhận rõ quyết định thiết kế (ví dụ danh sách loại tệp được phép tải lên, mô hình phân quyền) để làm chuẩn kiểm chứng mã nguồn phía sau.

---

## 2. Mười bảy chương chính thức của ASVS 5.0

| Chương | Tên chính thức (`v5.0.0`) | Nhóm WSTG v4.2 đối ứng tiêu biểu |
| :--- | :--- | :--- |
| **`V1`** | Encoding and Sanitization | `WSTG-v42-INPV-*`, `WSTG-v42-CLNT-01` |
| **`V2`** | Validation and Business Logic | `WSTG-v42-BUSL-*`, `WSTG-v42-INPV-*` |
| **`V3`** | Web Frontend Security | `WSTG-v42-CONF-07/12`, `WSTG-v42-CLNT-07/09` |
| **`V4`** | API and Web Service | `WSTG-v42-APIT-01`, `WSTG-v42-CONF-*` |
| **`V5`** | File Handling | `WSTG-v42-BUSL-08/09`, `WSTG-v42-ATHZ-01` |
| **`V6`** | Authentication | `WSTG-v42-ATHN-*`, `WSTG-v42-IDNT-04` |
| **`V7`** | Session Management | `WSTG-v42-SESS-*` |
| **`V8`** | Authorization | `WSTG-v42-ATHZ-*` |
| **`V9`** | Self-contained Tokens | `WSTG-v42-SESS-10` |
| **`V10`** | OAuth and OIDC | `WSTG-v42-ATHN-*`, `WSTG-v42-SESS-*` |
| **`V11`** | Cryptography | `WSTG-v42-CRYP-*` |
| **`V12`** | Secure Communication | `WSTG-v42-CRYP-01`, `WSTG-v42-INPV-19` |
| **`V13`** | Configuration | `WSTG-v42-CONF-*`, `WSTG-v42-INFO-*` |
| **`V14`** | Data Protection | `WSTG-v42-CRYP-03`, `WSTG-v42-ATHN-06` |
| **`V15`** | Secure Coding and Architecture | `WSTG-v42-INPV-*`, `WSTG-v42-CONF-*` |
| **`V16`** | Security Logging and Error Handling | `WSTG-v42-ERRH-*` |
| **`V17`** | WebRTC | Kiểm thử bảo mật kênh truyền thời gian thực |

---

## 3. Quy tắc tra cứu điều khoản chính xác

- **Chống nhầm phiên bản 4.0.3 sang 5.0.0:**
  - Ở 4.0.3, `V3` là Session Management; sang `v5.0.0`, `V3` là Web Frontend Security còn Session chuyển sang `V7`, Authorization là `V8`, Cryptography là `V11`, Logging & Error Handling là `V16`.
- **Ánh xạ sang cách vá:**
  - Dùng [OWASP Cheat Sheet Series — ASVS Index](https://cheatsheetseries.owasp.org/IndexASVS.html) để tra trực tiếp hướng dẫn sửa code theo từng mục ASVS 5.0.

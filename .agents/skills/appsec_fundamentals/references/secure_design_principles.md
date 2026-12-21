# Nguyên tắc thiết kế bảo mật

> [!NOTE]
> Tổng hợp trọn bộ lý thuyết Session 1 đối chiếu [OWASP Developer Guide](https://devguide.owasp.org/), [CISA Secure by Design](https://www.cisa.gov/securebydesign), [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html) cùng [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

---

## 1. Thuộc tính bảo mật

- **Confidentiality:** Bảo vệ dữ liệu khỏi bị đọc trái phép; mục tiêu tấn công đối nghịch là **Disclosure**.
- **Integrity:** Bảo vệ dữ liệu và mã nguồn khỏi bị sửa đổi trái phép hoặc không bị phát hiện; mục tiêu tấn công đối nghịch là **Alteration**.
- **Availability:** Bảo đảm hệ thống hoạt động ổn định khi người dùng hợp lệ cần; mục tiêu tấn công đối nghịch là **Denial**.
- **Authenticity:** Xác minh chắc chắn danh tính người dùng, dịch vụ hoặc nguồn gốc chữ ký của thông điệp.
- **Non-repudiation:** Lưu vết kiểm toán đáng tin cậy để chủ thể không thể chối bỏ hành động đã thực hiện.
- **Tách bạch 4 khái niệm rủi ro:**
  - **Threat:** Tác nhân hoặc kịch bản có khả năng gây hại (kẻ tấn công ngoài, nội gián, bot tự động).
  - **Vulnerability:** Điểm yếu trong thiết kế, mã nguồn hoặc cấu hình mà Threat có thể lợi dụng.
  - **Asset:** Tài sản cần bảo vệ (dữ liệu khách hàng, credential, tính toàn vẹn hệ thống).
  - **Risk:** Khả năng xảy ra khai thác nhân với mức độ thiệt hại (`Likelihood × Impact`).

---

## 2. Mười nguyên tắc thiết kế bảo mật

1. **Least Privilege:**
   - Mọi tài khoản, dịch vụ, database role, API token chỉ nhận đúng quyền tối thiểu cần thiết trong thời gian ngắn nhất.
   - Ví dụ sai: ứng dụng web kết nối PostgreSQL bằng tài khoản chủ sở hữu `postgres` thay vì role chỉ có `SELECT/INSERT/UPDATE` trên đúng bảng nghiệp vụ.
2. **Defense in Depth:**
   - Xếp nhiều lớp kiểm soát **độc lập** để khi một lớp bị vượt qua, các lớp sau vẫn chặn hoặc giảm thiểu thiệt hại.
   - Sao chép cùng 1 kiểu kiểm tra tên file ở hai nơi không phải Defense in Depth vì cùng 1 kỹ thuật bypass sẽ vượt qua cả hai.
3. **Fail Secure (Fail-Closed):**
   - Khi hệ thống gặp lỗi, timeout hoặc dịch vụ kiểm tra quyền bị gián đoạn, hành vi mặc định bắt buộc là **từ chối truy cập** thay vì cho qua (**Fail-Open**).
4. **Secure Defaults:**
   - Cấu hình xuất xưởng phải an toàn ngay lập tức (tắt `DEBUG`, liên kết chia sẻ ở chế độ riêng tư có hạn sử dụng, cookie bật sẵn `HttpOnly`/`Secure`, tài khoản mới mặc định không có quyền quản trị).
5. **Separation of Duties:**
   - Không để một cá nhân hay tài khoản đơn lẻ tự tạo lẫn tự duyệt hành động rủi ro cao (ví dụ tự merge Pull Request deploy production hoặc tự cấp quyền admin cho chính mình).
6. **Minimize Attack Surface:**
   - Gỡ bỏ endpoint phát triển (`/debug`, Swagger mở public), API bản cũ không còn dùng, cổng mạng thừa, gói thư viện không cần thiết và giới hạn bảng quản trị trong mạng nội bộ/VPN.
7. **Keep It Simple (Economy of Mechanism):**
   - Tập trung logic bảo mật (xác thực, phân quyền, xử lý lỗi) tại một điểm duy nhất đã kiểm thử kỹ thay vì sao chép rải rác trên từng route; dùng thư viện chuẩn thay vì tự viết mật mã.
8. **Complete Mediation:**
   - Kiểm tra quyền truy cập ở tầng **server** trên **mọi** request đối với đúng đối tượng đích; ẩn nút trên Frontend hoàn toàn không phải kiểm soát bảo mật.
9. **No Security by Obscurity (Open Design):**
   - Hệ thống phải đứng vững kể cả khi kẻ tấn công đọc được mã nguồn hoặc biết rõ đường dẫn ẩn; bí mật chỉ nằm trong khóa và mật khẩu, không nằm ở đường dẫn bí mật như `/m3tr1cs-internal`.
10. **Zero Trust cùng Trust Boundaries:**
    - Không tin bất kỳ request nào chỉ vì vị trí mạng nguồn; mọi dữ liệu vượt qua **Trust Boundary** (Internet → API, API → Background Worker, Worker → API nội bộ) đều phải xác thực danh tính và kiểm tra hợp lệ lại.

---

## 3. Bốn dạng lỗi xử lý ngoại lệ (`A10:2025`)

- **Fail-Open (`CWE-636`):** Nhánh `catch` trả `true` hoặc cho bỏ qua bước kiểm tra quyền / quét virus khi timeout.
- **Verbose Errors (`CWE-209`):** Trả nguyên stack trace, truy vấn SQL, đường dẫn file nội bộ hoặc phiên bản thư viện về response HTTP; cần dùng 1 Global Error Handler trả lỗi chung kèm `correlationId`.
- **Swallowed Exceptions (`CWE-390`):** Bắt ngoại lệ bằng khối `catch` rỗng hoặc chỉ in dòng cảnh báo rồi tiếp tục luồng nhạy cảm như chưa từng có lỗi.
- **Half-Done Transactions (`CWE-755`):** Giao dịch nhiều bước (trừ tiền → kích hoạt gói, hoặc khóa tài khoản → thu hồi session → hủy API key) hỏng giữa chừng nhưng không rollback khiến hệ thống rơi vào trạng thái nửa vời nguy hiểm.

---

## 4. Quy chuẩn ghi nhật ký bảo mật (`A09:2025`)

- **Sự kiện bắt buộc ghi (theo [OWASP Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html)):**
  - Đăng nhập thành công/thất bại, khóa tài khoản, đổi hoặc đặt lại mật khẩu, thay đổi MFA.
  - Từ chối phân quyền (`403`), thay đổi vai trò, thao tác quản trị (xuất danh sách user, xóa dữ liệu hàng loạt, thay đổi cấu hình bảo mật).
  - Lỗi hệ thống bất thường (`5xx`) gắn cùng `correlationId` trả cho client.
- **Dữ liệu tuyệt đối cấm ghi (`CWE-532`):**
  - Mật khẩu (kể cả mật khẩu sai), session ID, JWT, API key, header `Authorization` / `Cookie`, khóa mã hóa, số thẻ thanh toán, PII không cần thiết.
- **Phòng chống Log Injection (`CWE-117`):**
  - Ghi log dạng **Structured JSON** 1 dòng chuẩn thời gian UTC; loại bỏ hoặc encode ký tự điều khiển `\r`, `\n` trước khi lưu.
- **Nhận diện 3 mẫu tấn công đăng nhập trên log:**
  - **Brute Force:** Nhiều mật khẩu thử liên tiếp vào **1 tài khoản** từ 1 hoặc vài IP.
  - **Credential Stuffing:** Danh sách cặp `email:password` bị lộ thử rải rác qua **nhiều tài khoản** từ nhiều IP.
  - **Password Spraying:** Thử **1–2 mật khẩu phổ biến** rải chậm trên **hàng trăm tài khoản** để né cơ chế khóa tài khoản.

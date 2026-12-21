# Nguyên tắc thiết kế bảo mật

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Thiết kế bảo mật là tập hợp các nguyên tắc kiến trúc giúp ứng dụng tự giữ an toàn ngay từ bản vẽ (phân quyền chặt, cấu hình mặc định an toàn, lỗi xảy ra vẫn đóng cửa, thiệt hại bị cô lập) thay vì chạy theo vá từng lỗ hổng sau khi sự cố đã xảy ra.
- Khi làm lập trình viên phát triển tính năng, câu hỏi quen thuộc nhất luôn là *"Chức năng này có chạy đúng không?"*. Khi bước sang tư duy AppSec, bạn bổ sung câu hỏi thứ hai song song ngay từ đầu: *"Điều gì xảy ra nếu có người cố tình sử dụng chức năng này theo cách hệ thống không dự tính?"*. Mười nguyên tắc trong bài học này chính là bộ công cụ trả lời câu hỏi đó cho mọi ngôn ngữ và mọi framework.

### 1.1 Hệ thống mẫu DocShare xuyên suốt

- Để mọi khái niệm bảo mật đều gắn với mã nguồn và kiến trúc thực tế thay vì lý thuyết trừu tượng, toàn bộ chương trình sử dụng chung một ứng dụng mẫu là **`DocShare`** — ứng dụng web cho phép nhân viên tải tài liệu lên và chia sẻ với đồng nghiệp hoặc khách hàng bên ngoài:
  - **Cổng đăng nhập cùng `DocShare API`:**
    - Cung cấp các endpoint tải lên, chia sẻ, tìm kiếm, tải xuống và xóa tài liệu.
  - **`Admin Panel`:**
    - Bảng điều khiển quản trị để nhân viên hỗ trợ quản lý tài khoản, khóa phiên và đặt lại mật khẩu.
  - **Cơ sở dữ liệu (`PostgreSQL`):**
    - Lưu thông tin người dùng (`users`), siêu dữ liệu tài liệu (`documents`), liên kết chia sẻ (`shares`) và nhật ký kiểm toán (`audit_logs`).
  - **Kho lưu trữ tệp (`Object Storage`):**
    - Lưu nội dung tệp gốc người dùng tải lên (PDF, bảng tính, hình ảnh), tách biệt khỏi thư mục phục vụ mã web.
  - **Tiến trình nền (`Thumbnail Worker`):**
    - Đọc tệp vừa tải lên từ kho lưu trữ để tạo ảnh xem trước bất đồng bộ.

### 1.2 Bộ thuộc tính bảo mật mở rộng

- Khi đánh giá một ứng dụng có thật sự an toàn hay không, kỹ sư bảo mật không nói chung chung mà kiểm tra dựa trên bộ ba **CIA Triad** *(Confidentiality, Integrity, Availability)* cùng hai thuộc tính mở rộng bắt buộc trong ứng dụng web là **Authenticity** và **Non-repudiation**:

| Thuộc tính | Ý nghĩa cốt lõi | Mục tiêu tấn công đối nghịch | Ý nghĩa thực tế trên `DocShare` | Cách thuộc tính bị phá vỡ |
| :--- | :--- | :--- | :--- | :--- |
| **Confidentiality** *(Tính bí mật)* | Chỉ chủ thể được cấp quyền hợp lệ mới đọc được dữ liệu | **Disclosure** *(Tiết lộ trái phép)* | Chỉ chủ sở hữu hoặc người được mời mới mở được hợp đồng | Liên kết chia sẻ ngắn dễ đoán nên người ngoài đọc được tệp |
| **Integrity** *(Tính toàn vẹn)* | Dữ liệu không bị sửa trái phép và mọi thay đổi bất thường đều bị phát hiện | **Alteration** *(Sửa đổi trái phép)* | Không ai âm thầm thay thế nội dung tệp PDF bạn đã chia sẻ | API cho phép mọi người dùng đã đăng nhập ghi đè tệp của người khác |
| **Availability** *(Tính sẵn sàng)* | Hệ thống hoạt động ổn định khi người dùng hợp lệ cần dùng | **Denial** *(Gây gián đoạn)* | Nhân viên mở được `DocShare` tải tài liệu ngay trước giờ họp | Một tài khoản tải lên 50 GB dữ liệu rác làm đầy sạch ổ đĩa |

- Hai thuộc tính mở rộng không thể thiếu ở tầng ứng dụng:
  - **Authenticity *(tính xác thực danh tính và nguồn gốc)*:**
    - Đảm bảo hệ thống biết chắc chắn đang giao tiếp với ai hoặc dữ liệu thật sự xuất phát từ đâu.
    - Quá trình đăng nhập chứng minh người gọi đúng là tài khoản Alice.
    - Một token được ký số bằng khóa bí mật chứng minh token do chính máy chủ `DocShare` phát hành chứ không phải chuỗi JSON do người dùng tự sửa tay.
  - **Non-repudiation *(tính chống chối bỏ trách nhiệm)*:**
    - Đảm bảo một chủ thể không thể chối bỏ thao tác nhạy cảm mà họ đã thực hiện trước đó.
    - Nếu một quản trị viên xóa thư mục dữ liệu khách hàng rồi phủ nhận trách nhiệm, bản ghi nhật ký kiểm toán lưu rõ mã tài khoản, mốc thời gian chuẩn UTC, địa chỉ IP nguồn và mã thư mục bị xóa sẽ cung cấp bằng chứng xác thực.
- **Đánh đổi giữa các thuộc tính bảo mật:**
  - Bảo mật thường đòi hỏi cân bằng giữa các thuộc tính thay vì tối đa hóa cực đoan một chiều.
  - Ví dụ trực tiếp trên `DocShare`: nếu chính sách đăng nhập khóa cứng tài khoản ngay sau 3 lần nhập sai mật khẩu, tính `Confidentiality` tăng lên vì chặn dò mật khẩu tức thời, nhưng kẻ tấn công chỉ cần tự động gửi 3 mật khẩu sai cho danh sách email nhân viên là khóa toàn bộ người dùng hợp lệ, đánh sập `Availability`. Thiết kế tốt cân bằng bằng cơ chế trễ lũy tiến theo nguồn truy cập kết hợp xác thực đa yếu tố thay vì khóa cứng đơn giản.

### 1.3 Phân tách mô hình rủi ro

- Trong công việc thực tế, tám thuật ngữ sau rất hay bị dùng lẫn lộn, khiến báo cáo bảo mật mơ hồ và làm lệch phương án xử lý:
  - **Asset *(tài sản cần bảo vệ)*:**
    - Thứ có giá trị mà tổ chức không muốn bị mất, bị lộ hoặc bị gián đoạn như tệp hợp đồng trong Object Storage, bảng tài khoản `users`, khóa ký phiên và năng lực phục vụ liên tục của `DocShare API`.
  - **Threat *(mối đe dọa)*:**
    - Kịch bản hoặc khả năng gây hại lên tài sản, ví dụ đọc trộm hợp đồng khách hàng, chiếm quyền quản trị hoặc làm cạn dung lượng lưu trữ.
  - **Threat Actor *(tác nhân đe dọa)*:**
    - Người, nhóm hoặc hệ thống tự động đứng sau mối đe dọa gồm kẻ tấn công bên ngoài Internet, người dùng đã đăng nhập cố vượt quyền, nhân viên nội bộ lạm quyền, đối thủ cạnh tranh hoặc mạng bot tự động.
  - **Vulnerability *(lỗ hổng)*:**
    - Điểm yếu cụ thể trong thiết kế, mã nguồn hoặc cấu hình mà tác nhân đe dọa có thể tận dụng, ví dụ endpoint `DELETE /api/docs/:id` chỉ kiểm tra đã đăng nhập mà không kiểm tra người gọi có phải chủ sở hữu tài liệu hay không.
  - **Exploit *(kỹ thuật hoặc mã khai thác)*:**
    - Cách thức, chuỗi request hoặc đoạn mã cụ thể lợi dụng lỗ hổng để thực hiện hành vi trái phép.
  - **Impact *(mức tác động)*:**
    - Mức thiệt hại kinh doanh, kỹ thuật hoặc pháp lý nếu khai thác xảy ra thành công (lộ 1 tài liệu so với lộ toàn bộ cơ sở dữ liệu khách hàng).
  - **Risk *(rủi ro)*:**
    - Mức độ nguy hiểm thực tế tính từ **Likelihood** *(khả năng xảy ra khai thác)* nhân với **Impact** *(mức thiệt hại)*.
  - **Attack Surface *(bề mặt tấn công)*:**
    - Tổng hợp toàn bộ điểm tiếp xúc nơi kẻ tấn công có thể đưa dữ liệu vào `DocShare` gồm mọi HTTP endpoint, tham số URL/body/header, luồng tải tệp, `Admin Panel`, hàng đợi xử lý nền và các thư viện bên thứ ba.
- **Ý nghĩa cốt lõi cho công việc của kỹ sư AppSec:**
  - Tổ chức **không thể xóa bỏ `Threat`** vì không thể ngăn kẻ tấn công tồn tại trên Internet.
  - Công việc hằng ngày của kỹ sư AppSec là **loại bỏ `Vulnerability`** và **thu hẹp `Impact`** cùng `Attack Surface`, từ đó hạ `Risk` xuống ngưỡng chấp nhận được.
- **Định hướng `CISA Secure by Design`:**
  - **Bản chất:**
    - Bộ nguyên tắc do Cơ quan An ninh mạng Hoa Kỳ công bố, yêu cầu nhà phát triển chịu trách nhiệm về độ an toàn mặc định của phần mềm ngay từ khâu thiết kế và xuất xưởng.
  - **Bài toán giải quyết:**
    - Loại bỏ mô hình cũ vốn đẩy gánh nặng cấu hình bảo mật sang người quản trị hoặc người dùng cuối thông qua hàng chục công tắc tùy chọn phức tạp.
  - **Hậu quả khi bỏ qua:**
    - Sản phẩm triển khai xong lập tức đối mặt rủi ro rò rỉ dữ liệu diện rộng chỉ vì đội vận hành giữ nguyên mật khẩu mặc định, bật sẵn chế độ chia sẻ công khai hoặc quên bật kiểm soát xác thực.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A01:2025` — Broken Access Control, `A02:2025` — Security Misconfiguration, `A06:2025` — Insecure Design), `OWASP ASVS v5.0.0` (`v5.0.0-8.1.1` L1, `v5.0.0-8.2.1` L1, `v5.0.0-8.2.2` L1, `v5.0.0-8.3.1` L1, `v5.0.0-8.4.1` L2, `v5.0.0-13.2.2` L2, `v5.0.0-13.4.2` L2, `v5.0.0-13.4.5` L2, `v5.0.0-15.2.3` L2, `v5.0.0-16.5.3` L2), `OWASP WSTG v4.2` (`WSTG-v42-ATHZ-02`, `WSTG-v42-ATHZ-04`, `WSTG-v42-INFO-05`), `CISA Secure by Design`, `OWASP Developer Guide`, `CWE-250`, `CWE-636`, `CWE-639`, `CWE-862`, `CWE-1188`.

---

## 2. Mười nguyên tắc thiết kế bảo mật

- Mười nguyên tắc dưới đây được đúc kết từ hàng thập kỷ phân tích các vụ xâm nhập thực tế. Chúng không phụ thuộc vào một ngôn ngữ lập trình hay framework cụ thể nào nên áp dụng trực tiếp được vào mọi bản thiết kế, mọi Pull Request và mọi cấu hình hạ tầng.

### 2.1 Least Privilege

- **Bản chất:**
  - Mọi người dùng, tiến trình dịch vụ, tài khoản cơ sở dữ liệu và khóa API chỉ được cấp **đúng tập quyền nhỏ nhất** cần cho công việc của mình, và chỉ trong khoảng thời gian ngắn nhất cần thiết.
- **Bài toán giải quyết trên `DocShare`:**
  - Khi phát triển nhanh, đội kỹ thuật thường để `DocShare API` kết nối PostgreSQL bằng luôn tài khoản chủ sở hữu `postgres`.
  - Xét riêng lẻ, dùng tài khoản chủ sở hữu chưa tự tạo ra một lỗ hổng khai thác trực tiếp. Tuy nhiên, vào ngày ứng dụng xuất hiện một lỗi **SQL Injection** *(lỗ hổng chèn mã truy vấn sẽ học ở Session 4)*, kẻ tấn công sẽ thừa hưởng **toàn bộ quyền của tài khoản database mà ứng dụng đang dùng**: đọc sạch mọi bảng, chạy `DROP TABLE`, thậm chí thực thi lệnh hệ điều hành qua mở rộng database.
  - Khi giới hạn kết nối bằng role `docshare_app` tối thiểu quyền, cùng một lỗi SQL Injection bị thu hẹp bán kính thiệt hại xuống mức nhỏ hơn nhiều lần.
- **Đối chiếu cấu hình sai với cấu hình đúng trên PostgreSQL:**

```sql
-- Sai: Ứng dụng kết nối bằng tài khoản chủ sở hữu toàn quyền
-- DATABASE_URL=postgres://postgres:local-dev-only@db:5432/docshare

-- Đúng: Tạo role riêng chỉ cấp đúng quyền cần thiết trên từng bảng
CREATE ROLE docshare_app LOGIN PASSWORD 'loaded-from-vault';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO docshare_app;
GRANT SELECT, INSERT, UPDATE ON documents, shares TO docshare_app;
GRANT SELECT ON users TO docshare_app;
-- Không cấp DROP, không cấp DELETE trên users, không truy cập sang database khác
```

- **Áp dụng đồng bộ cho các thành phần khác của `DocShare`:**
  - `Thumbnail Worker` chỉ cần quyền **đọc (`GetObject`)** tệp gốc và ghi ảnh xem trước vào tiền tố riêng, tuyệt đối không nhận quyền xóa tệp khách hàng.
  - Mã API token cấp cho kịch bản xuất báo cáo định kỳ chỉ có phạm vi **chỉ đọc (`read-only`)**.
  - Nhân viên hỗ trợ có quyền kích hoạt gửi liên kết đặt lại mật khẩu nhưng **không có quyền đọc nội dung tài liệu** của khách hàng.

### 2.2 Defense in Depth

- **Bản chất:**
  - Xây dựng **nhiều lớp kiểm soát độc lập về cơ chế** xếp nối tiếp dọc theo luồng xử lý, để khi một lớp bị bỏ sót do lỗi lập trình hoặc cấu hình sai, các lớp phía sau vẫn chặn đứng tấn công hoặc ngăn thiệt hại lan rộng.
- **Bài toán giải quyết trên luồng tải tệp của `DocShare`:**
  - Giả sử người dùng tải lên một tệp HTML chứa mã JavaScript độc hại nhưng đổi đuôi thành `.pdf` hoặc giả mạo kiểu tệp.
  - Nếu `DocShare` hiển thị trực tiếp tệp đó như một trang web trên cùng tên miền, mã JavaScript bên trong sẽ chạy ngay trong trình duyệt của nạn nhân với đầy đủ phiên đăng nhập của nạn nhân — đây là lỗ hổng **Stored XSS** *(Cross-Site Scripting lưu trữ, học sâu ở Session 6)*.
  - Phòng thủ đa lớp chặn chuỗi tấn công này qua 5 lớp độc lập hoàn toàn:

```mermaid
flowchart LR
    U["Tệp tải lên từ client<br/>(Untrusted Upload)"] --> L1["Lớp 1: Kiểm tra UI<br/>(Chỉ để trải nghiệm, dễ bị vượt qua)"]
    L1 --> L2["Lớp 2: Xác thực trên Server<br/>(Kiểm tra kích thước + Magic Bytes)"]
    L2 --> L3["Lớp 3: Đổi tên UUID + Kho riêng<br/>(Lưu ngoài thư mục web root)"]
    L3 --> L4["Lớp 4: Header tải xuống an toàn<br/>(Content-Disposition: attachment + nosniff)"]
    L4 --> L5["Lớp 5: Worker cô lập<br/>(Sandbox không quyền mạng nội bộ)"]

    style U fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style L1 fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style L2 fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style L3 fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style L4 fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style L5 fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    linkStyle default stroke:#1565C0,stroke-width:2px
```

- **Lưu ý quan trọng dễ hiểu nhầm:**
  - Lớp 1 trên trình duyệt không chống được kẻ tấn công dùng `curl` hay Burp Suite gửi thẳng request lên server, nhưng điều đó không làm sập hệ thống vì Lớp 2 đến Lớp 5 hoạt động độc lập.
  - Ngay cả khi lập trình viên vô tình tạo lỗi ở Lớp 2 khiến tệp HTML lọt qua, Lớp 3 đổi tên thành **UUID** *(Universally Unique Identifier — chuỗi ngẫu nhiên 128-bit)* lưu ngoài thư mục web và Lớp 4 trả `Content-Disposition: attachment` buộc trình duyệt tải về đĩa thay vì chạy mã script.
  - **Các lớp bắt buộc phải độc lập:** Viết hai lần cùng một phép kiểm tra chuỗi tên tệp `.endsWith(".pdf")` ở hai hàm khác nhau **không phải** Defense in Depth vì cùng một kỹ thuật giả mạo vượt qua cả hai cùng lúc.

### 2.3 Fail Secure

- **Bản chất:**
  - Khi phát sinh ngoại lệ, mất kết nối mạng, hết thời gian chờ (`timeout`) hoặc dịch vụ phụ thuộc bị sập, hệ thống bắt buộc chuyển về trạng thái an toàn. Với kiểm soát truy cập, trạng thái an toàn luôn là **từ chối truy cập** — gọi là **Fail-Closed**.
  - Trạng thái ngược lại gọi là **Fail-Open**: khi không xác minh được quyền do lỗi kỹ thuật thì tạm thời cho đi qua.
- **Tâm lý thực tế dễ tạo ra lỗ hổng trên `DocShare`:**
  - Hàm kiểm tra quyền đọc tài liệu của `DocShare` gọi sang dịch vụ `permissionService` nội bộ. Với ý định tốt là "không muốn làm phiền người dùng khi dịch vụ phân quyền gặp sự cố", lập trình viên viết `return true` trong khối `catch`.
  - Hậu quả thực tế: bất kỳ kẻ tấn công nào làm chậm hoặc làm quá tải `permissionService` đều lập tức mở khóa quyền đọc toàn bộ tài liệu mật trên `DocShare`.
- **Đối chiếu mã nguồn Fail-Open với Fail-Closed (Java):**

```java
// Sai (Fail-Open): Dịch vụ phân quyền sập hoặc timeout thì ai cũng đọc được mọi tài liệu
boolean canReadInsecure(User user, Document doc) {
    try {
        return permissionService.check(user.getId(), doc.getId(), "read");
    } catch (Exception e) {
        log.warn("Permission check failed", e);
        return true;
    }
}

// Đúng (Fail-Closed): Không xác minh được quyền thì mặc định từ chối
boolean canReadSafe(User user, Document doc) {
    try {
        return permissionService.check(user.getId(), doc.getId(), "read");
    } catch (Exception e) {
        log.error("Permission check failed, denying access", e);
        return false;
    }
}
```

- Với phiên bản Fail-Closed, người dùng chỉ thấy thông báo lỗi tạm thời trong vài phút sự cố thay vì doanh nghiệp bị rò rỉ toàn bộ hợp đồng khách hàng. Chủ đề xử lý ngoại lệ an toàn được đào sâu trọn vẹn ở bài `03_error_handling.md`.

### 2.4 Secure Defaults

- **Bản chất:**
  - Mọi tham số cấu hình xuất xưởng của hệ thống phải nằm sẵn ở mức an toàn nhất. Người dùng hoặc quản trị viên chỉ có thể chủ động nới lỏng khi có nhu cầu rõ ràng, tuyệt đối không bao giờ rơi vào trạng thái kém an toàn do quên cấu hình.
- **Lý do nguyên tắc này mang tính quyết định:**
  - Trong thực tế vận hành, đại đa số người dùng và đội triển khai giữ nguyên giá trị mặc định. Vì vậy, **cấu hình mặc định chính là cấu hình production thực tế** của phần lớn hệ thống.
- **Đối chiếu cấu hình mặc định yếu với an toàn trên `DocShare` (Python):**

```python
import os

# Sai: Quên đặt biến môi trường DEBUG trên production thì hệ thống tự bật chế độ gỡ lỗi
# Liên kết chia sẻ tạo mới mặc định mở công khai vĩnh viễn
DEBUG = os.getenv("DEBUG", "true").lower() == "true"
SHARE_LINK_DEFAULTS = {"who_can_open": "anyone_with_link", "expires_in_days": None}

# Đúng: Tắt DEBUG theo mặc định, chỉ mở khi có cấu hình tường minh
# Liên kết chia sẻ mặc định chỉ người được mời và tự hết hạn sau 7 ngày
DEBUG = os.getenv("DEBUG", "false").lower() == "true"
SHARE_LINK_DEFAULTS = {"who_can_open": "invited_people", "expires_in_days": 7}
```

- **Các điểm mặc định an toàn bắt buộc khác trên `DocShare`:**
  - Tắt **DEBUG** *(chế độ hiển thị chi tiết lỗi và cấu hình chỉ dùng khi lập trình cục bộ)* theo mặc định để tránh lộ stack trace ra Internet.
  - Không cài sẵn mật khẩu quản trị mặc định (buộc sinh mật khẩu mới ngay lần khởi chạy đầu tiên), tài khoản mới tạo không có quyền thừa.
  - Cookie phiên mặc định bật cờ **HttpOnly** *(ngăn mã JavaScript trong trình duyệt đọc trộm cookie)* và **Secure** *(chỉ truyền cookie qua kênh HTTPS đã mã hóa)*.

### 2.5 Separation of Duties

- **Bản chất:**
  - Không để một cá nhân hoặc một tài khoản đơn lẻ tự mình hoàn tất trọn vẹn một hành động rủi ro cao mà không có sự kiểm soát chéo độc lập của người thứ hai.
- **Điểm cần lưu ý khi rà soát:**
  - Khác với các nguyên tắc nằm trong từng dòng code, vi phạm Separation of Duties thường xuất hiện ở **tài liệu thiết kế, mô hình vai trò và quy trình vận hành nhóm**.
- **Ba áp dụng cụ thể trên `DocShare` và quy trình đội kỹ thuật:**
  - **Cấp quyền quản trị trên `Admin Panel`:**
    - Nhân viên hỗ trợ chỉ có quyền tạo yêu cầu nâng bậc vai trò, còn một quản trị viên khác phải duyệt độc lập.
    - Hệ thống chặn cứng thao tác tự duyệt yêu cầu của chính mình.
  - **Phát hành mã nguồn lên production:**
    - Lập trình viên viết mã và mở Pull Request không được phép tự duyệt hợp nhất vào nhánh `main` kích hoạt triển khai production.
    - Bắt buộc có ít nhất một người rà soát độc lập trước khi hợp nhất.
  - **Tách quyền viết mã với quyền truy cập dữ liệu thật:**
    - Người viết tác vụ xuất báo cáo thanh toán không đồng thời giữ mật khẩu truy cập trực tiếp cơ sở dữ liệu production.
- **Hậu quả khi thiếu:**
  - Một tài khoản nội bộ bị đánh cắp phiên hoặc một cá nhân cố ý gian lận có thể tự nâng quyền, xuất toàn bộ dữ liệu khách hàng rồi tự xóa dấu vết mà không đi qua chốt duyệt thứ hai nào.

### 2.6 Minimize Attack Surface

- **Bản chất:**
  - Mỗi endpoint, cổng mạng mở ra ngoài, tham số đầu vào, tính năng tải tệp và thư viện phụ thuộc đều là một lối vào tiềm năng cần bảo vệ và bảo trì. Càng ít thành phần phơi bày thì càng ít nguy cơ phát sinh lỗ hổng bị bỏ quên.
- **Đối chiếu cấu hình dư thừa với cấu hình thu gọn trên `DocShare` (Node.js ESM):**

```javascript
// Sai: Để sót route phát triển, API cũ không ai dùng và bảng quản trị mở thẳng ra Internet
export function mountInsecureRouters(app, routers) {
  app.use("/debug", routers.debugRouter);      // Lộ biến môi trường cùng cấu hình runtime
  app.use("/api/v1", routers.legacyApiRouter); // API cũ thiếu kiểm soát quyền mới
  app.use("/admin", routers.adminRouter);      // Mở công khai cho toàn bộ Internet
}

// Đúng: Gỡ bỏ hoàn toàn mã cũ, khóa route phát triển và cô lập Admin Panel
export function mountHardenedRouters(app, routers, env) {
  if (env.NODE_ENV !== "production") {
    app.use("/debug", routers.debugRouter);
  }
  // Route /api/v1 đã gỡ bỏ hoàn toàn khỏi mã nguồn
  // Route /admin tách sang cổng nội bộ chỉ truy cập qua mạng riêng hoặc VPN
  app.use("/api/v2", routers.apiV2Router);
}
```

- **Mở rộng bề mặt cần thu hẹp:**
  - Gỡ bỏ các gói `npm` hoặc `Maven` không còn sử dụng vì mỗi gói phụ thuộc đều là mã của bên thứ ba chạy trực tiếp trong tiến trình ứng dụng.
  - Đóng mọi cổng mạng thừa, tắt các phương thức HTTP không dùng và chỉ trả đúng các trường JSON mà giao diện thật sự cần (không trả thừa `passwordHash`, `internalRole` hay `resetToken`).

### 2.7 Keep It Simple

- **Bản chất:**
  - Tên học thuật là **Economy of Mechanism** *(tối giản cơ chế bảo mật)*: logic bảo mật càng phức tạp và nằm rải rác nhiều nơi thì càng dễ ẩn chứa lỗ hổng và càng khó kiểm toán. Một chốt kiểm soát đơn giản, đặt tập trung tại một điểm duy nhất và được kiểm thử kỹ luôn an toàn hơn nhiều đoạn kiểm tra tự viết rải rác.
- **Bài toán thực tế trên `DocShare`:**
  - Khi `DocShare` phát triển lên 40 API route, các lập trình viên sao chép đoạn kiểm tra quyền vào từng hàm xử lý. Sau nhiều đợt sửa đổi, 3 route có điều kiện lệch nhau và 1 route bị quên dán hoàn toàn suốt nhiều tháng mà không ai phát hiện.
- **Đối chiếu giải pháp tập trung hóa (Node.js ESM):**

```javascript
// Một middleware duy nhất đã kiểm thử kỹ theo Deny-by-Default, tái sử dụng cho mọi route
export function authorize(permissions, action) {
  return async (req, res, next) => {
    try {
      const allowed = await permissions.isAllowed(req.user, action, req.params.id);
      return allowed ? next() : res.sendStatus(403);
    } catch {
      return res.sendStatus(503);
    }
  };
}

export function bindDocRoutes(app, mw, handlers, permissions) {
  app.get("/api/docs/:id", mw.requireLogin, authorize(permissions, "read"), handlers.getDoc);
  app.put("/api/docs/:id", mw.requireLogin, authorize(permissions, "write"), handlers.updateDoc);
  app.delete("/api/docs/:id", mw.requireLogin, authorize(permissions, "delete"), handlers.deleteDoc);
}
```

- Nguyên tắc tối giản đồng thời áp dụng cho mật mã và xác thực: **luôn dùng thư viện chuẩn đã được kiểm định** (như `node:crypto`, `Argon2id`) thay vì tự phát minh thuật toán hoặc tự viết bộ phân tích token riêng.
- Thuật ngữ **Deny-by-Default** *(từ chối mặc định)* đi liền với cấu trúc tập trung này: mọi route đều mặc định yêu cầu xác thực và quyền hợp lệ trừ số ít điểm công khai được đánh dấu tường minh.

### 2.8 Complete Mediation

- **Bản chất:**
  - Kiểm tra quyền truy cập ở **tầng máy chủ** trên **mọi yêu cầu**, mỗi lần gọi, đối với đúng tài nguyên đích. Tuyệt đối không tin rằng giao diện người dùng đã ẩn nút bấm hay một bước kiểm tra cũ trước đó đã đủ an toàn.
- **Sai lầm phổ biến nhất của lập trình viên web:**
  - Đội Frontend ẩn nút "Xóa" trên giao diện React khi `doc.ownerId !== currentUser.id`, khiến cả nhóm tưởng rằng chỉ chủ sở hữu mới xóa được tài liệu.
  - Tuy nhiên, trình duyệt nằm hoàn toàn trong tay người dùng. Một người dùng khác như Bob không cần bấm nút trên giao diện mà gửi thẳng lệnh `DELETE /api/docs/1042` qua `curl` hoặc Burp Suite bằng phiên đăng nhập hợp lệ của chính mình.
- **Đối chiếu mã nguồn bỏ sót kiểm tra với bản kiểm tra đầy đủ trên server:**

```jsx
// Frontend (React): Ẩn nút chỉ phục vụ trải nghiệm hiển thị, hoàn toàn không phải lớp bảo mật
{doc.ownerId === currentUser.id && <button onClick={removeDoc}>Delete</button>}
```

```javascript
// Sai trên Backend: Chỉ kiểm tra đã đăng nhập, giả định chỉ chủ sở hữu mới gọi được route này
export function registerBrokenDelete(app, requireLogin, Doc) {
  app.delete("/api/docs/:id", requireLogin, async (req, res) => {
    await Doc.deleteOne({ _id: req.params.id });
    return res.sendStatus(204);
  });
}

// Đúng trên Backend: Kiểm tra đích danh chủ sở hữu tài liệu trên mỗi yêu cầu
export function registerSafeDelete(app, requireLogin, Doc) {
  app.delete("/api/docs/:id", requireLogin, async (req, res) => {
    const doc = await Doc.findById(req.params.id);
    if (!doc) return res.sendStatus(404);
    if (String(doc.ownerId) !== String(req.user.id)) return res.sendStatus(403);
    await doc.deleteOne();
    return res.sendStatus(204);
  });
}
```

- Lỗi bỏ qua kiểm tra quyền ở server chính là nguyên nhân trực tiếp tạo ra nhóm rủi ro đứng đầu bảng `A01:2025` — Broken Access Control, sẽ được thực hành khai thác và vá chuyên sâu ở Session 8.

### 2.9 No Security by Obscurity

- **Bản chất:**
  - Tên học thuật là **Open Design** *(thiết kế mở)*: độ an toàn của hệ thống phải đứng vững ngay cả khi kẻ tấn công nắm rõ toàn bộ kiến trúc, đường dẫn API và mã nguồn.
  - Thứ duy nhất được phép giữ bí mật là **khóa mật mã và mật khẩu**, tuyệt đối không đặt niềm tin bảo mật vào việc giấu tên đường dẫn hay giấu thuật toán.
- **Ví dụ thất bại trên `DocShare`:**
  - Nhóm phát triển tạo trang thống kê nội bộ đặt tại `/m3tr1cs-internal` và không gắn xác thực với suy nghĩ *"Không gắn liên kết ở đâu thì sẽ không ai tìm ra"*.
- **Bốn con đường thực tế khiến đường dẫn ẩn luôn bị lộ:**
  - Đường dẫn nằm ngay trong tệp JavaScript bundle mà trình duyệt của mọi khách truy cập tải về.
  - Xuất hiện trong lịch sử trình duyệt, nhật ký reverse proxy hoặc header `Referer` khi quản trị viên bấm sang liên kết ngoài.
  - Đồng nghiệp dán nguyên đường dẫn vào nhóm chat hoặc ticket công việc.
  - Công cụ dò tự động của kẻ tấn công thử hàng nghìn đường dẫn phổ biến mỗi phút.
- **Cách áp dụng đúng:**
  - Bắt buộc gắn xác thực đăng nhập cùng kiểm tra vai trò quản trị trên máy chủ và cô lập trong mạng nội bộ. Đổi tên đường dẫn chỉ có thể đóng vai trò lớp phụ giảm nhiễu log, không bao giờ là lớp bảo vệ duy nhất.
  - Quy tắc tương tự áp dụng trong mật mã (Session 3): thuật toán như `AES-256-GCM` được công bố công khai toàn cầu để giới chuyên gia kiểm chứng, còn bí mật nằm trọn trong khóa 256-bit.

### 2.10 Zero Trust

- **Bản chất:**
  - Không tin bất kỳ yêu cầu nào chỉ dựa vào nơi xuất phát của nó (dù từ giao diện của chính mình hay từ một máy chủ nằm trong mạng nội bộ). Mỗi lần dữ liệu đi qua một **Trust Boundary** *(ranh giới tin cậy — ranh giới nơi dữ liệu đi từ vùng ít tin cậy sang vùng có mức đặc quyền cao hơn)*, hệ thống phải xác thực lại danh tính và kiểm tra lại dữ liệu.
- **Sơ đồ các Trust Boundaries trên kiến trúc `DocShare`:**

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Client["Browser / External Client<br/>(Form, JSON, Headers, Cookies)"]
    end

    subgraph Edge["Trust Boundary 1: Edge"]
        Gateway["Reverse Proxy + WAF<br/>(TLS 1.3 + Rate Limit)"]
    end

    subgraph AppZone["Trust Boundary 2: Private App"]
        Auth["Auth Middleware<br/>(Verify Session + Role)"]
        API["DocShare API<br/>(Upload / Share / Delete)"]
        Admin["Admin Panel<br/>(Internal Network Only)"]
        Worker["Thumbnail Worker<br/>(Dedicated Read-Only Creds)"]
    end

    subgraph DataZone["Trust Boundary 3: Isolated Data"]
        DB["PostgreSQL<br/>(Least Privilege Roles)"]
        Store["Object Storage<br/>(Private Non-Web Bucket)"]
        Vault["KMS / Vault"]
    end

    Client -->|"1. Untrusted HTTPS"| Gateway
    Gateway --x|"Từ chối lưu lượng vượt ngưỡng"| Client
    Gateway -->|"2. Đã lọc biên"| Auth
    Auth --x|"401 / 403 Deny-by-Default"| Gateway
    Auth -->|"3. Danh tính từ Server"| API
    API -->|"4. Query theo owner_id"| DB
    API -->|"5. Ghi tệp UUID"| Store
    API -.->|"6. Đọc bí mật ngắn hạn"| Vault
    Admin -->|"7. Quản trị xác thực mạnh"| DB
    Worker -->|"8. Xác thực riêng chỉ đọc"| Store

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Gateway fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Auth fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Admin fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Worker fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Store fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Vault fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

- **Mọi dữ liệu đến từ Internet đều nằm dưới quyền kiểm soát của kẻ tấn công:**
  - Bao gồm trường form, JSON body, tham số query, HTTP header, cookie, trường ẩn `<input type="hidden">` và tên tệp tải lên, ngay cả khi chính Frontend của bạn tạo ra chúng.
- **Đối chiếu mã tin header từ client với mã đọc quyền từ phiên phía server (Python / Flask):**

```python
# Sai: Đọc vai trò từ header HTTP mà bất kỳ client nào cũng tự gắn thêm được
@app.post("/api/users/<int:user_id>/disable")
def disable_user_insecure(user_id):
    if request.headers.get("X-User-Role") == "admin":
        users.disable(user_id)
        return "", 204
    abort(403)

# Đúng: Đọc vai trò từ đối tượng phiên lưu và xác minh ở máy chủ
@app.post("/api/users/<int:user_id>/disable")
@login_required
def disable_user_safe(user_id):
    if current_user.role != "admin":
        abort(403)
    users.disable(user_id)
    return "", 204
```

- **Áp dụng Zero Trust bên trong mạng nội bộ:**
  - Nằm trong cùng mạng riêng hay cùng cụm container cũng không đồng nghĩa với được tin cậy tuyệt đối.
  - `Thumbnail Worker` vẫn phải xác thực với Object Storage bằng thông tin định danh riêng chỉ có quyền đọc, và các dịch vụ nội bộ xác thực lẫn nhau (tương tự cơ chế tách quyền trong [AWS IAM](../../../../aws/output/iam/01_tong_quan.md)) để nếu một tiến trình nội bộ bị xâm nhập, kẻ tấn công không tự động chiếm trọn các dịch vụ còn lại.

---

## 3. Áp dụng mười nguyên tắc vào rà soát

- Khi đọc tài liệu thiết kế kiến trúc (bài `05_design_review.md`) hoặc rà soát một Pull Request, cách vận dụng hiệu quả nhất là biến trực tiếp từng nguyên tắc thành một câu hỏi kiểm tra cụ thể:

| Nguyên tắc | Câu hỏi cần đặt ra khi rà soát thiết kế hoặc Pull Request |
| :--- | :--- |
| **1. Least Privilege** | Người dùng, dịch vụ nền, role cơ sở dữ liệu hay API token này có đang nhận nhiều quyền hơn mức tối thiểu cần thiết không? |
| **2. Defense in Depth** | Nếu lớp kiểm soát hiện tại gặp lỗi hoặc bị vượt qua, còn lớp kiểm soát độc lập nào phía sau chặn tiếp không? |
| **3. Fail Secure** | Điều gì xảy ra nếu lời gọi kiểm tra quyền, lời gọi database hoặc dịch vụ phụ thuộc ném ngoại lệ hoặc bị timeout? |
| **4. Secure Defaults** | Nếu quản trị viên và người dùng giữ nguyên toàn bộ cài đặt xuất xưởng, hệ thống có đang ở trạng thái an toàn không? |
| **5. Separation of Duties** | Một người hoặc một tài khoản đơn lẻ có thể tự thực hiện trọn vẹn thao tác rủi ro cao này mà không cần ai duyệt chéo không? |
| **6. Minimize Attack Surface** | Endpoint, cổng mạng, trường dữ liệu trả về hay gói thư viện phụ thuộc này có thật sự cần thiết trên môi trường production không? |
| **7. Keep It Simple** | Logic kiểm tra bảo mật đang gom tại một nơi duy nhất đã kiểm thử kỹ hay đang bị sao chép rải rác trên nhiều route? |
| **8. Complete Mediation** | Quyền truy cập lên đúng đối tượng đích có được kiểm tra lại trên server ở mọi yêu cầu hay đang phụ thuộc vào giao diện? |
| **9. No Security by Obscurity** | Thiết kế này có còn đứng vững nếu kẻ tấn công đọc được toàn bộ mã nguồn và danh sách đường dẫn API không? |
| **10. Zero Trust** | Những dữ liệu hoặc header nào đến từ ngoài ranh giới tin cậy và hệ thống đã xác thực danh tính cùng kiểm tra hợp lệ lại chưa? |

- **Ba câu hỏi ưu tiên giúp tìm ra phần lớn lỗ hổng kiến trúc trong 15 phút đầu rà soát:**
  1. Ai được phép gọi tài nguyên này và quyền sở hữu được kiểm tra ở đâu trên máy chủ (**Complete Mediation**, **Zero Trust**)?
  2. Điều gì xảy ra khi cơ sở dữ liệu hoặc dịch vụ kiểm tra gặp lỗi, timeout hoặc gián đoạn giữa chừng (**Fail Secure**)?
  3. Thành phần này kết nối vào tài nguyên phía sau bằng định danh gì và có thể gây thiệt hại rộng tới đâu nếu bị xâm nhập (**Least Privilege**, **Defense in Depth**)?

---

## 4. Checklist kiểm tra

- **Tài liệu hóa mô hình phân quyền (`v5.0.0-8.1.1` — Level 1):**
  - Đã lập tài liệu rõ ràng quy tắc phân quyền theo chức năng và theo đối tượng tài nguyên cho mọi vai trò của `DocShare`.
- **Phân quyền đầy đủ tại tầng máy chủ (`v5.0.0-8.2.1`, `v5.0.0-8.2.2`, `v5.0.0-8.3.1` — Level 1, `WSTG-v42-ATHZ-02`, `WSTG-v42-ATHZ-04`):**
  - Mọi endpoint đều xác minh danh tính, quyền chức năng và quyền sở hữu đối tượng tại tầng dịch vụ tin cậy thay vì chỉ ẩn nút trên giao diện.
- **Cô lập dữ liệu đa khách hàng (`v5.0.0-8.4.1` — Level 2):**
  - Mọi truy vấn dữ liệu đều gắn điều kiện tổ chức (`tenant_id`) để thao tác của một khách hàng không thể chạm sang dữ liệu của khách hàng khác.
- **Quyền tối thiểu giữa các thành phần backend (`v5.0.0-13.2.2` — Level 2):**
  - Kết nối từ `DocShare API` và `Thumbnail Worker` tới PostgreSQL cùng Object Storage sử dụng các tài khoản riêng chỉ có quyền tối thiểu.
- **Thu hẹp bề mặt tấn công cùng cấu hình an toàn (`v5.0.0-13.4.2`, `v5.0.0-13.4.5`, `v5.0.0-15.2.3` — Level 2, `WSTG-v42-INFO-05`):**
  - Tắt hoàn toàn chế độ `DEBUG`, loại bỏ mã thử nghiệm cùng API lỗi thời và không mở công khai tài liệu API nội bộ hay endpoint giám sát ra Internet.
- **Thất bại an toàn Fail-Closed (`v5.0.0-16.5.3` — Level 2):**
  - Mọi nhánh bắt ngoại lệ trong quy trình xác thực hoặc phân quyền đều kết thúc bằng từ chối truy cập thay vì cho qua.

---

## 5. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 5.1 Bài tập 1: Phân quyền role PostgreSQL theo Least Privilege

- **Mục tiêu:**
  - Thiết kế và viết kịch bản SQL phân tách quyền tối thiểu cho 3 role khác nhau trên cơ sở dữ liệu `DocShare`, bảo vệ đồng thời `Confidentiality`, `Integrity` và `Non-repudiation`.
- **Bối cảnh dữ liệu:**
  - Cơ sở dữ liệu `docshare` gồm 3 bảng: `users`, `documents`, `audit_logs`.
  - Ba dịch vụ kết nối vào DB gồm: `docshare_api` (đọc `users`, đọc/ghi/xóa `documents`), `docshare_worker` (chỉ đọc `documents` để tạo ảnh xem trước, không truy cập `users` hay `audit_logs`) và `docshare_audit_writer` (chỉ được thêm mới và đọc `audit_logs`, tuyệt đối không được `UPDATE` hay `DELETE` bản ghi nhật ký cũ).
- **Yêu cầu thực hiện:**
  1. Xác định chính xác tập quyền tối thiểu cho từng role trên từng bảng.
  2. Viết kịch bản SQL hoàn chỉnh thu hồi quyền mặc định từ `PUBLIC` trên schema `public` và cấp đúng quyền tường minh cho cả 3 role.
- **Tiêu chí tự kiểm chứng:**
  - Khi chạy thử trên PostgreSQL cục bộ, `docshare_worker` bị từ chối khi gọi `SELECT * FROM users` và `docshare_audit_writer` bị từ chối khi thử `UPDATE` hoặc `DELETE` trên `audit_logs`.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Thu hồi mọi quyền kế thừa mặc định của `PUBLIC` trước theo nguyên tắc Deny-by-Default, sau đó mới cấp quyền tường minh cho từng role.
  - Khóa `audit_logs` ở chế độ chỉ-thêm (`INSERT`, `SELECT`) bảo toàn tính `Non-repudiation` ngay cả khi tiến trình ứng dụng bị xâm nhập.
- **Đáp án tham khảo (PostgreSQL):**

```sql
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

CREATE ROLE docshare_api LOGIN PASSWORD 'vault-api-secret';
CREATE ROLE docshare_worker LOGIN PASSWORD 'vault-worker-secret';
CREATE ROLE docshare_audit_writer LOGIN PASSWORD 'vault-audit-secret';

GRANT USAGE ON SCHEMA public TO docshare_api, docshare_worker, docshare_audit_writer;

GRANT SELECT ON users TO docshare_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON documents TO docshare_api;

GRANT SELECT ON documents TO docshare_worker;

GRANT INSERT, SELECT ON audit_logs TO docshare_audit_writer;
```

</details>

### 5.2 Bài tập 2: Bảo vệ endpoint cấp mã API tích hợp

- **Mục tiêu:**
  - Áp dụng đồng thời 4 nguyên tắc Complete Mediation, Least Privilege, Secure Defaults và Fail Secure để rà soát và viết lại một endpoint Node.js ESM trên `DocShare` kèm unit test chứng minh.
- **Bối cảnh dữ liệu:**
  - Endpoint `POST /api/integrations/keys` tạo khóa API tích hợp trên `DocShare` đang có đoạn mã sau:

```javascript
export async function createIntegrationKeyInsecure(req, repo) {
  const scopes = req.body?.scopes ?? ["*"];
  const expiresAt = req.body?.expiresAt ?? null;
  try {
    const key = await repo.insertKey({ scopes, expiresAt, createdBy: req.user?.id });
    return { status: 201, body: key };
  } catch {
    return { status: 200, body: { ok: true, scopes, expiresAt } };
  }
}
```

- **Yêu cầu thực hiện:**
  1. Liệt kê 4 nguyên tắc thiết kế bị phá vỡ trong hàm `createIntegrationKeyInsecure` và chỉ rõ từng dòng tương ứng.
  2. Viết lại hàm `createIntegrationKeySafe(req, repo)` yêu cầu đăng nhập (`401`), bắt buộc vai trò `admin` (`403`), lọc `scopes` qua allowlist `["docs:read", "docs:write"]` với mặc định `["docs:read"]`, đặt thời hạn mặc định 30 ngày và trả `503` Fail-Closed khi `repo.insertKey` ném lỗi.
  3. Viết bộ kiểm thử `node:test` tự chứa chứng minh đủ 4 kịch bản (`201`, `401`, `403`, `503`) cùng từ chối scope `"*"`.
- **Tiêu chí tự kiểm chứng:**
  - Lưu thành file `.mjs` tạm trên máy và chạy `node --test`, đạt 4/4 test xanh.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Bốn vi phạm: không xác thực người gọi và không kiểm tra vai trò quản trị trên server (**Complete Mediation**), mặc định scope toàn quyền `["*"]` (**Least Privilege**), bỏ trống `expiresAt` thành khóa vĩnh viễn (**Secure Defaults**) và khối `catch` trả `200` thành công giả (**Fail-Open**).
- **Đáp án tham khảo (Node.js ESM + `node:test` tự chứa):**

```javascript
import { describe, it } from "node:test";
import assert from "node:assert/strict";

const ALLOWED_SCOPES = new Set(["docs:read", "docs:write"]);
const MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export async function createIntegrationKeySafe(req, repo) {
  if (!req.user?.id) return { status: 401, body: { error: "Authentication required" } };
  if (req.user.role !== "admin") return { status: 403, body: { error: "Admin role required" } };

  const requested = Array.isArray(req.body?.scopes) && req.body.scopes.length > 0
    ? req.body.scopes
    : ["docs:read"];
  if (!requested.every((s) => ALLOWED_SCOPES.has(s))) {
    return { status: 400, body: { error: "Unsupported scope requested" } };
  }

  const expiresAt = new Date(Date.now() + MAX_TTL_MS).toISOString();
  try {
    const record = await repo.insertKey({ scopes: requested, expiresAt, createdBy: req.user.id });
    return { status: 201, body: record };
  } catch {
    return { status: 503, body: { error: "Key storage unavailable" } };
  }
}

describe("createIntegrationKeySafe", () => {
  const okRepo = { insertKey: async (data) => ({ id: "key-1", ...data }) };

  it("tạo khóa chỉ đọc mặc định có hạn 30 ngày cho admin", async () => {
    const res = await createIntegrationKeySafe({ user: { id: "u1", role: "admin" }, body: {} }, okRepo);
    assert.equal(res.status, 201);
    assert.deepEqual(res.body.scopes, ["docs:read"]);
    assert.ok(Date.parse(res.body.expiresAt) > Date.now());
  });

  it("chặn yêu cầu chưa đăng nhập và tài khoản thường", async () => {
    assert.equal((await createIntegrationKeySafe({ body: {} }, okRepo)).status, 401);
    assert.equal((await createIntegrationKeySafe({ user: { id: "u2", role: "member" }, body: {} }, okRepo)).status, 403);
  });

  it("từ chối scope wildcard ngoài danh sách allowlist", async () => {
    const res = await createIntegrationKeySafe({ user: { id: "u1", role: "admin" }, body: { scopes: ["*"] } }, okRepo);
    assert.equal(res.status, 400);
  });

  it("trả 503 Fail-Closed khi tầng dữ liệu ném ngoại lệ", async () => {
    const failRepo = { insertKey: async () => { throw new Error("DB down"); } };
    const res = await createIntegrationKeySafe({ user: { id: "u1", role: "admin" }, body: {} }, failRepo);
    assert.equal(res.status, 503);
  });
});
```

</details>

### 5.3 Bài tập 3: Phân tích đánh đổi CIA cho cơ chế khóa đăng nhập

- **Mục tiêu:**
  - Biết thiết kế cơ chế bảo vệ cổng đăng nhập `DocShare` cân bằng giữa `Confidentiality` với `Availability` thay vì khóa cứng gây gián đoạn diện rộng.
- **Bối cảnh dữ liệu:**
  - Chính sách hiện tại khóa cứng tài khoản `DocShare` trong 24 giờ ngay sau 3 lần sai mật khẩu theo `email`. Một script bên ngoài gửi 3 mật khẩu sai tới 200 email nhân viên ngay trước giờ họp khiến toàn bộ nhân viên không thể truy cập tài liệu.
- **Yêu cầu thực hiện:**
  1. Lập bảng so sánh tác động lên `Confidentiality` cùng `Availability` giữa khóa cứng toàn cục theo `email` với cơ chế trễ lũy tiến kết hợp giới hạn theo cặp `(IP, email)`.
  2. Đề xuất ngưỡng phản hồi cụ thể (số lần sai, thời gian trễ, giới hạn theo IP và cảnh báo SIEM) để kìm hãm thử mật khẩu tự động mà không khóa oan nhân viên từ IP văn phòng quen thuộc.
- **Tiêu chí tự kiểm chứng:**
  - Thiết kế đề xuất giải thích được rõ lý do nhân viên đăng nhập từ IP quen thuộc vẫn truy cập được khi IP lạ bên ngoài thử sai mật khẩu vào email của họ.

<details>
<summary>Gợi ý lời giải</summary>

- **Đáp án tham khảo — Bảng đánh đổi CIA:**

| Cơ chế kiểm soát | Tác động `Confidentiality` | Tác động `Availability` | Rủi ro còn lại |
| :--- | :--- | :--- | :--- |
| **Khóa cứng 24 giờ theo `email` sau 3 lần sai** | Rất cao (dừng dò mật khẩu ngay) | Rất kém (bị lợi dụng để khóa sạch tài khoản nhân viên hợp lệ) | Tạo bề mặt DoS trực tiếp qua danh sách email công khai |
| **Trễ lũy tiến + rate limit theo `(IP, email)` và ngưỡng riêng theo `IP`** | Cao (kìm tốc độ thử xuống vài lần mỗi phút) | Tốt (người dùng từ IP văn phòng quen thuộc không bị khóa oan) | Cần kết hợp MFA, kiểm tra mật khẩu bị lộ và cảnh báo Password Spraying |

- **Ngưỡng thiết kế đề xuất cho `DocShare`:**
  - Từ lần sai thứ 4 trên cùng cặp `(IP, email)`: tăng độ trễ phản hồi lũy tiến (`2s → 4s → 8s → 16s`) và yêu cầu bước xác minh bổ sung sau 5 lần sai trong 15 phút.
  - Theo từng địa chỉ `IP` nguồn: giới hạn tối đa 20 lần thất bại trên 10 phút bất kể email đích để chặn Password Spraying.
  - Tín hiệu SIEM: cảnh báo khi 1 tài khoản nhận lỗi từ trên 5 địa chỉ IP khác nhau trong 10 phút, đồng thời bật MFA bắt buộc cho tài khoản quản trị và khuyến khích bật MFA cho toàn bộ người dùng.

</details>

### Tài liệu tham khảo

- [OWASP Developer Guide](https://devguide.owasp.org/)
- [CISA Secure by Design](https://www.cisa.gov/securebydesign)
- [OWASP Top 10:2025](https://owasp.org/Top10/2025/)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

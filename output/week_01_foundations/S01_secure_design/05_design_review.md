# Rà soát thiết kế bảo mật

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Đọc tài liệu thiết kế kiến trúc trước khi đội phát triển viết dòng code đầu tiên để phát hiện sớm lỗ hổng cấu trúc, lỗ hổng phân quyền hoặc khoảng trống an toàn khi chi phí chỉnh sửa vẫn ở mức thấp nhất.
- **Giá trị kinh tế của Shift-Left:**
  - **Shift-Left** *(dịch chuyển hoạt động kiểm soát bảo mật về giai đoạn sớm nhất của vòng đời phát triển phần mềm)* giúp phát hiện sai sót ngay trên bản mô tả đặc tả thay vì chờ tới giai đoạn kiểm thử hoặc vận hành.
  - Khi một lỗ hổng phân quyền được tìm thấy trên bản thiết kế 2 trang, kỹ sư chỉ cần 30 phút để bổ sung quy tắc kiểm tra chủ sở hữu vào tài liệu trước khi thiết kế bảng cơ sở dữ liệu hay hợp đồng API.
  - Nếu cùng lỗ hổng đó bị bỏ lọt tới khi hệ thống đã phát hành ra production, tổ chức phải viết kịch bản chuyển đổi dữ liệu ngược tương thích, phát hành bản vá khẩn cấp, điều tra lịch sử truy cập trái phép và xử lý thông báo sự cố với khách hàng.
- **Mười thuật ngữ cốt lõi trong phiên rà soát:**
  - **Design Review** *(rà soát thiết kế)*:
    - Hoạt động kiểm tra bản mô tả kiến trúc, luồng dữ liệu, đặc tả API và cấu hình hạ tầng dự kiến trước khi triển khai nhằm phát hiện rủi ro bảo mật ở tầng thiết kế.
  - **Shift-Left** *(dịch trái bảo mật)*:
    - Nguyên tắc đưa hoạt động kiểm tra bảo mật từ khâu hậu kiểm sang giai đoạn lên ý tưởng, viết tài liệu thiết kế và lập trình.
  - **Asset** *(tài sản cần bảo vệ)*:
    - Mọi dữ liệu, chức năng hoặc tài nguyên có giá trị mà kẻ tấn công muốn đánh cắp, chỉnh sửa hoặc làm gián đoạn như tệp hợp đồng, danh sách người dùng, khóa ký hay quyền quản trị.
  - **Entry Point** *(điểm vào hệ thống)*:
    - Mọi bề mặt tiếp nhận yêu cầu hoặc dữ liệu từ bên ngoài ranh giới tin cậy như API HTTP, giao diện tải tệp, trang quản trị, hàng đợi thông điệp, tác vụ nền hoặc webhook đối tác.
  - **Trust Boundary** *(ranh giới tin cậy)*:
    - Đường phân tách giữa hai vùng có mức độ tin cậy hoặc mức đặc quyền khác nhau, nơi mọi dữ liệu đi qua bắt buộc phải được xác thực danh tính, kiểm tra quyền và xác thực định dạng lại.
  - **DFD** *(Data Flow Diagram — sơ đồ luồng dữ liệu)*:
    - Sơ đồ biểu diễn các thành phần xử lý, kho lưu trữ, tác nhân bên ngoài, chiều di chuyển dữ liệu và các ranh giới tin cậy của hệ thống.
  - **Omission** *(khoảng trống đặc tả)*:
    - Những nội dung bảo mật quan trọng không được tác giả nhắc tới trong tài liệu thiết kế, chẳng hạn mô tả cách cấp khóa API nhưng bỏ trống thời hạn hết hạn và cách thu hồi khóa.
  - **Abuse Case** *(kịch bản lạm dụng)*:
    - Mô tả hành động từ góc nhìn của kẻ tấn công nhằm lợi dụng một tính năng hợp pháp để đạt mục tiêu trái phép, đối lập với user story mô tả nhu cầu người dùng thông thường.
  - **Issue Card** *(thẻ phát hiện thiết kế)*:
    - Khuôn mẫu chuẩn 5 phần dùng để trình bày một lỗ hổng thiết kế rõ nguyên nhân gốc, rủi ro thực tế và phương án sửa tối thiểu để đội phát triển tạo ticket thực hiện ngay.
  - **Risk Rating** *(xếp hạng mức độ rủi ro)*:
    - Cách ước lượng mức ưu tiên xử lý dựa trên khả năng xảy ra khai thác nhân với mức độ thiệt hại thực tế để sắp xếp các phát hiện quan trọng nhất lên đầu danh sách.
- **Ví dụ thực tế trên DocShare:**
  - Đội sản phẩm đề xuất bổ sung tính năng chia sẻ thư mục qua liên kết công khai cho khách hàng ngoài công ty trên `DocShare`.
  - Khi đọc bản thiết kế trước sprint, kỹ sư AppSec nhận thấy tài liệu chỉ ghi tạo đường dẫn ngẫu nhiên nhưng không nhắc tới thời hạn hết hạn mặc định, cơ chế thu hồi liên kết hay kiểm soát giới hạn tốc độ tải tệp.
  - Đội kỹ thuật bổ sung ngay trường `expiresAt` bắt buộc tối đa 7 ngày, nút thu hồi liên kết và bộ đếm giới hạn tải ngay trên tài liệu trước khi khởi tạo bảng cơ sở dữ liệu.
- **Tác động thực tế khi bỏ qua rà soát thiết kế:**
  - Công cụ quét mã nguồn tự động chỉ phát hiện tốt lỗi cú pháp hoặc lỗi cục bộ từng hàm, nhưng không thể nhận ra việc cả một luồng nghiệp vụ thiếu bước kiểm tra quyền tổ chức hay đặt dịch vụ xử lý tệp nguy hiểm chung vùng mạng với cơ sở dữ liệu chính.
  - Những sai sót kiến trúc này khi đã đóng cứng vào mã nguồn thường buộc phải đập đi viết lại hàng loạt endpoint và mô hình dữ liệu.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A01:2025` — Broken Access Control, `A02:2025` — Security Misconfiguration, `A06:2025` — Insecure Design, `A09:2025` — Security Logging and Alerting Failures, `A10:2025` — Mishandling of Exceptional Conditions), `OWASP ASVS v5.0.0` (`v5.0.0-8.1.1` Level 1, `v5.0.0-8.3.1` Level 1, `v5.0.0-13.1.1` Level 2, `v5.0.0-13.2.1` Level 2, `v5.0.0-13.2.4` Level 2, `v5.0.0-15.1.5` Level 3, `v5.0.0-15.2.5` Level 3, `v5.0.0-15.3.2` Level 2, `v5.0.0-16.5.3` Level 2), `CISA Secure by Design`, `OWASP Threat Modeling Cheat Sheet`.

---

## 2. Phân tách trách nhiệm

- Một buổi Design Review hiệu quả thường gói gọn trong 30 đến 60 phút trước khi chốt kế hoạch sprint.
- Phiên rà soát chỉ đạt kết quả thực chất khi ba nhóm vai trò chuẩn bị đúng phần việc của mình thay vì dồn toàn bộ trách nhiệm lên một phía.

### 2.1 Trách nhiệm Developer

- **Chuẩn bị tài liệu thiết kế ngắn gọn:**
  - Viết bản đặc tả 1 đến 2 trang gồm sơ đồ kiến trúc, danh sách endpoint mới, mô hình dữ liệu và luồng gọi dịch vụ bên ngoài trước buổi họp tối thiểu 1 ngày làm việc.
- **Nêu rõ giả định nghiệp vụ:**
  - Trình bày minh bạch nhóm người dùng nào được gọi từng chức năng, tình huống lỗi dự kiến và giới hạn kỹ thuật của giải pháp đang chọn.
- **Chuyển hóa phát hiện thành công việc cụ thể:**
  - Thảo luận tính khả thi của phương án khắc phục, thống nhất giải pháp tối thiểu phù hợp kiến trúc rồi tạo ticket gắn trực tiếp vào backlog của tính năng.

### 2.2 Trách nhiệm AppSec

- **Điều phối phiên rà soát theo cấu trúc 5 bước:**
  - Dẫn dắt cuộc trao đổi tập trung vào tài sản, điểm vào, ranh giới tin cậy, nguyên tắc thiết kế và kịch bản lạm dụng thay vì tranh luận cảm tính.
- **Phát hiện khoảng trống thiết kế:**
  - Đặt câu hỏi về các tình huống ngoại lệ, thời gian chờ, vòng đời bí mật và nhánh thất bại mà bản đặc tả chưa đề cập.
- **Đóng gói phát hiện hành động được:**
  - Viết Issue Card 5 phần rõ nguyên nhân gốc và chuyển hóa thành tiêu chí nghiệm thu bảo mật theo chuẩn `OWASP ASVS v5.0.0` để đội phát triển kiểm thử tự động.

### 2.3 Trách nhiệm Platform

- **Xác minh ranh giới mạng cùng hạ tầng:**
  - Đối chiếu vùng mạng đặt dịch vụ mới, chính sách **egress filtering** *(lọc kết nối mạng đi ra ngoài từ máy chủ nội bộ)* và mức cô lập **sandbox** *(môi trường thực thi tách biệt hạn chế quyền hệ thống)* cho các tác vụ xử lý dữ liệu nguy hiểm.
- **Cung cấp cơ chế xác thực dịch vụ chuẩn hóa:**
  - Chuẩn bị tài khoản dịch vụ riêng, chứng chỉ định danh máy-tới-máy hoặc token ngắn hạn thay vì để đội phát triển tự tạo khóa API tĩnh dùng chung.
- **Bảo đảm năng lực giám sát tập trung:**
  - Xác nhận định dạng nhật ký bảo mật, giới hạn tốc độ ở tầng biên và ngưỡng cảnh báo cho các endpoint mới trước khi triển khai production.

---

## 3. Cơ chế hoạt động

- Quy trình Design Review gồm 5 bước tuần tự giúp kỹ sư đi từ bức tranh tổng thể của tài sản cần bảo vệ tới danh sách kịch bản tấn công cụ thể cần chặn ngay từ bản vẽ.

### 3.1 Bước 1: Xác định tài sản

- **Vấn đề cần giải quyết:**
  - Nếu không xác định rõ hệ thống đang bảo vệ thứ gì có giá trị cao nhất, buổi rà soát rất dễ sa đà vào các chi tiết phụ ít rủi ro.
- **Cách thực hiện:**
  - Liệt kê toàn bộ dữ liệu nhạy cảm, bí mật xác thực, chức năng quản trị và nguồn tài nguyên tính toán tốn chi phí.
  - Với mỗi tài sản, tự hỏi điều gì xảy ra nếu tài sản bị đọc trộm, bị sửa sai lệch hoặc bị làm tê liệt.
- **Ví dụ tài sản trên DocShare:**
  - **Tài liệu hợp đồng khách hàng:**
    - Tệp PDF và bảng tính lưu trong Object Storage mang giá trị bảo mật cao nhất về tính bí mật.
  - **Danh sách tài khoản cùng vai trò tổ chức:**
    - Dữ liệu trong PostgreSQL quyết định người dùng thuộc tổ chức nào và tài khoản nào giữ quyền quản trị.
  - **Liên kết chia sẻ cùng khóa API tích hợp:**
    - Chuỗi định danh cấp quyền truy cập trực tiếp vào tài liệu nếu bị lộ hoặc bị đoán trúng.
  - **Hàng đợi xử lý tác vụ nền:**
    - Tài nguyên CPU và bộ nhớ của worker tạo ảnh xem trước hoặc xuất báo cáo có thể bị đánh sập nếu không giới hạn tải.

### 3.2 Bước 2: Liệt kê điểm vào

- **Vấn đề cần giải quyết:**
  - Kẻ tấn công chỉ có thể tác động vào tài sản thông qua một điểm tiếp nhận dữ liệu đầu vào nào đó của hệ thống.
- **Cách thực hiện:**
  - Lập danh sách đầy đủ mọi kênh tiếp nhận dữ liệu từ người dùng, đối tác hoặc tiến trình khác mà không bỏ sót các kênh không có giao diện web.
- **Ví dụ điểm vào trên DocShare:**
  - **Public Web API:**
    - Các route tải lên tài liệu, tải xuống, chia sẻ và tìm kiếm tài liệu từ trình duyệt hoặc ứng dụng khách.
  - **Admin Panel:**
    - Giao diện quản trị nội bộ cho phép quản lý tổ chức, thu hồi phiên làm việc và xuất báo cáo kiểm toán.
  - **File Upload Pipeline:**
    - Điểm nhận tệp nhị phân do người dùng tải lên, sau đó được chuyển tiếp cho `Thumbnail Worker` phân tích cấu trúc tệp.
  - **Liên kết email cùng Callback:**
    - Đường dẫn xác nhận tài khoản, đặt lại mật khẩu và các địa chỉ phản hồi từ hệ thống bên thứ ba.
  - **Message Queue cùng Background Job:**
    - Thông điệp công việc đẩy từ API sang worker xử lý bất đồng bộ.

### 3.3 Bước 3: Khoanh vùng ranh giới tin cậy

- **Vấn đề cần giải quyết:**
  - Phần lớn lỗ hổng kiến trúc nghiêm trọng xuất hiện ngay tại nơi dữ liệu di chuyển từ vùng ít tin cậy sang vùng có quyền cao hơn mà thiếu lớp kiểm tra lại.
- **Cách thực hiện:**
  - Vẽ hoặc rà soát sơ đồ **DFD** *(sơ đồ luồng dữ liệu)* đánh dấu rõ từng **Trust Boundary**.
  - Chọn một tài sản tiêu biểu như một hợp đồng PDF của khách hàng, theo dõi trọn hành trình từ lúc người dùng tải lên, lưu trữ, tạo ảnh xem trước cho tới lúc xuất báo cáo và tải về.
  - Tại mỗi điểm cắt ranh giới, ghi rõ thành phần nào chịu trách nhiệm xác thực danh tính, kiểm tra quyền sở hữu và kiểm tra định dạng dữ liệu.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Client["Browser / External Client<br/>(Untrusted Input)"]
    end

    subgraph Edge["Trust Boundary 1: Edge"]
        Proxy["Reverse Proxy + WAF<br/>(TLS 1.3 + Rate Limit)"]
    end

    subgraph AppZone["Trust Boundary 2: Private App"]
        Auth["Auth Middleware<br/>(Verify Session + Tenant)"]
        API["DocShare API<br/>(Upload / Share / Report)"]
        Worker["Report / Preview Worker<br/>(Isolated Sandbox)"]
    end

    subgraph DataZone["Trust Boundary 3: Isolated Data"]
        DB["PostgreSQL<br/>(Least Privilege Role)"]
        Store["Object Storage<br/>(Private Bucket)"]
        KMS["KMS / Vault<br/>(Short-Lived Secrets)"]
    end

    Client -->|"1. HTTPS Request"| Proxy
    Proxy --x|"Chặn request vượt ngưỡng"| Client
    Proxy -->|"2. Request đã lọc biên"| Auth
    Auth -->|"3. Danh tính hợp lệ"| API
    API -->|"4. Query kèm orgId"| DB
    API -->|"5. Ghi tệp UUID"| Store
    API -.->|"6. Ký token ngắn hạn"| KMS
    API -->|"7. Đẩy job qua Queue"| Worker
    Worker -->|"8. Đọc tệp chỉ-đọc"| Store

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Proxy fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Auth fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Worker fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Store fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style KMS fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

- **Theo dõi luồng một hợp đồng khách hàng trên sơ đồ trên:**
  - **Cắt ranh giới 1 (`Untrusted Zone` → `Edge`):**
    - Reverse Proxy chấm dứt kết nối TLS, giới hạn dung lượng payload tải lên và áp dụng giới hạn tốc độ theo IP.
  - **Cắt ranh giới 2 (`Edge` → `Private App`):**
    - Auth Middleware xác minh phiên đăng nhập và gắn cố định `userId` cùng `orgId` tin cậy từ máy chủ vào ngữ cảnh request trước khi chuyển cho `DocShare API`.
  - **Cắt ranh giới nội bộ (`DocShare API` → `Worker`):**
    - Worker nhận thông điệp công việc qua hàng đợi, chạy trong môi trường cô lập không có quyền ghi vào bảng người dùng hay gọi ra mạng nội bộ khác.
  - **Cắt ranh giới 3 (`Private App` → `Isolated Data`):**
    - API chỉ dùng tài khoản cơ sở dữ liệu tối thiểu quyền và lưu tệp vào Object Storage bằng mã định danh ngẫu nhiên UUID thay vì tên tệp gốc do người dùng nhập.

### 3.4 Bước 4: Đối chiếu nguyên tắc thiết kế

- **Vấn đề cần giải quyết:**
  - Sau khi nắm rõ tài sản, điểm vào và ranh giới tin cậy, người rà soát cần một bộ câu hỏi có hệ thống để không bỏ sót lỗi kinh điển.
- **Đối chiếu 10 nguyên tắc thiết kế cùng OWASP Top 10:2025:**
  - Rà từng điểm vào và từng đường đi cắt qua ranh giới tin cậy theo 10 nguyên tắc đã học ở đầu Session 1 (Least Privilege, Defense in Depth, Fail Secure, Secure Defaults, Separation of Duties, Minimize Attack Surface, Keep It Simple, Complete Mediation, No Security by Obscurity, Zero Trust).
  - Một số câu hỏi kiểm tra nhanh giúp ánh xạ trực tiếp sang bản thiết kế `DocShare`:
    - Tài khoản cơ sở dữ liệu hay dịch vụ nền có đang nhận quyền rộng hơn mức tối thiểu hay không (**Least Privilege**).
    - Tính năng chia sẻ mới có mặc định đặt ở chế độ riêng tư kèm hạn sử dụng ngắn hay không (**Secure Defaults**).
    - Khi người dùng cung cấp URL hoặc tệp nhị phân nguy hiểm, hệ thống có nhiều lớp kiểm soát độc lập từ ứng dụng tới cô lập mạng hay không (**Defense in Depth**).
  - Trong thực tế, ba câu hỏi cốt lõi sau phát hiện ra phần lớn lỗ hổng thiết kế nghiêm trọng nhất:
    1. **Ai được phép gọi chức năng này và quyền sở hữu được kiểm tra ở đâu?**
       - Câu hỏi này rà trực tiếp nguyên tắc **Complete Mediation** *(mọi truy cập đều phải kiểm tra quyền lại phía server)*, **Zero Trust** và nhóm `A01:2025` — Broken Access Control.
    2. **Điều gì xảy ra khi bước kiểm tra hoặc dịch vụ phụ thuộc báo lỗi hoặc quá thời gian chờ?**
       - Câu hỏi này rà trực tiếp nguyên tắc **Fail Secure** *(thất bại theo hướng đóng — Fail-Closed)* và nhóm `A10:2025` — Mishandling of Exceptional Conditions.
    3. **Nếu có người lạm dụng chức năng này hàng loạt, hệ thống có ghi nhận đầy đủ và phát cảnh báo không?**
       - Câu hỏi này rà trực tiếp khả năng truy vết và nhóm `A09:2025` — Security Logging and Alerting Failures.

### 3.5 Kỹ thuật đọc khoảng trống đặc tả

- **Vấn đề cần giải quyết:**
  - Nhiều lỗ hổng thiết kế nghiêm trọng không nằm ở một câu mô tả sai sự thật, mà nằm ở **Omission** *(khoảng trống đặc tả — những cơ chế bảo mật bắt buộc nhưng tác giả hoàn toàn không nhắc tới)*.
- **Ví dụ dữ liệu thật trên DocShare:**
  - Giả sử đoạn đặc tả tính năng tích hợp bên thứ ba viết như sau:

```text
Mục 3.2 — Cấp khóa tích hợp cho tổ chức
- Quản trị viên tổ chức bấm nút "Create Integration Token" trên màn hình cài đặt.
- Endpoint POST /api/orgs/{orgId}/tokens sinh chuỗi token ngẫu nhiên, lưu bản băm vào database và hiển thị 1 lần trên giao diện.
- Đối tác gửi header "Authorization: Bearer <token>" để đọc danh sách tài liệu của tổ chức.
```

- **Phân tích các khoảng trống ẩn sau 3 dòng đặc tả trên:**
  - **Không ghi thời hạn hết hạn (TTL):**
    - Nếu thiếu **TTL** *(Time to Live — thời gian sống tối đa của khóa hoặc phiên)* như giới hạn 90 ngày, một token bị rò rỉ trong mã nguồn đối tác sẽ tồn tại vĩnh viễn.
  - **Không ghi cơ chế thu hồi (Revocation):**
    - Khi nghi ngờ lộ khóa hoặc chấm dứt hợp đồng đối tác, quản trị viên không có endpoint vô hiệu hóa token ngay lập tức.
  - **Không giới hạn phạm vi quyền (Scope):**
    - Đặc tả ghi "đọc danh sách tài liệu" nhưng không xác nhận token này có bị chặn ở các endpoint ghi, xóa tài liệu hay quản lý thành viên hay không.
  - **Không ghi xử lý khi dịch vụ kiểm tra token lỗi hoặc timeout:**
    - Không xác định rõ middleware sẽ từ chối truy cập (**Fail-Closed**) hay cho qua tạm thời khi bộ nhớ đệm xác thực gặp sự cố.
  - **Không ghi nhật ký sự kiện bảo mật:**
    - Thiếu quy định ghi log khi tạo mới, thu hồi hoặc sử dụng thất bại token tích hợp để phát hiện hành vi dò quét khóa.
- **Bộ câu hỏi vòng đời để săn Omission nhanh:**
  - Với mọi bí mật, liên kết chia sẻ hoặc tài nguyên nhạy cảm xuất hiện trong RFC, luôn tự hỏi đủ 5 trạng thái: tạo mới bằng quyền gì, hết hạn sau bao lâu, thu hồi khẩn cấp thế nào, xử lý lỗi ra sao và sự kiện nào được ghi vào audit log.

### 3.6 Bước 5: Xây dựng kịch bản lạm dụng

- **Vấn đề cần giải quyết:**
  - Người thiết kế thường chỉ nghĩ theo luồng sử dụng đúng mục đích (**happy path**), nên khó nhìn ra cách kẻ tấn công bẻ cong chính tính năng hợp pháp đó.
- **Khuôn mẫu viết Abuse Case:**
  - Dùng cấu trúc cố định: *"Là kẻ tấn công [vai trò hoặc vị trí truy cập], tôi muốn [hành động cụ thể trên endpoint hoặc dữ liệu] để [lợi ích trái phép đạt được]."*
  - Với mỗi tính năng rủi ro cao, viết 3 đến 4 Abuse Cases rồi kiểm chứng xem bản thiết kế hiện tại đã có lớp kiểm soát cụ thể để chặn từng kịch bản hay chưa.
- **Ví dụ Abuse Case trên DocShare:**
  - *"Là người dùng đã đăng nhập ở tổ chức A, tôi muốn tải lên tệp HTML chứa mã JavaScript độc hại rồi gửi liên kết tải về cho đồng nghiệp ở cùng phiên làm việc để mã kịch bản chạy trực tiếp trên tên miền DocShare và đánh cắp phiên đăng nhập của họ."*
  - Đối chiếu bản thiết kế `DocShare`: Nếu thiết kế quy định mọi tệp người dùng tải lên luôn trả về kèm tiêu đề buộc tải xuống `Content-Disposition: attachment`, ép loại nội dung an toàn và không hiển thị trực tiếp như trang HTML trên miền chính, kịch bản này đã được chặn ngay ở tầng thiết kế.
- **Kết nối sang Threat Modeling STRIDE ở Session 14:**
  - Quy trình Design Review 5 bước ở tuần đầu là phiên bản gọn nhẹ dùng nhanh cho từng tài liệu tính năng nhỏ.
  - Khi hệ thống mở rộng thành nhiều microservice, tích hợp hạ tầng cloud hoặc AI Agent, bạn sẽ mở rộng Bước 4 và Bước 5 sang phương pháp **STRIDE** *(Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)* kết hợp Abuse Cases tại Session 14 để phân tích có hệ thống mọi mũi tên cắt qua từng Trust Boundary.

---

## 4. Phương pháp thực chiến

- Phát hiện ra lỗ hổng thiết kế mới chỉ hoàn thành một nửa công việc.
- Nếu phản hồi viết chung chung kiểu *"Tính năng chia sẻ này thiếu an toàn, hãy sửa lại"*, đội phát triển không biết sửa chính xác ở thành phần nào và quản lý dự án không có căn cứ để ưu tiên nguồn lực.

### 4.1 Cấu trúc thẻ phát hiện 5 phần

- Mỗi phát hiện thiết kế phải được trình bày nhất quán dưới dạng **Issue Card** gồm đúng 5 phần bắt buộc:

| Thành phần | Nội dung cần viết | Mục đích sử dụng |
| :--- | :--- | :--- |
| **Title** | Nêu đích danh lỗi gì và nằm ở thành phần, endpoint hoặc mục đặc tả nào. | Giúp đọc lướt trong danh sách backlog vẫn hiểu ngay vấn đề mà không cần mở chi tiết. |
| **Principle** | Chỉ rõ 1 hoặc 2 nguyên tắc thiết kế bảo mật cốt lõi bị phá vỡ. | Gắn lỗi cụ thể về tư duy kiến trúc để đội phát triển tránh lặp lại ở tính năng sau. |
| **Category** | Ánh xạ sang đúng nhóm thuộc `OWASP Top 10:2025` (`A01:2025` đến `A10:2025`). | Chuẩn hóa ngôn ngữ thống kê và báo cáo rủi ro trong toàn tổ chức. |
| **Risk** | Viết từ góc nhìn kẻ tấn công gồm 3 yếu tố: ai tấn công, lấy được gì và dễ khai thác mức nào. | Cung cấp cơ sở rõ ràng cho Tech Lead và Product Manager quyết định thứ tự ưu tiên. |
| **Fix** | Thay đổi kỹ thuật tối thiểu loại bỏ tận gốc rủi ro, đủ cụ thể để chuyển thẳng thành ticket. | Giúp Developer hiện thực hóa và viết bài kiểm thử nghiệm thu ngay trong sprint. |

### 4.2 Nguyên tắc viết thẻ phát hiện

- **Một nguyên nhân gốc cho mỗi thẻ:**
  - Nếu 5 endpoint trong cùng tài liệu thiết kế cùng quên kiểm tra quyền sở hữu tổ chức, gom toàn bộ 5 endpoint đó vào đúng 1 Issue Card thay vì tách rời thành 5 thẻ trùng lặp cách sửa.
- **Nêu đích danh vị trí trong bản thiết kế:**
  - Trích chính xác đường dẫn API, tên trường JSON, tên dịch vụ nền hoặc số mục đặc tả thay vì viết mơ hồ kiểu "các API liên quan".
- **Mô tả rủi ro bằng ngôn ngữ tác động thực tế:**
  - Viết *"Bất kỳ tài khoản trưởng nhóm nào của công ty A cũng có thể tải trọn vẹn nhật ký truy cập của mọi công ty khác bằng cách đổi giá trị `organizationId` trong thân request"* thay vì chỉ ghi *"Thiếu phân quyền"*.
- **Đưa ra phương án sửa tối thiểu có thể kiểm chứng:**
  - Tránh khuyến nghị trừu tượng như *"Tăng cường bảo mật cho API"*.
  - Nêu rõ hành động sửa cụ thể ở tầng nào, tham số nào phải lấy từ phiên tin cậy và mã lỗi trả về khi vi phạm.
- **Sắp xếp thứ tự ưu tiên trước khi chấm điểm CVSS:**
  - Việc tính điểm chi tiết theo hệ thống chấm điểm chuẩn sẽ học ở Session 18.
  - Tại phiên Design Review, sắp xếp sơ bộ bằng quy tắc **Risk Rating**: lỗi không cần đăng nhập, chạm tới dữ liệu của nhiều tổ chức và dễ viết script tự động hóa luôn đứng trước lỗi đòi hỏi quyền nội bộ hoặc điều kiện tranh chấp hiếm gặp.

### 4.3 Ví dụ thẻ phát hiện trên DocShare

- **Bối cảnh thiết kế đang rà soát:**
  - Đội phát triển bổ sung tính năng xuất báo cáo kiểm toán định kỳ qua endpoint `POST /api/reports/audit-export`.
  - Bản đặc tả mô tả middleware chỉ kiểm tra người gọi có vai trò `manager`, sau đó lấy trực tiếp `organizationId` từ JSON body để truy vấn bảng `audit_logs` và trả về tệp CSV lịch sử tải tài liệu.
- **Thẻ phát hiện mẫu hoàn chỉnh:**
  - **Title:** Endpoint `POST /api/reports/audit-export` tin cậy `organizationId` từ request body cho phép xuất nhật ký kiểm toán xuyên tổ chức.
  - **Principle:** `Complete Mediation` cùng `Zero Trust`.
  - **Category:** `A01:2025` — Broken Access Control.
  - **Risk:**
    - Bất kỳ người dùng nào có vai trò `manager` ở một tổ chức bất kỳ đều có thể gửi yêu cầu `POST /api/reports/audit-export` kèm `organizationId` của tổ chức đối thủ.
    - Kẻ tấn công dễ dàng viết script tự động thay đổi mã tổ chức để thu thập toàn bộ danh sách email nhân viên, tên tệp hợp đồng mật và thời điểm truy cập của nhiều khách hàng trên `DocShare`.
  - **Fix:**
    - Bỏ hoàn toàn trường `organizationId` khỏi JSON request body của `POST /api/reports/audit-export`.
    - Lấy `organizationId` duy nhất từ ngữ cảnh phiên đăng nhập đã xác thực trên server ở tầng Auth Middleware rồi truyền xuống câu truy vấn bảng `audit_logs`.
    - Bổ sung kiểm thử tích hợp xác nhận tài khoản `manager` thuộc tổ chức A chỉ xuất được dữ liệu của tổ chức A và từ chối mọi yêu cầu can thiệp phạm vi tổ chức với mã `403`, đáp ứng `OWASP ASVS v5.0.0` (`v5.0.0-8.1.1` Level 1 và `v5.0.0-8.3.1` Level 1).

---

## 5. Áp dụng thực tế

- Một quy trình Design Review quá nặng nề kéo dài nhiều tuần sẽ khiến đội phát triển né tránh hoặc chỉ gửi tài liệu khi đã lập trình xong.
- Mục tiêu của AppSec là gắn bước rà soát gọn nhẹ vào đúng nhịp làm việc hiện có của đội kỹ thuật.

### 5.1 Tích hợp vào quy trình RFC trước sprint

- **Đặt điểm kích hoạt rõ ràng (Trigger Criteria):**
  - Không bắt buộc mọi thay đổi giao diện nhỏ đều phải họp rà soát kiến trúc.
  - Chỉ kích hoạt phiên Design Review 30 đến 60 phút khi bản đề xuất kỹ thuật (**RFC** — *Request for Comments, tài liệu đề xuất thiết kế kỹ thuật trước khi triển khai*) chạm vào một trong các tiêu chí rủi ro:
    - Thêm hoặc thay đổi cơ chế xác thực, phân quyền, vai trò tổ chức hoặc vòng đời phiên.
    - Mở điểm vào mới ra Internet hoặc tích hợp gọi ngược tới URL bên ngoài do người dùng cung cấp.
    - Xử lý dữ liệu nhạy cảm mới, tải lên định dạng tệp mới hoặc sử dụng chức năng nguy hiểm như kết xuất HTML sang PDF hay thực thi trình phân tích cú pháp phức tạp.
    - Tạo dịch vụ backend mới giao tiếp qua ranh giới mạng hoặc thay đổi luồng lưu trữ bí mật.
- **Nhịp vận hành gọn trong 5 bước:**

```mermaid
flowchart LR
    RFC["1. Dev gửi RFC 1-2 trang<br/>(Kèm sơ đồ luồng dữ liệu)"] --> Review["2. Phiên Review 30-60 phút<br/>(Dev + AppSec + Platform)"]
    Review --> Cards["3. Chốt Issue Cards<br/>(Ưu tiên rủi ro cao trước)"]
    Cards --> Criteria["4. Gắn Acceptance Criteria<br/>(Ticket + ASVS v5.0.0)"]
    Criteria --> Build["5. Lập trình + Kiểm thử<br/>(Xác minh ngay trên PR)"]

    style RFC fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Review fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Cards fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Criteria fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Build fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

- **Quy tắc chống nghẽn đội phát triển:**
  - AppSec đọc trước bản RFC và gửi sẵn câu hỏi làm rõ ngay trên tài liệu để thời gian họp 30 đến 60 phút tập trung hoàn toàn vào tranh luận giải pháp.
  - Mọi kết luận phải chốt thành danh sách Issue Card ngay trong ngày họp để không làm trễ buổi lập kế hoạch sprint.

### 5.2 Chuyển kết quả thành tiêu chí nghiệm thu

- Sau khi thống nhất các Issue Card, mỗi yêu cầu sửa thiết kế cần được viết lại thành **Security Acceptance Criteria** *(tiêu chí nghiệm thu bảo mật kiểm chứng được bằng test)* gắn trực tiếp vào ticket phát triển và đối chiếu chuẩn `OWASP ASVS v5.0.0`:

| Nhóm quyết định thiết kế | Điều khoản `OWASP ASVS v5.0.0` | Tiêu chí nghiệm thu cụ thể trên ticket |
| :--- | :--- | :--- |
| Quy tắc phân quyền chức năng | `v5.0.0-8.1.1` (Level 1) | Tài liệu thiết kế ghi rõ bảng vai trò nào được đọc hoặc ghi từng loại tài nguyên theo phạm vi tổ chức. |
| Thực thi phân quyền phía server | `v5.0.0-8.3.1` (Level 1) | Mọi endpoint kiểm tra quyền ở lớp dịch vụ phía server và có integration test xác nhận truy cập chéo tổ chức trả `403`. |
| Tài liệu hóa kết nối bên ngoài | `v5.0.0-13.1.1` (Level 2) | Bản RFC liệt kê đầy đủ dịch vụ bên ngoài phụ thuộc và mọi luồng cho phép người dùng nhập URL đích. |
| Xác thực giao tiếp backend nội bộ | `v5.0.0-13.2.1` (Level 2) | Dịch vụ nội bộ xác thực bằng service account riêng, token ngắn hạn hoặc mTLS thay cho API key tĩnh dùng chung. |
| Danh sách đích mạng cho phép | `v5.0.0-13.2.4` (Level 2) | Luồng gọi ra ngoài áp dụng allowlist miền hoặc chính sách chặn dải IP nội bộ ở cả tầng ứng dụng và tầng mạng. |
| Đánh dấu chức năng nguy hiểm | `v5.0.0-15.1.5` (Level 3) | Đặc tả đánh dấu nổi bật thành phần rủi ro cao như trình render PDF hoặc bộ phân tích tệp tải lên. |
| Cô lập thành phần rủi ro cao | `v5.0.0-15.2.5` (Level 3) | Thành phần nguy hiểm chạy trong container hoặc sandbox tách biệt, quyền tối thiểu và bị chặn kết nối ngang sang VPC nội bộ. |
| Kiểm soát chuyển hướng outbound | `v5.0.0-15.3.2` (Level 2) | HTTP client backend tắt chế độ tự động theo HTTP redirect trừ khi có bước xác thực lại địa chỉ đích sau mỗi bước chuyển hướng. |
| Xử lý ngoại lệ an toàn | `v5.0.0-16.5.3` (Level 2) | Có unit test mô phỏng timeout hoặc lỗi dịch vụ phụ thuộc chứng minh hệ thống từ chối thao tác (Fail-Closed) thay vì cho qua. |

---

## 6. Lỗi thường gặp

- **Soi lỗi trình bày thay vì ranh giới tin cậy:**
  - Dành phần lớn thời gian buổi họp để tranh luận cách đặt tên biến, cấu trúc thư mục mã nguồn hay lỗi chính tả trong tài liệu trong khi bỏ qua việc một worker xử lý tệp người dùng đang dùng chung tài khoản quản trị cơ sở dữ liệu.
  - **Cách khắc phục:**
    - Luôn bám chặt sơ đồ DFD và đi lần lượt từng điểm giao cắt Trust Boundary trước khi xem xét chi tiết thứ yếu.
- **Viết góp ý mơ hồ không tạo ticket được:**
  - Ghi những câu nhận xét chung chung như *"Cần tăng cường bảo mật cho webhook"* khiến Developer không biết tiêu chí hoàn thành là gì và dễ bỏ qua.
  - **Cách khắc phục:**
    - Ép mọi phát hiện vào khuôn mẫu Issue Card 5 phần có vị trí cụ thể, rủi ro từ góc nhìn kẻ tấn công và thay đổi tối thiểu kiểm thử được.
- **Chỉ đọc luồng thành công mà bỏ qua nhánh lỗi:**
  - Chấp nhận bản thiết kế chỉ vẽ luồng bình thường mà không hỏi điều gì xảy ra khi dịch vụ quét tệp timeout, hàng đợi đầy hoặc giao dịch ghi cơ sở dữ liệu thất bại giữa chừng.
  - **Cách khắc phục:**
    - Luôn kiểm tra hành vi **Fail-Closed** và cơ chế rollback hoặc giới hạn retry ở mọi bước giao tiếp ngoại vi.
- **Tin vào mô tả mà quên đọc khoảng trống đặc tả:**
  - Chỉ phản biện những dòng đã viết trên giấy mà không kiểm tra các cơ chế bị tác giả bỏ quên như hạn sử dụng token, cách thu hồi quyền, giới hạn kích thước tệp hay ghi nhật ký thao tác quản trị.
  - **Cách khắc phục:**
    - Rà soát danh mục vòng đời đối tượng (tạo mới → sử dụng → gia hạn → thu hồi → ghi log) cho mọi bí mật và liên kết chia sẻ.
- **Áp đặt giải pháp phức tạp vượt quá rủi ro thực tế:**
  - Đề xuất tái kiến trúc toàn bộ hệ thống cho một tính năng nội bộ ít phơi bày khiến đội phát triển mất niềm tin vào quy trình review.
  - **Cách khắc phục:**
    - Ưu tiên **Fix** tối thiểu giải quyết đúng nguyên nhân gốc theo mức **Risk Rating** và thỏa thuận lộ trình nâng cấp phòng thủ đa lớp khi tính năng mở rộng.

---

## 7. Checklist kiểm tra

- [ ] Bản thiết kế đã liệt kê đầy đủ **Assets**, **Entry Points** và đánh dấu rõ mọi **Trust Boundary** trên sơ đồ luồng dữ liệu.
- [ ] Mọi luồng phân quyền đã được tài liệu hóa quy tắc theo vai trò lẫn phạm vi tài nguyên (`v5.0.0-8.1.1` Level 1) và thực thi hoàn toàn tại lớp dịch vụ phía server (`v5.0.0-8.3.1` Level 1).
- [ ] Toàn bộ dịch vụ bên ngoài phụ thuộc và các trường hợp người dùng cung cấp URL đích đều đã được ghi nhận rõ ràng (`v5.0.0-13.1.1` Level 2).
- [ ] Giao tiếp giữa các dịch vụ backend nội bộ không dùng bí mật tĩnh chia sẻ chung mà có cơ chế xác thực riêng ngắn hạn hoặc chứng chỉ (`v5.0.0-13.2.1` Level 2).
- [ ] Các khu vực mang chức năng nguy hiểm như render tệp, giải nén hoặc gọi URL bên ngoài đã được đánh dấu nổi bật (`v5.0.0-15.1.5` Level 3) và có phương án cô lập phù hợp.
- [ ] Nhánh xử lý lỗi và timeout của mọi dịch vụ phụ thuộc đã được kiểm tra bảo đảm thất bại an toàn kiểu Fail-Closed (`v5.0.0-16.5.3` Level 2).
- [ ] Mọi phát hiện trong buổi rà soát đã được đóng gói thành **Issue Card 5 phần** độc lập theo từng nguyên nhân gốc, kèm Abuse Cases trọng yếu và Security Acceptance Criteria gắn vào backlog trước khi viết code.

---

## 8. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 8.1 Bài tập 1: Rà soát thiết kế tính năng DocShare Outbound Webhook

- **Mục tiêu:**
  - Thực hành trọn vẹn quy trình Design Review 5 bước trên một đặc tả tính năng mới, rèn kỹ năng phát hiện khoảng trống đặc tả (**Omission**), viết **Issue Card 5 phần** và xây dựng **Abuse Cases**.
- **Bối cảnh dữ liệu:**
  - Đội phát triển gửi bản đặc tả rút gọn cho tính năng **DocShare Outbound Webhook** trước buổi lập kế hoạch sprint:

```text
Đặc tả thiết kế: DocShare Outbound Webhook (RFC-014)
1. Mục tiêu:
   Cho phép tổ chức đăng ký URL nhận thông báo thời gian thực khi tài liệu được tải xuống
   (document.downloaded) hoặc được ký xác nhận (document.signed).
2. Cấu hình webhook:
   - Endpoint POST /api/orgs/{orgId}/webhooks nhận JSON gồm targetUrl và danh sách events.
   - Bất kỳ người dùng đã đăng nhập nào trong tổ chức đều có thể tạo, sửa hoặc xóa webhook.
   - Hệ thống kiểm tra targetUrl bắt đầu bằng "http://" hoặc "https://" rồi lưu vào PostgreSQL.
3. Nút "Test Webhook" trên giao diện:
   - Người dùng bấm "Test Webhook" gọi POST /api/webhooks/{webhookId}/test.
   - DocShare API gửi HTTP POST trực tiếp từ máy chủ API tới targetUrl, tự động đi theo
     HTTP redirect tối đa 5 lần để hỗ trợ các đường dẫn rút gọn.
   - Để tiện gỡ lỗi, API trả nguyên HTTP status code, toàn bộ response headers và tối đa
     64 KB response body nhận được từ máy chủ đích về lại trình duyệt của người dùng.
4. Gửi sự kiện nền (Webhook Worker):
   - Khi có sự kiện, DocShare API đẩy job vào hàng đợi cho Webhook Worker chạy trong cùng
     private subnet với PostgreSQL và các dịch vụ quản trị nội bộ.
   - Webhook Worker gửi HTTP POST dạng JSON gồm event, documentId, fileName, actorEmail và
     signedDownloadUrl (liên kết tải tệp gốc có hiệu lực 24 giờ) tới targetUrl với timeout 30 giây.
   - Nếu máy chủ đích không phản hồi 2xx, worker lập tức gọi lại liên tiếp 5 lần không có
     khoảng nghỉ chờ giữa các lần thử.
```

- **Yêu cầu thực hiện:**
  1. Thực hiện Bước 1 đến Bước 3: liệt kê đầy đủ **Assets**, **Entry Points** và **Trust Boundaries** của tính năng này.
  2. Áp dụng kỹ thuật đọc **Omission**: chỉ ra ít nhất 3 cơ chế bảo mật quan trọng mà bản đặc tả RFC-014 đã bỏ trống hoàn toàn.
  3. Viết đúng 3 **Issue Card 5 phần** độc lập (mỗi thẻ đúng 1 nguyên nhân gốc, có đủ `Title`, `Principle`, `Category` theo `OWASP Top 10:2025`, `Risk` viết từ góc nhìn kẻ tấn công và `Fix` cụ thể kèm điều khoản `OWASP ASVS v5.0.0`).
  4. Thực hiện Bước 5: viết 2 **Abuse Cases** theo cấu trúc *"Là kẻ tấn công, tôi muốn ... để ..."* tương ứng với hai rủi ro nghiêm trọng nhất bạn phát hiện.
- **Tiêu chí tự kiểm chứng:**
  - Danh sách phân rã nêu đủ tối thiểu 3 tài sản, 2 điểm vào và 3 ranh giới tin cậy (gồm ranh giới từ `DocShare` đi ra máy chủ webhook không tin cậy bên ngoài).
  - Chỉ ra được tối thiểu 3 khoảng trống đặc tả không có mặt trong văn bản RFC-014.
  - Cả 3 Issue Card đều có đủ 5 phần, không có câu góp ý mơ hồ và mỗi phần `Fix` có thể tạo thành ticket kỹ thuật ngay lập tức.
  - Cả 2 Abuse Cases nêu rõ vai trò kẻ tấn công, hành động cụ thể trên endpoint và lợi ích thu được.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích Bước 1 đến Bước 3:**
  - **Assets:**
    - Dịch vụ quản trị nội bộ, cơ sở dữ liệu và siêu dữ liệu hạ tầng cloud nằm trong private subnet.
    - Liên kết tải tệp gốc `signedDownloadUrl` có hiệu lực 24 giờ cùng thông tin tên tệp mật `fileName` và `actorEmail`.
    - Tài nguyên xử lý và băng thông hàng đợi của `Webhook Worker` cùng máy chủ `DocShare API`.
  - **Entry Points:**
    - `POST /api/orgs/{orgId}/webhooks` (nhận `targetUrl` và cấu hình sự kiện do người dùng nhập).
    - `POST /api/webhooks/{webhookId}/test` (kích hoạt yêu cầu outbound đồng bộ từ `DocShare API`).
    - Phản hồi HTTP trả ngược từ máy chủ đích bên ngoài (status, headers, body, HTTP redirect) đi qua cả API lẫn `Webhook Worker`.
  - **Trust Boundaries:**
    - **Ranh giới 1 (`Internet` → `DocShare API`):**
      - Điểm tiếp nhận cấu hình `targetUrl` và yêu cầu chạy thử từ trình duyệt người dùng.
    - **Ranh giới 2 (`DocShare API` / `Webhook Worker` → `External Webhook Receiver`):**
      - Ranh giới đi từ mạng nội bộ sang máy chủ đích không tin cậy do người dùng tự chỉ định.
    - **Ranh giới 3 (`Webhook Worker` → `Internal Services` / `PostgreSQL`):**
      - Ranh giới nội bộ bị phá vỡ nếu worker xử lý kết nối ra ngoài đặt chung private subnet mà không chặn truy cập ngang.
- **Các khoảng trống đặc tả (Omission) trọng yếu:**
  - Không có danh sách chặn dải IP nội bộ, địa chỉ loopback, địa chỉ link-local hay chính sách egress allowlist cho `targetUrl`.
  - Không có cơ chế ký xác thực nguồn gốc payload bằng chữ ký **HMAC** *(Hash-based Message Authentication Code — mã xác thực thông điệp dùng khóa bí mật dùng chung)* kèm dấu thời gian chống phát lại để hệ thống đối tác xác minh sự kiện thực sự đến từ `DocShare`.
  - Không quy định giới hạn số lượng webhook trên mỗi tổ chức, giới hạn tỷ lệ gửi và cơ chế **circuit breaker** *(ngắt mạch tự động tạm dừng gửi khi đích đến lỗi liên tiếp)* khi máy chủ đích cố tình treo kết nối.
  - Không quy định ghi nhật ký kiểm toán khi người dùng thêm, sửa hoặc xóa `targetUrl` và không giới hạn quyền cấu hình webhook chỉ dành cho quản trị viên tổ chức.
- **Ba Issue Card 5 phần tham khảo (mỗi thẻ tập trung đúng 1 nguyên nhân gốc):**
  - **Issue Card 1:**
    - **Title:** Lỗ hổng **SSRF** *(Server-Side Request Forgery — giả mạo yêu cầu từ phía máy chủ)* kèm rò rỉ trọn vẹn phản hồi nội bộ tại `POST /api/webhooks/{webhookId}/test` và `Webhook Worker`.
    - **Principle:** `Zero Trust`, `Defense in Depth` cùng `Minimize Attack Surface`.
    - **Category:** `A01:2025` — Broken Access Control.
    - **Risk:**
      - Bất kỳ tài khoản thường nào trong một tổ chức đều có thể đăng ký `targetUrl` trỏ vào địa chỉ dịch vụ nội bộ, dịch vụ siêu dữ liệu hạ tầng cloud hoặc một tên miền công khai trả mã chuyển hướng `302` vào mạng nội bộ.
      - Khi bấm nút "Test Webhook", máy chủ `DocShare API` tự động đi theo redirect tối đa 5 bước rồi trả nguyên tối đa 64 KB response body cùng headers về trình duyệt, cho phép kẻ tấn công đọc trực tiếp thông tin xác thực hạ tầng hoặc dữ liệu từ API nội bộ không lộ ra Internet.
    - **Fix:**
      - Bắt buộc `targetUrl` chỉ dùng giao thức `https://`, phân giải DNS một lần trước khi kết nối và từ chối mọi địa chỉ thuộc dải loopback, private subnet, link-local và metadata cloud.
      - Đưa toàn bộ lưu lượng outbound đi qua egress proxy tách biệt khỏi private subnet chứa database và tài liệu hóa đầy đủ luồng kết nối do người dùng cung cấp (`v5.0.0-13.1.1` Level 2, `v5.0.0-13.2.4` Level 2).
      - Tắt hoàn toàn tính năng tự động theo HTTP redirect trên HTTP client của cả API lẫn `Webhook Worker` (`v5.0.0-15.3.2` Level 2).
      - Tại endpoint `POST /api/webhooks/{webhookId}/test`, chỉ trả trạng thái thành công hoặc mã lỗi tổng quát cho trình duyệt, tuyệt đối không phản hồi lại response headers hay response body nhận từ máy chủ đích.
  - **Issue Card 2:**
    - **Title:** Cơ chế thử lại tức thời 5 lần kèm timeout 30 giây không giãn cách làm cạn kiệt hàng đợi `Webhook Worker`.
    - **Principle:** `Fail Secure` cùng `Defense in Depth`.
    - **Category:** `A10:2025` — Mishandling of Exceptional Conditions.
    - **Risk:**
      - Kẻ tấn công đăng ký nhiều webhook trỏ tới máy chủ cố tình giữ kết nối mở trong 30 giây rồi trả mã lỗi `500` và kích hoạt liên tiếp hàng chục sự kiện tải tệp.
      - Mỗi sự kiện giam một luồng worker suốt 150 giây (5 lần thử liên tiếp nhân 30 giây) khiến toàn bộ hàng đợi xử lý sự kiện của mọi khách hàng khác bị nghẽn và ngừng hoạt động.
    - **Fix:**
      - Giảm timeout mỗi lần gọi outbound xuống mức ngắn (ví dụ 5 giây), giới hạn số webhook tối đa mỗi tổ chức và áp dụng cơ chế **exponential backoff** *(tăng dần khoảng thời gian chờ giữa các lần thử lại)* kèm circuit breaker tự động tạm ngưng webhook sau ngưỡng lỗi liên tiếp.
      - Tách riêng giới hạn mức đồng thời theo từng tổ chức và viết bài kiểm thử mô phỏng đích đến chậm hoặc lỗi để chứng minh hệ thống cô lập sự cố an toàn (`v5.0.0-16.5.3` Level 2).
  - **Issue Card 3:**
    - **Title:** Endpoint `POST /api/orgs/{orgId}/webhooks` cho phép mọi thành viên thường cấu hình webhook làm lộ đường dẫn tải tài liệu mật ra ngoài.
    - **Principle:** `Least Privilege` cùng `Complete Mediation`.
    - **Category:** `A01:2025` — Broken Access Control.
    - **Risk:**
      - Một thành viên cấp thấp không có quyền quản trị trong tổ chức có thể âm thầm tạo webhook trỏ ra máy chủ bên ngoài để nhận toàn bộ sự kiện `document.downloaded` kèm `signedDownloadUrl` hiệu lực 24 giờ mỗi khi thành viên khác tải hợp đồng mật.
      - Hành vi này không đòi hỏi đặc quyền cao, dễ tự động hóa và có thể kéo dài âm thầm vì hệ thống không ghi nhật ký kiểm toán thay đổi cấu hình webhook.
    - **Fix:**
      - Giới hạn quyền tạo, sửa, xóa và kiểm thử webhook chỉ dành cho vai trò quản trị viên tổ chức (`org_admin`) trong tài liệu phân quyền và thực thi kiểm tra này hoàn toàn ở lớp dịch vụ phía server (`v5.0.0-8.1.1` Level 1, `v5.0.0-8.3.1` Level 1).
      - Bổ sung nhật ký kiểm toán cho mọi thao tác thay đổi cấu hình webhook (`A09:2025`).
  - **Ghi chú tách thẻ bổ sung trong thực tế:**
    - Để giữ đúng nguyên tắc một nguyên nhân gốc trên mỗi thẻ, đội rà soát sẽ tách riêng thêm hai Issue Card độc lập cho (1) việc đưa `signedDownloadUrl` 24 giờ vào payload gửi ra ngoài thay vì chỉ gửi `documentId` (`A06:2025`) và (2) việc thiếu chữ ký HMAC kèm dấu thời gian trên tiêu đề `X-DocShare-Signature` để đối tác xác thực nguồn gửi (`A06:2025`, `v5.0.0-13.1.1` Level 2).
- **Hai Abuse Cases tham khảo:**
  1. *"Là thành viên thường đã đăng nhập vào một tổ chức miễn phí trên DocShare, tôi muốn tạo webhook trỏ tới tên miền của mình trả về mã chuyển hướng 302 vào địa chỉ dịch vụ nội bộ rồi bấm nút Test Webhook để máy chủ DocShare API đọc dữ liệu nội bộ và trả nguyên 64 KB nội dung về trình duyệt cho tôi."*
  2. *"Là thành viên không có quyền quản trị trong tổ chức, tôi muốn đăng ký một webhook ẩn trỏ ra máy chủ bên ngoài trên mọi sự kiện `document.downloaded` để tự động thu thập toàn bộ đường dẫn `signedDownloadUrl` hiệu lực 24 giờ mỗi khi lãnh đạo công ty tải hợp đồng mật."*

</details>

### 8.2 Bài tập 2: Chuẩn hóa hai thẻ phát hiện viết mơ hồ

- **Mục tiêu:**
  - Luyện kỹ năng viết **Issue Card 5 phần** sắc nét, tách bạch nguyên nhân gốc, gán đúng mã `OWASP Top 10:2025` và biến khuyến nghị chung chung thành tiêu chí nghiệm thu kiểm thử được theo `OWASP ASVS v5.0.0`.
- **Bối cảnh dữ liệu:**
  - Trong một buổi rà soát thiết kế cho hai tính năng mới trên `DocShare`, một kỹ sư mới để lại hai câu góp ý mơ hồ trên tài liệu RFC:
    - **Góp ý kém 1:**
      - *"Tính năng xuất PDF không an toàn."*
      - **Bối cảnh đặc tả kèm theo:**
        - Endpoint `POST /api/documents/{docId}/export-pdf` cho phép người dùng nhập tiêu đề tùy chỉnh và ghi chú chân trang dạng HTML rồi chạy trình kết xuất Chromium headless ngay bên trong container `DocShare API` chính (có quyền đọc tệp cấu hình, truy cập mạng nội bộ và không ghi chú đây là thành phần rủi ro cao trong tài liệu kiến trúc).
    - **Góp ý kém 2:**
      - *"Cần thêm bảo mật cho API nội bộ."*
      - **Bối cảnh đặc tả kèm theo:**
        - `Thumbnail Worker` sau khi tạo xong ảnh xem trước sẽ gọi ngược về `POST /internal/documents/{docId}/preview-ready` trên `DocShare API` bằng một chuỗi `INTERNAL_API_KEY` tĩnh dùng chung cho mọi dịch vụ nền, không có hạn sử dụng, không xoay vòng và khóa này được cấp toàn quyền gọi mọi route dưới nhánh `/internal/*`.
- **Yêu cầu thực hiện:**
  1. Giải thích ngắn gọn vì sao hai câu góp ý gốc không thể chuyển trực tiếp thành ticket cho đội phát triển.
  2. Viết lại từng góp ý thành một **Issue Card 5 phần** hoàn chỉnh gồm `Title`, `Principle`, `Category` (`OWASP Top 10:2025`), `Risk` (từ góc nhìn kẻ tấn công) và `Fix` cụ thể kèm điều khoản `OWASP ASVS v5.0.0` tương ứng.
- **Tiêu chí tự kiểm chứng:**
  - Mỗi Issue Card gọi đúng tên endpoint và thành phần kiến trúc trong bối cảnh.
  - Góp ý 1 gắn đúng yêu cầu đánh dấu cùng cô lập chức năng nguy hiểm ở `OWASP ASVS v5.0.0` (`v5.0.0-15.1.5` Level 3 và `v5.0.0-15.2.5` Level 3) kèm kiểm soát đích mạng (`v5.0.0-13.2.4` Level 2).
  - Góp ý 2 gắn đúng yêu cầu thay thế thông tin xác thực tĩnh dùng chung (`v5.0.0-13.2.1` Level 2) cùng phân định quyền tối thiểu phía server (`v5.0.0-8.1.1` Level 1 và `v5.0.0-8.3.1` Level 1).

<details>
<summary>Gợi ý lời giải</summary>

- **Vì sao hai câu góp ý gốc thất bại trong thực tế:**
  - Cả hai câu đều không nêu rõ điểm sai cụ thể nằm ở endpoint hay cơ chế nào, không chứng minh được kẻ tấn công sẽ khai thác ra sao để thuyết phục ưu tiên xử lý và không định nghĩa tiêu chí "đã sửa xong" cho Developer kiểm thử.
- **Issue Card chuẩn hóa từ Góp ý 1:**
  - **Title:** Endpoint `POST /api/documents/{docId}/export-pdf` chạy trình render HTML sang PDF không cô lập ngay trong container `DocShare API`.
  - **Principle:** `Defense in Depth`, `Least Privilege` cùng `Minimize Attack Surface`.
  - **Category:** `A06:2025` — Insecure Design (kèm rủi ro khai thác `A01:2025` — Broken Access Control qua SSRF).
  - **Risk:**
    - Bất kỳ người dùng đã đăng nhập nào đều có thể chèn thẻ HTML tải tài nguyên từ xa hoặc đường dẫn tệp cục bộ vào trường tiêu đề và chân trang khi gọi `POST /api/documents/{docId}/export-pdf`.
    - Vì trình kết xuất chạy trực tiếp trong container `DocShare API` có quyền mạng nội bộ, kẻ tấn công có thể ép trình render đọc tệp nhạy cảm trên hệ thống tệp hoặc truy vấn dịch vụ quản trị nội bộ rồi nhúng thẳng kết quả vào tệp PDF trả về.
  - **Fix:**
    - Loại bỏ đầu vào HTML thô và chỉ nhận văn bản thuần (plain text) đã mã hóa ký tự an toàn vào mẫu giao diện PDF cố định.
    - Đánh dấu rõ thành phần xuất PDF là chức năng nguy hiểm trong tài liệu kiến trúc (`v5.0.0-15.1.5` Level 3).
    - Tách trình kết xuất PDF sang một worker container cô lập riêng chạy quyền không phải root, tắt truy cập tệp hệ thống không cần thiết và chặn toàn bộ kết nối mạng ra ngoài trừ các tài nguyên tĩnh nằm trong allowlist (`v5.0.0-15.2.5` Level 3, `v5.0.0-13.2.4` Level 2).
- **Issue Card chuẩn hóa từ Góp ý 2:**
  - **Title:** Giao tiếp dịch vụ nội bộ tại `POST /internal/documents/{docId}/preview-ready` dùng khóa API tĩnh dùng chung có đặc quyền rộng.
  - **Principle:** `Zero Trust` cùng `Least Privilege`.
  - **Category:** `A02:2025` — Security Misconfiguration (kèm nguy cơ leo thang phạm vi quyền thuộc `A01:2025` — Broken Access Control).
  - **Risk:**
    - Nếu kẻ tấn công khai thác được một lỗ hổng xử lý ảnh trên `Thumbnail Worker` và đọc được biến môi trường chứa `INTERNAL_API_KEY`, chúng có thể sử dụng khóa tĩnh không hết hạn này để gọi toàn bộ các endpoint quản trị nhạy cảm khác dưới nhánh `/internal/*`.
    - Do khóa được dùng chung cho nhiều dịch vụ nền, nhật ký hệ thống không phân biệt được dịch vụ nào đã thực hiện lệnh gọi trái phép và việc thay khóa khẩn cấp dễ làm gián đoạn hàng loạt dịch vụ khác.
  - **Fix:**
    - Loại bỏ `INTERNAL_API_KEY` tĩnh dùng chung và chuyển sang cơ chế xác thực riêng cho từng dịch vụ backend bằng chứng chỉ **mTLS** *(Mutual TLS — xác thực chứng chỉ số hai chiều giữa dịch vụ gọi và dịch vụ nhận)* hoặc token dịch vụ ngắn hạn gắn với tài khoản dịch vụ riêng của `Thumbnail Worker` (`v5.0.0-13.2.1` Level 2).
    - Tài liệu hóa rõ phạm vi quyền của `Thumbnail Worker` chỉ được phép gọi duy nhất `POST /internal/documents/{docId}/preview-ready` và thực thi kiểm tra phạm vi quyền này trên tầng dịch vụ của `DocShare API` (`v5.0.0-8.1.1` Level 1, `v5.0.0-8.3.1` Level 1).

</details>

### Tài liệu tham khảo

- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html)
- [CISA Secure by Design](https://www.cisa.gov/securebydesign)
- [OWASP Top 10:2025](https://owasp.org/Top10/2025/)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
- [OWASP Developer Guide](https://devguide.owasp.org/)

# Kiểm soát truy cập

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Xác thực (**Authentication**) giúp server biết rõ bạn là ai, còn kiểm soát truy cập (**Authorization**) quyết định chính xác nút chức năng nào bạn được gọi và dòng dữ liệu nào bạn được phép chạm vào.
- **Kiểm soát truy cập (Access Control / Authorization)** là cơ chế thực thi chính sách bảo mật phía server nhằm bảo đảm mỗi chủ thể (người dùng hoặc dịch vụ) chỉ được thực hiện đúng hành động và truy xuất đúng bản ghi nằm trong phạm vi quyền hạn được cấp.
- **Phân tách dứt khoát hai khái niệm nền tảng:**
  - **Authentication *(xác thực danh tính)*:**
    - Trả lời câu hỏi "Ai đang gửi request?" thông qua phiên đăng nhập, Cookie hoặc Token đã xác minh ở chương trước.
  - **Authorization *(phân quyền truy cập)*:**
    - Trả lời câu hỏi "Chủ thể đã xác thực này có được phép thực hiện hành động X trên bản ghi Y thuộc tổ chức Z hay không?".
    - Một request vượt qua bước đăng nhập hợp lệ vẫn có thể vi phạm nghiêm trọng chính sách phân quyền nếu backend bỏ quên bước đối chiếu này.
- **Ba dạng vi phạm kiểm soát truy cập phổ biến nhất:**
  - **Horizontal Privilege Escalation *(vượt quyền ngang — BOLA / IDOR)*:**
    - **BOLA** *(Broken Object Level Authorization — lỗi phân quyền mức đối tượng)*, hay còn gọi là **IDOR** *(Insecure Direct Object Reference — tham chiếu trực tiếp đối tượng không an toàn)*, xảy ra khi tài khoản ở cùng cấp bậc quyền đọc hoặc sửa đổi bản ghi thuộc về người dùng khác.
  - **Vertical Privilege Escalation *(vượt quyền dọc — BFLA)*:**
    - **BFLA** *(Broken Function Level Authorization — lỗi phân quyền mức chức năng)* xảy ra khi tài khoản có đặc quyền thấp (như vai trò `member`) thực thi được chức năng chỉ dành cho vai trò cao hơn (như `admin`) như xóa tài khoản hoặc xuất toàn bộ dữ liệu hệ thống.
  - **Cross-Tenant Data Leakage *(rò rỉ dữ liệu xuyên khách hàng)*:**
    - Trong ứng dụng SaaS **multi-tenant** *(đa khách hàng — nhiều doanh nghiệp dùng chung một hạ tầng ứng dụng và cơ sở dữ liệu)*, tài khoản thuộc `tenant-a` truy xuất hoặc sửa đổi được dữ liệu nằm trong phạm vi của `tenant-b` do backend thiếu bước ràng buộc định danh khách hàng.
- **Ví dụ thực tế nhanh:**
  - Alice (tài khoản `member` của `tenant-a`) đăng nhập hợp lệ và mở đơn hàng của mình qua `GET /api/orders/ord-1001`.
  - Alice đổi mã đơn hàng trên đường dẫn thành `GET /api/orders/ord-2001` (đơn hàng của Bob ở `tenant-b`), server vẫn trả về `200 OK` kèm đầy đủ tổng tiền và chi tiết đơn hàng của Bob chỉ vì câu truy vấn chỉ lọc theo mã `ord-2001` mà không kiểm tra chủ sở hữu cùng tổ chức.
- **Tác động thực tế khi làm sai:**
  - Rò rỉ hàng loạt hồ sơ khách hàng, hóa đơn, tài liệu mật giữa các tài khoản hoặc giữa các doanh nghiệp dùng chung nền tảng SaaS chỉ bằng vài lệnh gọi API thông thường.
  - Sửa đổi, xóa sạch dữ liệu nghiệp vụ hoặc chiếm quyền quản trị hệ thống mà không cần vượt qua cơ chế đăng nhập.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A01:2025` — Broken Access Control, nơi nhóm rủi ro SSRF `CWE-918` cũng được gộp chung do cùng bản chất vượt ranh giới truy cập tài nguyên và sẽ phân tích riêng ở bài tiếp theo), `OWASP API Security Top 10:2023` (`API1:2023` — BOLA, `API5:2023` — BFLA), `OWASP ASVS 5.0` (`V8.1.1`, `V8.2.1`–`V8.2.3`, `V8.3.1`–`V8.3.3`, `V8.4.1`, `V8.4.2`), `CWE-639` (Authorization Bypass Through User-Controlled Key), `CWE-862` (Missing Authorization), `CWE-863` (Incorrect Authorization).

## 2. Cơ chế hoạt động

### 2.1 Nguyên tắc Deny-by-Default

- **Vấn đề cần giải quyết:**
  - Trong quá trình phát triển phần mềm, lập trình viên liên tục bổ sung endpoint mới hoặc đổi cấu trúc route.
  - Nếu hệ thống thiết kế theo hướng **Allow-by-Default** *(cho phép mặc định rồi liệt kê danh sách đen các đường dẫn cần chặn)*, chỉ một lần quên thêm route mới vào danh sách bảo vệ sẽ mở toang chức năng nhạy cảm cho mọi tài khoản.
- **Cách hoạt động từng bước:**
  - Áp dụng **Deny-by-Default** *(từ chối mặc định)*: mọi request gửi tới mọi endpoint đều bị chặn ngay từ đầu với mã `403 Forbidden`, trừ khi tồn tại quy tắc cho phép tường minh (**explicit allow**) khớp với quyền chủ thể đang nắm giữ.
  - Kết hợp nguyên tắc **Least Privilege** *(đặc quyền tối thiểu — mỗi vai trò, tài khoản dịch vụ hoặc phiên người dùng chỉ được cấp tập quyền nhỏ nhất đủ để hoàn thành tác vụ nghiệp vụ, không gộp quyền đọc thường với quyền xóa hay quản trị vào chung một nhóm mặc định)*.
- **Ví dụ minh họa cụ thể:**
  - Giả sử đội phát triển vừa thêm endpoint xuất báo cáo doanh thu `POST /api/reports/export` nhưng quên khai báo quyền yêu cầu cho route này.
  - **Dưới cơ chế Allow-by-Default (lỗi thiết kế):**
    - Middleware kiểm tra danh sách route cần khóa không thấy `/api/reports/export`, nên tự động cho request đi tiếp.
    - Tài khoản `member` gọi `POST /api/reports/export` nhận ngay `200 OK` kèm tệp báo cáo doanh thu toàn công ty.
  - **Dưới cơ chế Deny-by-Default (thiết kế đúng):**
    - Bộ kiểm tra trung tâm tra bảng quyền cho route `POST /api/reports/export`, không thấy quy tắc cho phép nào khớp nên chặn ngay lập tức và trả `403 Forbidden` cho tới khi lập trình viên khai báo rõ quyền bắt buộc (ví dụ `reports:export:tenant`).

### 2.2 Mô hình RBAC

- **Vấn đề cần giải quyết:**
  - Gán quyền trực tiếp cho từng tài khoản cá nhân rất dễ sót quyền khi nhân sự chuyển phòng ban hoặc nghỉ việc.
  - Kiểm tra cứng tên vai trò (`role === "admin"`) rải rác khắp mã nguồn khiến mỗi lần tách thêm vai trò mới (như `support` hay `auditor`) phải sửa đồng loạt hàng chục hàm xử lý và dễ bỏ sót kiểm tra.
- **Cách hoạt động từng bước:**
  - **RBAC** *(Role-Based Access Control — kiểm soát truy cập dựa trên vai trò)* phân tách người dùng khỏi quyền thông qua tầng trung gian là vai trò: `User → Role → Permission`.
  - Định nghĩa danh sách **atomic permissions** *(quyền nguyên tử — quyền nhỏ nhất mô tả đúng 1 hành động trên 1 loại tài nguyên cụ thể như `orders:read:own`, `orders:list:tenant`, `users:delete:tenant`)*.
  - Ánh xạ từng vai trò sang tập quyền nguyên tử cố định, còn mã nguồn ứng dụng chỉ kiểm tra chủ thể có nắm quyền cụ thể hay không thay vì so sánh chuỗi tên vai trò.
  - **Giới hạn của RBAC thuần:**
    - RBAC chặn tốt vượt quyền mức chức năng (BFLA), nhưng không tự quyết định được quyền ở mức từng bản ghi cụ thể (ví dụ biết Alice có quyền `orders:read:own`, nhưng không tự trả lời được đơn hàng `ord-2001` có phải của Alice hay không).
    - Khi nghiệp vụ phát sinh nhiều ngoại lệ theo phòng ban, chi nhánh hoặc hạn mức duyệt, việc tạo thêm vai trò cho từng tổ hợp sẽ gây ra **role explosion** *(bùng nổ vai trò — số lượng vai trò phình to khó quản lý như `sales_hn_tier1_approver`, `sales_hcm_tier2_readonly`, làm tăng nguy cơ gán nhầm quyền)*.
- **Ví dụ minh họa cụ thể:**
  - Bảng ánh xạ `role → atomic permissions` dạng JSON thực tế cho hai vai trò `member` và `admin`:

  ```json
  {
    "member": [
      "orders:read:own",
      "orders:list:own"
    ],
    "admin": [
      "orders:read:own",
      "orders:read:tenant",
      "orders:list:tenant",
      "users:delete:tenant"
    ]
  }
  ```

  - Khi Alice (`role: "member"`) gửi `DELETE /api/admin/users/u-bob`, hệ thống tra tập quyền của `member` không thấy `"users:delete:tenant"` nên chặn lại ngay với mã `403 Forbidden`.

### 2.3 Mô hình ABAC

- **Vấn đề cần giải quyết:**
  - RBAC thuần không đánh giá được các điều kiện ngữ cảnh động tại thời điểm request diễn ra, chẳng hạn chủ sở hữu thực sự của bản ghi, trạng thái hóa đơn (`draft` hay `locked`), định danh khách hàng multi-tenant hoặc phiên đã xác thực MFA hay chưa.
- **Cách hoạt động từng bước:**
  - **ABAC** *(Attribute-Based Access Control — kiểm soát truy cập dựa trên thuộc tính)* trả về quyết định `Allow` hoặc `Deny` bằng cách đánh giá biểu thức chính sách trên bốn nhóm thuộc tính ngữ cảnh:
    - **Subject attributes *(thuộc tính chủ thể)*:**
      - `userId`, `tenantId`, `department`, `clearanceLevel`, trạng thái xác thực MFA.
    - **Resource attributes *(thuộc tính tài nguyên)*:**
      - `ownerId`, `tenantId`, `classification`, trạng thái bản ghi (`draft`, `locked`, `archived`).
    - **Action attributes *(thuộc tính hành động)*:**
      - `read`, `update`, `delete`, `approve`.
    - **Environment attributes *(thuộc tính môi trường)*:**
      - Thời điểm truy cập, địa chỉ IP nội bộ, trạng thái thiết bị.
  - Ở hệ thống quy mô lớn, quy tắc ABAC thường được tách khỏi mã nghiệp vụ bằng ngôn ngữ chính sách như **Cedar** (Amazon Verified Permissions) hoặc **Rego** (Open Policy Agent).
- **Ví dụ minh họa cụ thể:**
  - Giả sử chính sách yêu cầu chỉ cho phép chỉnh sửa đơn hàng thuộc cùng tổ chức, đúng chủ sở hữu, đơn hàng đang ở trạng thái nháp và phiên đăng nhập đã xác thực MFA:

  ```text
  ALLOW WHEN
    action.name == "orders:update"
    AND subject.tenantId == resource.tenantId
    AND resource.ownerId == subject.userId
    AND resource.status == "draft"
    AND environment.mfaVerified == true
  ```

  - Khi Alice (`subject.userId = "u-alice"`, `subject.tenantId = "tenant-a"`) gửi yêu cầu sửa đơn hàng `ord-2001` (`resource.ownerId = "u-bob"`, `resource.tenantId = "tenant-b"`), cả điều kiện `subject.tenantId == resource.tenantId` lẫn `resource.ownerId == subject.userId` đều trả về `false`, nên hệ thống trả quyết định `Deny`.

### 2.4 Mô hình ReBAC

- **Vấn đề cần giải quyết:**
  - Các hệ thống cộng tác nhiều tầng (Workspace → Project → Folder → File) cho phép chia sẻ chéo tài nguyên linh hoạt giữa người dùng và nhóm.
  - Biểu diễn chuỗi quyền kế thừa nhiều bậc bằng RBAC hoặc ABAC đơn thuần sẽ làm quy tắc phân quyền cồng kềnh và khó duy trì.
- **Cách hoạt động từng bước:**
  - **ReBAC** *(Relationship-Based Access Control — kiểm soát truy cập dựa trên đồ thị quan hệ)* xác định quyền dựa trên chuỗi liên kết giữa chủ thể với đối tượng và giữa các đối tượng với nhau, tiêu biểu qua thiết kế **Google Zanzibar** cùng triển khai mã nguồn mở **OpenFGA** (dự án CNCF).
  - Mọi mối quan hệ được lưu dưới dạng bộ ba (**Relationship Tuples**) theo khuôn `(user, relation, object)`.
  - Khi nhận yêu cầu kiểm tra quyền, bộ máy ReBAC duyệt đồ thị quan hệ theo mô hình kế thừa đã khai báo để suy diễn tự động chủ thể có quyền hay không.
- **Ví dụ minh họa cụ thể:**
  - Cơ sở dữ liệu quan hệ lưu hai tuple sau:

  ```text
  (user:alice, editor, folder:q4)
  (folder:q4, parent, doc:budget)
  ```

  - Quy tắc kế thừa định nghĩa rằng mọi `editor` của thư mục `parent` đều tự động sở hữu quyền `viewer` trên tài liệu con bên trong.
  - Khi Alice yêu cầu xem `doc:budget`, ứng dụng hỏi bộ máy ReBAC `check(user:alice, viewer, doc:budget)`.
  - Bộ máy lần theo quan hệ `parent` từ `doc:budget` lên `folder:q4`, thấy `user:alice` đang là `editor` của `folder:q4`, từ đó suy ra quyền `viewer` hợp lệ mà không cần gán quyền trực tiếp lên từng tài liệu lẻ.

### 2.5 Ranh giới thực thi quyền

- **Vấn đề cần giải quyết:**
  - Nhiều ứng dụng đặt logic phân quyền sai vị trí (chỉ ẩn nút trên trình duyệt hoặc tin tham số `tenantId`, `role` do client gửi lên), chỉ kiểm tra quyền ở lớp API mà quên ràng buộc ở câu truy vấn cơ sở dữ liệu, hoặc để dịch vụ trung gian gọi dịch vụ hạ lưu bằng đặc quyền rộng của chính nó thay vì kiểm tra quyền của người dùng gốc.
- **Cách hoạt động từng bước:**
  - Tách biệt hai thành phần logic tại tầng dịch vụ tin cậy phía server:
    - **Policy Enforcement Point (PEP)** *(điểm chốt thực thi chính sách — lớp chặn tập trung đặt ngay trước mọi hàm xử lý nghiệp vụ ở tầng API và tầng truy xuất dữ liệu để từ chối mọi request không đạt điều kiện)*.
    - **Policy Decision Point (PDP)** *(điểm ra quyết định chính sách — thành phần đánh giá quy tắc phân quyền thuần túy dựa trên ngữ cảnh chủ thể đã xác minh phía server `principal`, hành động yêu cầu cùng siêu dữ liệu tài nguyên, trả về rõ ràng `Allow` hoặc `Deny`)*.
  - Tuyệt đối không tin dữ liệu phân quyền do client truyền kèm (`tenantId`, `role`, `isAdmin`) vì client hoàn toàn có thể sửa mọi gói tin đi qua mạng.
  - Đảm bảo thay đổi vai trò hoặc thu hồi quyền có hiệu lực tức thì tại điểm đánh giá bằng cách tra kho phiên phía server, hoặc nếu dùng token tự chứa (JWT) thì giữ thời hạn sống ngắn kết hợp kiểm tra trạng thái quyền cho các thao tác nhạy cảm.
  - Trong kiến trúc microservice, dịch vụ gọi kế tiếp phải kiểm tra quyền dựa trên danh tính chủ thể gốc khởi phát request chứ không dựa vào quyền rộng của tài khoản dịch vụ trung gian nhằm tránh lỗi **Confused Deputy** *(lỗi dịch vụ trung gian có đặc quyền cao bị người dùng quyền thấp lợi dụng để thực thi hành động vượt quá phạm vi quyền của chính người dùng đó)*.
  - Ở tầng cơ sở dữ liệu, kết hợp câu truy vấn lọc chặt chủ sở hữu với **Row-Level Security (RLS)** *(bảo mật ở mức dòng dữ liệu — cơ chế của PostgreSQL tự động gắn thêm điều kiện lọc vào từng dòng của bảng theo ngữ cảnh khách hàng đang chạy, đóng vai trò lớp bảo vệ dự phòng ngay cả khi câu SQL trong code ứng dụng vô tình thiếu mệnh đề lọc)*.
- **Ví dụ minh họa cụ thể:**
  - Đối chiếu trực tiếp hai câu truy vấn SQL khi Alice (`u-alice`, `tenant-a`) gửi `GET /api/orders/ord-2001`:
  - **Câu truy vấn lỗi (chỉ lọc theo ID từ client):**

  ```sql
  SELECT id, owner_id, tenant_id, total_cents, item
  FROM orders
  WHERE id = $1;
  ```

  - Với `$1 = 'ord-2001'`, database trả thẳng bản ghi đơn hàng của Bob ở `tenant-b`.
  - **Câu truy vấn an toàn (ràng buộc đồng thời chủ sở hữu cùng tổ chức từ `principal`):**

  ```sql
  SELECT id, owner_id, tenant_id, total_cents, item
  FROM orders
  WHERE id = $1 AND owner_id = $2 AND tenant_id = $3;
  ```

  - Với `$1 = 'ord-2001'`, `$2 = 'u-alice'`, `$3 = 'tenant-a'`, database trả về `0` dòng và API phản hồi đồng nhất `404 Not Found`.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Client)"]
        Client["Client / Browser<br/>(Untrusted Request)"]
    end

    subgraph Edge["Trust Boundary 1: Edge"]
        GW["API Gateway<br/>(Normalize Path + Allowlisted Methods)"]
    end

    subgraph AppZone["Trust Boundary 2: Trusted App Zone"]
        Auth["Auth Middleware<br/>(Resolve Immutable Principal)"]
        PEP["Function-Level PEP<br/>(Deny-by-Default Permission Check)"]
        Repo["Object & Tenant Scoped Repository<br/>(Filter id + ownerId + tenantId)"]
    end

    subgraph DataZone["Trust Boundary 3: Isolated Data"]
        DB["PostgreSQL<br/>(Parameterized WHERE + RLS Policy)"]
    end

    Client -->|"1. HTTPS Request + Token"| GW
    GW --x|"405 Method Not Allowed"| Client
    GW -->|"2. Normalized Route"| Auth
    Auth --x|"401 Unauthorized"| Client
    Auth -->|"3. Immutable principal"| PEP
    PEP --x|"403 Forbidden (Thiếu quyền chức năng)"| Client
    PEP -->|"4. Authorized Action"| Repo
    Repo --x|"404 Not Found (Không thuộc chủ sở hữu)"| Client
    Repo -->|"5. Scoped Query"| DB

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style GW fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Auth fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style PEP fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Repo fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Ứng dụng thử nghiệm cục bộ tại `http://127.0.0.1:3211` xác thực đúng phiên đăng nhập của người dùng Alice (`userId: "u-alice"`, `tenantId: "tenant-a"`, `role: "member"`, token mẫu `token-alice-member`) nhưng mắc đồng thời ba lỗi phân quyền:
    - Endpoint `GET /api/orders/:id` chỉ tra cứu đơn hàng theo tham số `:id` mà không kiểm tra `ownerId` cùng `tenantId`.
    - Endpoint `GET /api/tenants/orders` tin trực tiếp tham số `tenantId` trên query string do client truyền lên.
    - Endpoint `DELETE /api/admin/users/:id` chỉ gọi bước xác thực đăng nhập, bỏ quên bước kiểm tra quyền quản trị `users:delete:tenant`.
- **Trình tự kiểm chứng minh họa trên môi trường cục bộ (`127.0.0.1:3211`):**
  1. **Kiểm chứng BOLA / IDOR (`API1:2023`, `CWE-639`):**
     - Alice đọc đơn hàng hợp lệ của mình (`ord-1001`), sau đó đổi mã đơn hàng sang `ord-2001` thuộc về Bob ở `tenant-b`:

     ```bash
     curl -i http://127.0.0.1:3211/api/orders/ord-2001 \
       -H "Authorization: Bearer token-alice-member"
     ```

     - Vì máy chủ lỗi không đối chiếu `order.ownerId === principal.userId` cùng `order.tenantId === principal.tenantId`, phản hồi trả về `200 OK` kèm toàn bộ thông tin đơn hàng của Bob.
  2. **Kiểm chứng BFLA (`API5:2023`, `CWE-862`):**
     - Với cùng token tài khoản thường `role: "member"`, Alice gọi trực tiếp endpoint quản trị xóa người dùng:

     ```bash
     curl -i -X DELETE http://127.0.0.1:3211/api/admin/users/u-bob \
       -H "Authorization: Bearer token-alice-member"
     ```

     - Máy chủ chỉ kiểm tra token có hợp lệ hay không rồi thực thi lệnh xóa ngay lập tức và trả `200 OK`.
     - Trong các ứng dụng thực tế bật middleware chuyển đổi phương thức (như `X-HTTP-Method-Override: DELETE` hoặc `_method=DELETE`) hay chỉ gắn kiểm tra quyền lên phương thức `POST` mà quên `PUT`/`DELETE`, request đổi phương thức HTTP cũng kích hoạt lỗi BFLA tương tự.
  3. **Kiểm chứng Cross-Tenant Data Leakage (`ASVS 5.0 V8.4.1`, `CWE-863`):**
     - Alice thuộc `tenant-a` thay đổi tham số `tenantId` trên query string sang `tenant-b`:

     ```bash
     curl -i "http://127.0.0.1:3211/api/tenants/orders?tenantId=tenant-b" \
       -H "Authorization: Bearer token-alice-member"
     ```

     - Máy chủ lỗi lọc danh sách đơn hàng bằng `url.searchParams.get("tenantId")` thay vì `principal.tenantId`, dẫn tới trả về toàn bộ danh sách đơn hàng của tổ chức `tenant-b`.
- **Vì sao cách chặn sơ sài vẫn bị vượt qua:**
  - **Dùng `UUIDv4` thay ID số tuần tự không khắc phục được BOLA:**
    - Đổi `ord-1001` sang chuỗi ngẫu nhiên như `9f2d7c4a-5b1e-4d8a-9c31-7a6e1b2c3d4e` chỉ ngăn dò quét tuần tự, hoàn toàn không phải cơ chế kiểm soát truy cập.
    - Định danh UUID vẫn thường xuyên lộ qua đường dẫn chia sẻ, lịch sử trình duyệt, header `Referer`, access log của proxy, công cụ giám sát lỗi, phản hồi API lân cận hoặc thông điệp WebSocket.
    - Một khi chuỗi UUID bị biết, endpoint thiếu kiểm tra ownership vẫn trả dữ liệu trái phép.
  - **Ẩn nút chức năng trên giao diện Frontend:**
    - Việc không hiển thị nút xóa tài khoản trên React/Vue cho tài khoản `member` chỉ tác động lên lớp trình diễn trình duyệt.
    - Client vẫn có thể gửi request trực tiếp tới API backend bằng `curl` hoặc công cụ kiểm thử HTTP.
  - **Chặn đường dẫn bằng quy tắc chuỗi lỏng tại Reverse Proxy hoặc Gateway:**
    - Nếu proxy cấu hình chặn chính xác tiền tố `/api/admin` phân biệt chữ hoa chữ thường trong khi ứng dụng backend khớp đường dẫn không phân biệt hoa thường (`/api/ADMIN/users/u-bob`), bỏ qua dấu gạch chéo cuối (`/api/admin/`), hoặc chuẩn hóa khác biệt các đoạn đường dẫn tương đối (`/api/v1/../admin/users/u-bob`), request vẫn đi qua lớp biên tới thẳng trình xử lý backend thiếu kiểm tra quyền.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa (Node.js ESM — chạy cục bộ tại `127.0.0.1:3211`, mã nguồn môi trường Docker đầy đủ nằm ở Lab 01 trong [09_labs.md](09_labs.md)):**

```javascript
import http from "node:http";

const SESSIONS = new Map([
  ["token-alice-member", { userId: "u-alice", tenantId: "tenant-a", role: "member" }],
  ["token-carol-admin", { userId: "u-carol", tenantId: "tenant-a", role: "admin" }],
  ["token-bob-member", { userId: "u-bob", tenantId: "tenant-b", role: "member" }]
]);
const users = new Map([
  ["u-alice", { id: "u-alice", tenantId: "tenant-a", role: "member" }],
  ["u-carol", { id: "u-carol", tenantId: "tenant-a", role: "admin" }],
  ["u-bob", { id: "u-bob", tenantId: "tenant-b", role: "member" }]
]);
const orders = new Map([
  ["ord-1001", { id: "ord-1001", ownerId: "u-alice", tenantId: "tenant-a", totalCents: 4900 }],
  ["ord-1002", { id: "ord-1002", ownerId: "u-carol", tenantId: "tenant-a", totalCents: 19900 }],
  ["ord-2001", { id: "ord-2001", ownerId: "u-bob", tenantId: "tenant-b", totalCents: 89900 }]
]);

const sendJson = (res, status, data) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
};

const server = http.createServer((req, res) => {
  const auth = req.headers.authorization || "";
  const user = auth.startsWith("Bearer ") ? SESSIONS.get(auth.slice(7).trim()) : null;
  if (!user) return sendJson(res, 401, { error: "Unauthorized" });
  const url = new URL(req.url || "/", "http://127.0.0.1:3211");

  // Lỗi 1 (BOLA / IDOR): Chỉ tra cứu đơn hàng theo :id, bỏ qua ownerId và tenantId
  const orderMatch = url.pathname.match(/^\/api\/orders\/([^/]+)$/);
  if (req.method === "GET" && orderMatch) {
    const order = orders.get(orderMatch[1]);
    return order ? sendJson(res, 200, order) : sendJson(res, 404, { error: "Order not found" });
  }
  // Lỗi 2 (Cross-Tenant Leakage): Tin giá trị tenantId từ query string do client gửi lên
  if (req.method === "GET" && url.pathname === "/api/tenants/orders") {
    const tenantId = url.searchParams.get("tenantId") || user.tenantId;
    const items = [...orders.values()].filter((o) => o.tenantId === tenantId);
    return sendJson(res, 200, { tenantId, orders: items });
  }
  // Lỗi 3 (BFLA): Chỉ kiểm tra đã đăng nhập, quên kiểm tra quyền admin và ranh giới tenant
  const userMatch = url.pathname.match(/^\/api\/admin\/users\/([^/]+)$/);
  if (req.method === "DELETE" && userMatch) {
    if (!users.has(userMatch[1])) return sendJson(res, 404, { error: "User not found" });
    users.delete(userMatch[1]);
    return sendJson(res, 200, { deletedUserId: userMatch[1] });
  }
  return sendJson(res, 404, { error: "Not found" });
});
server.listen(3211, "127.0.0.1", () => console.log("Vulnerable demo on http://127.0.0.1:3211"));
```

- **Giải thích từng điểm gây lỗi:**
  - **Lỗi 1 (BOLA / IDOR):**
    - Tại route `GET /api/orders/:id`, dòng `orders.get(orderMatch[1])` truy xuất thẳng bản ghi theo mã do client gửi lên mà không kiểm tra đơn hàng có thuộc `user.userId` cùng `user.tenantId` hay không.
  - **Lỗi 2 (Cross-Tenant Leakage):**
    - Tại route `GET /api/tenants/orders`, dòng `url.searchParams.get("tenantId")` cho phép client tự truyền mã khách hàng khác để đọc toàn bộ đơn hàng vượt ranh giới tenant.
  - **Lỗi 3 (BFLA):**
    - Tại route `DELETE /api/admin/users/:id`, hàm xử lý chỉ dựa vào bước xác thực token phía trên mà không kiểm tra quyền xóa tài khoản lẫn ranh giới tổ chức của mục tiêu bị xóa.

## 5. Code đã vá

- **Phiên bản an toàn (Node.js ESM — chạy cục bộ tại `127.0.0.1:3211`):**

```javascript
import http from "node:http";
import crypto from "node:crypto";

// Vá 1: Bảng quyền tĩnh Deny-by-Default (vai trò chỉ được làm đúng hành động liệt kê tường minh)
const ROLE_PERMISSIONS = new Map([
  ["member", new Set(["orders:read:own", "orders:list:own"])],
  ["admin", new Set(["orders:read:own", "orders:read:tenant", "orders:list:tenant", "users:delete:tenant"])]
]);
const SESSIONS = new Map([
  ["token-alice-member", { userId: "u-alice", tenantId: "tenant-a", role: "member" }],
  ["token-carol-admin", { userId: "u-carol", tenantId: "tenant-a", role: "admin" }],
  ["token-bob-member", { userId: "u-bob", tenantId: "tenant-b", role: "member" }]
]);
const users = new Map([
  ["u-alice", { id: "u-alice", tenantId: "tenant-a", role: "member" }],
  ["u-carol", { id: "u-carol", tenantId: "tenant-a", role: "admin" }],
  ["u-bob", { id: "u-bob", tenantId: "tenant-b", role: "member" }]
]);
const orders = new Map([
  ["ord-1001", { id: "ord-1001", ownerId: "u-alice", tenantId: "tenant-a", totalCents: 4900 }],
  ["ord-1002", { id: "ord-1002", ownerId: "u-carol", tenantId: "tenant-a", totalCents: 19900 }],
  ["ord-2001", { id: "ord-2001", ownerId: "u-bob", tenantId: "tenant-b", totalCents: 89900 }]
]);
const sendJson = (res, status, data, extra = {}) => {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra });
  res.end(JSON.stringify(data));
};

// Vá 2: Sinh principal bất biến từ kho phiên phía server bằng timingSafeEqual
function authenticate(req) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  let matched = null;
  for (const [stored, session] of SESSIONS) {
    const [a, b] = [Buffer.from(token), Buffer.from(stored)];
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) matched = Object.freeze({ ...session });
  }
  return matched;
}
const hasPerm = (p, perm) => Boolean(ROLE_PERMISSIONS.get(p.role)?.has(perm));

// Vá 3: Đánh giá ownership + ranh giới tenant (SQL tương đương cho member:
//   SELECT id, owner_id, tenant_id, total_cents FROM orders WHERE id = $1 AND owner_id = $2 AND tenant_id = $3)
function canAccessOrder(principal, order) {
  if (!order || order.tenantId !== principal.tenantId) return false;
  return hasPerm(principal, "orders:read:tenant") || (hasPerm(principal, "orders:read:own") && order.ownerId === principal.userId);
}

const server = http.createServer((req, res) => {
  // Vá 4: Chặn method override header, khóa quyền từng route và trả đồng nhất 404/403
  if (req.headers["x-http-method-override"] || req.headers["x-method-override"]) return sendJson(res, 400, { error: "Method override not allowed" });
  const principal = authenticate(req);
  if (!principal) return sendJson(res, 401, { error: "Unauthorized" });
  const pathname = new URL(req.url || "/", "http://127.0.0.1:3211").pathname.replace(/\/+$/, "") || "/";
  const orderMatch = pathname.match(/^\/api\/orders\/([a-zA-Z0-9-]+)$/);
  if (orderMatch) {
    if (req.method !== "GET") return sendJson(res, 405, { error: "Method not allowed" }, { Allow: "GET" });
    if (!hasPerm(principal, "orders:read:own") && !hasPerm(principal, "orders:read:tenant")) return sendJson(res, 403, { error: "Forbidden" });
    const order = orders.get(orderMatch[1]);
    return canAccessOrder(principal, order) ? sendJson(res, 200, order) : sendJson(res, 404, { error: "Order not found" });
  }
  if (pathname === "/api/tenants/orders") {
    if (req.method !== "GET") return sendJson(res, 405, { error: "Method not allowed" }, { Allow: "GET" });
    if (!hasPerm(principal, "orders:list:own") && !hasPerm(principal, "orders:list:tenant")) return sendJson(res, 403, { error: "Forbidden" });
    return sendJson(res, 200, { tenantId: principal.tenantId, orders: [...orders.values()].filter((o) => canAccessOrder(principal, o)) });
  }
  const userMatch = pathname.match(/^\/api\/admin\/users\/([a-zA-Z0-9-]+)$/);
  if (userMatch) {
    if (req.method !== "DELETE") return sendJson(res, 405, { error: "Method not allowed" }, { Allow: "DELETE" });
    if (!hasPerm(principal, "users:delete:tenant")) return sendJson(res, 403, { error: "Forbidden" });
    const target = users.get(userMatch[1]);
    if (!target || target.tenantId !== principal.tenantId) return sendJson(res, 404, { error: "User not found" });
    if (target.id === principal.userId) return sendJson(res, 400, { error: "Cannot delete active admin" });
    users.delete(target.id);
    return sendJson(res, 200, { deletedUserId: target.id });
  }
  return sendJson(res, 404, { error: "Not found" });
});
server.listen(3211, "127.0.0.1", () => console.log("Hardened demo on http://127.0.0.1:3211"));
```

- **Giải thích thay đổi:**
  - **Vá 1 (Deny-by-Default với `ROLE_PERMISSIONS`):**
    - Định nghĩa bảng quyền nguyên tử bằng `Map` và kiểm tra qua `hasPerm`, đảm bảo tài khoản chỉ thực hiện được đúng hành động đã khai báo tường minh và nhận `403 Forbidden` cho mọi quyền thiếu.
  - **Vá 2 (`principal` bất biến từ kho phiên phía server):**
    - Hàm `authenticate` so khớp token bằng `crypto.timingSafeEqual` và trả về đối tượng `principal` khóa cứng bằng `Object.freeze`, không bao giờ nhận `role` hay `tenantId` từ request do client gửi.
  - **Vá 3 (Kiểm tra ownership cùng ranh giới tenant qua `canAccessOrder`):**
    - Ép đối chiếu đồng thời `tenantId` và `ownerId` ngay ở lớp truy xuất (tương ứng truy vấn SQL `WHERE id = $1 AND owner_id = $2 AND tenant_id = $3`), đồng thời bỏ qua hoàn toàn tham số `tenantId` trên query string của `/api/tenants/orders`.
  - **Vá 4 (Chặn bypass phương thức cùng chống dò bản ghi):**
    - Từ chối header `X-HTTP-Method-Override` và `X-Method-Override`, chuẩn hóa dấu `/` cuối đường dẫn, trả `405 Method Not Allowed` kèm header `Allow` khi gửi sai phương thức.
    - Trả đồng nhất `404 Not Found` khi đơn hàng hoặc tài khoản mục tiêu không tồn tại hoặc nằm ngoài phạm vi sở hữu/tổ chức để chống dò mã bản ghi, đồng thời khóa chặt quyền `DELETE /api/admin/users/:id` trong cùng `principal.tenantId`.

## 6. Phòng thủ đa lớp

- **Tầng Code:**
  - Áp dụng điểm thực thi phân quyền tập trung (Centralized PEP) kết hợp tách riêng logic quyết định quyền (Policy-as-Code bằng Cedar, OPA hoặc OpenFGA cho mô hình ReBAC phức tạp) theo nguyên tắc Deny-by-Default.
  - Kết hợp kiểm soát truy cập ở tầng ứng dụng với **PostgreSQL Row-Level Security (RLS)** tại tầng cơ sở dữ liệu để kể cả khi lập trình viên quên mệnh đề `WHERE tenant_id = $2`, database vẫn tự động lọc dòng dữ liệu theo biến ngữ cảnh phiên:

  ```sql
  ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
  ALTER TABLE orders FORCE ROW LEVEL SECURITY;

  CREATE POLICY orders_tenant_isolation ON orders
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));
  ```

- **Tầng Edge:**
  - Triển khai tầng xác thực cùng ủy quyền biên tại [Amazon API Gateway](../../../aws/output/api_gateway/01_tong_quan.md) (Lambda Authorizer kết hợp Amazon Verified Permissions hoặc JWT Authorizer) đi cùng [AWS WAF](../../../aws/output/waf/01_tong_quan.md) để chặn request chưa xác thực hoặc gọi phương thức HTTP nằm ngoài định nghĩa OpenAPI.
  - Chuẩn hóa đường dẫn URL (canonicalization) thống nhất giữa tầng Edge/Proxy và tầng ứng dụng backend, tránh sai lệch xử lý chữ hoa/chữ thường, dấu `/` cuối hay đoạn `..`.
- **Tầng Hạ tầng:**
  - Phân tách mức độ cô lập dữ liệu theo độ nhạy cảm của hệ thống đa khách hàng (từ mô hình Pool kèm RLS trên [Amazon Aurora](../../../aws/output/aurora/01_tong_quan.md) cho tới mô hình Bridge tách schema riêng hoặc Silo tách database riêng cho khách hàng yêu cầu tuân thủ nghiêm ngặt).
  - Áp dụng nguyên tắc đặc quyền tối thiểu cho tài khoản kết nối cơ sở dữ liệu: tài khoản ứng dụng tuyệt đối không được cấp quyền `SUPERUSER` hay thuộc tính `BYPASSRLS` vì PostgreSQL bỏ qua mọi chính sách RLS với hai quyền này.
  - Quản lý danh tính cùng nhóm quyền tập trung qua [Amazon Cognito](../../../aws/output/cognito/01_tong_quan.md) hoặc Identity Provider chuẩn OIDC để đồng bộ thu hồi phiên.
- **Tầng CI/CD:**
  - Xây dựng bộ **Authorization Matrix Integration Tests** chạy tự động trên mỗi Pull Request, duyệt đủ mọi tổ hợp `(unauthenticated, member, tenant_admin) x (endpoint, HTTP method) x (own object, other user object, cross-tenant object)` và bắt buộc xác nhận mã trạng thái trả về (`401`, `403`, `404`, `200`).
  - Thiết lập custom Semgrep rule chặn merge Pull Request khi phát hiện route mới thiếu middleware kiểm tra quyền hoặc câu truy vấn ORM tìm kiếm theo `req.params.id` mà không truyền kèm điều kiện lọc `ownerId` hay `tenantId`.

## 7. Checklist kiểm tra

- **Tài liệu hóa chính sách phân quyền (`ASVS 5.0 V8.1.1`):**
  - Mỗi endpoint và thực thể dữ liệu đều có quy tắc phân quyền mức chức năng cùng mức dữ liệu được ghi nhận rõ theo quyền chủ thể và thuộc tính tài nguyên trước khi viết code.
- **Chặn truy cập chức năng theo Deny-by-Default (`ASVS 5.0 V8.2.1`):**
  - Mọi route, phương thức HTTP (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`) và thao tác quản trị đều từ chối mặc định, chỉ mở cho chủ thể có quyền nguyên tử tương ứng (`API5:2023`).
- **Kiểm tra quyền sở hữu ở mức đối tượng (`ASVS 5.0 V8.2.2`):**
  - Mọi truy vấn đọc, sửa, xóa theo mã định danh do client cung cấp đều ép kiểm tra chủ sở hữu tại tầng repository/SQL, không dựa vào `UUIDv4` làm biện pháp bảo mật thay thế (`API1:2023`, `CWE-639`).
- **Kiểm soát phân quyền ở mức trường dữ liệu (`ASVS 5.0 V8.2.3`):**
  - Kiểm tra quyền đọc và ghi trên từng thuộc tính nhạy cảm (như `role`, `tenantId`, `internalNote`, `approvedPrice`) để ngăn lỗi Broken Object Property Level Authorization (BOPLA).
- **Thực thi phân quyền tập trung tại tầng tin cậy (`ASVS 5.0 V8.3.1`):**
  - Toàn bộ quyết định `Allow`/`Deny` chạy tại tầng service phía server thông qua PEP tập trung, không tin vào ẩn nút trên Frontend, tham số query string hay header do client gửi.
- **Hiệu lực tức thì khi thay đổi quyền (`ASVS 5.0 V8.3.2`, `V8.3.3`):**
  - Việc hạ quyền hoặc thu hồi vai trò có tác dụng ngay (hoặc có cơ chế giám sát/hủy thao tác kèm token sống ngắn), đồng thời các dịch vụ backend hạ lưu kiểm tra quyền theo chủ thể gốc thay vì dùng quyền rộng của dịch vụ trung gian.
- **Cô lập ranh giới đa khách hàng (`ASVS 5.0 V8.4.1`, `V8.4.2`):**
  - Mọi thao tác trong ứng dụng multi-tenant (kể cả tài khoản `tenant_admin`) đều bị khóa chặt trong phạm vi `tenantId` gắn từ phiên xác thực kết hợp PostgreSQL RLS, và giao diện quản trị cấp hệ thống được bảo vệ đa lớp thay vì chỉ dựa vào vị trí mạng.

### Tài liệu tham khảo

- [OWASP Top 10:2025 — A01:2025 Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/)
- [OWASP API Security Top 10:2023 — API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [OWASP API Security Top 10:2023 — API5:2023 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)
- [OWASP ASVS 5.0 — Chapter V8: Authorization](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [PortSwigger Web Security Academy — Access Control Vulnerabilities](https://portswigger.net/web-security/access-control)
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-862 — Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
- [CWE-863 — Incorrect Authorization](https://cwe.mitre.org/data/definitions/863.html)
- [OpenFGA — Authorization Concepts](https://openfga.dev/docs/concepts)
- [PostgreSQL Documentation — Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)

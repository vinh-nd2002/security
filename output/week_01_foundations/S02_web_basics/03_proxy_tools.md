# Công cụ Proxy kiểm thử Web

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Intercepting Proxy là một máy chủ trung gian chạy ngay trên máy kiểm thử (`127.0.0.1:8080`) đứng giữa trình duyệt với ứng dụng web, cho phép kỹ sư AppSec quan sát trọn vẹn từng gói HTTP/HTTPS đi qua, chỉnh sửa tham số theo ý muốn và gửi lại nhiều lần để xác minh các chốt chặn bảo mật phía máy chủ.
- **Vì sao Browser DevTools chưa đủ cho công việc kiểm thử bảo mật:**
  - Trình duyệt cùng tab Network của DevTools rất tốt để quan sát lưu lượng khi ứng dụng chạy theo luồng thông thường, nhưng trình duyệt tự động áp đặt nhiều ràng buộc như kiểm soát giới hạn độ dài `maxlength`, danh sách chọn cố định `<select>`, khóa sửa một số header nhạy cảm và không hỗ trợ lặp lại 1 request hàng chục lần theo từng biến thể nhỏ để đối chiếu phản hồi.
  - Một **Intercepting Proxy** *(proxy chặn giữa đường)* tách hoàn toàn bước kiểm thử khỏi ràng buộc giao diện, cho phép xem nguyên văn gói HTTP thô, sửa trực tiếp bất kỳ dòng header hay trường JSON nào và kiểm chứng xem máy chủ `DocShare` có thật sự tuân thủ nguyên tắc kiểm tra quyền ở phía server hay không.
- **Các khái niệm nền tảng cần nắm ngay từ đầu:**
  - **Scope *(phạm vi kiểm thử được cấp phép)*:**
    - Danh sách chính xác các tên miền, địa chỉ IP, cổng mạng và đường dẫn mà kỹ sư được phép kiểm thử. Mọi đích nằm ngoài phạm vi này tuyệt đối không được chạm tới.
  - **Rules of Engagement (`RoE` — *quy tắc triển khai kiểm thử*):**
    - Thỏa thuận bằng văn bản nêu rõ phạm vi mục tiêu, loại kiểm thử được phép (thụ động hay chủ động), khung thời gian, giới hạn lưu lượng và đầu mối liên hệ khi phát hiện sự cố.
  - **Local CA Certificate *(chứng chỉ tổ chức cấp phát cục bộ)*:**
    - Chứng chỉ số do Burp Suite hoặc OWASP ZAP tự sinh ngay trên máy kiểm thử để ký chứng chỉ tạm thời cho kết nối HTTPS cục bộ, giúp proxy giải mã và hiển thị nội dung HTTP đi qua đường truyền.
  - **HTTP History *(lịch sử lưu lượng HTTP)*:**
    - Bảng ghi tuần tự toàn bộ request và response đi qua proxy, giúp kỹ sư lập bản đồ đầy đủ mọi endpoint ẩn hoặc API nền mà trang web gọi.
  - **Passive Scan *(quét thụ động)*:**
    - Quá trình phân tích chỉ đọc trên các gói tin vốn đang đi qua proxy mà không tự phát sinh thêm yêu cầu mới lên máy chủ đích.
  - **Active Scan *(quét chủ động)*:**
    - Quá trình công cụ tự động gửi hàng loạt biến thể đầu vào kiểm thử tới các tham số tìm thấy để xác minh điểm yếu, tạo tải cao và có thể làm thay đổi dữ liệu trong môi trường đích.
  - **Spider *(bộ thu thập đường dẫn)*:**
    - Cơ chế tự động duyệt liên kết trên trang web để phát hiện danh sách đường dẫn và biểu mẫu. Phiên bản **AJAX Spider** chạy trình duyệt thật để thu thập cả các route sinh động bởi ứng dụng JavaScript một trang (SPA).
  - **False Positive *(cảnh báo giả)* cùng False Negative *(bỏ sót lỗ hổng)*:**
    - Cảnh báo giả là lỗi công cụ báo có nhưng thực tế không tồn tại hoặc không tạo rủi ro trong ngữ cảnh ứng dụng.
    - Bỏ sót lỗ hổng là điểm yếu thật sự tồn tại nhưng máy quét tự động không phát hiện ra (rất phổ biến với lỗi phân quyền và lỗi logic nghiệp vụ).
- **Quy tắc số 0 (Scope — Permission — Ethical Boundary):**
  - Chỉ chạy proxy kiểm thử và gửi request thử nghiệm trên `127.0.0.1`, `localhost`, container cô lập trong `labs/` hoặc hệ thống có văn bản ủy quyền nêu rõ Scope cùng Rules of Engagement.
  - Trên môi trường thực hành dùng chung, tuyệt đối không bật công cụ sinh tải tự động như Active Scan, Spider cường độ cao hay lặp request tốc độ lớn làm ảnh hưởng tới người dùng khác.
- **Mô hình chi phí:**
  - **Burp Suite Community Edition:**
    - Miễn phí **\$0.00**, có đủ Proxy, HTTP History, Target Scope, Repeater, Decoder, Comparer và Intruder (bị giới hạn tốc độ gửi tuần tự), không có trình quét tự động tích hợp.
  - **Burp Suite Professional:**
    - Gói thương mại trả phí hằng năm bổ sung trình quét chủ động, Intruder không giới hạn tốc độ và lưu tệp dự án.
  - **OWASP ZAP *(Zed Attack Proxy)*:**
    - Mã nguồn mở 100% miễn phí **\$0.00**, có đủ Intercepting Proxy, Passive Scan, Spider, AJAX Spider, Active Scan và hỗ trợ chạy tự động trong CI/CD.
- **Chuẩn tham chiếu:**
  - `OWASP WSTG v4.2` (`WSTG-v42-INFO-02`, `WSTG-v42-CONF-07`, `WSTG-v42-SESS-02`, `WSTG-v42-ERRH-01`), `OWASP ASVS v5.0.0` (`v5.0.0-3.3.4` Level 2, `v5.0.0-3.4.4` Level 2, `v5.0.0-16.5.1` Level 2), PortSwigger Burp Suite Documentation, OWASP ZAP Documentation.

---

## 2. Phân tách trách nhiệm

### 2.1 Trách nhiệm Developer

- **Kiểm chứng nhanh ngay trên môi trường cục bộ:**
  - Dùng `curl -x http://127.0.0.1:8080` hoặc Burp Repeater kiểm tra trực tiếp response headers, cờ `Set-Cookie`, mã trạng thái `401`/`403` và phản hồi lỗi của các API mới xây dựng trên `127.0.0.1` trước khi mở Pull Request.
- **Tái hiện độc lập bằng chứng từ báo cáo:**
  - Đọc nguyên gói HTTP Request/Response trích xuất từ Burp hoặc ZAP để hiểu chính xác đầu vào nào làm hỏng kiểm soát và xác minh bản vá sau khi sửa mã.

### 2.2 Trách nhiệm AppSec

- **Thiết lập Scope cùng quy trình kiểm thử có phương pháp:**
  - Khóa phạm vi mục tiêu ngay trước khi thu thập lưu lượng, đi qua toàn bộ luồng nghiệp vụ bằng dữ liệu hợp lệ để dựng bản đồ API rồi mới kiểm thử từng tham số có chủ đích bằng Repeater.
- **Sàng lọc cảnh báo scanner trước khi tạo ticket:**
  - Xác minh thủ công mọi phát hiện từ ZAP hoặc công cụ quét tự động để loại bỏ cảnh báo giả, chỉ gửi tới đội phát triển các lỗ hổng đã xác nhận kèm bằng chứng HTTP cụ thể và bản vá tối thiểu.

### 2.3 Trách nhiệm Platform

- **Cung cấp môi trường staging cô lập và tài khoản kiểm thử riêng:**
  - Duy trì môi trường staging tách biệt dữ liệu khách hàng thật để đội AppSec thực hiện kiểm thử chủ động hoặc tích hợp ZAP trong CI/CD an toàn.
- **Bảo vệ hạ tầng mạng cùng nhật ký kiểm thử:**
  - Xác định ranh giới lưu lượng kiểm thử hợp pháp với lưu lượng thật trên WAF và SIEM để tránh báo động giả trong giờ thực hành kiểm định định kỳ.

---

## 3. Cơ chế hoạt động

### 3.1 Cách Intercepting Proxy xử lý kết nối HTTPS cục bộ

- **Vấn đề cần giải quyết:**
  - Khi trình duyệt kết nối HTTPS trực tiếp tới ứng dụng, toàn bộ nội dung HTTP được mã hóa đầu cuối bởi TLS nên công cụ ở giữa không thể đọc hay chỉnh sửa gói tin.
- **Cách hoạt động từng bước:**
  1. Trình duyệt gửi yêu cầu kết nối tới địa chỉ proxy cục bộ `127.0.0.1:8080`.
  2. Proxy mở hai kết nối TLS độc lập: kết nối thứ nhất giữa trình duyệt với proxy (dùng chứng chỉ máy chủ do **Local CA Certificate** của proxy tự ký), và kết nối thứ hai giữa proxy với ứng dụng đích (ví dụ `DocShare` cục bộ tại `127.0.0.1:3000`).
  3. Tại tầng giữa của hai kết nối này, proxy giải mã gói HTTP thành văn bản rõ để hiển thị trong `HTTP History`, cho phép dừng lại chỉnh sửa ở `Intercept`, rồi đóng gói gửi tiếp sang máy chủ đích.
- **Nguyên tắc thiết lập an toàn bắt buộc:**
  - Luôn sử dụng **trình duyệt tích hợp sẵn (Built-in Browser)** của Burp Suite hoặc hồ sơ trình duyệt tách riêng hoàn toàn cho việc kiểm thử.
  - **Tuyệt đối không cài Local CA Certificate của Burp hay ZAP vào kho chứng chỉ hệ điều hành hoặc hồ sơ trình duyệt cá nhân dùng hằng ngày** vì chứng chỉ CA đó có quyền ký giả cho mọi tên miền HTTPS trên máy nếu khóa riêng bị lộ.

```mermaid
flowchart LR
    subgraph ClientZone["Môi trường kiểm thử cục bộ"]
        Browser["Built-in Browser<br/>(Tin cậy Local CA cô lập)"]
    end

    subgraph ProxyZone["Intercepting Proxy (127.0.0.1:8080)"]
        Intercept["Proxy Intercept / History<br/>(Quan sát + Chỉnh sửa gói HTTP)"]
        Repeater["Repeater / Comparer<br/>(Gửi lại từng biến thể)"]
        Passive["ZAP Passive Scan<br/>(Đọc thụ động Headers / Cookies)"]
    end

    subgraph TargetZone["Ứng dụng mục tiêu cục bộ"]
        App["DocShare Local<br/>(http://127.0.0.1:3000)"]
    end

    Browser <-->|"1. Kết nối tới Proxy cục bộ"| Intercept
    Intercept <-->|"2. Chuyển tiếp + Ghi lịch sử"| App
    Intercept -.->|"3. Gửi mẫu request sang phân tích"| Repeater
    Intercept -.->|"4. Quét thụ động không sinh tải"| Passive
    Repeater <-->|"5. Sửa 1 tham số và so sánh phản hồi"| App

    style ClientZone fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style ProxyZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style TargetZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Browser fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Intercept fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Repeater fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Passive fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    style App fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 3.2 Năm công cụ cốt lõi trong Burp Suite Community

- **1. Target Scope cùng Proxy (`Intercept` và `HTTP History`):**
  - Bước đầu tiên khi mở Burp là thêm đúng host mục tiêu (ví dụ `http://127.0.0.1:3000`) vào **Target → Scope** và bật bộ lọc **Show only in-scope items** trong **Proxy → HTTP history** để loại bỏ hoàn toàn lưu lượng nền của trình duyệt.
  - Khi lập bản đồ ứng dụng (**Mapping APIs**), **tắt `Intercept`** và duyệt qua toàn bộ tính năng `DocShare` bằng dữ liệu hợp lệ (cả lúc chưa đăng nhập lẫn khi đã đăng nhập) để thu thập trọn danh sách endpoint `/api/...`, phương thức HTTP, tham số JSON và cookie.
  - Chỉ bật **`Intercept is on`** khi cần chặn đúng một request đang bay ra để sửa tham số bị giao diện khóa sẵn (trường ẩn, danh sách cố định, giới hạn độ dài ký tự trên HTML).
- **2. Repeater (công cụ quan trọng nhất của kiểm thử thủ công):**
  - Chuột phải vào một request trong `HTTP history` chọn **Send to Repeater** để đưa sang bảng thử nghiệm lặp.
  - Vận hành theo **vòng lặp Repeater chuẩn gồm 4 bước**:
    1. Giữ nguyên 1 tab chứa request hợp lệ ban đầu làm **mốc đối chiếu (baseline)** và nhân bản sang tab mới để thử nghiệm.
    2. Thay đổi **đúng 1 tham số hoặc 1 header duy nhất** trong mỗi lần bấm **Send** để biết chắc nguyên nhân gây khác biệt.
    3. Quan sát đồng thời 3 chỉ số trên phản hồi: **Status Code** (ví dụ `200` đổi sang `403`, `404` hay `500`), độ dài phản hồi (**`Content-Length`**) và **thời gian phản hồi** tính bằng mili-giây.
    4. Khi thử ký tự đặc biệt trong URL hoặc form body (như dấu cách, `&`, `+`, `#`), bôi đen rồi nhấn `Ctrl+U` (Windows/Linux) hoặc `Cmd+U` (macOS) để **URL-encode** đúng cú pháp HTTP.
- **3. Intruder (4 chế độ tự động hóa tham số trong phạm vi được phép):**
  - Chỉ sử dụng trên môi trường cục bộ độc lập được cấp phép, luôn chú ý giới hạn tốc độ của bản Community và nguy cơ làm khóa hàng loạt tài khoản kiểm thử.
  - Cần phân biệt chính xác 4 chế độ chèn danh sách giá trị kiểm thử của Intruder:

| Chế độ Intruder | Số vị trí đánh dấu | Cách ghép tập giá trị kiểm thử | Tình huống kiểm thử hợp pháp phù hợp |
| :--- | :--- | :--- | :--- |
| **`Sniper`** | 1 hoặc nhiều vị trí | Thử lần lượt từng giá trị vào **một vị trí tại một thời điểm**, giữ nguyên giá trị gốc ở các vị trí còn lại | Kiểm thử từng mã `docId` tuần tự hoặc thử lần lượt các tham số tìm kiếm |
| **`Battering Ram`** | Nhiều vị trí | Chèn **cùng một giá trị giống hệt nhau** vào tất cả các vị trí trong cùng một request | Kiểm thử trường hợp hai trường phải trùng nhau như mật khẩu mới và xác nhận mật khẩu |
| **`Pitchfork`** | Nhiều vị trí | Duyệt **song song theo từng dòng** (dòng 1 của danh sách 1 đi với dòng 1 của danh sách 2) | Kiểm thử một danh sách cặp tài khoản thử nghiệm `(email, password)` có sẵn |
| **`Cluster Bomb`** | Nhiều vị trí | Tạo **tổ hợp tích Đề-các** mọi cặp giá trị giữa danh sách 1 với danh sách 2 | Kiểm thử tổ hợp nhiều tham số độc lập (ví dụ 3 vai trò × 5 mã gói dịch vụ) trên tập nhỏ |

- **4. Decoder:**
  - Chuyển đổi nhanh các lớp mã hóa phổ biến khi đọc gói HTTP như URL encoding, Base64/Base64url (ví dụ đọc phần Header và Payload JSON của một JWT), HTML entities và Hex mà không cần gửi dữ liệu nhạy cảm lên trang web giải mã công khai.
- **5. Comparer:**
  - Đặt hai HTTP Response cạnh nhau để tô sáng chính xác từng từ hoặc từng byte khác biệt.
  - Đặc biệt hữu ích khi kiểm tra lỗ hổng **Account Enumeration** *(dò danh sách tài khoản tồn tại)*: hai phản hồi đăng nhập sai đều trả mã `401`, nhưng `Comparer` lập tức chỉ ra độ dài `Content-Length` chênh 1 dấu cách hoặc khác 1 từ giữa email tồn tại với email chưa đăng ký.

### 3.3 Kiến trúc vận hành của OWASP ZAP

- **Passive Scan (quét thụ động an toàn):**
  - Bật sẵn mặc định khi lưu lượng đi qua ZAP. ZAP chỉ đọc tiêu đề và nội dung gói tin vốn có để cảnh báo thiếu Security Headers (`HSTS`, `CSP`, `X-Content-Type-Options`), cookie thiếu cờ `HttpOnly`/`Secure`/`SameSite`, lộ phiên bản máy chủ hoặc lộ thông báo lỗi chi tiết.
  - **Giới hạn phát hiện quan trọng của Passive Scan:**
    - Passive Scan chỉ đọc cookie xuất hiện trong header HTTP `Set-Cookie`. Nếu ứng dụng tạo cookie nhạy cảm bằng mã JavaScript phía trình duyệt qua `document.cookie`, cookie đó không đi qua header `Set-Cookie` của máy chủ nên Passive Scan sẽ bỏ qua hoàn toàn.
    - Tương tự, Passive Scan không thể hiểu quy tắc phân quyền ai là chủ sở hữu tài liệu `1042` hay `1043` trên `DocShare`, nên lỗi phân quyền (IDOR/BOLA) và lỗi logic nghiệp vụ luôn đòi hỏi kiểm thử thủ công bằng Repeater.
- **Spider cùng AJAX Spider:**
  - Spider truyền thống phân tích mã nguồn HTML tìm thẻ `<a href>`, `<form action>` để tự động thu thập cây đường dẫn.
  - Với các ứng dụng frontend hiện đại dùng React/Vue tải đường dẫn bằng JavaScript, **AJAX Spider** điều khiển trình duyệt thật nhấn vào các thành phần giao diện để tìm thêm API ẩn.
- **Active Scan (quét chủ động):**
  - Gửi tự động hàng loạt yêu cầu kiểm thử có chứa các chuỗi thăm dò tới từng điểm nhập dữ liệu đã phát hiện để kiểm tra lỗi xử lý đầu vào và cấu hình.
  - Vì Active Scan tạo lưu lượng lớn và có thể kích hoạt thao tác ghi/xóa dữ liệu, chỉ chạy trên bản sao cục bộ `127.0.0.1` hoặc môi trường staging độc lập có ủy quyền rõ ràng.

---

## 4. Cấu hình thực chiến

- **Chuyển tiếp lưu lượng `curl` qua Burp Suite hoặc OWASP ZAP trên `127.0.0.1:8080`:**

```bash
# Kiểm tra gói HTTP đi qua proxy cục bộ tới máy chủ DocShare cục bộ
curl -i -x http://127.0.0.1:8080 http://127.0.0.1:3000/api/health

# Gửi request POST JSON qua proxy để ghi lại mẫu vào HTTP History rồi đẩy sang Repeater
curl -i -x http://127.0.0.1:8080 \
  -X POST http://127.0.0.1:3000/api/docs/search \
  -H "Content-Type: application/json" \
  -H "Cookie: __Host-docshare_sid=local-demo-token" \
  -d '{"q":"quarterly"}'
```

- **Bảng chọn công cụ phù hợp giữa Burp Suite Community với OWASP ZAP:**

| Tác vụ thực tế | Công cụ khuyến nghị | Lý do lựa chọn |
| :--- | :--- | :--- |
| Duyệt tay, lập bản đồ API, sửa thử từng tham số trên Repeater, đối chiếu byte bằng Comparer | **Burp Suite Community** | Giao diện Repeater, HTTP History, Decoder và Comparer mượt, thao tác nhanh khi kiểm thử thủ công |
| Quét thụ động nhanh bộ Security Headers cùng thuộc tính `Set-Cookie` miễn phí | **OWASP ZAP** | Tích hợp sẵn bộ quy tắc Passive Scan đầy đủ ở bản miễn phí \$0.00 |
| Chạy quét tự động DAST hoặc quét OpenAPI trong CI/CD staging | **OWASP ZAP** | Hỗ trợ chạy dòng lệnh headless (`zap-baseline.py`, `zap-api-scan.py`) không tốn phí bản quyền |

---

## 5. Tích hợp hệ thống

- **Trong chu trình kiểm thử thủ công trước đợt phát hành:**
  - Trước khi ra mắt tính năng lớn trên `DocShare`, kỹ sư AppSec dành 45 phút duyệt toàn bộ luồng mới qua Burp Proxy (đã khóa Scope trên môi trường staging), xuất danh sách endpoint từ `HTTP History`, kiểm thử quyền từng đối tượng trên Repeater và đối chiếu kết quả bằng bộ chuẩn ở bài `04_owasp_standards.md`.
- **Trong quy trình CI/CD tự động (mở rộng tại Tuần 5 — Session 22):**
  - Gắn OWASP ZAP Passive Baseline Scan chạy tự động vào môi trường staging cô lập sau mỗi đợt triển khai để phát hiện sớm thiếu header bảo mật, lộ phiên bản máy chủ hoặc lỗi cookie trước khi lên production.
  - Chỉ giữ mức cảnh báo (Warn) trong giai đoạn đầu cho tới khi đội ngũ tinh chỉnh xong danh sách ngoại lệ cho tài nguyên tĩnh công khai.

---

## 6. Kiểm soát cảnh báo giả

- **Nguyên tắc cốt lõi:**
  - Công cụ quét tự động chỉ tạo ra danh sách **giả thuyết cần xác minh**, không bao giờ xuất thẳng báo cáo máy quét gửi cho lập trình viên.
- **Ba câu hỏi bắt buộc khi đọc mọi cảnh báo từ scanner:**
  1. **Cảnh báo này có thật không?**
     - Mở nguyên HTTP Request và HTTP Response bằng chứng để kiểm chứng tận mắt xem hành vi máy quét báo có thực sự xảy ra hay chỉ do khớp chuỗi ngẫu nhiên (loại bỏ **False Positive**).
  2. **Cảnh báo này có tạo rủi ro thực trong ngữ cảnh endpoint này không?**
     - Ví dụ máy quét báo thiếu `Cache-Control: no-store` trên tệp ảnh biểu tượng công khai `/static/logo.png` — đây là hành vi mong muốn để tối ưu hiệu năng chứ không phải rò rỉ dữ liệu riêng tư. Ngược lại, thiếu `Cache-Control: no-store` trên `/api/docs/1042/download` lại là rủi ro thật.
  3. **Bản vá tối thiểu là gì và đội nào sở hữu?**
     - Xác định rõ lỗi cần sửa ở mã nguồn backend (`Developer`), ở cấu hình Reverse Proxy/Nginx (`Platform`) hay ở chính sách xác thực (`AppSec`), kèm thay đổi nhỏ gọn không phá vỡ tính năng.

---

## 7. Checklist kiểm tra

- **Xác nhận Rule Zero trước khi khởi chạy proxy:**
  - Đã xác minh mục tiêu thuộc `127.0.0.1`, `localhost`, `labs/` hoặc có phạm vi ủy quyền bằng văn bản rõ ràng.
- **Khóa chứng chỉ CA cục bộ đúng môi trường:**
  - Dùng trình duyệt tích hợp sẵn của Burp hoặc hồ sơ trình duyệt riêng biệt, không cài Local CA vào hồ sơ trình duyệt cá nhân hằng ngày.
- **Thiết lập Target Scope ngay từ đầu:**
  - Đã thêm đúng host mục tiêu vào Scope và bật lọc `Show only in-scope items` trên `HTTP History`.
- **Hoàn tất bước Mapping trước khi thử nghiệm:**
  - Đã đi qua toàn bộ tính năng bằng dữ liệu hợp lệ khi tắt Intercept để ghi đủ danh sách endpoint.
- **Tuân thủ kỷ luật Repeater:**
  - Giữ lại tab baseline hợp lệ, chỉ sửa 1 tham số mỗi lần và đọc đồng thời Status Code, `Content-Length` cùng thời gian phản hồi.
- **Xác minh thủ công 100% cảnh báo scanner:**
  - Mọi cảnh báo từ ZAP Passive/Active Scan đều đi qua 3 câu hỏi sàng lọc (có thật không, rủi ro theo ngữ cảnh không, bản vá tối thiểu là gì) và đã kiểm tra thêm các lỗi mà máy quét không tự thấy như cookie tạo qua `document.cookie` hoặc lỗi phân quyền (`v5.0.0-3.3.4`, `v5.0.0-3.4.4`, `v5.0.0-16.5.1`).

---

## 8. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 8.1 Bài tập 1: Dựng máy chủ DocShare cục bộ kiểm thử qua Repeater

- **Mục tiêu:**
  - Thành thạo trọn quy trình thiết lập Scope, ghi nhận `HTTP History`, gửi sang `Repeater` sửa đúng 1 tham số và đối chiếu khác biệt bằng `Comparer` trên mục tiêu cục bộ an toàn `127.0.0.1:3099`.
- **Bối cảnh dữ liệu:**
  - Lưu đoạn mã Node.js ESM sau thành tệp tạm `docshare-mock.mjs` rồi chạy `node docshare-mock.mjs` (chỉ lắng nghe trên `127.0.0.1:3099`):

```javascript
import http from "node:http";

const docs = {
  "10": { id: "10", owner: "alice", title: "Q4 Budget Draft" },
  "11": { id: "11", owner: "bob", title: "HR Salary Review" }
};

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://127.0.0.1:3099");
  if (url.pathname === "/api/profile") {
    res.writeHead(200, { "Content-Type": "application/json", "X-Powered-By": "DocShare-Mock/0.1" });
    return res.end(JSON.stringify({ user: "alice", role: "member" }));
  }
  const match = url.pathname.match(/^\/api\/docs\/(\d+)$/);
  if (match) {
    const doc = docs[match[1]];
    if (!doc) {
      res.writeHead(404, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ error: "Document not found" }));
    }
    if (doc.owner !== "alice") {
      res.writeHead(403, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ error: "Access denied for this document" }));
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify(doc));
  }
  res.writeHead(404, { "Content-Type": "application/json" });
  return res.end(JSON.stringify({ error: "Route not found" }));
});

server.listen(3099, "127.0.0.1", () => {
  console.log("Mock DocShare listening on http://127.0.0.1:3099");
});
```

- **Yêu cầu thực hiện:**
  1. Khai báo `http://127.0.0.1:3099` vào Burp **Target → Scope** và bật lọc **Show only in-scope items**.
  2. Gửi request tới `/api/profile` và `/api/docs/10` đi qua proxy (`curl -i -x http://127.0.0.1:8080 http://127.0.0.1:3099/api/docs/10`), kiểm tra bản ghi xuất hiện trong `HTTP history`.
  3. Đưa request `/api/docs/10` sang **Repeater**, thử lần lượt đổi mã sang `11` rồi `99`, sau đó gửi 2 phản hồi `11` và `99` sang **Comparer** để chỉ ra dấu hiệu rò rỉ tồn tại mã tài liệu.
- **Tiêu chí tự kiểm chứng:**
  - Xác định được header dư thừa `X-Powered-By` trên `/api/profile` và nhìn thấy rõ sự khác biệt giữa mã `403` (`id=11` tồn tại nhưng thuộc Bob) với `404` (`id=99` không tồn tại) trong Comparer, sau đó dừng tiến trình mock server.

<details>
<summary>Gợi ý lời giải</summary>

- **Hướng phân tích:**
  - Lệnh gửi qua proxy cục bộ cho đủ 3 điểm kiểm tra:

```bash
curl -i -x http://127.0.0.1:8080 http://127.0.0.1:3099/api/profile
curl -i -x http://127.0.0.1:8080 http://127.0.0.1:3099/api/docs/10
```

  - Trong **Repeater**, đổi `GET /api/docs/10` thành `GET /api/docs/11` trả `403 Forbidden` (`Content-Length: 43`), còn đổi thành `GET /api/docs/99` trả `404 Not Found` (`Content-Length: 30`).
  - Khi đưa hai phản hồi vào **Comparer**, sự khác biệt giữa `403` với `404` chứng minh kẻ tấn công có thể quét danh sách `docId` tồn tại của người dùng khác. Ngoài ra `/api/profile` đang tiết lộ thông tin phiên bản qua `X-Powered-By: DocShare-Mock/0.1` (`WSTG-v42-INFO-02`).

</details>

### 8.2 Bài tập 2: Sàng lọc bốn cảnh báo OWASP ZAP bằng ba câu hỏi AppSec

- **Mục tiêu:**
  - Rèn phản xạ phân loại cảnh báo thật, cảnh báo giả và giới hạn phát hiện của máy quét thụ động trước khi mở ticket cho lập trình viên.
- **Bối cảnh dữ liệu:**
  - Sau khi duyệt `DocShare` cục bộ qua OWASP ZAP Passive Scan, báo cáo hiện 3 cảnh báo kèm 1 quan sát thủ công trong DevTools:
    - **Mục 1:**
      - ZAP báo `Cookie No HttpOnly Flag` trên header `Set-Cookie: sid=demo91a2; Path=/; Secure` tại `POST /api/login`.
    - **Mục 2:**
      - ZAP báo `Re-examine Cache-control Directives` trên `GET /static/docshare-logo.svg` (ảnh biểu tượng công khai, `Cache-Control: public, max-age=86400`).
    - **Mục 3:**
      - ZAP báo `Server Leaks Information via X-Powered-By` trên toàn bộ endpoint `/api/*` (`X-Powered-By: Express`).
    - **Mục 4:**
      - Khi mở DevTools → Application → Cookies, thấy thêm cookie `ds_preview_token=abc123` do script frontend tạo bằng `document.cookie` mà ZAP Passive Scan hoàn toàn không báo lỗi.
- **Yêu cầu thực hiện:**
  1. Đánh giá từng mục từ 1 đến 4 qua đủ **3 câu hỏi AppSec** (có thật không, rủi ro trong ngữ cảnh này là gì, bản vá tối thiểu và chủ sở hữu).
  2. Giải thích vì sao ZAP Passive Scan bỏ qua Mục 4 và đề xuất cách sửa kiến trúc.
- **Tiêu chí tự kiểm chứng:**
  - Phân loại đúng Mục 2 là False Positive theo ngữ cảnh (không mở ticket tắt cache logo công khai), còn Mục 1, 3 và 4 có hành động khắc phục rõ chủ sở hữu.

<details>
<summary>Gợi ý lời giải</summary>

- **Đáp án tham khảo:**

| Mục | Có thật không | Rủi ro theo ngữ cảnh | Kết luận cùng bản vá tối thiểu | Chủ sở hữu |
| :--- | :--- | :--- | :--- | :--- |
| **1. `sid` thiếu `HttpOnly`** | Thật (khớp header `Set-Cookie`) | Cao — nếu xảy ra XSS, script đọc trực tiếp cookie phiên chiếm tài khoản (`v5.0.0-3.3.4`) | **Mở ticket P1:** Bổ sung `HttpOnly; SameSite=Lax` và đổi sang tiền tố `__Host-` | Developer |
| **2. Cache trên `logo.svg`** | Đúng cú pháp header nhưng **không có rủi ro** | Không — tệp biểu tượng công khai cần cache để giảm tải băng thông | **Đóng là False Positive**, thêm ngoại lệ cho đường dẫn `/static/*` | AppSec |
| **3. Lộ `X-Powered-By`** | Thật (xuất hiện trên mọi API) | Thấp — cung cấp thông tin nhận diện framework cho bước trinh sát | **Mở ticket P3:** Gọi `app.disable("x-powered-by")` hoặc dùng `helmet()` | Developer |
| **4. `ds_preview_token` tạo bằng JS** | Thật (kiểm chứng trong DevTools) | Cao — cookie sinh bằng `document.cookie` không thể gắn `HttpOnly` và Passive Scan không nhìn thấy vì không đi qua `Set-Cookie` | **Mở ticket P1:** Chuyển việc cấp phát token sang backend qua `Set-Cookie` có `HttpOnly; Secure` | Developer |

</details>

### 8.3 Bài tập 3: Chọn chế độ Burp Intruder cho ba kịch bản kiểm thử hợp pháp

- **Mục tiêu:**
  - Chọn chính xác chế độ của Burp Intruder phù hợp với cấu trúc tham số của từng bài toán kiểm thử trên môi trường cục bộ `127.0.0.1`, đồng thời thiết lập kiểm soát tốc độ an toàn.
- **Bối cảnh dữ liệu:**
  - Trên máy chủ `DocShare` cục bộ cô lập, kỹ sư cần thực hiện 3 bài kiểm thử tự động có phạm vi nhỏ:
    - **Kịch bản A:**
      - Kiểm tra phân quyền hàng loạt bằng cách thử 50 mã số `docId` từ `1001` đến `1050` tại `GET /api/docs/§1001§`.
    - **Kịch bản B:**
      - Xác minh cơ chế đăng nhập và giới hạn tốc độ bằng danh sách 15 cặp tài khoản kiểm thử tương ứng từng dòng `(test1@docshare.local : Pass1!)` đến `(test15@docshare.local : Pass15!)`.
    - **Kịch bản C:**
      - Xác minh quy tắc hạn mức lưu trữ trên toàn bộ tổ hợp gồm 3 vai trò (`free`, `pro`, `enterprise`) kết hợp với 4 mã khu vực (`ap`, `eu`, `us`, `jp`) tại endpoint thử nghiệm nội bộ.
- **Yêu cầu thực hiện:**
  1. Chọn đúng chế độ Intruder (`Sniper`, `Battering Ram`, `Pitchfork`, `Cluster Bomb`) cho từng kịch bản A, B, C và tính tổng số request sẽ gửi đi.
  2. Nêu 2 biện pháp kiểm soát an toàn trước khi bấm chạy Intruder để không làm gián đoạn môi trường thử nghiệm.
- **Tiêu chí tự kiểm chứng:**
  - Chọn đúng tên chế độ và tính đúng chính xác số lượng request cho cả 3 kịch bản (`50`, `15`, `12`).

<details>
<summary>Gợi ý lời giải</summary>

- **Đáp án tham khảo:**
  - **Kịch bản A → `Sniper`:**
    - Chỉ có đúng 1 vị trí biến đổi `docId`, tổng số request là **50 request**.
  - **Kịch bản B → `Pitchfork`:**
    - Hai vị trí `email` và `password` phải ghép theo đúng từng dòng tương ứng (dòng 1 ghép dòng 1, không ghép chéo), tổng số request là **15 request**.
  - **Kịch bản C → `Cluster Bomb`:**
    - Cần kiểm thử đủ mọi cặp tổ hợp độc lập giữa 3 vai trò với 4 khu vực, tổng số request là 3 × 4 = **12 request**.
- **Hai biện pháp kiểm soát an toàn trước khi chạy:**
  1. Giới hạn số luồng đồng thời thấp (ví dụ 1–2 request mỗi lần kèm khoảng trễ) và chỉ dùng tập dữ liệu test nhỏ trên môi trường cô lập.
  2. Không chạy thử nghiệm đăng nhập lên tài khoản thật để tránh kích hoạt cơ chế khóa tài khoản hàng loạt hoặc làm ngập cảnh báo SIEM vận hành.

</details>

### Tài liệu tham khảo

- [PortSwigger Burp Suite Getting Started](https://portswigger.net/burp/documentation/desktop/getting-started)
- [OWASP ZAP Documentation](https://www.zaproxy.org/docs/)
- [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/v42/)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)

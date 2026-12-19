# Threat Model: {Tên hệ thống hoặc Tính năng}

- **Phiên bản:** v1.0
- **Loại phân tích:** Baseline Threat Model / Incremental Diff Threat Model
- **Ngày đánh giá:** YYYY-MM-DD
- **Người thực hiện:** {Tên kỹ sư AppSec / DevSecOps}
- **Người tham gia:** {Tech Lead, Backend Engineer, Cloud Engineer}
- **Phạm vi liên quan:** {Repository / PR / Thiết kế kiến trúc}

---

## 1. Tài sản cần bảo vệ (Assets) và Giả định (Assumptions)

- **Tài sản trọng yếu (Crown Jewels):**
  - {Ví dụ: Dữ liệu PII khách hàng trong Aurora PostgreSQL.}
  - {Ví dụ: Token thanh toán, API key bên thứ ba lưu trong AWS Secrets Manager.}
  - {Ví dụ: Quyền quản trị AWS Production và tính toàn vẹn CI/CD pipeline.}
- **Mô hình kẻ tấn công (Attacker Model):**
  - **External Unauthenticated Attacker:** Truy cập từ Internet qua API/Web công khai.
  - **Malicious Authenticated User:** Có tài khoản hợp lệ, tìm cách vượt quyền đọc/sửa dữ liệu tenant hoặc user khác.
  - **Compromised Dependency hoặc Webhook:** Gói thư viện độc hại hoặc payload giả mạo từ bên thứ ba.
- **Giả định ngoài phạm vi:**
  - {Ghi rõ các thành phần đã được kiểm soát bởi hệ thống khác để tránh dàn trải.}

---

## 2. Sơ đồ luồng dữ liệu (Data Flow Diagram)

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        Client["Client / Attacker"]
    end

    subgraph Edge["Trust Boundary 1: Edge"]
        GW["AWS WAF + API Gateway"]
    end

    subgraph App["Trust Boundary 2: Private VPC"]
        Svc["Backend Service (Node.js)"]
    end

    subgraph Data["Trust Boundary 3: Isolated Data"]
        DB["Database / S3 / Secrets Manager"]
    end

    Client -->|"HTTPS :443"| GW
    GW -->|"JWT đã xác thực"| Svc
    Svc -->|"TLS nội bộ"| DB

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style App fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Data fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Client fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style GW fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Svc fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

---

## 3. Phân tích mối đe dọa theo STRIDE-A

| ID | Hạng mục STRIDE-A | Thành phần và Luồng | Kịch bản tấn công cụ thể | Mức rủi ro | Biện pháp giảm thiểu (Mitigation) | Chuẩn tham chiếu | Trạng thái | Chủ sở hữu |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TM-01** | Information Disclosure | `GET /api/orders/:id` | User B đổi `:id` sang đơn hàng của User A để đọc thông tin cá nhân | **High** | Ép `AND user_id = $2` từ JWT đã xác minh ở tầng DB query | `A01:2025`, `API1:2023`, `ASVS 5.0` | Thiếu | Backend |
| **TM-02** | Elevation of Privilege | `PUT /api/profile` | Client chèn thêm `"role": "admin"` vào JSON body ghi đè quyền | **High** | Validate `req.body` bằng Zod schema allowlist trước khi ghi DB | `API3:2023`, `CWE-915` | Cần xác minh | Backend |
| **TM-03** | Tampering | GitHub Actions → AWS | PR độc hại khai thác `pull_request_target` đánh cắp quyền deploy | **Critical** | Cấm checkout PR dưới `pull_request_target`, pin action SHA, dùng AWS OIDC khóa theo `sub` | `A03:2025`, `SLSA v1.2` | Đã có | DevSecOps |

---

## 4. Tiêu chí kiểm chứng an toàn (Security Acceptance Criteria)

- [ ] **AC-01 (TM-01):** Integration test xác nhận User B gọi `GET /api/orders/<orderA>` nhận mã `404` và không có dữ liệu đơn hàng trong response.
- [ ] **AC-02 (TM-02):** Unit test xác nhận gửi thêm trường `role: "admin"` trong `PUT /api/profile` bị loại bỏ hoặc trả `400 Bad Request`.
- [ ] **AC-03 (TM-03):** File `.github/workflows/*.yml` vượt qua kiểm tra `checkov` và checklist CI/CD hardening không còn static AWS key.

---

## 5. Câu hỏi mở cần xác nhận

- {Liệt kê các thông tin chưa thể xác định từ thiết kế hiện tại cần chủ sở hữu hệ thống trả lời trước khi go-live.}

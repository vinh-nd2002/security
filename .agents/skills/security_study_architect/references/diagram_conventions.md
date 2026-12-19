# Quy ước Vẽ Sơ đồ Mermaid và Threat Model DFD

> [!NOTE]
> Kế thừa quy chuẩn tương phản cao từ hệ thống `aws/` và mở rộng riêng cho sơ đồ luồng tấn công, vòng lặp DevSecOps CI/CD và **Threat Model Data Flow Diagram (DFD)**.

---

## 1. Quy tắc cú pháp an toàn

- **Không dùng ký tự vẽ khung ASCII / Unicode** (`┌`, `┐`, `└`, `┘`, `├`, `┤`, `─`, `│`, `═`, `║`...). Mọi sơ đồ dùng khối `mermaid`.
- **Chọn đúng loại sơ đồ:**
  - `flowchart TB` hoặc `flowchart LR`: Kiến trúc hệ thống, Threat Model DFD có Trust Boundary, DevSecOps CI/CD pipeline, Defense-in-Depth.
  - `sequenceDiagram`: Luồng tấn công HTTP/API từng bước, OAuth 2.0 / OIDC handshake, luồng xác thực và khai thác.
  - `stateDiagram-v2`: Vòng đời xử lý lỗ hổng (Triage → Confirmed → Fixing → Verified → Closed) hoặc trạng thái sự cố.
- **Nhãn node và thẻ HTML:**
  - Bắt buộc bọc nhãn trong dấu ngoặc kép `"..."` khi nhãn chứa `()`, `:`, `/`, `,`, `<br/>` hoặc ký tự đặc biệt.
  - Cho phép dùng `<br/>` bên trong nhãn có ngoặc kép của `flowchart` / `graph`.
  - Cấm mọi thẻ HTML trang trí khác (`<b>`, `<i>`, `<u>`, `<span>`, `<div>`, `<font>`...).
- **Cấm ký tự `$` trong khối `mermaid`:** Viết giá tiền dạng `0 USD` thay vì ký tự đô la để tránh xung đột KaTeX.
- **Quy tắc riêng cho `sequenceDiagram`:**
  - Cấm dấu `;` trần và cấm ký tự `#` trần.
  - Chỉ dùng mũi tên hợp lệ của `sequenceDiagram` (`->>`, `-->>`, `->`, `-->`, `-x`, `--x`).
- **Quy tắc riêng cho `flowchart`:**
  - Chỉ dùng mũi tên từ 2 gạch trở lên (`-->`, `<-->`, `-.->`, `--x`, `---`, `==>`), cấm `<-.->` và `->`.
  - Không đặt ký tự `|` trong nhãn mũi tên.

---

## 2. Bảng mã màu độ tương phản cao cho Security và Threat Modeling

### Vùng chứa (`Subgraphs` và Trust Boundaries)

| Vùng | `fill` | `stroke` | `color` | Khai báo `style` |
| :--- | :--- | :--- | :--- | :--- |
| **Untrusted Zone / Internet** | `#FFEBEE` | `#C62828` | `#B71C1C` | `fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C` |
| **Trust Boundary / DMZ / Edge** | `#FFF3E0` | `#E65100` | `#BF360C` | `fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C` |
| **Trusted App / VPC Zone** | `#E3F2FD` | `#1565C0` | `#0D47A1` | `fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1` |
| **Isolated Data / Secret Zone** | `#E8F5E9` | `#2E7D32` | `#1B5E20` | `fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20` |
| **CI/CD và Supply Chain Zone** | `#F3E5F5` | `#6A1B9A` | `#4A148C` | `fill:#F3E5F5,stroke:#6A1B9A,stroke-width:2px,color:#4A148C` |

### Thành phần (`Nodes`)

| Loại thành phần | `fill` | `stroke` | `color` | Ví dụ |
| :--- | :--- | :--- | :--- | :--- |
| **Attacker / Untrusted Source** | `#FFCDD2` | `#B71C1C` | `#B71C1C` | Attacker, Malicious Payload, Compromised Dependency |
| **Security Control / Gate** | `#C8E6C9` | `#1B5E20` | `#1B5E20` | Auth Middleware, WAF, Semgrep Gate, Trivy, OPA |
| **Application Process / API** | `#BBDEFB` | `#0D47A1` | `#0D47A1` | Node.js API, Lambda, ECS Task, AI Agent |
| **Data Store / Secret / Crown Jewel** | `#FFE0B2` | `#E65100` | `#BF360C` | PostgreSQL, S3 Bucket, KMS Key, Secrets Manager |
| **Observability / ASPM / SIEM** | `#FFF8E1` | `#F57F17` | `#E65100` | CloudTrail, Security Hub, GuardDuty, DefectDojo |

### Quy ước đường nối (`Links`)

- `-->` : Luồng dữ liệu hợp lệ hoặc luồng triển khai.
- `<-->` : Giao tiếp hai chiều.
- `-.->` : Gửi log, cảnh báo, telemetry hoặc quét tĩnh.
- `--x` : Tấn công bị chặn bởi Security Control hoặc CI/CD Fail Gate.
- Thêm `linkStyle default stroke:#1565C0,stroke-width:2px` ở cuối khối `flowchart`.

---

## 3. Mẫu chuẩn Threat Model DFD

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        User["Client / Attacker<br/>(Untrusted Input)"]
    end

    subgraph Edge["Trust Boundary 1: Edge"]
        WAF["AWS WAF + API Gateway<br/>(Rate Limit + Schema Check)"]
    end

    subgraph AppZone["Trust Boundary 2: Private VPC"]
        Auth["Auth và Ownership Middleware<br/>(Verify JWT + Check ownerId)"]
        API["Order API<br/>(Node.js ECS Fargate)"]
    end

    subgraph DataZone["Trust Boundary 3: Isolated Data"]
        DB["Aurora PostgreSQL<br/>(Parameterized Query)"]
        KMS["AWS KMS và Secrets Manager"]
    end

    User -->|"1. HTTPS Request"| WAF
    WAF --x|"Chặn payload độc hại"| User
    WAF -->|"2. Request hợp lệ"| Auth
    Auth -->|"3. Đã xác thực ownerId"| API
    API -->|"4. Query có tham số"| DB
    API -.->|"5. Đọc DB secret"| KMS

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style User fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style WAF fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Auth fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style KMS fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

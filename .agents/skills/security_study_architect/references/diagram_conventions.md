# Quy ước vẽ sơ đồ Mermaid

> [!NOTE]
> Áp dụng xuyên suốt toàn bộ 7 tuần trong `output/` cùng các bản Threat Model DFD.

---

## 1. Quy tắc cú pháp an toàn

- **Cấm ký tự vẽ khung ASCII:**
  - Không dùng `┌`, `┐`, `└`, `┘`, `├`, `┤`, `─`, `│`, `═`, `║`. Mọi sơ đồ viết trong khối `mermaid`.
- **Chọn đúng loại sơ đồ:**
  - `flowchart TB` hoặc `flowchart LR`: Bản đồ tuần, kiến trúc hệ thống `DocShare`, Threat Model DFD có Trust Boundary, lộ trình tra cứu chuẩn OWASP, DevSecOps CI/CD pipeline, phòng thủ đa lớp.
  - `sequenceDiagram`: Luồng HTTP/API từng bước, TLS 1.3 handshake, OAuth 2.0 PKCE handshake, luồng khai thác.
  - `stateDiagram-v2`: Vòng đời khóa mật mã, vòng đời xử lý lỗ hổng hoặc trạng thái sự cố.
- **Nhãn node:**
  - Bắt buộc bọc nhãn trong dấu ngoặc kép `"..."` khi nhãn chứa `()`, `:`, `/`, `,`, `<br/>` hoặc ký tự đặc biệt.
  - Cho phép dùng `<br/>` bên trong nhãn có ngoặc kép của `flowchart` / `graph`.
  - Cấm mọi thẻ HTML trang trí khác (`<b>`, `<i>`, `<u>`, `<span>`, `<div>`, `<p>`, `<font>`).
- **Cấm ký tự `$` trong khối `mermaid`:**
  - Viết giá tiền dạng `0 USD` thay vì ký tự đô la để tránh xung đột KaTeX.
- **Quy tắc riêng cho `sequenceDiagram`:**
  - Cấm dấu `;` trần cùng ký tự `#` trần.
  - Chỉ dùng mũi tên hợp lệ (`->>`, `-->>`, `->`, `-->`, `-x`, `--x`).
- **Quy tắc riêng cho `flowchart`:**
  - Chỉ dùng mũi tên từ 2 gạch trở lên (`-->`, `<-->`, `-.->`, `--x`, `---`, `==>`), cấm `<-.->` hoặc `->`.
  - Không đặt ký tự `|` trong nhãn mũi tên.

---

## 2. Bảng mã màu tương phản cao

### Vùng chứa (`Subgraphs`)

| Vùng | `fill` | `stroke` | `color` | Khai báo `style` |
| :--- | :--- | :--- | :--- | :--- |
| **Untrusted Zone (Internet)** | `#FFEBEE` | `#C62828` | `#B71C1C` | `fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C` |
| **Trust Boundary (Edge / DMZ)** | `#FFF3E0` | `#E65100` | `#BF360C` | `fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C` |
| **Trusted App Zone (VPC)** | `#E3F2FD` | `#1565C0` | `#0D47A1` | `fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1` |
| **Isolated Data Zone** | `#E8F5E9` | `#2E7D32` | `#1B5E20` | `fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20` |
| **CI/CD Pipeline Zone** | `#F3E5F5` | `#6A1B9A` | `#4A148C` | `fill:#F3E5F5,stroke:#6A1B9A,stroke-width:2px,color:#4A148C` |

### Thành phần (`Nodes`)

| Loại thành phần | `fill` | `stroke` | `color` | Ví dụ |
| :--- | :--- | :--- | :--- | :--- |
| **Untrusted Source** | `#FFCDD2` | `#B71C1C` | `#B71C1C` | Attacker, Malicious Payload, Compromised Package |
| **Security Control** | `#C8E6C9` | `#1B5E20` | `#1B5E20` | Auth Middleware, AWS WAF, Semgrep Gate, Trivy, OPA |
| **Application Process** | `#BBDEFB` | `#0D47A1` | `#0D47A1` | DocShare API, Thumbnail Worker, Lambda, AI Agent |
| **Data Store** | `#FFE0B2` | `#E65100` | `#BF360C` | PostgreSQL, Object Storage, KMS Key, Vault |
| **Observability** | `#FFF8E1` | `#F57F17` | `#E65100` | Structured Logs, CloudTrail, Security Hub, DefectDojo |

### Đường nối (`Links`)

- `-->` : Luồng dữ liệu hợp lệ hoặc luồng triển khai.
- `<-->` : Giao tiếp hai chiều.
- `-.->` : Gửi log, cảnh báo, telemetry hoặc quét tĩnh.
- `--x` : Tấn công bị chặn bởi Security Control hoặc CI/CD Fail Gate.
- Thêm `linkStyle default stroke:#1565C0,stroke-width:2px` ở cuối khối `flowchart`.

---

## 3. Mẫu kiến trúc DocShare Trust Boundaries

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Internet)"]
        User["Browser / Attacker<br/>(Untrusted Input)"]
    end

    subgraph Edge["Trust Boundary 1: Edge"]
        WAF["Reverse Proxy + WAF<br/>(TLS 1.3 + Rate Limit)"]
    end

    subgraph AppZone["Trust Boundary 2: Private App"]
        Auth["Auth Middleware<br/>(Verify Session + Ownership)"]
        API["DocShare API<br/>(Upload / Share / Download)"]
        Worker["Thumbnail Worker<br/>(Isolated Process)"]
    end

    subgraph DataZone["Trust Boundary 3: Isolated Data"]
        DB["PostgreSQL<br/>(Least Privilege Role)"]
        Store["Object Storage<br/>(Non-Web Bucket)"]
        Vault["KMS / Vault"]
    end

    User -->|"1. HTTPS Request"| WAF
    WAF --x|"Chặn payload độc hại"| User
    WAF -->|"2. Request hợp lệ"| Auth
    Auth -->|"3. Đã xác thực quyền"| API
    API -->|"4. Parameterized Query"| DB
    API -->|"5. Lưu tệp UUID"| Store
    API -.->|"6. Đọc khóa mã hóa"| Vault
    Worker -->|"7. Chỉ đọc tệp tạo preview"| Store

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style Edge fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style AppZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style DataZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style User fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style WAF fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Auth fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style API fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style Worker fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style DB fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Store fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style Vault fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    linkStyle default stroke:#1565C0,stroke-width:2px
```

---

## 4. Mẫu lộ trình tra cứu chuẩn OWASP

```mermaid
flowchart LR
    F["Phát hiện cụ thể<br/>(HTTP Evidence)"] --> CWE["CWE cụ thể<br/>(cwe.mitre.org)"]
    CWE --> T10["OWASP Top 10:2025<br/>(A01 - A10)"]
    T10 --> ASVS["OWASP ASVS v5.0.0<br/>(v5.0.0-X.Y.Z)"]
    ASVS --> WSTG["OWASP WSTG v4.2<br/>(WSTG-v42-CAT-NN)"]
    WSTG --> CS["OWASP Cheat Sheets<br/>(Fix + Retest)"]

    style F fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style CWE fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style T10 fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style ASVS fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style WSTG fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    style CS fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

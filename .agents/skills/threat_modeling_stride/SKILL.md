---
name: threat_modeling_stride
description: >-
  Kỹ năng thực hiện Design Review 5 bước (Session 1) cùng Threat Modeling thực chiến (Session 14)
  dựa trên mã nguồn, sơ đồ kiến trúc, API spec hoặc file IaC theo chuẩn DFD, Trust Boundaries,
  STRIDE-A (STRIDE kèm Abuse Cases), Risk Rating (Likelihood x Impact), cấu trúc Issue Card 5 phần
  và chuyển hóa mối đe dọa thành yêu cầu kiểm chứng OWASP ASVS v5.0.0 cùng AWS Security Controls.
---

# Threat Modeling STRIDE

---

## 1. Phạm vi sử dụng

- Đóng vai trò **Application Security Architect** đồng hành cùng đội phát triển ngay từ lúc thiết kế tính năng mới hoặc trước khi phát hành thay đổi kiến trúc lớn.
- Hỗ trợ 3 chế độ:
  - **Lightweight Design Review 5 bước (Session 1):** Rà soát nhanh tài liệu thiết kế kiến trúc 1–2 trang theo 5 bước (Assets → Entry Points → Trust Boundaries → 10 nguyên tắc thiết kế cùng OWASP Top 10:2025 → Abuse Cases) và ghi nhận bằng **Issue Card 5 phần**.
  - **Baseline Threat Model (Session 14):** Phân tích toàn diện một ứng dụng, microservice, kiến trúc AWS hoặc hệ thống AI Agent từ đầu, xuất đủ bộ **Security Requirements theo OWASP ASVS `v5.0.0`**.
  - **Incremental Diff Threat Model:** Chỉ phân tích phần endpoint, luồng dữ liệu, quyền IAM hoặc tích hợp mới trong một feature spec hoặc Pull Request, cập nhật thẳng vào Threat Model hiện có.

---

## 2. Quy trình 5 bước thực chiến

### Bước 1: Phân rã hệ thống

- Đọc tài liệu thiết kế, mã nguồn, OpenAPI spec hoặc Terraform/CloudFormation để liệt kê đủ 4 thành phần:
  - **Assets (Tài sản cần bảo vệ):** Dữ liệu khách hàng (PII), tài liệu mật, thông tin thanh toán, credential/API key, mã nguồn, tính khả dụng, quyền quản trị.
  - **Attacker Model:** Người dùng ẩn danh trên Internet, người dùng đã đăng nhập cố vượt quyền, nhân viên nội bộ, bên thứ ba (webhook/vendor), gói dependency bị xâm nhập.
  - **Entry Points:** Mọi điểm vào/ra dữ liệu cùng dịch vụ bên ngoài (web/API, admin panel, file upload, email link, message queue, background worker, webhook, LLM API, MCP server).
  - **Trust Boundaries:** Mọi ranh giới chuyển mức tin cậy (Internet → Edge/WAF → Private App Subnet → Background Worker → Isolated Data Zone → Third-party).
- Đọc kỹ cả **những gì tài liệu thiết kế cố tình hoặc vô tình bỏ trống** (ví dụ nói cách tạo API token nhưng không nói thời hạn hết hạn và cơ chế thu hồi).
- Vẽ sơ đồ **Mermaid Data Flow Diagram (DFD)** theo bảng màu tương phản cao chuẩn của workspace.

### Bước 2: Phân tích STRIDE-A

- Đối chiếu từng thành phần đi qua **Trust Boundary** theo [Hướng dẫn STRIDE-A](references/stride_guide.md):
  - **S**poofing (Giả mạo danh tính)
  - **T**ampering (Sửa đổi dữ liệu hoặc mã nguồn trái phép)
  - **R**epudiation (Chối bỏ hành động do thiếu audit trail)
  - **I**nformation Disclosure (Rò rỉ dữ liệu nhạy cảm)
  - **D**enial of Service (Làm gián đoạn hoặc đốt cạn tài nguyên cloud)
  - **E**levation of Privilege (Leo thang đặc quyền ứng dụng hoặc IAM)
  - **A**buse Cases (Lạm dụng luồng nghiệp vụ hợp pháp dạng *"Là kẻ tấn công, tôi muốn ... để ..."*)
- Nếu hệ thống có LLM, RAG hoặc AI Agent, bổ sung đối chiếu **OWASP LLM Top 10:2026 (`LLM01:2026`–`LLM10:2026`)** cùng **OWASP Agentic 2026 (`ASI01`–`ASI10`)**.

### Bước 3: Đánh giá rủi ro

- Xếp hạng từng mối đe dọa theo **Risk Rating (`Likelihood × Impact`)**:
  - **Likelihood:** Dựa vào yêu cầu xác thực (không cần login cao hơn cần insider), độ dễ tự động hóa bằng script, mức độ phơi bày ra Internet.
  - **Impact:** Dựa vào phạm vi dữ liệu bị ảnh hưởng (1 bản ghi đối chiếu toàn bộ bảng khách hàng), khả năng chiếm quyền quản trị, thiệt hại tài chính/tuân thủ.
- Với **Design Review nhanh (Session 1)**, đóng gói mỗi phát hiện thành **Issue Card 5 phần** (1 nguyên nhân gốc trên mỗi thẻ):
  - `Title` (lỗi gì, ở đâu) → `Principle` (nguyên tắc thiết kế bị phá vỡ) → `Category` (`A01:2025`–`A10:2025`) → `Risk` (ai tấn công, lấy được gì, dễ ra sao) → `Fix` (thay đổi nhỏ nhất thành ticket được).

### Bước 4: Chuyển hóa thành Security Requirements

- Biến mỗi biện pháp giảm thiểu trọng yếu thành yêu cầu bảo mật kiểm chứng được bám sát:
  - **OWASP ASVS `v5.0.0`** (ghi rõ phiên bản `v5.0.0-X.Y.Z` cùng Level `L1`/`L2`/`L3`), **OWASP API Top 10:2023** hoặc **AWS Security Control**.
  - Trạng thái hiện tại (`Đã có`, `Thiếu`, `Cần xác minh`), lớp thực thi (`Code`, `CI/CD`, `Cloud Infra`, `Monitoring`), chủ sở hữu (`Developer`, `AppSec`, `Platform`).
- Chuyển thành **Security Acceptance Criteria** kiểm thử được bằng unit test, integration test, custom Semgrep rule hoặc IAM policy check; rà soát riêng nhánh lỗi/timeout để chống Fail-Open.

### Bước 5: Xuất tài liệu chuẩn

- Trình bày theo `templates/threat_model_template.md`, ngắn gọn trực diện để Tech Lead cùng Developer rà soát thống nhất trong một phiên thiết kế 30–60 phút.

---

## 3. Tài liệu tham chiếu nội bộ

- [Hướng dẫn áp dụng STRIDE-A](references/stride_guide.md)

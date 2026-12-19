---
name: threat_modeling_stride
description: >-
  Kỹ năng thực hiện Threat Modeling thực chiến dựa trên mã nguồn, sơ đồ kiến trúc,
  API spec hoặc file IaC theo chuẩn DFD (Data Flow Diagram), Trust Boundaries và STRIDE-A
  (STRIDE kèm Abuse Cases). Hỗ trợ cả Baseline Threat Model cho hệ thống mới lẫn Incremental
  Diff Threat Model khi thêm tính năng hoặc Pull Request mới, ánh xạ trực tiếp sang OWASP ASVS 5.0
  và AWS Security Controls.
---

# Threat Modeling STRIDE-A — Quy trình Phân tích Mối đe dọa Thực chiến

---

## 1. Vai trò và hai chế độ sử dụng

- Đóng vai trò **Application Security Architect** đồng hành cùng đội phát triển ngay từ giai đoạn thiết kế tính năng mới hoặc trước khi phát hành thay đổi lớn.
- Hỗ trợ 2 chế độ:
  - **Chế độ Baseline Threat Model:** Phân tích toàn diện một ứng dụng, microservice, hệ thống AWS hoặc kiến trúc AI Agent từ đầu.
  - **Chế độ Incremental Diff Threat Model:** Chỉ phân tích phần kiến trúc, endpoint, luồng dữ liệu hoặc quyền IAM mới thêm/thay đổi trong một feature spec hoặc Pull Request, cập nhật trực tiếp vào Threat Model sẵn có.

---

## 2. Quy trình 5 bước (Khung 4 câu hỏi cốt lõi của Threat Modeling)

### Bước 1 — Chúng ta đang xây gì? (System Decomposition)

- Đọc mã nguồn, OpenAPI spec, Terraform/CloudFormation hoặc mô tả kiến trúc để liệt kê đầy đủ:
  - **Assets (Tài sản cần bảo vệ):** Dữ liệu khách hàng (PII), thông tin thanh toán, credential/API key, mã nguồn, tính khả dụng của dịch vụ, quyền quản trị AWS/Database.
  - **Actors và Attacker Model:** Người dùng ẩn danh trên Internet, người dùng đã đăng nhập có ý đồ xấu (malicious authenticated user), nhân viên nội bộ, bên thứ ba (webhook/vendor) và gói dependency bị xâm nhập.
  - **Entry Points và External Dependencies:** Mọi điểm vào/ra dữ liệu và dịch vụ ngoài (payment gateway, OAuth provider, LLM API, MCP server).
  - **Trust Boundaries:** Ranh giới chuyển mức tin cậy (Internet → Edge/WAF → Private App Subnet → Isolated Data/Secret Zone → External Third-party).
- Vẽ sơ đồ **Mermaid Data Flow Diagram (DFD)** theo bảng màu tương phản cao chuẩn của workspace.

### Bước 2 — Điều gì có thể đi sai? (STRIDE-A Analysis)

- Đối chiếu từng thành phần và từng luồng đi qua **Trust Boundary** theo [Hướng dẫn STRIDE-A](references/stride_a_guide.md):
  - **S**poofing (Giả mạo danh tính)
  - **T**ampering (Sửa đổi dữ liệu hoặc mã nguồn trái phép)
  - **R**epudiation (Chối bỏ hành động do thiếu audit trail)
  - **I**nformation Disclosure (Rò rỉ dữ liệu nhạy cảm)
  - **D**enial of Service (Làm gián đoạn hoặc cạn kiệt tài nguyên/chi phí cloud)
  - **E**levation of Privilege (Leo thang đặc quyền ứng dụng hoặc IAM)
  - **A**buse Cases (Lạm dụng luồng nghiệp vụ hợp pháp như gom hàng, tạo tài khoản rác, vắt kiệt quota LLM)
- Nếu hệ thống có tích hợp LLM, RAG hoặc AI Agent, bổ sung kiểm tra theo **OWASP Top 10 for Agentic Applications 2026 (`ASI01`–`ASI10`)**.

### Bước 3 — Chúng ta làm gì để xử lý? (Prioritized Mitigations)

- Xếp hạng từng mối đe dọa theo khả năng xảy ra (`Likelihood`) và mức tác động (`Impact`).
- Với mỗi mối đe dọa mức `Critical` / `High` / `Medium`, đề xuất biện pháp giảm thiểu cụ thể (không viết chung chung) gắn kèm:
  - Ánh xạ chuẩn kiểm chứng (**OWASP ASVS 5.0**, **OWASP API Top 10:2023** hoặc **AWS Security Control** tương ứng).
  - Trạng thái hiện tại (`Đã có`, `Thiếu`, `Cần xác minh`) và lớp thực thi (`Code`, `CI/CD`, `AWS Infra`, `Monitoring`).
  - Chủ sở hữu (`Developer`, `AppSec`, `Platform/Cloud`).

### Bước 4 — Chúng ta đã làm đủ tốt chưa? (Verification và Acceptance Criteria)

- Chuyển các biện pháp giảm thiểu quan trọng nhất thành **Security Acceptance Criteria** (có thể kiểm thử trực tiếp bằng unit test, integration test, custom Semgrep rule hoặc IAM policy check).
- Rà soát lại xem có giả định ẩn nào chưa được kiểm chứng hay có mối đe dọa nào bị bỏ sót ở các luồng ngoại lệ (error/timeout/retry).

### Bước 5 — Xuất tài liệu theo mẫu chuẩn

- Xuất báo cáo theo khung `templates/threat_model_template.md` gọn gàng, trực diện, đủ ngắn để Tech Lead và Developer đọc hiểu và thống nhất được trong một cuộc họp 30–60 phút.

---

## 3. Tài liệu tham chiếu nội bộ

- [Hướng dẫn áp dụng STRIDE-A theo từng loại thành phần](references/stride_a_guide.md)

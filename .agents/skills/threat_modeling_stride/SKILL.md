---
name: threat_modeling_stride
description: >-
  Kỹ năng thực hiện Threat Modeling thực chiến dựa trên mã nguồn, sơ đồ kiến trúc,
  API spec hoặc file IaC theo chuẩn DFD (Data Flow Diagram), Trust Boundaries cùng STRIDE-A
  (STRIDE kèm Abuse Cases). Hỗ trợ cả Baseline Threat Model cho hệ thống mới lẫn Incremental
  Diff Threat Model khi thêm tính năng mới, ánh xạ trực tiếp sang OWASP ASVS 5.0 cùng AWS Security Controls.
---

# Threat Modeling STRIDE

---

## 1. Phạm vi sử dụng

- Đóng vai trò **Application Security Architect** đồng hành cùng đội phát triển ngay từ lúc thiết kế tính năng mới hoặc trước khi phát hành thay đổi kiến trúc lớn.
- Hỗ trợ 2 chế độ:
  - **Baseline Threat Model:** Phân tích toàn diện một ứng dụng, microservice, kiến trúc AWS hoặc hệ thống AI Agent từ đầu.
  - **Incremental Diff Threat Model:** Chỉ phân tích phần endpoint, luồng dữ liệu, quyền IAM hoặc tích hợp mới trong một feature spec hoặc Pull Request, cập nhật thẳng vào Threat Model hiện có.

---

## 2. Quy trình 5 bước thực chiến

### Bước 1: Phân rã hệ thống

- Đọc mã nguồn, OpenAPI spec, Terraform/CloudFormation hoặc mô tả kiến trúc để liệt kê đủ 4 thành phần:
  - **Assets (Tài sản cần bảo vệ):** Dữ liệu khách hàng (PII), thông tin thanh toán, credential/API key, mã nguồn, tính khả dụng, quyền quản trị AWS/Database.
  - **Attacker Model:** Người dùng ẩn danh trên Internet, người dùng đã đăng nhập cố vượt quyền, nhân viên nội bộ, bên thứ ba (webhook/vendor), gói dependency bị xâm nhập.
  - **Entry Points:** Mọi điểm vào/ra dữ liệu cùng dịch vụ bên ngoài (payment gateway, OAuth provider, LLM API, MCP server).
  - **Trust Boundaries:** Mọi ranh giới chuyển mức tin cậy (Internet → Edge/WAF → Private App Subnet → Isolated Data Zone → Third-party).
- Vẽ sơ đồ **Mermaid Data Flow Diagram (DFD)** theo bảng màu tương phản cao chuẩn của workspace.

### Bước 2: Phân tích STRIDE-A

- Đối chiếu từng thành phần đi qua **Trust Boundary** theo [Hướng dẫn STRIDE-A](references/stride_guide.md):
  - **S**poofing (Giả mạo danh tính)
  - **T**ampering (Sửa đổi dữ liệu hoặc mã nguồn trái phép)
  - **R**epudiation (Chối bỏ hành động do thiếu audit trail)
  - **I**nformation Disclosure (Rò rỉ dữ liệu nhạy cảm)
  - **D**enial of Service (Làm gián đoạn hoặc đốt cạn tài nguyên cloud)
  - **E**levation of Privilege (Leo thang đặc quyền ứng dụng hoặc IAM)
  - **A**buse Cases (Lạm dụng luồng nghiệp vụ hợp pháp như gom hàng, tạo tài khoản rác, vắt kiệt quota LLM)
- Nếu hệ thống có LLM, RAG hoặc AI Agent, bổ sung đối chiếu **OWASP Agentic 2026 (`ASI01`–`ASI10`)**.

### Bước 3: Đề xuất biện pháp giảm thiểu

- Xếp hạng từng mối đe dọa theo khả năng xảy ra (`Likelihood`) cùng tác động (`Impact`).
- Với mỗi mối đe dọa mức `Critical` / `High` / `Medium`, ghi rõ biện pháp giảm thiểu cụ thể kèm:
  - Mã chuẩn kiểm chứng (**OWASP ASVS 5.0**, **OWASP API Top 10:2023** hoặc **AWS Security Control**).
  - Trạng thái hiện tại (`Đã có`, `Thiếu`, `Cần xác minh`), lớp thực thi (`Code`, `CI/CD`, `AWS Infra`, `Monitoring`), chủ sở hữu (`Developer`, `AppSec`, `Platform`).

### Bước 4: Thiết lập tiêu chí kiểm chứng

- Chuyển các biện pháp giảm thiểu trọng yếu thành **Security Acceptance Criteria** kiểm thử được bằng unit test, integration test, custom Semgrep rule hoặc IAM policy check.
- Rà soát lại các nhánh ngoại lệ (error, timeout, retry) xem có phát sinh hành vi Fail-Open không.

### Bước 5: Xuất báo cáo theo mẫu chuẩn

- Trình bày theo `templates/threat_model_template.md`, ngắn gọn trực diện để Tech Lead cùng Developer thống nhất được trong một cuộc họp 30–60 phút.

---

## 3. Tài liệu tham chiếu nội bộ

- [Hướng dẫn áp dụng STRIDE-A](references/stride_guide.md)

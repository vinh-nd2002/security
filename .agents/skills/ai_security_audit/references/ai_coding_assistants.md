# Rủi ro AI Coding Assistants

> [!NOTE]
> Tổng hợp lý thuyết Session 13 về các bề mặt rủi ro khi đội phát triển sử dụng công cụ AI hỗ trợ viết code (IDE copilot, CLI coding agent, MCP plugin) cùng khung nguyên tắc chính sách sử dụng an toàn.

---

## 1. Năm nhóm rủi ro đặc thù của AI Coding Assistants

- **Slopsquatting (Gói thư viện ảo do AI bịa ra):**
  - Mô hình ngôn ngữ có thể gợi ý tên thư viện không tồn tại nhưng lặp lại ổn định; kẻ tấn công đăng ký đúng tên gói đó lên npm/PyPI kèm mã độc `postinstall`.
  - Biện pháp: xác minh nguồn chính chủ, tuổi gói, lượt tải thực tế, commit lockfile và chạy `npm ci --ignore-scripts` khi kiểm tra bước đầu.
- **Rules-File / Instruction Poisoning:**
  - Kẻ tấn công giấu chỉ thị độc hại (đặc biệt bằng ký tự Unicode vô hình) trong file cấu hình AI của kho mã nguồn bên thứ ba (`.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, hoặc comment trong PR/Issue) để lái agent sinh backdoor hoặc đọc tệp bí mật.
  - Biện pháp: coi mọi repo bên ngoài là untrusted; rà soát bằng `python3 scripts/audit_skill_safety.py` trước khi nạp rule/skill.
- **Rò rỉ bí mật cùng dữ liệu mật:**
  - Developer dán khóa API, file `.env`, dữ liệu PII khách hàng hoặc mã nguồn độc quyền vào công cụ AI cá nhân không bật Zero Data Retention.
  - Biện pháp: chỉ dùng gói doanh nghiệp đã được ISMS phê duyệt; bật secret scanning tại IDE/pre-commit (`gitleaks`).
- **Tái tạo mẫu code chứa lỗ hổng phổ biến:**
  - AI thường sinh code ưu tiên chạy nhanh như nối chuỗi SQL, tắt kiểm tra TLS (`rejectUnauthorized: false`), fallback secret mặc định hoặc thiếu kiểm tra ownership (BOLA).
  - Biện pháp: mọi đoạn code sinh bởi AI bắt buộc đi qua cùng cổng kiểm soát SAST, review PR con người và unit test bảo mật như code viết tay.
- **Rủi ro thực thi lệnh tự trị:**
  - Coding agent có quyền chạy terminal, gọi MCP server hoặc đọc biến môi trường nếu bị Indirect Prompt Injection từ tài liệu web/Issue có thể xóa dữ liệu hoặc gửi credential ra ngoài.
  - Biện pháp: giới hạn quyền theo **Minimum Agency**, tắt auto-run cho lệnh mạng/ghi/xóa, cô lập trong container/sandbox và bắt buộc xác nhận con người trước khi chạy lệnh nhạy cảm.

---

## 2. Khung nguyên tắc chính sách AI Coding Tools cho nhóm kỹ thuật

- **Công cụ được phép:** Liệt kê danh sách công cụ và gói tài khoản đã ký thỏa thuận bảo mật dữ liệu (không dùng dữ liệu huấn luyện lại mô hình).
- **Phân loại dữ liệu cấm nạp:** Bí mật/khóa (`API key`, `private key`, `.env`), PII/dữ liệu khách hàng thực tế, báo cáo lỗ hổng chưa vá của khách hàng.
- **Trách nhiệm sở hữu mã nguồn:** Người mở Pull Request chịu trách nhiệm 100% về tính bảo mật, bản quyền và kiểm thử của mọi dòng code dù do người hay AI viết.
- **Cổng kiểm soát bắt buộc:** Không bỏ qua code review, SAST, secret scanning, SCA/Slopsquatting check chỉ vì mã do AI tạo ra.
- **Quản trị tiện ích mở rộng:** Mọi MCP server, plugin IDE hoặc third-party Agent Skill phải qua quy trình kiểm duyệt (`OWASP AST10`) trước khi đội phát triển cài đặt.

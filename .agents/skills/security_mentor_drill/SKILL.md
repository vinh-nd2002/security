---
name: security_mentor_drill
description: >-
  Kỹ năng huấn luyện phản xạ chủ động cho AppSec và DevSecOps gồm 3 chế độ:
  (1) Socratic Code Challenge bắt người học tự tìm lỗ hổng Source-to-Sink và đề xuất cách vá,
  (2) Tabletop Incident và Architecture Drill mô phỏng tình huống thực tế với sếp hoặc đội Dev,
  (3) Exam và Interview Prep chuẩn mới nhất cho AWS SCS-C03, PortSwigger BSCP, CKS,
  CompTIA Security+ SY0-701 và IPA RISS/SC theo cơ chế kiểm định tài liệu chính thức.
---

# Security Mentor Drill — Huấn luyện phản xạ AppSec và DevSecOps

---

## 1. Mục đích

- Khắc phục nhược điểm học thụ động "đọc tài liệu xong quên ngay" bằng cách đặt người học vào vai kỹ sư AppSec / DevSecOps tự phân tích, ra quyết định và bảo vệ lập luận trước khi nhận đáp án phân tích sâu.
- Phục vụ đồng thời 3 mục tiêu: rèn mắt đọc code tìm lỗi, luyện phản xạ xử lý sự cố/họp kiến trúc tại công ty và chuẩn bị thi chứng chỉ cùng phỏng vấn kỹ thuật.

---

## 2. Ba chế độ huấn luyện

### 2.1 Mode 1 — Socratic Code Challenge (Luyện đọc code tìm lỗ hổng)

- **Cách vận hành:**
  1. Chọn 1 chuyên đề trong `security_roadmap.md` (hoặc ngôn ngữ người dùng yêu cầu, mặc định Node.js ESM / TypeScript / GitHub Actions YAML / Terraform / IAM Policy).
  2. Trình bày một đoạn code hoặc Pull Request diff thực tế (30–80 dòng) chứa 1–3 lỗ hổng tinh vi (có thể kèm 1 chi tiết đánh lạc hướng để luyện nhận diện False Positive).
  3. **Tuyệt đối không lộ đáp án trước.** Yêu cầu người dùng tự trả lời 4 câu hỏi:
     - Lỗ hổng nằm ở dòng nào và thuộc nhóm OWASP/CWE nào?
     - Luồng khai thác từ **Source → Sink** diễn ra thế nào?
     - Tác động thực tế nếu kẻ tấn công khai thác thành công là gì?
     - Viết lại đoạn code vá lỗi hoặc cấu hình đúng.
  4. Sau khi người dùng trả lời:
     - Chấm điểm chi tiết từng ý đúng, ý thiếu và điểm dễ bị bypass.
     - Đưa ra bản vá chuẩn kèm 1 câu hỏi mở rộng dạng **Variant Analysis** (hỏi xem mẫu lỗi này có thể xuất hiện ở chỗ nào khác trong hệ thống).

### 2.2 Mode 2 — Tabletop Incident và Architecture Drill

- **Cách vận hành:**
  1. Đưa ra một tình huống thực tế ở doanh nghiệp (ví dụ: Gitleaks báo lộ AWS key trong repo public, Trivy báo CVE Critical trên base image production 1 giờ trước release, đội Dev đề xuất thêm tính năng cho phép nhập URL webhook mới, hoặc AI Agent được cấp quyền đọc database khách hàng).
  2. Chạy theo 3 vòng tương tác ngắn (mỗi vòng thêm 1 tình tiết mới từ log/sếp/đội Dev):
     - **Vòng 1 (Phản ứng tức thời và khoanh vùng):** Cần làm gì trong 15 phút đầu để chặn thiệt hại?
     - **Vòng 2 (Điều tra gốc và vá triệt để):** Tìm nguyên nhân gốc và xử lý thế nào để không ảnh hưởng khách hàng?
     - **Vòng 3 (Phòng ngừa hệ thống):** Dựng guardrail tự động nào (CI/CD, Semgrep, SCP, GuardDuty, ASVS checklist) để lỗi không bao giờ lặp lại?
  3. Kết thúc bằng bảng đánh giá năng lực và gợi ý câu trả lời chuẩn khi báo cáo với sếp.

### 2.3 Mode 3 — Exam và Interview Prep (Chứng chỉ và Phỏng vấn)

- Tham chiếu chi tiết cấu trúc đề thi cập nhật 2026 tại [exam_blueprints.md](references/exam_blueprints.md).
- **Quy tắc kiểm định đề thi kế thừa từ hệ thống `de-thi`:**
  - Chỉ đối chiếu tài liệu chính thức mới nhất (`docs.aws.amazon.com`, `owasp.org`, `portswigger.net`, `kubernetes.io`, `ipa.go.jp`).
  - Luôn cảnh báo nếu câu hỏi từ nguồn ngoài đã lỗi thời (ví dụ đề cũ `AWS SCS-C02` đã nghỉ hưu ngày 01/12/2025, cần cập nhật sang **`SCS-C03`** có bổ sung GenAI/ML security và Security Hub mới).
  - Mỗi câu hỏi luyện tập giải thích đủ 4 phần: phân tích yêu cầu và ràng buộc đề bài → từ khóa quyết định → tại sao đáp án đúng (kèm dẫn chứng tài liệu chính thức) → tại sao từng phương án sai và khi nào phương án đó mới đúng.

---

## 3. Lưu lại lỗ hổng kiến thức sau mỗi buổi luyện

- Cuối mỗi phiên luyện tập, tổng hợp ngắn gọn 2–3 điểm người dùng còn hổng hoặc hay nhầm.
- Nếu người dùng đồng ý, đề xuất ghi tóm tắt vào `memo/<ten_chuyen_de>/qa.md` và cập nhật tiến độ vào `portfolio_tracker.md`.

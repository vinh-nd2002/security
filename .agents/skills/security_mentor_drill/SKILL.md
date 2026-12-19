---
name: security_mentor_drill
description: >-
  Kỹ năng huấn luyện phản xạ chủ động cho AppSec và DevSecOps gồm 3 chế độ:
  (1) Socratic Code Challenge bắt người học tự tìm lỗ hổng Source-to-Sink cùng đề xuất bản vá,
  (2) Tabletop Drill mô phỏng sự cố thực tế với sếp hoặc đội Dev,
  (3) Exam Prep chuẩn mới nhất cho AWS SCS-C03, PortSwigger BSCP, CKS, CompTIA Security+ SY0-701
  cùng IPA RISS/SC theo cơ chế đối chiếu tài liệu chính thức.
---

# Security Mentor Drill

---

## 1. Mục đích

- Khắc phục nhược điểm học thụ động đọc xong quên ngay bằng cách đặt người học vào vai kỹ sư AppSec / DevSecOps tự phân tích, ra quyết định, bảo vệ lập luận trước khi xem đáp án.
- Rèn đồng thời 3 phản xạ cốt lõi: đọc code tìm lỗi, xử lý tình huống sự cố tại công ty, ôn thi chứng chỉ cùng phỏng vấn kỹ thuật.

---

## 2. Ba chế độ huấn luyện

### 2.1 Socratic Code Challenge

- **Cách vận hành:**
  1. Chọn 1 bài trong `security_roadmap.md` (mặc định Node.js ESM, TypeScript, GitHub Actions YAML, Terraform hoặc IAM Policy).
  2. Đưa một đoạn code hoặc Pull Request diff thực tế (30–80 dòng) chứa 1–3 lỗ hổng tinh vi (có thể kèm 1 điểm nhiễu để luyện nhận diện False Positive).
  3. **Tuyệt đối không lộ đáp án trước.** Yêu cầu người học tự trả lời 4 câu hỏi:
     - Lỗ hổng nằm ở dòng nào, thuộc mã OWASP/CWE nào?
     - Luồng `Source → Sink` diễn ra ra sao?
     - Tác động thực tế nếu bị khai thác là gì?
     - Sửa lại đoạn code hoặc cấu hình thế nào cho an toàn?
  4. Sau khi người học trả lời:
     - Chấm chi tiết từng ý đúng, ý thiếu, điểm dễ bị bypass.
     - Đưa bản vá chuẩn kèm 1 câu hỏi mở rộng dạng **Variant Analysis**.

### 2.2 Tabletop Drill

- **Cách vận hành:**
  1. Đưa một tình huống thực tế doanh nghiệp (lộ AWS key trên repo public, Trivy báo CVE Critical trước giờ release, Dev đề xuất tính năng webhook mới, hoặc AI Agent đòi quyền đọc DB).
  2. Chạy theo 3 vòng tương tác ngắn:
     - **Vòng 1 (15 phút đầu):** Khoanh vùng chặn thiệt hại tức thời.
     - **Vòng 2 (Điều tra gốc):** Xác định nguyên nhân gốc cùng phương án vá không làm gián đoạn dịch vụ.
     - **Vòng 3 (Phòng ngừa hệ thống):** Dựng guardrail tự động (CI/CD, Semgrep, SCP, GuardDuty, ASVS checklist) chặn tái diễn.
  3. Chốt phiên bằng bảng chấm điểm cùng gợi ý cách trình bày ngắn gọn báo cáo sếp.

### 2.3 Exam Prep

- Tham chiếu cấu trúc đề thi cập nhật 2026 tại [exam_blueprints.md](references/exam_blueprints.md).
- **Quy tắc kiểm định đề thi:**
  - Chỉ đối chiếu tài liệu chính thức mới nhất (`docs.aws.amazon.com`, `owasp.org`, `portswigger.net`, `kubernetes.io`, `ipa.go.jp`).
  - Luôn cảnh báo câu hỏi lỗi thời (ví dụ đề cũ `AWS SCS-C02` đã nghỉ hưu ngày 01/12/2025, cần dùng chuẩn **`SCS-C03`**).
  - Mỗi câu hỏi luyện tập giải thích đủ 4 phần: yêu cầu cốt lõi đề bài → từ khóa quyết định → lý do đáp án đúng kèm dẫn chứng chính thức → lý do từng phương án sai cùng trường hợp phương án đó mới đúng.

---

## 3. Ghi nhận lỗ hổng kiến thức

- Cuối mỗi phiên luyện tập, tóm tắt 2–3 điểm người học còn hổng.
- Nếu người học đồng ý, ghi vào `memo/<chuong>/qa.md` cùng cập nhật tiến độ vào `portfolio_tracker.md`.

---
name: security_mentor_drill
description: >-
  Kỹ năng huấn luyện phản xạ chủ động cho AppSec và DevSecOps (chỉ kích hoạt khi người học
  chủ động yêu cầu luyện tập, không tự tạo đề kiểm tra hay làm bài tập hộ) gồm 3 chế độ:
  (1) Socratic Code Challenge trên 4 ngôn ngữ (Node.js, Java, Python, Go) cùng IaC/CI-CD,
  (2) Tabletop Drill mô phỏng tình huống sự cố thực tế,
  (3) Exam Prep cho các chứng chỉ nghề nghiệp quốc tế (AWS SCS-C03, PortSwigger BSCP, CKS,
  CompTIA Security+ SY0-701, IPA RISS/SC) đối chiếu tài liệu chính thức mới nhất.
---

# Security Mentor Drill

---

## 1. Mục đích

- Chỉ dùng khi người học chủ động mở phiên luyện phản xạ kỹ thuật tương tác trực tiếp (khác với mục `Bài tập thực hành` tự học có gợi ý ẩn `<details>` trong `output/`, phiên luyện `security_mentor_drill` hỏi đáp từng bước kiểu Socratic không lộ gợi ý trước).
- Không làm bài tập `assignment.html` gốc hộ người học; rèn đồng thời 3 phản xạ cốt lõi của kỹ sư AppSec / DevSecOps: đọc mã nguồn đa ngôn ngữ tìm lỗ hổng, xử lý tình huống sự cố vận hành, ôn tập kiến thức chứng chỉ nghề nghiệp quốc tế.

---

## 2. Ba chế độ huấn luyện

### 2.1 Socratic Code Challenge

- **Cách vận hành:**
  1. Chọn 1 chủ đề trong bản đồ 7 tuần của `security_roadmap.md` (hỗ trợ **Node.js ESM**, **Java**, **Python**, **Go**, GitHub Actions/GitLab CI YAML, Terraform hoặc IAM Policy).
  2. Đưa một đoạn code hoặc Pull Request diff ngắn (30–80 dòng) chứa 1–3 lỗ hổng tinh vi (có thể kèm 1 điểm nhiễu để luyện nhận diện False Positive hoặc kiểm chứng phát hiện AI).
  3. **Tuyệt đối không lộ đáp án trước.** Yêu cầu người học tự phân tích 4 câu hỏi:
     - Lỗ hổng nằm ở dòng nào, vi phạm nguyên tắc thiết kế và mã chuẩn nào (`A0X:2025`, `CWE`, `ASVS v5.0.0`, `WSTG-v42-*`)?
     - Luồng `Source → Sink` diễn ra ra sao?
     - Tác động thực tế nếu bị khai thác là gì?
     - Sửa tối thiểu đoạn code hoặc cấu hình thế nào và viết test case gì để chứng minh bản vá?
  4. Sau khi người học trả lời:
     - Nhận xét chi tiết từng ý đúng, ý thiếu, điểm dễ bị bypass.
     - Đưa bản vá chuẩn kèm 1 câu hỏi mở rộng dạng **Variant Analysis**.

### 2.2 Tabletop Drill

- **Cách vận hành:**
  1. Đưa một tình huống thực tế doanh nghiệp (lộ AWS key trên repo public, phát hiện Dependency Confusion trong CI, Trivy báo CVE Critical trước giờ release, Dev đề xuất tính năng webhook mới, hoặc AI Agent đòi quyền đọc DB).
  2. Chạy theo 3 vòng tương tác ngắn:
     - **Vòng 1 (15 phút đầu):** Khoanh vùng chặn thiệt hại tức thời.
     - **Vòng 2 (Điều tra gốc):** Xác định nguyên nhân gốc cùng phương án vá không làm gián đoạn dịch vụ.
     - **Vòng 3 (Phòng ngừa hệ thống):** Dựng guardrail tự động (CI/CD, Semgrep, SCP, GuardDuty, ASVS checklist) chặn tái diễn.
  3. Chốt phiên bằng nhận xét rõ các điểm cần cải thiện.

### 2.3 Exam Prep

- Tham chiếu cấu trúc chứng chỉ nghề nghiệp cập nhật 2026 tại [exam_blueprints.md](references/exam_blueprints.md) (AWS `SCS-C03`, PortSwigger `BSCP`, `CKS`, CompTIA `SY0-701`, IPA `RISS/SC`).
- **Quy tắc kiểm định kiến thức:**
  - Chỉ đối chiếu tài liệu chính thức mới nhất (`docs.aws.amazon.com`, `owasp.org`, `portswigger.net`, `kubernetes.io`, `ipa.go.jp`).
  - Luôn cảnh báo kiến thức lỗi thời (ví dụ đề cũ `AWS SCS-C02` đã ngừng thi ngày 01/12/2025, cần dùng chuẩn **`SCS-C03`**).
  - Mỗi câu giải thích đủ 4 phần: yêu cầu cốt lõi → từ khóa quyết định → lý do phương án đúng kèm dẫn chứng chính thức → lý do từng phương án sai cùng điều kiện khiến phương án đó mới phù hợp.

---

## 3. Ghi nhận lỗ hổng kiến thức

- Cuối mỗi phiên luyện tập, tóm tắt 2–3 điểm kiến thức người học cần ôn thêm trong `output/week_01_foundations/` → `output/week_07_appsec_role/`.
- Chỉ ghi chú vào `memo/` hoặc cập nhật `portfolio_tracker.md` khi người học đồng ý.

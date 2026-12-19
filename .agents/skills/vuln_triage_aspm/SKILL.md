---
name: vuln_triage_aspm
description: >-
  Kỹ năng phân loại, xếp hạng ưu tiên và quản trị vòng đời lỗ hổng bảo mật (Vulnerability Triage
  và ASPM) chắt lọc từ Trail of Bits (cvss-scoring, vulnerability-triage-brocards), UnitOneAI
  (cve-triage, scanner-tuning) và SecOpsAgentKit (vuln-defectdojo). Kết hợp CVSS 4.0, EPSS,
  CISA KEV và Reachability Analysis để loại bỏ alert fatigue, soạn báo cáo bug thuyết phục Dev
  và xây dựng SLA vá lỗi thực tế.
---

# Vulnerability Triage và ASPM — Xếp hạng Rủi ro Thực tế và Giảm Alert Fatigue

---

## 1. Vai trò và nguyên tắc cốt lõi

- Đóng vai trò **AppSec Triage Lead** giúp đội ngũ kỹ thuật tập trung nguồn lực vào đúng nhóm 5%–10% lỗ hổng thực sự gây rủi ro cho hệ thống thay vì chìm trong hàng nghìn cảnh báo rời rạc từ SAST, SCA, DAST và Cloud Scanner.
- **Nguyên tắc vàng:** Không bao giờ dùng duy nhất nhãn `Critical`/`High` mặc định của scanner hay điểm CVSS thô để ép Dev dừng sprint đi vá ngay.

---

## 2. Khung xếp hạng ưu tiên 4 chiều (Risk-Based Prioritization)

Khi nhận một danh sách lỗ hổng từ SAST, SCA (Trivy/Grype/Snyk), DAST hoặc AWS Inspector/Security Hub, đánh giá theo 4 yếu tố kết hợp:

1. **Exploitability thực tế (`CISA KEV` và `EPSS`):**
   - Lỗ hổng có nằm trong danh mục đang bị khai thác ngoài thực tế (**CISA KEV**) hoặc có xác suất khai thác cao trong 30 ngày tới (**EPSS**) hay không.
2. **Reachability (Khả năng chạm tới trong mã nguồn và runtime):**
   - Với CVE thư viện (SCA): ứng dụng có thực sự import và gọi tới hàm bị lỗi hay chỉ là phụ thuộc bắc cầu (transitive dependency) không chạy tới, hoặc chỉ nằm trong `devDependencies` (chạy lúc test)?
3. **Exposure (Mức độ phơi bày ra Internet và lớp chắn hiện có):**
   - Dịch vụ bị ảnh hưởng có mở trực tiếp ra Internet, có yêu cầu xác thực trước không, và có AWS WAF / VPC Private Subnet / IAM boundary chắn phía trước không?
4. **Asset Criticality (Giá trị tài sản bị ảnh hưởng):**
   - Dịch vụ xử lý thanh toán, xác thực, PII khách hàng hoặc có IAM Role quyền rộng luôn được ưu tiên cao hơn hệ thống nội bộ không chứa dữ liệu nhạy cảm.

### Bảng quy đổi mức ưu tiên hành động và SLA tham khảo

| Mức ưu tiên nội bộ | Điều kiện kích hoạt | Hành động và SLA đề xuất |
| :--- | :--- | :--- |
| **P0 — Khẩn cấp** | Đang bị khai thác (`KEV`), lộ secret production sống, hoặc RCE/Auth Bypass/BOLA chạm trực tiếp Internet trên hệ thống quan trọng | Kích hoạt ứng cứu ngay, vá hoặc đặt biện pháp giảm thiểu tạm thời (WAF/revoke) trong **24 giờ** |
| **P1 — Cao** | Lỗ hổng `High`/`Critical` đã xác minh Reachable trên môi trường production (không bị bác bỏ False Positive) | Đưa vào sprint hiện tại, hoàn tất vá và verify trong **7–14 ngày** |
| **P2 — Trung bình** | Lỗ hổng cần điều kiện phụ mới khai thác được, hoặc nằm ở hệ thống nội bộ có lớp bảo vệ phía trước | Lên kế hoạch xử lý trong **30–60 ngày** |
| **P3 — Thấp / Chấp nhận rủi ro** | Không reachable, chỉ ảnh hưởng `devDependencies` hoặc tác động rất nhỏ | Xử lý khi nâng cấp định kỳ hoặc ghi nhận **Risk Acceptance** có thời hạn review lại |

---

## 3. Quy trình xử lý đầu ra ASPM và Tinh chỉnh Scanner

- **Chuẩn hóa về một đầu mối (DefectDojo / GitHub Security tab):**
  - Nhập toàn bộ báo cáo định dạng `SARIF` (Semgrep, Trivy, Gitleaks, Checkov) hoặc JSON (OWASP ZAP) về một nơi để bật khử trùng lặp tự động (Deduplication).
- **Quy tắc đóng gói ticket cho Developer:**
  - Mỗi ticket giao cho Dev phải ngắn gọn, đủ thông tin hành động theo `templates/security_review_report_template.md`:
    - Vị trí chính xác (`file:line` hoặc tên package + phiên bản hiện tại → phiên bản cần nâng).
    - Lý do lỗi này **quan trọng thật** trong ngữ cảnh dịch vụ của team (1–2 câu trực diện).
    - Cách tái hiện ngắn gọn (trên `localhost`/unit test) và đề xuất đoạn code sửa hoặc lệnh nâng cấp cụ thể.
- **Vòng lặp tinh chỉnh Scanner (Scanner Tuning):**
  - Mỗi khi xác nhận một nhóm cảnh báo là False Positive lặp lại nhiều lần, lập tức cập nhật rule, `.semgrepignore` hoặc custom policy thay vì tiếp tục đóng ticket thủ công mỗi tuần.
  - Theo dõi 3 chỉ số cốt lõi báo cáo định kỳ cho sếp: **MTTR** (Mean Time To Remediate), **Tỷ lệ False Positive** và **Tỷ lệ lỗ hổng P0/P1 quá hạn SLA**.

# Mẫu tham khảo trình bày Đề cương 4 file Security

> [!IMPORTANT]
> Tài liệu này chỉ dùng để tham khảo cách trình bày, mức độ chi tiết và cách đặt đề mục ở Giai đoạn 1 trước khi viết 4 file trong `output/<ten_chuyen_de>/`.
> - Luôn điều chỉnh linh hoạt theo đúng bản chất chuyên đề (Mode A hoặc Mode B), không sao chép cứng các mục riêng của ví dụ minh họa.

---

## 1. Quy tắc trình bày đề cương

- **Xác định rõ Mode ngay đầu đề cương:**
  - Ghi rõ chuyên đề thuộc **Mode A (Vulnerability và AppSec)** hay **Mode B (DevSecOps Tooling, Quy trình và CloudSec)** cùng mã chuẩn tham chiếu chính thức.
- **Xuống dòng và thụt lề sau dấu hai chấm (`:`):**
  - Đặt nhãn mục trên 1 dòng rồi xuống dòng, gạch ý và thụt lề cho phần giải thích bên dưới.
  - Không dùng dấu `;` để gom nhiều ý trên cùng 1 dòng.
- **Đề mục đơn chủ đề:**
  - Cấm dùng `&` và cấm ghép 2 chủ đề tách biệt bằng chữ `và`.
- **Giữ nguyên từ khóa kỹ thuật:**
  - Giữ tiếng Anh cho toàn bộ thuật ngữ kỹ thuật developer và security quen thuộc.
- **Tiêu đề bài Lab ngắn gọn:**
  - Chỉ nêu công việc chính, ghi rõ môi trường chạy (Local Docker `127.0.0.1`, GitHub Actions hoặc AWS Tokyo `ap-northeast-1`), thời gian ước tính và chi phí dự kiến.

---

## 2. Mẫu đề cương rút gọn minh họa cho Mode A (SSRF)

```markdown
- **Chế độ biên soạn:** Mode A (Vulnerability và AppSec)
- **Chuẩn tham chiếu chính thức:** OWASP Top 10:2025 (`A01:2025`), OWASP API Security Top 10:2023 (`API7:2023`), `CWE-918`, OWASP ASVS 5.0
- **File 1 (`01_tong_quan.md`):**
  - Định nghĩa SSRF theo OWASP và CWE-918.
  - Mức độ rủi ro khi ứng dụng chạy trên AWS (truy cập IMDSv1 `169.254.169.254`, quét dịch vụ nội bộ VPC).
  - Phân tách trách nhiệm giữa Developer (kiểm tra URL, allowlist) và Platform/Cloud (bắt buộc IMDSv2, egress control).
- **File 2 (`02_co_che_va_khai_thac.md`):**
  - Luồng Source (URL ảnh đại diện / webhook) → Sink (`fetch`/`axios` server-side).
  - Biến thể: Classic SSRF, Blind SSRF, Redirect bypass và DNS Rebinding.
  - Dấu hiệu phát hiện khi Code Review, Semgrep và VPC Flow Logs.
- **File 3 (`03_phong_thu_va_kien_truc.md`):**
  - Cặp Vulnerable Code vs Secure Code bằng Node.js ESM (validate scheme, resolve DNS trước khi gửi request, chặn dải IP private/link-local, tắt auto-redirect).
  - Defense-in-Depth kết hợp `IMDSv2` trên EC2 và outbound Security Group trên AWS.
  - Checklist kiểm chứng OWASP ASVS 5.0.
- **File 4 (`04_thuc_hanh_labs.md`):**
  - **Lab 01: Tái hiện và chặn SSRF trên dịch vụ tải ảnh đại diện**
    - Môi trường: Local Docker (`127.0.0.1`) có 1 app Node.js lỗi và 1 internal metadata mock container.
    - Thời gian ước tính: \~35 phút | Chi phí: **\$0.00**.
    - Chuỗi thực hành: Khai thác đọc mock internal endpoint → Phát hiện bằng Semgrep → Vá code bằng allowlist và chặn IP nội bộ → Viết custom Semgrep rule → Xác minh pass/fail và dọn dẹp.
```

---

## 3. Mẫu đề cương rút gọn minh họa cho Mode B (SAST Semgrep)

```markdown
- **Chế độ biên soạn:** Mode B (DevSecOps Tooling)
- **Chuẩn tham chiếu chính thức:** NIST SSDF (`SP 800-218`), OWASP SAMM v2.2.0, Semgrep Official Docs
- **File 1 (`01_tong_quan.md`):**
  - Vai trò SAST trong Secure SDLC và khác biệt của Semgrep so với regex linter và CodeQL.
  - Phân tách trách nhiệm giữa AppSec (viết custom rule, lọc nhiễu) và Developer (xử lý cảnh báo trên PR).
  - Mô hình chi phí: Semgrep OSS Engine (miễn phí) vs Semgrep AppSec Platform.
- **File 2 (`02_co_che_va_cau_hinh.md`):**
  - Cơ chế phân tích AST, Pattern Matching và Taint Mode (`pattern-sources`, `pattern-sanitizers`, `pattern-sinks`).
  - Cấu hình file `.semgrepignore`, chọn ruleset chuẩn và tối ưu giảm False Positive.
- **File 3 (`03_kien_truc_va_tich_hop.md`):**
  - Tích hợp diff-aware PR scan trên GitHub Actions xuất báo cáo SARIF lên GitHub Security tab hoặc DefectDojo.
  - Lộ trình Safe Rollout 3 pha (Audit → PR Comment → Block trên lỗi mới mức High/Critical).
- **File 4 (`04_thuc_hanh_labs.md`):**
  - **Lab 01: Quét mã nguồn Node.js và viết Custom Semgrep Rule chặn lỗi phân quyền**
    - Môi trường: Local CLI + GitHub Actions mẫu.
    - Thời gian ước tính: \~30 phút | Chi phí: **\$0.00**.
    - Kiểm chứng đủ Test Pass (code an toàn qua cổng) và Test Fail Gate (code chứa lỗ hổng bị chặn đúng dòng).
```

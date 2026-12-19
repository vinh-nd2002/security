# Mẫu trình bày đề cương bài học

> [!IMPORTANT]
> Dùng ở Giai đoạn 1 trước khi viết bất kỳ file bài học nào trong `output/<chuong>/`.
> - Ghi rõ file thuộc thể loại nào (1: Tổng quan chương, 2: Bài học AppSec, 3: Bài học DevSecOps, 4: Thực hành chương).
> - Mọi đề mục đề xuất bắt buộc đơn chủ đề (không `&`, không "và", không `vs`, không "so với", không dấu `,`).

---

## 1. Quy tắc lập đề cương

- **Chỉ rõ đường dẫn file đích:**
  - Nêu chính xác file cần tạo theo `security_roadmap.md` (ví dụ `output/02_app_vulnerabilities/02_ssrf.md`).
- **Xuống dòng sau dấu hai chấm (`:`):**
  - Đặt nhãn mục trên 1 dòng rồi xuống dòng gạch ý thụt lề cho nội dung chi tiết bên dưới.
  - Không dồn nhiều ý bằng dấu `;`.
- **Giữ nguyên từ khóa kỹ thuật:**
  - Giữ tiếng Anh cho thuật ngữ developer, security quen thuộc.

---

## 2. Mẫu đề cương Thể loại 2 (Bài học AppSec)

```markdown
- **File đích:** `output/02_app_vulnerabilities/02_ssrf.md`
- **Thể loại:** Thể loại 2 (Bài học AppSec)
- **Chuẩn tham chiếu:** OWASP Top 10:2025 (`A01:2025`), OWASP API Top 10:2023 (`API7:2023`), `CWE-918`, OWASP ASVS 5.0
- **1. Khái niệm:**
  - Định nghĩa SSRF theo OWASP cùng CWE-918.
  - Tác động thực tế khi chạy trên AWS (truy cập IMDSv1 `169.254.169.254`, quét dịch vụ nội bộ VPC).
- **2. Cơ chế hoạt động:**
  - Luồng `Source` (URL ảnh đại diện / webhook) → `Sink` (`fetch` phía server) kèm sơ đồ `mermaid`.
- **3. Kịch bản khai thác:**
  - Classic SSRF, Blind SSRF, Redirect bypass, DNS Rebinding minh họa trên `127.0.0.1`.
- **4. Code chứa lỗ hổng:**
  - Endpoint Node.js ESM tải ảnh từ `req.body.avatarUrl` không kiểm tra đích đến.
- **5. Code đã vá:**
  - Validate scheme `https:`, resolve DNS kiểm tra chặn dải IP private/loopback/link-local, tắt auto-redirect.
- **6. Phòng thủ đa lớp:**
  - Tầng Code (allowlist domain), Tầng AWS (bắt buộc EC2 `IMDSv2`, outbound Security Group), Tầng CI/CD (Semgrep rule).
- **7. Checklist kiểm tra:**
  - 6 điểm kiểm tra nhanh theo OWASP ASVS 5.0 khi review PR có gọi HTTP outbound.
```

---

## 3. Mẫu đề cương Thể loại 3 (Bài học DevSecOps)

```markdown
- **File đích:** `output/04_devsecops/02_sast.md`
- **Thể loại:** Thể loại 3 (Bài học DevSecOps)
- **Chuẩn tham chiếu:** NIST SSDF (`SP 800-218`), OWASP SAMM v2.2.0, Semgrep Official Docs
- **1. Khái niệm:**
  - Vai trò SAST trong Secure SDLC, mô hình chi phí Semgrep OSS miễn phí đối chiếu Semgrep AppSec Platform.
- **2. Phân tách trách nhiệm:**
  - Tách 3 mục riêng: Developer, AppSec, Platform.
- **3. Cơ chế hoạt động:**
  - Phân tích AST, Pattern Matching, Taint Mode (`pattern-sources`, `pattern-sanitizers`, `pattern-sinks`) kèm sơ đồ `mermaid`.
- **4. Cấu hình thực chiến:**
  - File `.semgrepignore`, chọn ruleset chuẩn, mẫu custom Semgrep rule chặn lỗi phân quyền Node.js.
- **5. Tích hợp hệ thống:**
  - Chạy diff-aware trên GitHub Actions xuất báo cáo SARIF, lộ trình triển khai 3 pha (Audit → Warn → Selective Block).
- **6. Kiểm soát cảnh báo giả:**
  - Viết test `ruleid:` / `ok:`, đo tỷ lệ False Positive, giới hạn của SAST với lỗi logic nghiệp vụ.
```

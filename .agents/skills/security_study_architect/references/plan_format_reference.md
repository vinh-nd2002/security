# Mẫu trình bày đề cương bài học

> [!IMPORTANT]
> Dùng ở Giai đoạn 1 trước khi viết bất kỳ file bài học nào trong `output/<chuong>/`.
> - Ghi rõ file thuộc thể loại nào (1: Tổng quan chương, 2: Bài học AppSec, 3: Bài học DevSecOps, 4: Thực hành chương).
> - Mọi đề mục đề xuất bắt buộc đơn chủ đề (không `&`, không "và", không `vs`, không "so với", không dấu `,`).
> - Nêu rõ ví dụ dữ liệu thật, thuật ngữ cần giải thích lần đầu cùng phạm vi code mẫu ngắn gọn (tách boilerplate dựng server sang `0X_labs.md`).

---

## 1. Quy tắc lập đề cương

- **Chỉ rõ đường dẫn file đích:**
  - Nêu chính xác file cần tạo theo `security_roadmap.md` (ví dụ `output/02_app_vulnerabilities/02_ssrf.md`).
- **Xác minh chuẩn trước khi chốt đề cương:**
  - Đối chiếu trực tiếp `OWASP Top 10:2025`, `OWASP API Security Top 10:2023`, `OWASP ASVS v5.0.0` (đúng số chương, số mục cùng Level), `CWE`, `RFC` và tài liệu AWS hiện hành.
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
- **Chuẩn tham chiếu:** OWASP Top 10:2025 (`A01:2025`), OWASP API Top 10:2023 (`API7:2023`), `CWE-918`, OWASP ASVS v5.0.0 (`V1.3.6`, `V1.5.3`, `V12.3.1`–`V12.3.2`, `V13.1.1`, `V13.2.4`–`V13.2.5`, `V15.3.2`)
- **1. Khái niệm:**
  - Mở đầu bằng `Hiểu đơn giản là:`, giải thích thuật ngữ `outbound request`, `allowlist`, `VPC`, kèm ví dụ thực tế nhanh về link preview và mục `Chuẩn tham chiếu:` cuối Mục 1.
- **2. Cơ chế hoạt động:**
  - Tách 4 mục con theo khuôn 3 phần (`Vấn đề cần giải quyết` → `Cách hoạt động` → `Ví dụ minh họa cụ thể` bằng gói HTTP thô và bảng CIDR IANA) kèm sơ đồ `mermaid`.
- **3. Kịch bản khai thác:**
  - Classic SSRF, Blind SSRF, Redirect bypass, DNS Rebinding minh họa từng bước trên `127.0.0.1`.
- **4. Code chứa lỗ hổng:**
  - Đoạn Node.js ESM ngắn gọn (~35 dòng) tải URL từ `req.body.url` dùng blacklist chuỗi yếu và bật auto-redirect.
- **5. Code đã vá:**
  - Đoạn Node.js ESM ngắn gọn (~70 dòng) tập trung vào `validateTargetUrl`, `isBlockedIp` cùng DNS pinning tắt redirect (boilerplate server đầy đủ đặt tại `09_labs.md`).
- **6. Phòng thủ đa lớp:**
  - Tầng Code (allowlist domain), Tầng Edge (egress proxy), Tầng Hạ tầng (AWS EC2 `IMDSv2` với `HttpTokens = required`, `HttpPutResponseHopLimit = 1`, ECS Task Role / EKS Pod Identity), Tầng CI/CD (Semgrep rule).
- **7. Checklist kiểm tra:**
  - 7 điểm kiểm tra nhanh đối chiếu chính xác OWASP ASVS v5.0.0.
```

---

## 3. Mẫu đề cương Thể loại 3 (Bài học DevSecOps)

```markdown
- **File đích:** `output/04_devsecops/02_sast.md`
- **Thể loại:** Thể loại 3 (Bài học DevSecOps)
- **Chuẩn tham chiếu:** NIST SSDF (`SP 800-218`), OWASP SAMM v2.2.0, Semgrep Official Docs
- **1. Khái niệm:**
  - Mở đầu bằng `Hiểu đơn giản là:`, giải thích vai trò SAST trong Secure SDLC, mô hình chi phí Semgrep OSS miễn phí đối chiếu Semgrep AppSec Platform, gom chuẩn xuống `Chuẩn tham chiếu:`.
- **2. Phân tách trách nhiệm:**
  - Tách 3 mục riêng: Developer, AppSec, Platform.
- **3. Cơ chế hoạt động:**
  - Giải thích thuật ngữ AST, Pattern Matching, Taint Mode (`pattern-sources`, `pattern-sanitizers`, `pattern-sinks`) kèm ví dụ luồng dữ liệu thật và sơ đồ `mermaid`.
- **4. Cấu hình thực chiến:**
  - File `.semgrepignore`, chọn ruleset chuẩn, mẫu custom Semgrep rule chặn lỗi phân quyền Node.js.
- **5. Tích hợp hệ thống:**
  - Chạy diff-aware trên GitHub Actions xuất báo cáo SARIF, lộ trình triển khai 3 pha (Audit → Warn → Selective Block).
- **6. Kiểm soát cảnh báo giả:**
  - Viết test `ruleid:` / `ok:`, đo tỷ lệ False Positive, giới hạn của SAST với lỗi logic nghiệp vụ.
```

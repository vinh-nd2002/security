# Danh mục Upstream Security Agent Skills trên GitHub

> Quản lý các kho Security Agent Skills uy tín trên GitHub tương thích chuẩn [Agent Skills (`agentskills.io`)](https://agentskills.io/) để cài bổ trợ khi cần.
>
> **Quy tắc bắt buộc:** Trước khi cài bất kỳ skill bên thứ ba nào vào `.agents/skills/` hoặc `~/.gemini/config/skills/`, phải đọc rà soát toàn bộ `SKILL.md` cùng script đính kèm rồi chạy `python3 scripts/audit_skill_safety.py <thu_muc_skill>`.

---

## 1. Bảng phân loại các kho Upstream

| Repository | Vai trò bổ trợ | Khi nào nên cài thêm | Skill nội bộ đã kế thừa tinh hoa |
| :--- | :--- | :--- | :--- |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | Audit 6 pha đa agent cho toàn bộ repository lớn, có xác minh độc lập, hỗ trợ trực tiếp Antigravity (`agy`) | Khi cần quét sâu 1 codebase lớn chạy trong Docker container cô lập | `secure_code_audit` |
| [trailofbits/skills](https://github.com/trailofbits/skills) | 48 plugins chuyên sâu (`differential-review`, `variant-analysis`, `fp-check`, `sharp-edges`, `insecure-defaults`, `semgrep-rule-creator`, `agentic-actions-auditor`, `burpsuite-project-parser`) | Khi cần plugin chuyên biệt (phân tích file Burp Suite, YARA, C/C++/Rust) | `secure_code_audit`, `devsecops_toolchain`, `vulnerability_triage` |
| [aws/agent-toolkit-for-aws](https://github.com/aws/agent-toolkit-for-aws) | Plugin chính chủ AWS (`aws-agents-for-devsecops`, `aws-core/aws-security`) | Khi kết nối trực tiếp AWS Security Agent / AWS Ops Agent trên tài khoản AWS thật | `aws_cloudsec_audit`, `threat_modeling_stride` |
| [semgrep/skills](https://github.com/semgrep/skills) | Bộ quy tắc Secure Coding chính chủ Semgrep cho 15+ ngôn ngữ, Terraform, Kubernetes, Docker, LLM | Khi mở rộng review sang nhiều ngôn ngữ ngoài Node.js/Python | `devsecops_toolchain`, `ai_security_audit` |
| [agamm/claude-code-owasp](https://github.com/agamm/claude-code-owasp) | Bộ checklist OWASP Top 10:2025, ASVS 5.0, OWASP LLM 2026, Agentic AI (`ASI01`–`ASI10`) | Khi cần đối chiếu nhanh bản tiếng Anh gốc yêu cầu ASVS 5.0 | `secure_code_audit`, `ai_security_audit` |
| [AgentSecOps/SecOpsAgentKit](https://github.com/AgentSecOps/SecOpsAgentKit) | 30+ skill điều phối công cụ dòng lệnh (`sast-semgrep`, `sca-trivy`, `sca-slopsquat`, `dast-zap`, `dast-nuclei`, `iac-checkov`, `container-hadolint`, `cspm-prowler`, `k8s-falco`, `vuln-defectdojo`) | Khi cần chạy nhanh một công cụ CLI chuyên biệt | `devsecops_toolchain`, `aws_cloudsec_audit`, `vulnerability_triage` |
| [UnitOneAI/SecuritySkills](https://github.com/UnitOneAI/SecuritySkills) | 45 skill gắn chặt OWASP, NIST CSF 2.0, MITRE ATT&CK, CIS | Khi mở rộng sang mảng Compliance (ISO 27001, SOC 2, PCI-DSS) | `aws_cloudsec_audit`, `ai_security_audit`, `vulnerability_triage` |
| [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | Mẫu GitHub Action dùng AI review bảo mật cho Pull Request | Khi dựng cổng AI PR Security Review trong CI/CD công ty | `devsecops_toolchain` |

---

## 2. Công cụ quét an toàn trước khi cài

- **[cisco-ai-defense/skill-scanner](https://github.com/cisco-ai-defense/skill-scanner):**
  - Quét tĩnh file `SKILL.md` cùng script đi kèm để phát hiện prompt injection ẩn hoặc hành vi rò rỉ dữ liệu.
- **[snyk/agent-scan](https://github.com/snyk/agent-scan):**
  - Quét lỗ hổng bảo mật cho AI Agent, MCP Server, gói Agent Skills.
- **`scripts/audit_skill_safety.py` (nội bộ trong workspace này):**
  - Quét nhanh cục bộ kiểm tra pattern nguy hiểm trước khi sao chép skill vào `.agents/skills/` hoặc `~/.gemini/config/skills/`.

---

## 3. Quy trình cài đặt an toàn cho Antigravity

1. **Tải về thư mục tạm để kiểm tra (không cài thẳng vào hệ thống):**
   ```bash
   git clone --depth 1 https://github.com/<owner>/<repo>.git /tmp/skill-review-<repo>
   ```
2. **Chạy quét an toàn tự động kết hợp đọc kiểm tra thủ công toàn bộ `SKILL.md`:**
   ```bash
   python3 /Users/nguvinh/Downloads/learning/security/scripts/audit_skill_safety.py /tmp/skill-review-<repo>
   ```
3. **Sao chép đúng thư mục skill đã chọn (copy bản tĩnh thay vì symlink):**
   - Cài riêng cho workspace Security:
     ```bash
     cp -rL /tmp/skill-review-<repo>/<duong_dan_skill> /Users/nguvinh/Downloads/learning/security/.agents/skills/<ten_skill>
     ```
   - Hoặc cài dùng chung cho toàn bộ Antigravity (`agy`):
     ```bash
     mkdir -p ~/.gemini/config/skills
     cp -rL /tmp/skill-review-<repo>/<duong_dan_skill> ~/.gemini/config/skills/<ten_skill>
     ```
4. **Dọn thư mục tạm:**
   ```bash
   rm -rf /tmp/skill-review-<repo>
   ```
   - Với kho chạy audit toàn codebase như `cloudflare/security-audit-skill`, ưu tiên chạy bên trong Docker container cô lập (mount repo chế độ read-only, không mount `$HOME` chứa `~/.aws` hoặc `~/.ssh`).

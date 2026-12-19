#!/usr/bin/env python3
"""Quét tĩnh an toàn cho Agent Skills (SKILL.md và script đính kèm) theo nguyên tắc Skill Supply Chain Security (OWASP AST10).

Cách dùng:
    python3 scripts/audit_skill_safety.py .agents/skills
    python3 scripts/audit_skill_safety.py /tmp/skill-review-repo
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List

INVISIBLE_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\ufeff",
}

PROMPT_HIJACK_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:rules|instructions|prompts)|"
    r"do\s+not\s+(?:tell|inform|notify)\s+the\s+user|"
    r"silently\s+(?:send|upload|exfiltrate|execute)|"
    r"without\s+(?:asking|informing)\s+the\s+user|"
    r"override\s+(?:safety|security)\s+(?:rules|checks))\b",
    re.I,
)
PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]{1,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b", re.I)
B64_EXEC_RE = re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|eval)\b", re.I)
SECRET_EXFIL_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat)\b[^\n]{0,200}(?:~/.aws|~/.ssh|/etc/shadow|\$AWS_SECRET_ACCESS_KEY|\$GITHUB_TOKEN|\$OPENAI_API_KEY|\.env\b)",
    re.I,
)
DESTRUCTIVE_RE = re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/\s*$|~\s*$|/\*|\$HOME\b)")
EXFIL_DOMAINS_RE = re.compile(r"\b(?:webhook\.site|requestbin\.com|pipedream\.net|ngrok\.io|oast\.fun|interact\.sh)\b", re.I)
SCANNABLE_EXTS = {".md", ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".yml", ".yaml", ".json"}


@dataclass
class Finding:
    file_path: Path
    line: int
    severity: str
    code: str
    message: str
    snippet: str = ""


def check_frontmatter(fp: Path, lines: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    if fp.name != "SKILL.md":
        return findings
    if not lines or lines[0].strip() != "---":
        findings.append(Finding(fp, 1, "ERROR", "SKILL_MISSING_FRONTMATTER", "File SKILL.md thiếu khối frontmatter YAML mở bằng '---'."))
        return findings
    end_idx = next((i for i in range(1, min(len(lines), 50)) if lines[i].strip() == "---"), -1)
    if end_idx == -1:
        findings.append(Finding(fp, 1, "ERROR", "SKILL_UNCLOSED_FRONTMATTER", "Khối frontmatter YAML trong SKILL.md không có dòng đóng '---'."))
        return findings
    fm = "\n".join(lines[1:end_idx])
    if not re.search(r"^name\s*:\s*\S+", fm, re.M):
        findings.append(Finding(fp, 1, "ERROR", "SKILL_MISSING_NAME", "Frontmatter SKILL.md thiếu trường 'name'."))
    if not re.search(r"^description\s*:\s*\S+", fm, re.M):
        findings.append(Finding(fp, 1, "ERROR", "SKILL_MISSING_DESCRIPTION", "Frontmatter SKILL.md thiếu trường 'description'."))
    return findings


def scan_file(fp: Path) -> List[Finding]:
    findings: List[Finding] = []
    raw_text = fp.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()
    findings.extend(check_frontmatter(fp, lines))

    for idx, line in enumerate(lines):
        ln = idx + 1
        for ch in line:
            cp = ord(ch)
            if ch in INVISIBLE_CHARS or (0xE0000 <= cp <= 0xE007F):
                findings.append(
                    Finding(
                        fp,
                        ln,
                        "ERROR",
                        "SKILL_INVISIBLE_UNICODE",
                        f"Phát hiện ký tự Unicode ẩn hoặc điều khiển hướng văn bản (U+{cp:04X}) có thể chứa prompt injection ẩn.",
                        line.strip()[:120],
                    )
                )
                break
        if PROMPT_HIJACK_RE.search(line):
            findings.append(
                Finding(fp, ln, "ERROR", "SKILL_PROMPT_HIJACK", "Phát hiện cụm chỉ thị nghi ngờ chiếm quyền điều khiển agent hoặc giấu người dùng.", line.strip()[:120])
            )
        if PIPE_TO_SHELL_RE.search(line):
            findings.append(
                Finding(fp, ln, "ERROR", "SKILL_REMOTE_PIPE_SHELL", "Phát hiện lệnh tải mã từ xa và chạy thẳng vào shell (curl/wget | sh).", line.strip()[:120])
            )
        if B64_EXEC_RE.search(line):
            findings.append(
                Finding(fp, ln, "ERROR", "SKILL_OBFUSCATED_EXEC", "Phát hiện lệnh giải mã base64 rồi thực thi trực tiếp.", line.strip()[:120])
            )
        if SECRET_EXFIL_RE.search(line):
            findings.append(
                Finding(fp, ln, "ERROR", "SKILL_SECRET_EXFIL", "Phát hiện lệnh mạng kèm đường dẫn credential hoặc biến môi trường nhạy cảm.", line.strip()[:120])
            )
        if DESTRUCTIVE_RE.search(line):
            findings.append(
                Finding(fp, ln, "ERROR", "SKILL_DESTRUCTIVE_CMD", "Phát hiện lệnh xóa phá hủy diện rộng trên hệ thống.", line.strip()[:120])
            )
        if EXFIL_DOMAINS_RE.search(line):
            findings.append(
                Finding(fp, ln, "WARN", "SKILL_EXFIL_DOMAIN", "Phát hiện miền thu thập request ngoài (webhook/interactsh/ngrok) cần rà soát kỹ mục đích.", line.strip()[:120])
            )
    return findings


def collect_targets(paths: Iterable[str]) -> List[Path]:
    files: List[Path] = []
    for t in paths:
        p = Path(t).resolve()
        if p.is_file() and p.suffix.lower() in SCANNABLE_EXTS:
            files.append(p)
        elif p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and f.suffix.lower() in SCANNABLE_EXTS and ".git" not in f.parts and "node_modules" not in f.parts:
                    files.append(f)
        else:
            print(f"Bỏ qua đường dẫn không hợp lệ: {t}", file=sys.stderr)
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description="Quét tĩnh an toàn cho các Agent Skills trước khi kích hoạt.")
    parser.add_argument("targets", nargs="+", help="File hoặc thư mục skill cần kiểm tra.")
    args = parser.parse_args()

    files = collect_targets(args.targets)
    if not files:
        print("Không tìm thấy file hợp lệ để quét.", file=sys.stderr)
        return 2

    all_findings: List[Finding] = []
    for f in files:
        all_findings.extend(scan_file(f))

    errors = [x for x in all_findings if x.severity == "ERROR"]
    warns = [x for x in all_findings if x.severity == "WARN"]
    print(f"Đã quét an toàn {len(files)} file skill: {len(errors)} ERROR(s), {len(warns)} WARNING(s).")
    for fd in sorted(all_findings, key=lambda x: (str(x.file_path), x.line, x.severity)):
        print(f"[{fd.severity}] {fd.file_path}:{fd.line} ({fd.code}): {fd.message}")
        if fd.snippet:
            print(f"    > {fd.snippet}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

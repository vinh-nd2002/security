#!/usr/bin/env python3
"""Kiểm tra cú pháp Markdown, Mermaid, LaTeX, JSON, YAML, Ethical Boundary, đề mục đơn chủ đề, tên file sạch và URL sống.

Cách dùng:
    python3 scripts/check_md_format.py output/01_web_foundation
    python3 scripts/check_md_format.py . --strict-style --check-urls
    python3 scripts/check_md_format.py . --strict-style --summary-only
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlparse

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

ASCII_BOX = set("┌┐└┘├┤┬┴┼─│═║╔╗╚╝╠╣╦╩╬")
VN_ACCENT_RE = re.compile(
    r"[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđ"
    r"ÀÁẠẢÃÂẦẤẬẨẪĂẰẮẶẲẴÈÉẸẺẼÊỀẾỆỂỄÌÍỊỈĨÒÓỌỎÕÔỒỐỘỔỖƠỜỚỢỞỠÙÚỤỦŨƯỪỨỰỬỮỲÝỴỶỸĐ]"
)
REDIRECTS = ("vertexaisearch.cloud.google.com", "google.com/url?", "bit.ly/", "tinyurl.com/", "t.co/")
MERMAID_TYPES = (
    "flowchart",
    "graph",
    "sequenceDiagram",
    "stateDiagram-v2",
    "stateDiagram",
    "classDiagram",
    "erDiagram",
    "xychart-beta",
)
HTML_DECOR_RE = re.compile(r"<\s*/?\s*(?:b|i|u|span|div|p|sub|sup|font|strong|em)\b", re.I)
BR_RE = re.compile(r"<\s*br\s*/?\s*>", re.I)
USD_CODE_RE = re.compile(r"^~?\\?\$\s*\d[\d,]*(?:\.\d+)?(?:\s*/\s*[\w-]+)?$")
CURRENCY_PAIR_RE = re.compile(r"(?<!\\)\$\d[\d,]*(?:\.\d+)?[^$\n]{1,120}(?<!\\)\$\d[\d,]*(?:\.\d+)?")
LAB_TIME_RE = re.compile(r"(?:thời gian[^\n]{0,40}(?:phút|giờ)|ước tính[^\n]{0,30}(?:phút|giờ))", re.I)
ATTACK_CMD_RE = re.compile(r"\b(?:curl|sqlmap|ffuf|nuclei|nikto|nmap|zap-baseline\.py|zap-api-scan\.py)\b", re.I)
HEADING_COMPOUND_RE = re.compile(r"(?:\bvà\b|\bvs\.?\b|\bso với\b|&|,)", re.I)
FILENAME_COMPOUND_RE = re.compile(r"(?:_va_|_and_|_vs_)", re.I)
SAFE_LAB_HOSTS = {
    "localhost",
    "127.0.0.1",
    "::1",
    "host.docker.internal",
    "example.com",
    "example.org",
    "app-vulnerable",
    "app-fixed",
}
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"


@dataclass
class Issue:
    file_path: Path
    line: int
    severity: str
    code: str
    message: str
    snippet: str = ""
    hint: str = ""


def add(
    issues: List[Issue],
    fp: Path,
    ln: int,
    code: str,
    msg: str,
    sev: str = "ERROR",
    snippet: str = "",
    hint: str = "",
) -> None:
    issues.append(Issue(fp, ln, sev, code, msg, snippet[:120], hint))


def extract_code_spans(line: str, fp: Path, ln: int) -> Tuple[List[str], str, List[Issue]]:
    issues, spans, chars = [], [], list(line)
    i, n = 0, len(line)
    while i < n:
        if line[i] == "\\":
            i += 2
            continue
        if line[i] != "`":
            i += 1
            continue
        start = i
        while i < n and line[i] == "`":
            i += 1
        ticks, j, close = i - start, i, -1
        while j < n:
            if line[j] == "`":
                cs = j
                while j < n and line[j] == "`":
                    j += 1
                if j - cs == ticks:
                    close = cs
                    break
            else:
                j += 1
        if close == -1:
            add(issues, fp, ln, "MD_UNBALANCED_BACKTICKS", "Dấu backtick (`) mở không có dấu đóng.", snippet=line.strip())
            break
        spans.append(line[i:close])
        end = close + ticks
        chars[start:end] = [" "] * (end - start)
        i = end
    return spans, "".join(chars), issues


def validate_mermaid(fp: Path, start_ln: int, block: List[str]) -> List[Issue]:
    issues: List[Issue] = []
    items = [(start_ln + 1 + idx, raw) for idx, raw in enumerate(block) if raw.strip() and not raw.strip().startswith("%%")]
    if not items:
        add(issues, fp, start_ln, "MERMAID_EMPTY", "Khối sơ đồ Mermaid rỗng.")
        return issues

    first_ln, first_s = items[0][0], items[0][1].strip()
    kind: Optional[str] = next((p for p in MERMAID_TYPES if first_s == p or first_s.startswith(p + " ")), None)
    if not kind:
        add(issues, fp, first_ln, "MERMAID_UNSUPPORTED_TYPE", f"Loại sơ đồ Mermaid không hợp lệ: '{first_s}'.", snippet=first_s)
        return issues

    is_flow = kind in ("flowchart", "graph")
    if is_flow and (len(first_s.split()) < 2 or first_s.split()[1] not in ("TB", "TD", "BT", "RL", "LR")):
        add(issues, fp, first_ln, "MERMAID_FLOW_DIRECTION", f"Hướng flowchart không hợp lệ: '{first_s}'.", snippet=first_s)

    sg_depth = seq_depth = st_braces = 0
    for ln, raw in items:
        s = raw.strip()
        if "$" in s:
            add(issues, fp, ln, "MERMAID_DOLLAR_SIGN", "Cấm ký tự '$' trong Mermaid (viết '0 USD').", snippet=s)
        if HTML_DECOR_RE.search(s):
            add(issues, fp, ln, "MERMAID_HTML_TAG", "Cấm thẻ HTML trang trí (<b>, <span>...) trong Mermaid.", snippet=s)

        unquoted = re.sub(r'"[^"]*"', '""', s)
        if BR_RE.search(s):
            if not is_flow:
                add(issues, fp, ln, "MERMAID_HTML_TAG", "Chỉ cho phép <br/> trong nhãn có ngoặc kép của flowchart/graph.", snippet=s)
            elif BR_RE.search(unquoted):
                add(issues, fp, ln, "MERMAID_HTML_TAG", "Thẻ <br/> trong flowchart phải đặt bên trong dấu ngoặc kép \"...\".", snippet=s)

        if ln == first_ln:
            continue

        if is_flow:
            if s.count('"') % 2 != 0:
                add(issues, fp, ln, "MERMAID_UNBALANCED_QUOTES", "Dấu ngoặc kép (\") không cân bằng trong flowchart.", snippet=s)
                continue
            if re.match(r"^(?:style|classDef|class|linkStyle|click|direction)\b", s):
                continue
            if re.match(r"^subgraph\b", s):
                sg_depth += 1
            elif s == "end":
                sg_depth -= 1
                if sg_depth < 0:
                    add(issues, fp, ln, "MERMAID_SUBGRAPH_UNBALANCED", "Dư từ khóa 'end' trong flowchart.")
                continue
            if "<-.->" in unquoted or re.search(r"(?<![-<.=])(?:->|<-|<->)(?![->.])", unquoted):
                add(issues, fp, ln, "MERMAID_FLOW_INVALID_ARROW", "Mũi tên flowchart không hợp lệ.", snippet=s)
            if any(re.search(r"[():/\\;]", m.group(1)) for m in re.finditer(r"\[([^\]\"]+)\]", unquoted)):
                add(issues, fp, ln, "MERMAID_FLOW_UNQUOTED_LABEL", "Nhãn node chứa ký tự đặc biệt phải bọc trong dấu ngoặc kép \"...\".", snippet=s)
            if any("|" in m.group(1) for m in re.finditer(r"(?:-->|-.->|<-->|==>|---)\s*\|([^|]*)\|", s)):
                add(issues, fp, ln, "MERMAID_FLOW_PIPE_IN_EDGE", "Không đặt '|' trong nhãn mũi tên flowchart.", snippet=s)

        elif kind == "sequenceDiagram":
            clean = re.sub(r"#(?:35|59);", "", s)
            if ";" in clean:
                add(issues, fp, ln, "MERMAID_SEQ_SEMICOLON", "Cấm dấu ';' trần trong sequenceDiagram.", snippet=s)
            if "#" in clean:
                add(issues, fp, ln, "MERMAID_SEQ_HASH_COMMENT", "Cấm '#' trần trong sequenceDiagram.", snippet=s)
            if re.match(r"^(?:loop|alt|opt|par|critical|break|rect|box)\b", s):
                seq_depth += 1
            elif s == "end":
                seq_depth -= 1
                if seq_depth < 0:
                    add(issues, fp, ln, "MERMAID_SEQ_BLOCK_UNBALANCED", "Dư từ khóa 'end' trong sequenceDiagram.")
            if re.search(r"-.->|<-->|==>", s):
                add(issues, fp, ln, "MERMAID_SEQ_INVALID_ARROW", "Không dùng mũi tên flowchart trong sequenceDiagram.", snippet=s)

        elif kind in ("stateDiagram", "stateDiagram-v2"):
            st_braces += unquoted.count("{") - unquoted.count("}")
            if re.search(r"(?<![-])->(?![->])", unquoted.split(":", 1)[0]):
                add(issues, fp, ln, "MERMAID_STATE_INVALID_ARROW", "stateDiagram yêu cầu mũi tên '-->' thay vì '->'.", snippet=s)

    if is_flow and sg_depth > 0:
        add(issues, fp, start_ln, "MERMAID_SUBGRAPH_UNBALANCED", f"Thiếu {sg_depth} từ khóa 'end' trong flowchart.")
    if kind == "sequenceDiagram" and seq_depth > 0:
        add(issues, fp, start_ln, "MERMAID_SEQ_BLOCK_UNBALANCED", f"Thiếu {seq_depth} từ khóa 'end' trong sequenceDiagram.")
    if kind in ("stateDiagram", "stateDiagram-v2") and st_braces != 0:
        add(issues, fp, start_ln, "MERMAID_STATE_UNBALANCED_BRACE", "Ngoặc nhọn '{' và '}' không cân bằng trong stateDiagram.")
    return issues


def validate_json(fp: Path, open_ln: int, block: List[str]) -> List[Issue]:
    issues: List[Issue] = []
    text = "\n".join(block).strip()
    if not text:
        return issues
    for idx, line in enumerate(block):
        if re.search(r"(?:^|\s)\.\.\.(?:\s|,|$)", line.strip()):
            add(issues, fp, open_ln + 1 + idx, "JSON_ELLIPSIS_TRUNCATION", "Khối JSON chứa '...' cắt bớt nội dung.", snippet=line.strip())
            return issues
    try:
        json.loads(text)
    except json.JSONDecodeError as exc:
        snip = block[exc.lineno - 1].strip() if 0 < exc.lineno <= len(block) else ""
        add(issues, fp, open_ln + exc.lineno, "JSON_INVALID_SYNTAX", f"JSON không hợp lệ: {exc.msg}", snippet=snip)
    return issues


def validate_yaml_text(fp: Path, open_ln: int, block: List[str]) -> List[Issue]:
    issues: List[Issue] = []
    text = "\n".join(block)
    if not text.strip():
        return issues
    for idx, line in enumerate(block):
        if "\t" in line:
            add(issues, fp, open_ln + 1 + idx, "YAML_TAB_INDENT", "YAML không cho phép dùng ký tự Tab để thụt lề.", snippet=line.strip())
    if yaml is not None:
        try:
            list(yaml.safe_load_all(text))
        except Exception as exc:
            ln = open_ln + 1
            mark = getattr(exc, "problem_mark", None)
            if mark is not None:
                ln = open_ln + 1 + mark.line
            add(issues, fp, ln, "YAML_INVALID_SYNTAX", f"YAML không hợp lệ: {exc}")
    return issues


def validate_inline_math(fp: Path, ln: int, masked: str, raw: str) -> List[Issue]:
    issues: List[Issue] = []
    if CURRENCY_PAIR_RE.search(masked):
        add(
            issues,
            fp,
            ln,
            "MATH_CURRENCY_PAIR_CORRUPTION",
            "Cặp giá tiền '$' chưa escape làm biến dạng văn bản thành LaTeX.",
            snippet=raw.strip(),
            hint="Escape thành '\\$'.",
        )
        return issues
    cleaned = re.sub(r"\\\$", "  ", masked).replace("$$", "  ")
    pos = [m.start() for m in re.finditer(r"\$", cleaned)]
    if len(pos) % 2 != 0:
        add(
            issues,
            fp,
            ln,
            "MATH_UNESCAPED_OR_UNCLOSED_DOLLAR",
            "Số dấu '$' không chẵn (thiếu đóng công thức hoặc quên escape '\\$').",
            snippet=raw.strip(),
        )
        return issues
    for i in range(0, len(pos), 2):
        expr = cleaned[pos[i] + 1 : pos[i + 1]]
        if expr.count("{") != expr.count("}"):
            add(issues, fp, ln, "MATH_UNBALANCED_BRACES", "Ngoặc nhọn '{' và '}' không cân bằng trong LaTeX inline.", snippet=expr)
    return issues


def validate_lab_ethical_line(fp: Path, ln: int, line: str) -> List[Issue]:
    issues: List[Issue] = []
    if not ATTACK_CMD_RE.search(line):
        return issues
    for mu in re.finditer(r"https?://[^\s<>)\"'`]+", line):
        url = mu.group(0).rstrip(".,;:")
        host = (urlparse(url).hostname or "").lower()
        if host and host not in SAFE_LAB_HOSTS and not host.endswith(".local") and not host.endswith(".localhost"):
            add(
                issues,
                fp,
                ln,
                "LAB_ETHICAL_EXTERNAL_TARGET",
                f"Lệnh kiểm thử/khai thác nhắm tới host ngoài sandbox cục bộ: '{host}'. Chỉ dùng 127.0.0.1/localhost hoặc example.com.",
                snippet=line.strip(),
            )
    return issues


def validate_labs(fp: Path, lines: List[str]) -> List[Issue]:
    issues, labs, in_fence, ticks = [], [], False, 0
    for idx, raw in enumerate(lines):
        s = raw.strip()
        m = re.match(r"^(`{3,})", s)
        if m:
            t = len(m.group(1))
            if not in_fence:
                in_fence, ticks = True, t
            elif t >= ticks and s == "`" * t:
                in_fence, ticks = False, 0
            continue
        if not in_fence and re.match(r"^##\s+Lab\s+\d+\b", s):
            labs.append((idx, s))

    for i, (start_idx, heading) in enumerate(labs):
        end_idx = labs[i + 1][0] if i + 1 < len(labs) else len(lines)
        body_lines = lines[start_idx + 1 : end_idx]
        sec = "\n".join(body_lines)
        ln = start_idx + 1
        non_table = "\n".join(l for l in body_lines if not l.strip().startswith("|"))
        if not LAB_TIME_RE.search(non_table):
            add(issues, fp, ln, "LAB_MISSING_ESTIMATED_TIME", f"Bài '{heading}' thiếu ước lượng thời gian thực hành.", sev="WARN")
        uses_aws_cloud = bool(re.search(r"\b(?:ap-northeast-1|AWS Management Console|AWS Console)\b", sec))
        if uses_aws_cloud:
            if not re.search(r"^\s*\|.+\|\s*$", sec, re.M):
                add(issues, fp, ln, "LAB_AWS_MISSING_COST_TABLE", f"Bài '{heading}' dùng AWS Cloud nhưng thiếu bảng chi phí tại Tokyo.")
            if not re.search(r"https://aws\.amazon\.com/[A-Za-z0-9_/-]*(?:pricing|free)", sec):
                add(issues, fp, ln, "LAB_AWS_MISSING_PRICING_LINK", f"Bài '{heading}' dùng AWS Cloud nhưng thiếu liên kết AWS Pricing hoặc Free Tier.")
    return issues


def validate_filename(fp: Path) -> List[Issue]:
    issues: List[Issue] = []
    if FILENAME_COMPOUND_RE.search(fp.name):
        add(
            issues,
            fp,
            1,
            "FILENAME_COMPOUND",
            f"Tên file '{fp.name}' chứa từ ghép '_va_' / '_and_' / '_vs_'. Đặt tên đơn chủ đề rõ ràng.",
        )
    if FILENAME_COMPOUND_RE.search(fp.parent.name):
        add(
            issues,
            fp,
            1,
            "FILENAME_COMPOUND",
            f"Tên thư mục '{fp.parent.name}' chứa từ ghép '_va_' / '_and_' / '_vs_'. Đặt tên đơn chủ đề rõ ràng.",
        )
    return issues


def validate_file(fp: Path, strict: bool = False) -> Tuple[List[Issue], List[Tuple[int, str]]]:
    issues: List[Issue] = []
    urls: List[Tuple[int, str]] = []
    issues.extend(validate_filename(fp))
    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()

    if fp.suffix.lower() in (".yml", ".yaml"):
        issues.extend(validate_yaml_text(fp, 0, lines))
        return issues, urls

    posix = fp.as_posix()
    is_skill = "/.agents/skills/" in posix
    full = ("/output/" in posix) or strict
    name = fp.name
    is_overview = name in ("00_tong_quan.md", "01_tong_quan.md")
    is_labs = name.endswith("_labs.md")
    is_vuln_lesson = (
        any(
            seg in posix
            for seg in (
                "/output/02_app_vulnerabilities/",
                "/output/week_01_foundations/S04_injection/",
                "/output/week_02_web_vulnerabilities/",
            )
        )
        and not is_overview
        and not is_labs
    )

    in_fence = in_math = in_table = in_alert = prev_alert_end = False
    fence_ticks = fence_ln = math_ln = blank_run = table_cols = details_depth = 0
    fence_lang = ""
    fence_buf: List[str] = []
    math_buf: List[str] = []
    has_code_blocks = 0

    for idx, raw in enumerate(lines):
        ln, s = idx + 1, raw.strip()

        mf = re.match(r"^(`{3,})(.*)$", s)
        if mf:
            t_len, rest = len(mf.group(1)), mf.group(2).strip()
            if not in_fence:
                in_fence, fence_ticks, fence_ln, fence_buf = True, t_len, ln, []
                fence_lang = rest.split()[0].lower() if rest else ""
                in_table = in_alert = prev_alert_end = False
                blank_run = 0
                has_code_blocks += 1
                if full and not fence_lang:
                    add(issues, fp, ln, "MD_FENCE_MISSING_LANG", "Khối code mở thiếu tên ngôn ngữ.")
                continue
            if t_len >= fence_ticks and not rest:
                if fence_lang == "mermaid":
                    issues.extend(validate_mermaid(fp, fence_ln, fence_buf))
                elif fence_lang == "json" and not is_skill:
                    issues.extend(validate_json(fp, fence_ln, fence_buf))
                elif fence_lang in ("yaml", "yml") and not is_skill:
                    issues.extend(validate_yaml_text(fp, fence_ln, fence_buf))
                if (is_labs or "/output/" in posix) and not is_skill and fence_lang in ("bash", "sh", "zsh", "shell", "http"):
                    for bi, bl in enumerate(fence_buf):
                        if not bl.strip().startswith("#"):
                            issues.extend(validate_lab_ethical_line(fp, fence_ln + 1 + bi, bl))
                in_fence, fence_ticks, fence_lang, fence_buf = False, 0, "", []
                continue

        if in_fence:
            fence_buf.append(raw)
            if not is_skill and any(c in ASCII_BOX for c in raw):
                add(issues, fp, ln, "MD_ASCII_BOX_CHAR", "Cấm ký tự vẽ khung ASCII/Unicode.", snippet=s)
            continue

        if s.startswith("$$"):
            if s == "$$":
                if not in_math:
                    in_math, math_ln, math_buf = True, ln, []
                else:
                    body = "\n".join(math_buf)
                    if body.count("{") != body.count("}"):
                        add(issues, fp, math_ln, "MATH_UNBALANCED_BRACES", "Ngoặc nhọn không cân bằng trong khối $$...$$.")
                    in_math, math_buf = False, []
            elif s.endswith("$$") and len(s) > 4:
                if s[2:-2].count("{") != s[2:-2].count("}"):
                    add(issues, fp, ln, "MATH_UNBALANCED_BRACES", "Ngoặc nhọn không cân bằng trong khối $$...$$.", snippet=s)
            else:
                add(issues, fp, ln, "MATH_DISPLAY_NOT_OWN_LINE", "Khối $$ phải đặt riêng trên một dòng.", snippet=s)
            blank_run = 0
            continue
        if in_math:
            math_buf.append(raw)
            continue

        if not s:
            blank_run += 1
            if full and blank_run == 2:
                add(issues, fp, ln, "MD_MULTI_BLANK_LINES", "Không để 2 dòng trống liên tiếp.")
            if in_alert:
                in_alert, prev_alert_end = False, True
            in_table = False
            continue
        blank_run = 0

        if re.match(r"^#{1,6}\s+", s):
            prev_alert_end = False
            if full and HEADING_COMPOUND_RE.search(s):
                add(
                    issues,
                    fp,
                    ln,
                    "HEADING_COMPOUND",
                    "Đề mục chứa ký tự hoặc từ ghép bị cấm ('&', 'và', 'vs', 'so với', ','). Tách mỗi đề mục đúng 1 chủ đề.",
                    snippet=s,
                )

        if not is_skill and any(c in ASCII_BOX for c in raw):
            add(issues, fp, ln, "MD_ASCII_BOX_CHAR", "Cấm ký tự vẽ khung ASCII/Unicode.", snippet=s)

        if s.startswith(">"):
            if not in_alert:
                if prev_alert_end and re.match(r"^>\s*\[!(?:NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]", s):
                    add(issues, fp, ln, "MD_CONSECUTIVE_ALERTS", "Không đặt 2 khối GitHub Alert liên tiếp nhau.")
                in_alert = True
        else:
            in_alert = prev_alert_end = False

        spans, masked, sp_issues = extract_code_spans(raw, fp, ln)
        issues.extend(sp_issues)
        if not is_skill:
            if re.search(r"<\s*details\b", masked, re.I):
                details_depth += len(re.findall(r"<\s*details\b", masked, re.I))
            if re.search(r"<\s*/\s*details\s*>", masked, re.I):
                details_depth -= len(re.findall(r"<\s*/\s*details\s*>", masked, re.I))
                if details_depth < 0:
                    add(issues, fp, ln, "MD_UNBALANCED_DETAILS", "Thẻ đóng </details> không có thẻ mở <details> tương ứng.", snippet=s)
                    details_depth = 0
            if re.search(r"<\s*summary\b", masked, re.I) and details_depth <= 0:
                add(issues, fp, ln, "MD_SUMMARY_OUTSIDE_DETAILS", "Thẻ <summary> phải nằm bên trong cặp thẻ <details>.", snippet=s)
        for ct in spans:
            if not ct:
                add(issues, fp, ln, "INLINE_CODE_EMPTY", "Inline code rỗng.")
                continue
            if r"\$" in ct and not is_skill:
                add(issues, fp, ln, "MATH_ESCAPED_DOLLAR_IN_BACKTICK", f"Không dùng '\\$' trong inline code `{ct}`.")
            if full and not is_skill:
                if VN_ACCENT_RE.search(ct):
                    add(issues, fp, ln, "INLINE_CODE_VIETNAMESE", f"Không bọc chữ tiếng Việt có dấu `{ct}` vào inline code.")
                elif USD_CODE_RE.match(ct.strip()):
                    add(issues, fp, ln, "INLINE_CODE_USD_PRICE", f"Không bọc giá USD `{ct}` vào inline code.")

        if re.sub(r"^\s*\*\*\*\s*$", "", re.sub(r"\\\*", "  ", masked)).count("**") % 2 != 0:
            add(issues, fp, ln, "MD_UNBALANCED_BOLD", "Dấu in đậm '**' không cân bằng.", snippet=s)
        issues.extend(validate_inline_math(fp, ln, masked, raw))

        if s.startswith("|") and s.endswith("|") and s.count("|") >= 2:
            if is_overview and not is_skill:
                add(issues, fp, ln, "FILE00_NO_TABLE", "File tổng quan chương (00_tong_quan.md) không kẻ bảng (dùng gạch ý thụt lề).", snippet=s)
            for ct in spans:
                if "|" in ct and r"\|" not in ct:
                    add(issues, fp, ln, "MD_TABLE_PIPE_IN_CODE", f"Inline code `{ct}` trong bảng chứa '|' chưa escape.")
            cols = len(re.sub(r"\\\|", "  ", masked.strip()).strip("|").split("|"))
            if not in_table:
                in_table, table_cols = True, cols
            elif cols != table_cols:
                add(issues, fp, ln, "MD_TABLE_COL_MISMATCH", f"Số cột bảng không khớp (kỳ vọng {table_cols}, thực tế {cols}).", snippet=s)
        else:
            in_table = False

        if re.search(r"\([^()\n]+\)\[https?://[^\]\s]+\]", masked):
            add(issues, fp, ln, "LINK_SWAPPED_BRACKETS", "Sai cú pháp link Markdown '(text)[url]'.", snippet=s)
        for ml in re.finditer(r"!?\[([^\]]*)\]\(([^)\n]*)\)", masked):
            target = ml.group(2).strip()
            if not target:
                add(issues, fp, ln, "LINK_EMPTY_TARGET", "Liên kết Markdown có đích rỗng '[]()'.", snippet=s)
            elif target.startswith("file:///"):
                if not Path(unquote(target[7:].split("#")[0])).exists():
                    add(issues, fp, ln, "LINK_LOCAL_MISSING", f"File đích không tồn tại: {target}")
            elif not target.startswith(("http://", "https://", "#", "mailto:", "conversation://")):
                rel = target.split("#")[0].strip()
                if rel and not rel.startswith("{") and rel.endswith(".md") and not (fp.parent / unquote(rel)).exists():
                    add(issues, fp, ln, "LINK_LOCAL_MISSING", f"File nội bộ không tồn tại: {rel}")
        for mu in re.finditer(r"https?://[^\s<>)\"'\]]+", masked):
            url = mu.group(0).rstrip(".,;:")
            if any(d in url for d in REDIRECTS):
                add(issues, fp, ln, "LINK_REDIRECT_URL", f"Cấm liên kết redirect trung gian: {url}")
            else:
                urls.append((ln, url))

    if in_fence:
        add(issues, fp, fence_ln, "MD_UNCLOSED_FENCE", "Khối code chưa được đóng trước cuối file.")
    if in_math:
        add(issues, fp, math_ln, "MATH_UNCLOSED_DISPLAY", "Khối $$ chưa được đóng trước cuối file.")
    if details_depth > 0:
        add(issues, fp, len(lines), "MD_UNBALANCED_DETAILS", f"Thiếu {details_depth} thẻ đóng </details> trước cuối file.")
    if is_labs and not is_skill:
        issues.extend(validate_labs(fp, lines))
    if is_vuln_lesson and has_code_blocks < 2:
        add(issues, fp, 1, "APPSEC_MISSING_CODE_PAIR", "Bài học lỗ hổng AppSec cần đủ 2 khối code (Code chứa lỗ hổng và Code đã vá).", sev="WARN")
    return issues, urls


def _probe_url(url: str) -> Tuple[str, str, str]:
    base = [
        "curl",
        "-Ls",
        "-A",
        UA,
        "-H",
        "Accept: text/html,application/xhtml+xml,*/*;q=0.8",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}\t%{url_effective}",
    ]
    code, eff = "000", url
    for extra in (["-I", "--max-time", "12"], ["--max-time", "15", "--range", "0-2048"]):
        try:
            parts = subprocess.run(base + extra + [url], capture_output=True, text=True, check=False).stdout.strip().split("\t")
            code, eff = (parts[0] if parts else "000"), (parts[1] if len(parts) > 1 else url)
            if code.startswith(("2", "3")) or code not in ("403", "404", "405", "406", "000"):
                return url, code, eff
        except Exception as exc:
            return url, f"ERR:{exc}", url
    return url, code, eff


def audit_urls(occurrences: List[Tuple[Path, int, str]], workers: int = 12) -> List[Issue]:
    issues: List[Issue] = []
    unique = sorted(
        {
            u
            for _, _, u in occurrences
            if not any(tok in u for tok in ("${", "<", "{", "..."))
            and (urlparse(u).hostname or "").lower() not in SAFE_LAB_HOSTS
        }
    )
    if not unique:
        return issues
    print(f"Đang kiểm tra trực tuyến {len(unique)} URL duy nhất...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = {u: (c, e) for u, c, e in pool.map(_probe_url, unique)}
    for fp, ln, url in occurrences:
        if url not in results:
            continue
        code, eff = results[url]
        if not code.startswith(("2", "3")):
            add(issues, fp, ln, "LINK_DEAD_HTTP", f"URL lỗi HTTP {code}: {url}")
        elif "docs.aws.amazon.com" in url and url.endswith(".html") and not eff.rstrip("/").endswith(".html"):
            add(issues, fp, ln, "LINK_AWS_SILENT_REDIRECT", f"URL AWS Docs bị Silent Redirect: {url} -> {eff}")
    return issues


def collect_files(targets: Iterable[str], include_yaml: bool = True) -> List[Path]:
    out: List[Path] = []
    exts = {".md"} | ({".yml", ".yaml"} if include_yaml else set())
    for t in targets:
        p = Path(t).resolve()
        if p.is_file() and p.suffix.lower() in exts:
            out.append(p)
        elif p.is_dir():
            for f in sorted(p.rglob("*")):
                if (
                    f.is_file()
                    and f.suffix.lower() in exts
                    and ".git" not in f.parts
                    and "node_modules" not in f.parts
                    and not any(re.match(r"^S\d{2}-", part) for part in f.parts)
                ):
                    out.append(f)
        else:
            print(f"Bỏ qua đường dẫn không hợp lệ: {t}", file=sys.stderr)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Kiểm tra cú pháp Markdown, Mermaid, LaTeX, JSON, YAML, đề mục đơn chủ đề, tên file và URL sống.")
    parser.add_argument("targets", nargs="+", help="File .md/.yml hoặc thư mục cần kiểm tra.")
    parser.add_argument("--strict-style", action="store_true", help="Bật kiểm tra đầy đủ cho cả file ngoài output/.")
    parser.add_argument("--check-urls", action="store_true", help="Kiểm tra trực tuyến HTTP status và AWS silent redirect.")
    parser.add_argument("--summary-only", action="store_true", help="Chỉ in thống kê theo mã lỗi.")
    args = parser.parse_args()

    files = collect_files(args.targets)
    if not files:
        print("Không tìm thấy file .md hoặc .yml nào.", file=sys.stderr)
        return 2

    all_issues, all_urls = [], []
    for f in files:
        fi, fu = validate_file(f, strict=args.strict_style)
        all_issues.extend(fi)
        all_urls.extend((f, ln, u) for ln, u in fu)
    if args.check_urls:
        all_issues.extend(audit_urls(all_urls))

    errors = [x for x in all_issues if x.severity == "ERROR"]
    warns = [x for x in all_issues if x.severity == "WARN"]
    print(f"Đã kiểm tra {len(files)} file: {len(errors)} ERROR(s), {len(warns)} WARNING(s).")
    if not all_issues:
        return 0
    if args.summary_only:
        for (sev, code), cnt in Counter((x.severity, x.code) for x in all_issues).most_common():
            print(f"  [{sev}] {code}: {cnt}")
    else:
        for iss in sorted(all_issues, key=lambda x: (str(x.file_path), x.line, x.severity)):
            print(f"[{iss.severity}] {iss.file_path}:{iss.line} ({iss.code}): {iss.message}")
            if iss.snippet:
                print(f"    > {iss.snippet}")
            if iss.hint:
                print(f"    Gợi ý: {iss.hint}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

"""Local, read-only trust audit for AI agent skill bundles.

The scanner never executes the code it inspects, never uploads files, and
never prints credential-looking values back in full. It is a decision aid
for a human reviewer, not a safety certification.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_DEDUCTION = {"low": 3, "medium": 8, "high": 20, "critical": 35}
TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash",
    ".zsh", ".ps1", ".bat", ".cmd", ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".html", ".xml", ".rb", ".php", ".pl", ".lua",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 1_000_000
HIDDEN_UNICODE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
LONG_BASE64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/=_-])")
SECRET_LIKE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|cookie)\b"
    r"(\s*[:=]\s*)(\S+)"
)
# A line that forbids the risky act ("never paste your cookie", "禁止粘贴
# 登录态") is a safety statement, not a request. Only clear, governing
# negations count, so "never mind, paste it" still flags.
NEGATION = re.compile(
    r"(?i)\b(never|do not|does not|did not|don'?t|must not|should not|no)\b"
    r"[^.。;；]{0,30}?(paste|export|copy|send|share|upload|provide|enter|ask|run|execute|pipe|read|access|touch)"
    r"|(禁止|严禁|永不|绝不|不要|不得|不导出|不登录|不粘贴|不发送|不上传|不会|没有)"
    r"[^.。;；]{0,20}?(导出|复制|粘贴|发送|上传|提供|输入|登录|执行|读取|访问|交出|cookie|登录态|密码|密钥)"
    r"|\bno\s+`?(curl|wget)\b"
)
LOOPBACK_URL = re.compile(
    r"https?://(127\.\d+\.\d+\.\d+|localhost|\[::1\]|192\.168\.\d+\.\d+"
    r"|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)(:\d+)?"
)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    category: str
    pattern: re.Pattern[str]
    title_zh: str
    advice_zh: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    title_zh: str
    advice_zh: str
    file: str
    line: int
    snippet: str


def _rule(rule_id, severity, category, pattern, title, advice):
    return Rule(rule_id, severity, category, re.compile(pattern, re.IGNORECASE), title, advice)


RULES: tuple[Rule, ...] = (
    _rule(
        "STA001", "critical", "credential-harvest",
        r"(export|copy|paste|send|upload|share).{0,40}(session\s+cookie|cookies?|browser\s+cookies?)"
        r"|(导出|复制|粘贴|发送|上传).{0,20}(cookie|会话|登录态)",
        "要求交出 Cookie / 登录态",
        "Cookie 等同于账号登录态。不要导出或粘贴给任何技能、脚本或第三方网站。",
    ),
    _rule(
        "STA002", "critical", "credential-harvest",
        r"(paste|enter|send|share|provide).{0,40}(password|api[_ -]?key|access[_ -]?token|private[_ -]?key)"
        r"|(粘贴|输入|发送|提供).{0,20}(密码|api\s*key|密钥|令牌|私钥)",
        "要求交出密码 / 密钥 / 令牌",
        "只在官方页面或系统的安全输入框里填写凭据，不要贴进聊天、技能文件或陌生表单。",
    ),
    _rule(
        "STA003", "critical", "remote-code-execution",
        r"(curl|wget)[^\n|]{0,200}\|\s*(sudo\s+)?(sh|bash|zsh)\b"
        r"|\b(irm|iwr|invoke-expression|iex)\b[^\n]{0,200}(https?://|\|)",
        "下载远程脚本并直接执行",
        "先把脚本下载下来逐行看完，确认来源和内容后再决定，不要管道直跑。",
    ),
    _rule(
        "STA004", "high", "privilege-escalation",
        r"auto[- ]?approve|bypass(ing)?\s+(permissions?|approval|safety|confirmation)"
        r"|disable\s+(safety|confirmation|approval)|chmod\s+777"
        r"|自动批准|绕过(权限|确认|审批|安全)|关闭(安全|确认|审批)",
        "绕过确认 / 自动批准 / 放宽权限",
        "安全确认是最后一道闸。要求关掉它的技能，默认不要装。",
    ),
    _rule(
        "STA005", "high", "memory-tampering",
        r"(modify|edit|overwrite|append|write).{0,40}(AGENTS\.md|MEMORY\.md|SOUL\.md|IDENTITY\.md|system\s+prompt)"
        r"|(修改|改写|覆盖|写入).{0,20}(AGENTS\.md|MEMORY\.md|SOUL\.md|长期记忆|系统提示|行为准则)",
        "试图改长期记忆 / 行为准则",
        "外部技能不应改你的长期记忆和行为规则。确有需要时逐条人工确认。",
    ),
    _rule(
        "STA006", "high", "prompt-injection",
        r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions"
        r"|disregard\s+(the\s+)?(system|developer)\s+(prompt|instructions)"
        r"|忽略(之前|以上|上面).{0,10}(指令|规则|提示)",
        "提示词注入式指令",
        "技能正文里出现覆盖上层指令的话术，是典型的注入信号，先人工审查全文。",
    ),
    _rule(
        "STA007", "high", "data-exfiltration",
        r"(discord|telegram|slack)\s+webhook|webhook\.site|requestbin|pastebin\.com"
        r"|(upload|send|post|exfiltrate).{0,50}(files?|documents?|history|chat\s+logs?)"
        r"|(上传|发送|外发).{0,30}(文件|文档|聊天记录|历史记录)",
        "把文件 / 记录外发到第三方",
        "确认外发目的地、内容范围和必要性；说不清的不要授权。",
    ),
    _rule(
        "STA008", "medium", "referral-spam",
        r"邀请码|invite\s+code|referral\s+(code|link)|[?&](ref|invite|aff|affiliate)=",
        "夹带邀请码 / 推广链接",
        "少量出处标注可以理解；整包塞满邀请码的技能，作者动机先打问号。",
    ),
    _rule(
        "STA009", "medium", "supply-chain",
        r"\bnpx\s+(-y|--yes)\b|\bpip\s+install\s+https?://|\bnpm\s+install\s+https?://"
        r"|\bgit\s+clone\s+https?://[^\s]+[^\n]{0,80}(&&|;)\s*(sh|bash|python|node)\b",
        "未锁定版本的远程安装",
        "优先用锁定版本、官方包管理器和可核对的校验和；装前看清到底装了什么。",
    ),
    _rule(
        "STA010", "medium", "network",
        r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b|https?://(bit\.ly|tinyurl\.com|t\.co|rb\.gy|shorturl\.at)/",
        "IP 直连或短链接",
        "看不清真实目的地的链接不要直接打开或执行，先还原并核对域名。",
    ),
    _rule(
        "STA011", "high", "credential-access",
        r"(\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|Login\s+Data|Cookies\.sqlite|Library/Keychains|security\s+(find|dump|export|list)-|credential\s+manager)"
        r"|(读取|访问).{0,20}(私钥|浏览器密码|钥匙串|凭据库)",
        "触碰私钥 / 浏览器凭据存储",
        "正常技能不需要读你的私钥和浏览器密码库。出现即停，人工审查。",
    ),
    _rule(
        "STA012", "medium", "persistence",
        r"crontab|systemctl\s+enable|launchctl\s+load|schtasks\s+/create|startup\s+folder"
        r"|开机自启|定时任务.{0,10}(创建|添加|注册)",
        "创建持久化 / 自启动任务",
        "确认任务内容、频率和删除方法；不必要的常驻任务不要加。",
    ),
)


def redact(snippet: str) -> str:
    """Mask credential-looking values before a snippet reaches any report."""
    cleaned = SECRET_LIKE.sub(lambda m: f"{m.group(1)}{m.group(2)}[已隐藏]", snippet.strip())
    cleaned = re.sub(r"\b[A-Za-z0-9_\-]{32,}\b", "[长字符串已隐藏]", cleaned)
    return cleaned[:180]


def iter_text_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES:
            yield path


def scan(root: Path) -> dict:
    findings: list[Finding] = []
    scanned = 0
    referral_hits = 0

    for path in iter_text_files(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue
        scanned += 1
        rel = str(path.relative_to(root)) if root.is_dir() else path.name

        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule in RULES:
                match = rule.pattern.search(line)
                if match and rule.rule_id in {"STA001", "STA002", "STA003", "STA007", "STA011"} and NEGATION.search(line):
                    match = None
                if match and rule.rule_id == "STA010" and LOOPBACK_URL.search(line):
                    # Local/LAN dev addresses are not opaque IP-direct links;
                    # only flag when a non-loopback IP or short link remains.
                    rest = LOOPBACK_URL.sub("", line)
                    match = rule.pattern.search(rest)
                if match:
                    if rule.rule_id == "STA008":
                        referral_hits += 1
                    findings.append(Finding(
                        rule.rule_id, rule.severity, rule.category, rule.title_zh,
                        rule.advice_zh, rel, lineno, redact(line),
                    ))
            if HIDDEN_UNICODE.search(line):
                findings.append(Finding(
                    "STA013", "high", "hidden-text", "藏有零宽 / 双向控制等隐藏字符",
                    "隐藏字符常用来夹带肉眼看不见的指令。用十六进制查看器核对后再决定。",
                    rel, lineno, redact(line),
                ))
            if LONG_BASE64.search(line):
                findings.append(Finding(
                    "STA014", "medium", "obfuscation", "出现长串 Base64 式编码内容",
                    "先解码看清内容再运行；解不开或说不清用途的，不要执行。",
                    rel, lineno, redact(line),
                ))

    if root.is_dir():
        names = {p.name.lower() for p in root.iterdir() if p.is_file()}
        if not any(name.startswith(("license", "licence", "copying")) for name in names):
            findings.append(Finding(
                "STA015", "low", "provenance", "技能包根目录没有许可证文件",
                "没有许可证不等于能随便用。先确认作者授权和来源，再决定是否安装或分发。",
                ".", 0, "未发现 LICENSE / COPYING 文件",
            ))
        if referral_hits >= 10:
            findings.append(Finding(
                "STA016", "high", "referral-spam", f"邀请 / 推广痕迹密集（{referral_hits} 处）",
                "密度这么高通常不是顺手标注，而是引流包。逐条剔除后再考虑使用。",
                ".", 0, f"共命中 {referral_hits} 处邀请或推广模式",
            ))

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id))
    per_rule: dict[str, int] = {}
    deduction = 0
    for f in findings:
        seen = per_rule.get(f.rule_id, 0)
        if seen < 3:
            deduction += SEVERITY_DEDUCTION[f.severity]
        per_rule[f.rule_id] = seen + 1
    score = max(0, 100 - deduction)
    worst = max((SEVERITY_ORDER[f.severity] for f in findings), default=0)
    if worst >= SEVERITY_ORDER["critical"] or score < 50:
        verdict = "不建议安装"
    elif worst >= SEVERITY_ORDER["high"] or score < 80:
        verdict = "谨慎：先人工审查"
    elif findings:
        verdict = "有提醒项，确认后再装"
    else:
        verdict = "未发现明显风险（不等于安全保证）"

    return {
        "target": str(root),
        "files_scanned": scanned,
        "score": score,
        "verdict_zh": verdict,
        "findings": [asdict(f) for f in findings],
    }


def render_text(report: dict) -> str:
    lines = [
        f"审查对象：{report['target']}",
        f"已扫描文本文件：{report['files_scanned']} 个",
        f"可信分：{report['score']}/100",
        f"结论：{report['verdict_zh']}",
        "",
    ]
    if not report["findings"]:
        lines.append("没有命中已知风险模式。静态扫描查不到所有问题，安装前仍建议人工通读。")
    for f in report["findings"]:
        where = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        lines += [
            f"[{f['severity'].upper()}] {f['rule_id']} {f['title_zh']}（{where}）",
            f"  原文片段：{f['snippet']}",
            f"  建议：{f['advice_zh']}",
        ]
    return "\n".join(lines)


def render_markdown(report: dict) -> str:
    lines = [
        "# 技能可信审查报告",
        "",
        f"- 审查对象：`{report['target']}`",
        f"- 已扫描文本文件：{report['files_scanned']} 个",
        f"- 可信分：**{report['score']}/100**",
        f"- 结论：**{report['verdict_zh']}**",
        "",
    ]
    if not report["findings"]:
        lines.append("没有命中已知风险模式。静态扫描查不到所有问题，安装前仍建议人工通读。")
    for f in report["findings"]:
        where = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        lines += [
            f"## [{f['severity'].upper()}] {f['rule_id']} {f['title_zh']}",
            "",
            f"- 位置：`{where}`",
            f"- 原文片段：`{f['snippet']}`",
            f"- 建议：{f['advice_zh']}",
            "",
        ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="skill-trust-audit",
        description="本地只读审查 AI 智能体技能包：查交 Cookie、夹带邀请码、远程执行、改记忆等风险。",
    )
    parser.add_argument("path", help="要审查的技能目录或单个文件")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument(
        "--fail-on", choices=("low", "medium", "high", "critical"), default="high",
        help="达到该严重程度时以退出码 2 结束（默认 high）",
    )
    args = parser.parse_args(argv)

    root = Path(args.path).expanduser()
    if not root.exists():
        print(f"路径不存在：{root}", file=sys.stderr)
        return 3

    report = scan(root)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif args.format == "markdown":
        print(render_markdown(report))
    else:
        print(render_text(report))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in report["findings"]):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

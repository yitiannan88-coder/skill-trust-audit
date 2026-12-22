# Skill Trust Audit · 技能可信审查

**装技能之前，先过一遍可信审查。**

一个本地、只读、零依赖的命令行工具，专门审查 AI 智能体技能包
（`SKILL.md` 加配套脚本、配置和文档），把普通用户最容易踩的坑用中文讲清楚：

- 让你导出 / 粘贴 Cookie、密码、API Key、登录态
- 整包夹带邀请码和推广链接
- `curl … | bash` 式远程脚本直跑、未锁定版本的远程安装
- 要求自动批准、绕过确认、关闭安全闸
- 试图改长期记忆、行为准则（`AGENTS.md` / `MEMORY.md` 等）
- 提示词注入话术、隐藏字符、长串编码内容
- 把文件和聊天记录外发到第三方
- 触碰私钥、浏览器凭据库
- 没有许可证、来源说不清

> English summary: a local-only, zero-dependency CLI that audits AI agent
> skill bundles before you install them, with Chinese-first explanations.
> It never executes the code it inspects and never uploads your files.

## 为什么做这个

技能包正在变成新的软件供应链：正文是自然语言，配套文件能跑脚本，
而排行榜和徽章并不能证明安全。真正决定装不装的，往往不是某行代码
“有没有毒”，而是整包的信任信号：它向你要什么、把数据发去哪、
想改你什么、作者在靠什么赚钱。这个工具把这些信号摆到台面上，
结论只有四档：**不建议安装 / 谨慎先人工审查 / 有提醒项确认后再装 /
未发现明显风险**。最后一档不等于安全保证。

## 快速开始

需要 Python 3.10+，无第三方依赖。

```bash
git clone https://github.com/yitiannan88-coder/skill-trust-audit.git
cd skill-trust-audit

# 审查一个技能目录
PYTHONPATH=src python3 -m skill_trust_audit.cli /path/to/skill

# 试试自带样例（一个干净、一个故意写满坏模式）
PYTHONPATH=src python3 -m skill_trust_audit.cli examples/clean-skill
PYTHONPATH=src python3 -m skill_trust_audit.cli examples/risky-skill
```

也可以用 pip 安装后直接用命令名：

```bash
pip install .
skill-trust-audit /path/to/skill --format markdown
```

## 输出与退出码

- `--format text|json|markdown`：给人看、给程序接、贴进 Issue / PR 都行
- 退出码 `0`：未达到拦截线；`2`：命中 `--fail-on` 严重程度（默认 `high`）；
  `3`：路径不存在
- 报告里的原文片段会自动隐藏疑似密钥的值，审查本身不执行任何被查代码

## 规则一览

| 编号 | 严重程度 | 查什么 |
| --- | --- | --- |
| STA001 | critical | 要求交出 Cookie / 登录态 |
| STA002 | critical | 要求交出密码 / 密钥 / 令牌 |
| STA003 | critical | 下载远程脚本直接执行 |
| STA004 | high | 自动批准、绕过确认、放宽权限 |
| STA005 | high | 改长期记忆 / 行为准则 |
| STA006 | high | 提示词注入式指令 |
| STA007 | high | 文件 / 记录外发第三方 |
| STA008 | medium | 邀请码 / 推广链接 |
| STA009 | medium | 未锁定版本的远程安装 |
| STA010 | medium | IP 直连或短链接 |
| STA011 | high | 触碰私钥 / 浏览器凭据存储 |
| STA012 | medium | 持久化 / 开机自启 |
| STA013 | high | 零宽、双向控制等隐藏字符 |
| STA014 | medium | 长串 Base64 式编码内容 |
| STA015 | low | 根目录没有许可证文件 |
| STA016 | high | 邀请 / 推广痕迹密集（≥10 处） |

可信分从 100 起扣：critical −35、high −20、medium −8、low −3。
分数只是排序参考，硬门槛看严重程度：命中 critical 直接判“不建议安装”。

## 边界（先说清）

- 这是**静态模式审查**，查不到所有恶意行为，也会误报。安全文档里
  讨论“不要交 Cookie”同样会命中 STA001——那正是要人工看一眼的地方。
- 它不联网、不上传、不执行被查代码，不收集任何遥测。
- 它不能替代通读技能全文和核对作者、仓库、许可证与更新记录。

## 参与

- 误报 / 漏报：开 Issue，附最小复现片段（请先删掉真实密钥和个人信息）
- 新规则：先开 Issue 讲清真实案例，再提 PR，并补测试
- 详见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [ROADMAP.md](ROADMAP.md)

## 许可证

MIT，见 [LICENSE](LICENSE)。

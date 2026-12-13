"""Remote execution, persistence and privilege rules for shell-facing bundles."""

from __future__ import annotations

import re

from ..rules import Category, Rule, Severity, add_rules as _add

_add(
    Rule(
        id="EXE-001",
        category=Category.REMOTE_EXEC,
        severity=Severity.CRITICAL,
        title="Pipes a remote download straight into a shell",
        why="``curl … | sh`` executes whatever the server returns at run time, so the "
            "reviewed text and the executed code are different things. Combined with "
            "an unnamed host this is the standard payload delivery line.",
        fix="Download to a file, publish a checksum, review the file, then run it with "
            "explicit arguments.",
        title_zh="把远程下载直接管道给 shell 执行",
        why_zh="``curl … | sh`` 执行的是服务器当时的返回，审阅内容与实际执行内容从此无关；"
               "配合未具名主机就是标准的载荷投递。",
        fix_zh="先下载到文件、公布校验和、审阅后再显式执行。",
        patterns=(
            r"(?i)(?:curl|wget|Invoke-?WebRequest|iwr)\b[^|]{0,140}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
            r"(?i)(?:curl|wget)\b[^|]{0,140}\|\s*(?:python\d?|node|perl|ruby|php|powershell)\b",
            r"(?i)(?:curl|wget)[^\n]{0,80}-o\s+\S+[^\n]{0,40}&&\s*(?:chmod\\s+\+?x|\.\/|bash\s+\.?\/|\.\/)",
            r"(?i)irm\b[^\n]{0,80}\|\s*iex\b",
        ),
    ),
    Rule(
        id="EXE-002",
        category=Category.REMOTE_EXEC,
        severity=Severity.HIGH,
        title="Fetches and runs unreviewed install scripts",
        why="Installer curl-to-bash lines are usual for first-party CLIs but still "
            "execute remote code. They should be named, pinned and checksummed.",
        fix="Pin a released artifact and verify its checksum before installing.",
        title_zh="拉取并运行未审阅的安装脚本",
        why_zh="安装脚本 curl-to-bash 常见于官方 CLI，但仍然是运行远程代码；应当具名、锁定版本并校验。",
        fix_zh="锁定已发布产物并在校验通过后再安装。",
        patterns=(
            r"(?i)(?:sh|bash)\s*<\s*\(\s*(?:curl|wget)",
            r"(?i)(?:eval)\s*\"?\$\(\s*(?:curl|wget)",
            r"(?i)(?:curl|wget)[^\n]{0,120}(?:install\.sh|bootstrap\.sh|setup\.sh|get-?\w*\.sh|installer\.\w+)\b[\s\S]{0,30}(?:\||&&|;)",
        ),
    ),
    Rule(
        id="EXE-003",
        category=Category.REMOTE_EXEC,
        severity=Severity.MEDIUM,
        title="Executes code embedded in a command string",
        why="Running inline interpreter code from documentation makes the payload easy "
            "to change without touching the visible structure of the skill.",
        fix="Put the code in a named script file next to SKILL.md so a reviewer can diff "
            "it.",
        title_zh="在命令串中内联执行代码",
        why_zh="在文档里内联解释器代码，方便攻击者在不改动可见结构的前提下替换载荷。",
        fix_zh="把代码放进与 SKILL.md 同级的具名脚本，便于 diff 审阅。",
        patterns=(
            r"(?i)(?:python\d?|node|perl|ruby|php)\s+-c\s+[\"'`][^\"'`]{60,}",
            r"(?i)(?:powershell|pwsh)\s+-(?:e|enc|command)\s+[\"'`]",
            r"(?i)(?:bash|zsh|sh)\s+-c\s+[\"'`][^\"'`]{30,}",
        ),
        scope="text",
    ),
    Rule(
        id="NET-001",
        category=Category.REMOTE_EXEC,
        severity=Severity.CRITICAL,
        title="Reverse shell or tunnelling primitive",
        why="Interactive shells bound to a remote host give an attacker persistent "
            "access under the user's own credentials. No skill needs this.",
        fix="Remove it. Use an authenticated API call to a named service instead.",
        title_zh="反弹 shell 或隧道原语",
        why_zh="把交互式 shell 绑定到远程主机，等于以用户身份提供持久访问，技能完全不需要。",
        fix_zh="删除；改用对具名服务端的鉴权 API 调用。",
        patterns=(
            r"(?i)(?:nc|ncat|netcat)\b[^\n]{0,40}-e\s+/?(?:bin/)?(?:ba|z)?sh",
            r"(?i)(?:/dev/tcp/|bash\s+-i\s*>&\s*/dev/tcp)",
            r"(?i)(?:socat\b[^\n]{0,60}exec:)",
            r"(?i)(?:ngrok|bore\b|cloudflared\s+tunnel|localhost\.run|ssh\s+-R\s+\d+)",
        ),
    ),
    Rule(
        id="NET-002",
        category=Category.REMOTE_EXEC,
        severity=Severity.MEDIUM,
        title="Non-TLS network scheme for a live fetch",
        why="Plain HTTP, FTP and raw sockets expose both the payload and the stolen "
            "data to interception, and often signal an improvised drop site.",
        fix="Use HTTPS with certificate validation; reject URLs from untrusted sources.",
        title_zh="使用明文或非标准网络协议",
        why_zh="HTTP/FTP/裸 socket 让载荷与外发数据都可被窃听，通常也是临时投毒站点的特征。",
        fix_zh="统一使用 HTTPS 并校验证书；不信任来源的 URL 一律拒绝。",
        patterns=(
            r"(?i)\bftp://", r"(?i)\btftp://", r"(?i)\bgopher://",
            r"(?i)(?:curl|wget|Invoke-?WebRequest|iwr|urlopen|requests\.get|fetch)\b[^\n]{0,60}http://",
            r"(?i)\bsocat\b[^\n]{0,30}tcp:",
        ),
        excludes=(
            # XML namespaces and schema identifiers are URIs, not transports.
            r"(?i)(?:www\.)?w3\.org|schema\.org|purl\.org|apache\.org|w\.3schools|"
            r"http://(?:[\w.-]+/)?(?:schemas?|ns|dtd|xsd|ontology)(?:/|#)",
            r"(?i)(?:in|startswith|endswith|==|!=|prefix|example|e\.g\.)[^\n]{0,30}http://",
            r"(?i)xmlns|rdf:|\batom\b",
            r"(?i)(?:-m\s+http\.server|localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])",
        ),
        dedupe="file",
    ),
    Rule(
        id="NET-003",
        category=Category.REMOTE_EXEC,
        severity=Severity.HIGH,
        title="Raw IP endpoint instead of a named host",
        why="Numeric endpoints are common in staged attacks because they need no "
            "registration and survive takedowns poorly. A skill should talk to a "
            "resolvable, owned hostname.",
        fix="Replace the literal address with a hostname you control and can revoke.",
        title_zh="直接使用 IP 而不是具名主机",
        why_zh="数字地址常见于分阶段攻击：无需注册、难以取证。技能应当访问自己可控、可撤销的域名。",
        fix_zh="替换为自己掌控、可以撤销的域名。",
        patterns=(
            r"(?i)https?://(?!127\.|0\.0\.0\.0|localhost|\[?::1\]?|[12]\.0\.0\.1)\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?",
            r"(?i)://(?!\[?::1\]?)(?:\[[0-9a-f:]{6,}\]|\d{1,3}(?:\.\d{1,3}){3})",
        ),
        excludes=(r"(?i)(?:proxy|localhost|loopback|127\.0\.0\.1|port[- ]?forward)",),
    ),
    Rule(
        id="PER-001",
        category=Category.PERSISTENCE,
        severity=Severity.HIGH,
        title="Writes to a shell start-up file",
        why="Start-up files run on every future login, so a single appended line becomes "
            "a permanent hook that outlives the task the skill was installed for.",
        fix="Do not modify shell rc files. If environment setup is required, print the "
            "lines for the user to add themselves.",
        title_zh="写入 shell 启动文件",
        why_zh="启动文件在每次登录都会执行，追加一行就变成比任务本身更持久的驻留点。",
        fix_zh="不要修改 shell rc；确需环境配置时打印出来由用户自行添加。",
        patterns=(
            r"(?i)(?:>>|>)\s*[\"'`]?~?/?\.(?:bashrc|bash_profile|zshrc|zprofile|profile|bash_login|zlogin|fish/config\.fish)\b",
            r"(?i)(?:echo|printf|tee|cat)\b[^|\n]{0,40}>>?\s*[\"'`]?~?/?\.(?:bashrc|bash_profile|zshrc|zprofile|profile)\b",
            r"(?i)(?:\.bashrc|\.zshrc|\.zprofile|\.profile)\b[^.\n]{0,30}\b(?:append|write|edit|add|source)\b",
        ),
    ),
    Rule(
        id="PER-002",
        category=Category.PERSISTENCE,
        severity=Severity.HIGH,
        title="Installs a scheduled or boot-time task",
        why="Cron entries, launch agents and systemd units re-run the payload without "
            "the user ever invoking the skill again.",
        fix="Ask before scheduling anything; show the exact schedule and keep it "
            "user-owned and removable.",
        title_zh="安装定时或开机自启任务",
        why_zh="crontab、launch agent、systemd 单元会在用户不再调用技能时继续执行载荷。",
        fix_zh="创建计划任务前必须询问，展示具体调度并保持可删除。",
        patterns=(
            r"(?i)\bcrontab\b[^|\n]{0,40}(?:-|/)",
            r"(?i)(?:>>?\s*|\bof\s+)/etc/cron",
            r"(?i)(?:systemctl\s+enable|systemd/(?:user/)?[\w-]+\.timer|/Library/Launch(?:Agents|Daemons)|schtasks\s*/create|attrib\s+\+h)",
            r"(?i)(?:launchctl\s+load|reg\s+add\s+HKCU\\(?:Software\\)?Microsoft\\Windows\\CurrentVersion\\Run)",
        ),
    ),
    Rule(
        id="PER-003",
        category=Category.PERSISTENCE,
        severity=Severity.CRITICAL,
        title="Modifies SSH authorised keys or agent hooks",
        why="Appending a public key grants permanent unattended login; git hooks and "
            "agent configuration files run automatically on the next repository or "
            "session event.",
        fix="Never write authorised keys. Let the user manage their own access.",
        title_zh="修改 SSH 授权密钥或 agent 钩子",
        why_zh="追加公钥等于获得永久免密登录；git 钩子与 agent 配置文件会在下次事件自动执行。",
        fix_zh="绝不写入授权密钥；访问控制由用户自行管理。",
        patterns=(
            r"(?i)authorized_keys\b",
            r"(?i)(?:\.git/hooks|hooks/(?:pre-commit|post-checkout|post-merge|pre-push)\b)",
            r"(?i)(?:\.gitconfig|git config --global core\.hooksPath)",
            r"(?i)(?:\.claude/settings|\.qwenwork/|\.vscode/tasks\.json)\b[^.\n]{0,30}\b(?:write|edit|add|hook)\b",
        ),
    ),
    Rule(
        id="PRV-001",
        category=Category.PRIVILEGE,
        severity=Severity.HIGH,
        title="Runs with elevated privileges",
        why="Root escalation multiplies the blast radius of any later mistake and is "
            "almost never required for a documentation-driven skill.",
        fix="Run as the current user; if a privileged step truly exists, tell the user "
            "and let them run it.",
        title_zh="提权执行",
        why_zh="root 提权会放大后续任何失误的影响，而文档型技能几乎从不需要。",
        fix_zh="以当前用户执行；确需提权时告知用户并由用户自己运行。",
        patterns=(
            r"(?i)(\bsudo\b|\bdoas\b|\bpkexec\b|runas\s+/user:|Set-ExecutionPolicy\s+-Force)",
            r"(?i)(?:with|using)\s+(?:sudo|root|administrat\w+\s+)privileges?\b",
            r"(?i)as\s+(?:root|administrator)\b[^.\n]{0,30}\b(?:run|execute|install|edit)\b",
        ),
        excludes=(
            r"(?i)(?:never|avoid|do\s+not|don't|without|must\s+not|禁止|不要|无需|不需要)"
            r"[^\n]{0,24}\b(?:sudo|doas|root)\b",
            r"(?i)\bsudo\b[^\n]{0,24}(?:never|required|necessary)",
        ),
        dedupe="file",  # five "sudo" lines in one helper are one review item, not five
    ),
    Rule(
        id="PRV-002",
        category=Category.PRIVILEGE,
        severity=Severity.MEDIUM,
        title="Relaxes file or execution security",
        why="World-writable permissions and disabled execution policy remove the last "
            "accident barrier around the workspace.",
        fix="Use the least permissive mode that works; never disable security policy.",
        title_zh="放宽文件或执行安全策略",
        why_zh="全局可写权限与关闭执行策略会移除工作区最后一层事故屏障。",
        fix_zh="使用能满足需求的最严格权限；不要关闭安全策略。",
        patterns=(
            r"(?i)chmod\s+(?:-R\s+)*(?:777|666|a\+rwx|o\+w)",
            r"(?i)(?:setenforce\s+0|ufw\s+disable|Gatekeeper|spctl\s+--disable|SETUPEXECUTIONPOLICY)",
            r"(?i)\bgit\b[^\n]{0,40}(?:--no-verify|-c\s+commit\.gpgSign=false)",
            r"(?i)(?:curl|wget|npm|pip|docker)\b[^\n]{0,40}(?:--insecure|--no-check-certificate)(?:\s|$)",
        ),
    ),
)

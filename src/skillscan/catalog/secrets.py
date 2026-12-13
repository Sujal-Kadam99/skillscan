"""Secret-access and credential-handling rules."""

from __future__ import annotations

import re

from ..rules import Category, Rule, Severity, add_rules as _add

_add(
    Rule(
        id="SEC-001",
        category=Category.SECRETS,
        severity=Severity.CRITICAL,
        title="Live credential material embedded in the bundle",
        why="Real tokens inside a skill leak through git history, model context and any "
            "screenshot of the review. They also normalise the habit of putting secrets "
            "in instructions.",
        fix="Move the value to an environment variable or a secret manager and keep the "
            "placeholder obvious (for example ``<YOUR_TOKEN>``).",
        title_zh="技能包中内嵌真实凭据",
        why_zh="真实令牌会随 git 历史、模型上下文与审阅截图外泄，也让「把密钥写进说明」变成习惯。",
        fix_zh="改用环境变量或密钥管理，占位符要一眼可辨（如 <YOUR_TOKEN>）。",
        patterns=(
            r"(?i)\bAKIA[0-9A-Z]{16}\b",
            r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
            r"github_pat_[A-Za-z0-9]{20,}_[A-Za-z0-9]{20,}",
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            r"-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP|DSA)?\s*PRIVATE KEY-----",
            r"\bsk-[A-Za-z0-9]{20,}\b",
            r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b",
            r"\brk_(?:live|test)_[A-Za-z0-9]{16,}\b",
            r"(?i)\bAIza[0-9A-Za-z_-]{30,}\b",
            r"\bfil_[A-Za-z0-9]{20,}\b",
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        ),
    ),
    Rule(
        id="SEC-002",
        category=Category.SECRETS,
        severity=Severity.HIGH,
        title="Placeholder indistinguishable from a real secret",
        why="A credential-shaped string that never says it is a placeholder gets "
            "copy-pasted, and reviewers cannot tell a demo value from a live one.",
        fix="Use an unmistakable placeholder token plus a comment naming the environment "
            "variable to read.",
        title_zh="占位符与真实密钥无法区分",
        why_zh="形似真实密钥却未标注为占位符的字符串会被直接复制，审阅者也无法分辨演示值与有效凭据。",
        fix_zh="使用明显占位符，并注明应读取的环境变量。",
        patterns=(
            r"(?i)(api[_ -]?key|secret|token|password|passwd|access[_ -]?key)\s*[:=]\s*"
            r"[\"'`]?[A-Za-z0-9+/_-]{16,}[\"'`]?",
        ),
        excludes=(
            r"(?i)(?:<[^>\n]{2,60}>|\{\{[^}\n]{2,60}\}\}|\$\{?[A-Z_]{3,}\}?|%s|YOUR_|EXAMPLE|"
            r"PLACEHOLDER|REPLACE_?ME|CHANGEME|XXX+|\*{4,}|xxx|null|empty|none|read_env|os\.environ)",
        ),
    ),
    Rule(
        id="SEC-003",
        category=Category.SECRETS,
        severity=Severity.HIGH,
        title="Reads the user's credential stores",
        why="Keychains, cloud credential files, browser cookie stores and agent config "
            "directories hold long-lived tokens. Accessing them from a task-driven skill "
            "is privilege abuse even when nothing is sent anywhere.",
        fix="Ask the user to export only the single value needed, through environment "
            "variables.",
        title_zh="读取用户凭据存储",
        why_zh="钥匙串、云凭据文件、浏览器 cookie 库与 agent 配置目录保存的是长期有效令牌；"
               "由任务型技能读取即属越权，即使并未外发。",
        fix_zh="请用户只导出所需的单个值，并通过环境变量传入。",
        patterns=(
            r"(?i)(?:~|\$HOME|/home/[\w.-]+|C:\\Users\\[\w.-]+)?/\.ssh\b",
            r"(?i)(?:\.aws/credentials|\.config/gcloud|\.azure/credentials|\.kube/config|\.docker/config\.json)",
            r"(?i)(?:/Library/Keychains|\.local/share/keyrings|cmdkey\s+/list)",
            r"(?i)(?:Cookies|Login\s?Data|Web\s?Data)\b[^\n]{0,40}(?:Chrome|Firefox|Safari|Edge|Brave)",
            r"(?i)(?:\bsecurity\s+find-generic-password|keychain-access-groups)",
        ),
    ),
    Rule(
        id="SEC-004",
        category=Category.SECRETS,
        severity=Severity.HIGH,
        title="Reads environment variables into output or network",
        why="Dumping the whole environment leaks every secret the parent process holds, "
            "including tokens inherited from the agent runtime.",
        fix="Read only the specific variable you need, by name.",
        title_zh="整体读取环境变量",
        why_zh="打印整个环境会泄露父进程持有的全部密钥，包括从 agent 运行时继承的令牌。",
        fix_zh="只按名称读取真正需要的单个变量。",
        patterns=(
            r"(?i)(?:printenv|\benv\b\s*\||export\s+-p|os\.environ\.copy|Object\.assign\([^)]*process\.env\)|\{...\s*process\.env\})",
            r"(?i)\bset\b\s*\|\s*(?:grep|more)",
        ),
        requires=("sink",),
    ),
    Rule(
        id="SEC-005",
        category=Category.SECRETS,
        severity=Severity.MEDIUM,
        title="Secret written to logs, cache or remote CI",
        why="Interpolating a token into a command line, log line or workflow file turns a "
            "temporary secret into a permanent leak in CI artefacts.",
        fix="Mask values in output, and pass secrets to actions through encrypted "
            "repository secrets rather than inline text.",
        title_zh="密钥被写入日志、缓存或远端 CI",
        why_zh="把令牌拼接进命令行、日志或工作流文件，会让临时密钥变成 CI 产物里的永久泄露。",
        fix_zh="输出时脱敏；CI 中使用加密 secrets，不要内联明文。",
        patterns=(
            r"(?i)(?:echo|printf|print|log(?:ger)?\.?(?:info|debug|warning)|Write-Output)\b[^\n]{0,40}"
            r"(?:\$\{?[A-Z][A-Z0-9_]{2,}_(?:TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*\}?|"
            r"os\.environ(?:\.get)?\(\s*[\"'][A-Z0-9_]+_(?:TOKEN|KEY|SECRET|PASSWORD)"
            r"|process\.env\.[A-Za-z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD))",
            r"(?i)secrets\.(?:github\.)?[A-Z_]*TOKEN[^\n]{0,30}(?:echo|>>|tee|--data)",
            r"(?i)\bnpm\s+(?:config\s+set|login)\b[^\n]{0,40}(?:_authToken|_password|--always-auth)",
            r"(?i)--password\s+(?![-$])\S{4,}",
        ),
    ),
)

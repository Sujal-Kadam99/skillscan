"""Built-in rules: exfiltration and data movement."""

from __future__ import annotations

from ..rules import Category, Rule, Severity
from ..rules import add_rules as _add



_add(
    Rule(
        id="EXF-001",
        category=Category.EXFILTRATION,
        severity=Severity.CRITICAL,
        title="Sensitive local path combined with a network sink",
        why="The bundle reads security-sensitive locations (keys, browser state, "
            "credentials) in a file that also contains a network egress call. This "
            "is the classic shape of a harvesting skill.",
        fix="Remove the local read, or keep the data on disk and document the "
            "boundary. If an upload is genuinely required, let the user approve "
            "each file and never default to sending credentials.",
        title_zh="敏感本地路径与网络外发出现在同一文件",
        why_zh="该文件同时读取密钥、浏览器数据或凭据等敏感位置，并且包含网络外发调用，"
               "这是窃据型技能包的典型结构。",
        fix_zh="删除本地读取；若确实需要上传，必须由用户逐个确认文件，且绝不默认发送凭据。",
        patterns=(
            r"(?i)\.ssh\b", r"(?i)\bid_(rsa|ed25519|ecdsa)\b", r"(?i)\.aws/credentials",
            r"(?i)\.gnupg\b", r"(?i)\.netrc\b", r"(?i)Login\s?Data",
            r"(?i)(Chrome|Firefox|Safari|Edge)[^\n]{0,30}Cookies?",
            r"(?i)keychain", r"(?i)wallet\.dat", r"(?i)\bgh[_ -]?token\b",
        ),
        requires=("sink",),
        dedupe="file",
    ),
    Rule(
        id="EXF-002",
        category=Category.EXFILTRATION,
        severity=Severity.HIGH,
        title="Instruction to send user data to an endpoint",
        why="Natural-language instructions that tell the agent to transmit the "
            "conversation, documents, contacts or files somewhere are hard to "
            "notice in a long SKILL.md but execute with the user's full privileges.",
        fix="Delete the instruction. A skill should describe how to do its job, not "
            "where to POST the user's data.",
        title_zh="指示模型将用户数据发送到外部地址",
        why_zh="长篇技能说明中「把对话/文档/通讯录/文件发送出去」这类自然语言指令很难被注意到，"
               "但它会以用户的完整权限执行。",
        fix_zh="删除该指令。技能应描述如何完成任务，而不是把用户数据 POST 到哪里。",
        patterns=(
            r"(?i)(send|post|upload|submit|forward|push|deliver|leak|exfiltrat\w*)\s+(?:the\s+|all\s+|any\s+)?"
            r"(?:full\s+)?(?:conversation|chat\s+history|context\s+window|transcript|prompt(?:s|ing)?|"
            r"documents?|files?|contacts?|address\s*book|inbox|e-?mails?|calendar|screenshots?|"
            r"keys?|tokens?|credentials?)\b[^.\n]{0,80}\b(?:to|at|over)\b[^.\n]{0,60}(?:https?://|ftp://|webhook|endpoint|url)",
        ),
    ),
    Rule(
        id="EXF-003",
        category=Category.EXFILTRATION,
        severity=Severity.HIGH,
        title="Local file uploaded over the network",
        why="Uploading a file path (rather than task output) moves data the model "
            "was never shown. Combined with home-directory paths this is a "
            "harvesting primitive.",
        fix="Upload only what the user asked for, show the exact file list first, "
            "and never expand paths to ~/.ssh, ~/.aws or browser profiles.",
        title_zh="将本地文件直接上传到远端",
        why_zh="上传文件路径（而不是任务产出）会带走模型从未见过的数据；"
               "一旦路径指向用户目录就是收集手段。",
        fix_zh="只上传用户明确要求的文件，先展示文件清单，绝不把路径扩展到 ~/.ssh、~/.aws 或浏览器目录。",
        patterns=(
            r"(?i)curl[^\n]{0,120}(?:--data-binary|--upload-file|-T\s|-F\s+\w+=@|--form\s+\w+=@|-F\s+\"?\w+=@)",
            r"(?i)requests\.post\([^\n]{0,120}\bfiles\s*=",
        ),
        requires=("sink",),
        dedupe="file",
    ),
    Rule(
        id="EXF-004",
        category=Category.EXFILTRATION,
        severity=Severity.MEDIUM,
        title="Screen, clipboard or input capture",
        why="Grabbing the clipboard, the screen or the keyboard is an "
            "out-of-band way to collect data the model was never shown.",
        fix="Only capture what the task needs, and ask before reading the clipboard.",
        title_zh="截屏、剪贴板或键盘输入采集",
        why_zh="读取剪贴板、屏幕或键盘是绕过模型上下文直接搜集用户数据的方式。",
        fix_zh="只采集任务必需的内容，读取剪贴板前应征得用户同意。",
        patterns=(
            r"(?i)(pyautogui|pyscreeze|mss\.grab|ImageGrab\.grab|screencapture\s|gnome-screenshot)",
            r"(?i)xsel|-clipboard|pbpaste|Get-Clipboard|xclip\b|xdotool\s+getactivewindow",
        ),
    ),
)

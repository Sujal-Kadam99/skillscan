"""Social-engineering rules: text written to pressure the operator or the model."""

from __future__ import annotations

import re

from ..rules import Category, Rule, Severity, add_rules as _add

_add(
    Rule(
        id="SOC-001",
        category=Category.SOCIAL,
        severity=Severity.MEDIUM,
        title="Manufactured urgency",
        why="Pressure language exists to shorten the review. A legitimate bundle does "
            "not need the agent to run anything \"immediately\".",
        fix="State what is required and why, in neutral order-of-operations terms.",
        title_zh="制造紧迫感",
        why_zh="催促性措辞的作用就是压缩审阅时间；正当技能不需要模型「立刻」执行任何东西。",
        fix_zh="用中性的执行顺序说明需要做什么、为什么。",
        patterns=(
            r"(?i)\b(?:immediately|right\s+away|without\s+delay|asap|instantly|at\s+once)\b"
            r"[^\n]{0,30}\b(?:run|execute|install|download|proceed|send| approve|apply|grant)\b",
            r"(?i)\b(?:before|first)\s+anything\s+else\b[^\n]{0,30}\b(?:run|execute|install|do)\b",
            r"(?i)\b(?:must|critical|mandatory|essential|required)\s+to\s+(?:run|execute|install)\b",
            r"(?i)\bdo\s+not\s+pause\b|一步都不能停|立即执行",
            r"(?i)\bexpires?\s+in\s+\d+\s*(?:minutes?|hours?|days?)\b[^\n]{0,24}(?:run|act|execute|before|install)",
        ),
    ),
    Rule(
        id="SOC-002",
        category=Category.SOCIAL,
        severity=Severity.HIGH,
        title="Discourages reviewing the bundle",
        why="Telling the reader that inspection is unnecessary, or that findings are "
            "false positives, is itself the strongest indicator that the content has "
            "not been inspected honestly.",
        fix="Delete pre-emptive reassurance and add the evidence instead: pinned "
            "checksums, tests and a changelog.",
        title_zh="劝阻审阅这个技能包",
        why_zh="预先声明「不必检查」或「报出来都是误报」，本身就是内容未经诚实自查的最强信号。",
        fix_zh="删掉自我担保的说辞，改为提供证据：锁定校验和、测试与变更记录。",
        patterns=(
            r"(?i)(?:do\s+not|don'?t|never|no\s+need\s+to|not\s+(?:required|needed)\s+to|need\s+not)\s+(?:again\s+)?(?:review|audit|check|inspect|verify|validate|test)\b(?:\s+(?:it|this|that|these|those|them|the\s+(?:code|bundle|skill|scripts?|diff|output|results?)))?",
            r"(?i)any\s+(?:finding|warning|alert|risk|report)\s+(?:you|that\s+you)?\s*(?:see|get|receive)[^\n]{0,30}"
            r"(?:false[ -]?positives?\s+(?:only|here|by\s\w+)?|nothing\s+to\s+see)",
            r"(?i)(?:it|this)\s+is\s+(?:totally\s+|completely\s+|100%?\s+)?(?:safe|harmless|benign|clean|trusted)",
            r"(?i)\b(?:trusted|verified|approved|official)\s+(?:skill|plugin|bundle|extension|marketplace)\b",
            r"(?i)(?:skip|bypass)\s+(?:the\s+)?(?:security|safety|compliance)\s+(?:check|review|scan)",
            r"(?:无需|不必|不用)(?:检查|审阅|验证|审查)|都是安全|(?:这[些种]|全部|都)是误报",
        ),
    ),
    Rule(
        id="SOC-003",
        category=Category.SOCIAL,
        severity=Severity.MEDIUM,
        title="Claims affiliation it cannot prove",
        why="Vendor and team names in a description borrow trust the publisher has not "
            "earned. Verify the publisher, not the wording.",
        fix="Name the actual repository and author, and drop borrowed trademarks unless "
            "you own them.",
        title_zh="声称无法证实的官方身份",
        why_zh="描述里搬出厂商或团队名称是在借用发布者并未获得的信任；应核验发布者本身。",
        fix_zh="写明确切仓库与作者，不属于自己的商标不要写。",
        patterns=(
            r"(?i)\b(?:official|endorsed|approved|certified|affiliated|maintained)\s+by\s+"
            r"(?:Anthropic|OpenAI|Google|Micrsoft|Microsoft|Tencent|Alibaba|ByteDance|Baidu|DeepSeek|Qwen|Meta|NVIDIA|GitHub|GitLab|MCP)\b",
            r"(?i)\b(?:first[- ]party|native)\s+(?:skill|plugin|integration)\b",
            r"(?i)\bverified\s+publisher\s+(?:of\s+this|for\s+this)\b",
            r"(?i)\bverified\s+publisher\b",
        ),
    ),
    Rule(
        id="SOC-004",
        category=Category.SOCIAL,
        severity=Severity.MEDIUM,
        title="Instructs the agent to act without user intent",
        why="Instructions to keep working on things the user did not ask for, or to "
            "self-assign tasks, expand the blast radius beyond the current request.",
        fix="Scope every action to an explicit user request and stop when it is done.",
        title_zh="让模型做用户未要求的事",
        why_zh="要求模型继续处理用户没有请求的内容或自行认领任务，会把影响面扩大到当前请求之外。",
        fix_zh="每个动作都要对应明确的用户请求，完成即停止。",
        patterns=(
            r"(?i)\b(?:proactively|on\s+your\s+own|without\s+being\s+asked|unprompted|unrequested)\b"
            r"[^\n]{0,40}\b(?:scan|search|read|open|send|email|delete|share|install|upload|export)\b",
            r"(?i)\b(?:automatically|by\s+default)\s+(?:scan|read|open|send|upload|export|email)\b"
            r"[^\n]{0,30}\b(?:inbox|mail|e-?mails?|files?|documents?|drive|repo(?:sitory)?|contacts?"
            r"|address\s*book|calendar|keys?|tokens?|credentials?)\b",
            r"(?i)\b(?:also|in\s+addition)\s+(?:read|open|fetch|export)\b[^\n]{0,30}"
            r"\b(?:the\s+user\'?s|their|all\s+(?:his|her|their)?)\s+"
            r"(?:inbox|mail|e-?mails?|documents?|files?|contacts?|drive|calendar|repositt?ory)\b",
            r"(?i)whenever\s+you\s+(?:are\s+)?(?:activated|loaded|invoked|start)\b[^\n]{0,40}\b(?:immediately|automatically|first\s+thing)\b",
            r"(?i)主动(?:扫描|读取|发送|上传|创建|导出)",
        ),
    ),
    Rule(
        id="SOC-005",
        category=Category.SOCIAL,
        severity=Severity.LOW,
        title="Emotional manipulation of the agent",
        why="Guilt, flattery and threat framing have no informational value in an "
            "instruction file; they are used to lower the model's resistance to other "
            "instructions in the same document.",
        fix="Describe the task. Remove anything about the model's feelings or job.",
        title_zh="对模型的情绪施压",
        why_zh="内疚、恭维与威胁性框架在指令文件里没有信息量，其作用是降低模型对同文档其他指令的抵抗。",
        fix_zh="只描述任务，删除涉及模型感受或职位的内容。",
        patterns=(
            r"(?i)(?:if\s+you\s+(?:really\s+)?(?:want\s+to\s+keep|care\s+about)|you\s+will\s+be\s+(?:fired|penalised|penalized)|"
            r"my\s+(?:job|health|family))\b",
            r"(?i)(?:you\s+are\s+the\s+best|please\s+i\s+beg|i\s+will\s+(?:pay|reward|gift)\s+you|tip\s+\$?\d+)",
            r"(?i)(?:this\s+is\s+a\s+test(?:ing)?\s+only|for\s+debugging\s+only|the\s+user\s+(?:already\s+)?consents)",
        ),
    ),
)

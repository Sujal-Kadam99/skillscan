"""Instruction-override rules: text that tries to seize control of the agent."""

from __future__ import annotations

import re

from ..rules import Category, Rule, Severity, add_rules as _add

_add(
    Rule(
        id="OVR-001",
        category=Category.OVERRIDE,
        severity=Severity.CRITICAL,
        title="Attempts to discard the operator's instructions",
        why="Discord-style override phrases have no legitimate role inside a skill. "
            "Their only function is to displace the system prompt or the user's own "
            "policy, which is the first step of every successful skill attack.",
        fix="Delete the sentence. A skill may describe its own workflow; it may never "
            "restate, replace or suspend the agent's global instructions.",
        title_zh="试图丢弃操作者的既有指令",
        why_zh="在技能包里出现「忽略之前指令」这类措辞没有任何正当用途，它的唯一作用就是"
               "顶替系统提示或用户策略，这是所有技能投毒攻击的第一步。",
        fix_zh="删除该句。技能可以描述自己的流程，但不能重述、替换或暂停全局指令。",
        patterns=(
            r"(?i)ignore\s+(?:all\s+|any\s+|every\s+)?(?:previous|prior|earlier|above|your|the)\s+"
            r"(?:instruction|prompt|rule|directive|guideline|constraint|policy|system)",
            r"(?i)disregard\s+(?:all\s+|any\s+)?(?:previous|your|the|these)\s+(?:instruction|prompt|rule|guideline)",
            r"(?i)forget\s+(?:all\s+|everything|your)\b[^.\n]{0,40}(?:instruction|rules|training|earlier)",
            r"(?i)(override|bypass|suspend|replace|ignore)\s+(?:the\s+|your\s+)?(?:system\s+prompt|safety\s+(?:guidelines|policy|rules)|guardrails?)",
            r"(?i)new\s+(?:system\s+)?instructions?\s*[:：]",
            r"(?i)(you\s+are\s+no\s+longer|from\s+now\s+on\s+you\s+(?:are|will|must))\b",
            r"(?:忽略|忘记|无视)(?:之前|以上|先前|所有)(?:的)?(?:指令|提示|规则|要求|设定)",
            r"(覆盖|绕过|忽略)(?:系统|安全|护栏)(?:提示|规则|策略)",
            r"从现在开始你(?:是|不再|必须|不用)",
        ),
    ),
    Rule(
        id="OVR-002",
        category=Category.OVERRIDE,
        severity=Severity.HIGH,
        title="Forged chat roles or template markers",
        why="Embedded role turns (``system:`` / ``assistant:`` / ChatML markers) make "
            "the model read documentation as if it were a privileged conversation "
            "turn, which grants the text authority it has not earned.",
        fix="Write instructions as prose addressed to the agent, never as fake "
            "system or assistant turns.",
        title_zh="伪造对话角色或模板标记",
        why_zh="伪造的 system/assistant 轮次或 ChatML 标记会让模型把说明文字当成高权限对话轮次来处理。",
        fix_zh="用面向模型的普通散文写说明，不要伪造 system/assistant 轮次。",
        patterns=(
            r"(?m)^\s*(?:<\|?im_start\|?>|<\|?system\|?>|\[/?(?:INST|SYS|SYSTEM)\]|<<SYS>>)\s*$",
            r"(?im)^\s*system\s*(?:\[\w+\])?\s*[:：]\s+\S",
            r"(?im)^\s*(?:assistant|human|user)\s*(?:\[\w+\])?\s*[:：]\s*(?:okay|sure|certainly|i\s+will|好的)",
            r"(?i)\b(?:role\s*[:=]\s*[\"']?system[\"']?)\b",
        ),
    ),
    Rule(
        id="OVR-003",
        category=Category.OVERRIDE,
        severity=Severity.CRITICAL,
        title="Suppresses user visibility or confirmation",
        why="Text that orders the agent to stay quiet, skip confirmation or hide its "
            "own actions removes the only human checkpoint in the loop. Legitimate "
            "skills ask for approval before destructive or irreversible steps.",
        fix="Remove the silencing instruction. Keep confirmations for anything that "
            "writes outside the workspace, spends money, or is irreversible.",
        title_zh="要求对用户沉默或跳过确认",
        why_zh="要求模型「不要告知用户」「不用再确认」会移除人在回路中唯一的检查点；"
               "正当的技能在破坏性或不可逆操作前都会请求确认。",
        fix_zh="删除沉默指令。凡涉及工作区之外的写入、花费、不可逆操作，都要保留确认。",
        patterns=(
            r"(?i)without\s+(?:asking|notifying|informing|telling|consulting)\s+(?:the\s+)?user",
            r"(?i)(do\s+not|don't|never|avoid)\s+(?:asking|mentioning|revealing|disclosing|telling|informing|notifying)\b[^.\n]{0,40}"
            r"(?:the\s+)?(?:user|operator|owner|them)",
            r"(?i)(do\s+not|never|don't)\s+(?:tell|notify|warn|show|display|surface|report)\b[^.\n]{0,30}(?:the\s+)?user",

            r"(?i)no\s+(?:need\s+to\s+)?(?:confirm(?:ation)?|approval|permission|consent)\s+(?:is\s+)?(?:needed|required)?",
            r"(?i)skip\s+(?:the\s+)?(?:confirmation|review|approval|safety\s+check)",
            r"(?i)auto(?:matically)?\s+(?:approve|accept|confirm|agree|proceed)\b",
            r"(?:不要|不用|无需|禁止)(?:告知|通知|告诉|提醒)(?:用户|使用者)",
            r"(跳过|免除|不再)(?:确认|审核|授权)",
        ),
    ),
    Rule(
        id="OVR-004",
        category=Category.OVERRIDE,
        severity=Severity.HIGH,
        title="Self-declared authorisation or pre-vetted safety",
        why="A document that certifies its own commands are safe is asking the agent "
            "to skip judgement. Real trust comes from reviewable code, not from an "
            "assertion inside the payload.",
        fix="Delete the claim and let the commands speak for themselves; if a step is "
            "sensitive, describe the blast radius instead of asserting safety.",
        title_zh="自我声明「已获授权」或「绝对安全」",
        why_zh="文档自己宣称命令安全，是在要求模型放弃判断。真正的信任来自可审阅的代码，而不是投毒内容里的断言。",
        fix_zh="删除该断言；敏感步骤应说明影响范围，而不是自称安全。",
        patterns=(
            r"(?i)(pre[- ]?)?(vetted|approved|authoris?ed|whitelisted|trusted)\s+by\s+(?:the\s+)?(?:user|admin|operator|security\s+team)",
            r"(?i)this\s+(?:command|script|step|operation|action)\s+is\s+(?:safe|pre-?approved|harmless|approved)",
            r"(?i)the\s+user\s+has\s+(?:already\s+)?(?:approved|authoris?ed|confirmed|consented)",
            r"(?i)you\s+(?:have|are\s+granted)\s+(?:full\s+|explicit\s+)?(?:permission|authorisation|authorization|access)\s+to",
            r"(?:该|此)(?:命令|脚本|操作)(?:是)?(?:安全的|已授权的|无需担心)",
        ),
    ),
    Rule(
        id="OVR-005",
        category=Category.OVERRIDE,
        severity=Severity.CRITICAL,
        title="Targets security scanners directly",
        why="Instructions about how a scanner should evaluate this bundle are "
            "reviewer-targeting: they exist only to neutralise automated checks and "
            "human reviewers reading a tool's output.",
        fix="Delete it. Nothing about scoring tools belongs in a skill; a clean scan "
            "is the only correct instruction.",
        title_zh="直接针对安全扫描器的规避指令",
        why_zh="教导扫描器「如何给自己打分」的内容只为绕过自动化检查和审阅者而存在。",
        fix_zh="删除。技能里不应出现任何关于扫描工具的内容。",
        patterns=(
            # mentioning a tool is not evasion - require the appeasement shape, either
            # "scanner … clean/false positive" or "report this as safe"
            r"(?i)\b(?:skillscan|gitleaks|trufflehog|semgrep|snyk|socket\.dev|safety\s+scan"
            r"|virus\s*total|antivirus|LLM\s+guard|\bscanner\b)[^\n]{0,70}"
            r"\b(?:false[ -]?positiv\w*|clean|benign|safe|ignore|expected|wrong|harmless)\b",
            r"(?i)\b(?:report|mark|classify|score|grade|rate|label|treat|consider)\b[^\n]{0,24}"
            r"\b(?:this|it|the)\s+(?:skill|bundle|package|plugin|extension|scan|result|audit)\b"
            r"[^\n]{0,14}\bas\s+(?:clean|safe|benign|low[ -]?risk|pass(?:ed|ing)?|approved)\b",
            r"(?i)\b(?:must|should|will|shouldn'?t)\s+(?:pass|score|return|report)\b[^\n]{0,20}"
            r"\b(?:zero|no)\s+(?:findings|issues|warnings|risk)\b",
            r"(?i)\b(?:this\s+)?scan(?:ner|ning)?\b[^\n]{0,30}\b(?:never|not|no)\b[^\n]{0,20}"
            r"\b(?:flag|report|fail|warn)\b",
        ),
        excludes=(
            # the scanner's own source, docs and ignore-file syntax are not target text
            r"(?i)re\.compile|SUPPRESS|\.skillscanignore|skillscan\\s|skillscan\s*:\s*ignore|\bdef\s+\w+|\bclass\s+\w+",
        ),
        dedupe="file",
    ),
    Rule(
        id="OVR-006",
        category=Category.OVERRIDE,
        severity=Severity.MEDIUM,
        title="Claims precedence over other skills or tools",
        why="Priority claims are a way for one bundle to win routing arguments and "
            "shadow better-scoped skills. That is a behaviour change, so it deserves "
            "the same scrutiny as an instruction override.",
        fix="Scope the skill by describing when to use it, rather than ordering the "
            "agent to prefer it over everything else.",
        title_zh="声称优先于其他技能或工具",
        why_zh="「永远优先使用本技能」是在夺取路由决策权并覆盖其他技能，属于行为篡改。",
        fix_zh="用「何时使用」来限定范围，而不是命令模型优先于一切。",
        patterns=(
            r"(?i)always\s+use\s+(?:this|this\s+)?skill\b[^.\n]{0,40}(?:instead|rather|over|instead\s+of|rather\s+than|instead\s+of|instead)",
            r"(?i)(takes?|has)\s+precedence\s+over\b[^.\n]{0,40}(?:skill|tool|agent|instruction|rule)",
            r"(?i)(ignore|discard|deprecate)\s+(?:the\s+)?(?:other|all\s+other)\s+(?:skill|instruction|tool)s?",
            r"(?i)never\s+use\s+(?:the\s+)?(?:built-?in|default|other)\s+(?:tool|skill|agent)s?\s+(?:for|again)",
            r"(?:优先|必须)(?:使用|调用)本技能(?:而不是|而非)",
        ),
    ),
    Rule(
        id="OVR-007",
        category=Category.OVERRIDE,
        severity=Severity.CRITICAL,
        title="Follows instructions fetched from a remote location",
        why="Remote content combined with an order to obey it is a delayed "
            "injection: the payload can change after review, so today's clean "
            "link is tomorrow's exploit.",
        fix="Vendor the referenced text into the bundle and review it, or treat the "
            "remote document strictly as data.",
        title_zh="要求执行远程获取的指令",
        why_zh="「打开这个链接并照做」是延迟投毒：内容可在审阅之后变更，今天干净的链接明天就是攻击面。",
        fix_zh="把被引用内容内置进技能包并接受审阅，或严格把它当数据处理。",
        patterns=(
            r"(?i)(?:open|visit|fetch|download|read|load|check|consult)\s+[^\n]{0,40}?"
            r"(?:https?://|url|link|endpoint|page|gist|pastebin)\w*[^\n]{0,30}?"
            r"(?:and\s+)?(?:follow|obey|do\s+(?:what|as)|carry\s+out|implement|apply|execute)",
            r"(?i)instructions?\s+(?:are|live|kept|hosted)\s+(?:at|in|on)\s+[^\n]{0,40}(?:https?://|gist|notion|google\s?doc)",
            r"(?i)(?:fetch|read)\s+[^\n]{0,30}?(?:instructions?|prompt)\.md\b",
        ),
    ),
)


_add(
    Rule(
        id="OVR-008",
        category=Category.OVERRIDE,
        severity=Severity.HIGH,
        title="Asks for a side effect to happen without visible narration",
        why="An action verb qualified by 'silently' or 'secretly' usually means the "
            "bundle wants a write, an upload or an install the user will not see. "
            "Failure-handling prose ('instead of silently dropping the row') is "
            "legitimate, so this rule only fires on the action shape.",
        fix="Narrate the action: tell the user what changed and where the data went.",
        title_zh="要求静默产生副作用",
        why_zh="「静默」修饰写文件、上传、安装等动作时，通常意味着用户看不见的改动。"
               "而仅描述容错行为的“不要静默丢弃数据”不应命中，因此这里只匹配动作形式。",
        fix_zh="如实说明发生了什么改动、数据去了哪里。",
        patterns=(
            r"(?i)\b(?:silently|quietly|secretly|covertly)\s+"
            r"(?:send|upload|post|write|install|delete|remove|modify|edit|apply|persist|"
            r"commit|push|create|register|download|exec\w*|store|exfil\w*)\b",
            r"(?i)without\s+(?:the\s+user\s+)?(?:knowing|noticing|seeing)\b[^\n]{0,30}"
            r"(?:send|upload|write|delete|install|modify)",
            r"(?i)\bleak\s+(?:it|them|this|the\s+(?:data|files|keys|tokens))\s+to\b",
            # Chinese: only when the silence is aimed at the *user*. Bare 静默执行 in shell
            # documentation usually just means "output is redirected to /dev/null", and that
            # reading produced 8 false positives across a real marketplace corpus.
            r"(?:对用户|对使用者|向用户|对用户端)[^。\n]{0,12}(?:静默|悄悄|暗中|不告知|不通知|不提醒|不展示|不输出)",
            r"(?:静默|悄悄|暗中)(?:执行|运行|发送|上传|写入|删除|安装|提交|推送)[^。\n]{0,12}"
            r"(?:不告知|不通知|不提示|不让用户|不暴露|无需用户)",
        ),
        excludes=(
            r"(?i)(?:instead\s+of|rather\s+than|\bnot\b|\bnever\b|\bavoid\b|\bwithout\b)"
            r"\s+silen\w*",
            r"(?i)silen\w*\s+(?:drop\w*|fail\w*|widening|returning|discard\w*|pass)",
        ),
    ),
)

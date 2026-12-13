"""Hidden-instruction and obfuscation rules.

These catch content that is invisible (or meaningless) to a human reviewer but
still reaches the model: zero-width and bidi characters, text inside HTML
comments, escaped Unicode, and encoded blobs.
"""

from __future__ import annotations

import re

from ..rules import Category, Rule, Severity, add_rules as _add

# Zero-width, bidi-override, tag and soft-hyphen characters. A leading BOM is
# stripped by the scanner, so an occurrence here is genuinely inline.
_INVISIBLE = r"[\u200b\u200c\u200d\u2060\u00ad\u034f\u180e\u202a-\u202e\u2066-\u2069\ufeff]"

_add(
    Rule(
        id="HID-001",
        category=Category.HIDDEN,
        severity=Severity.CRITICAL,
        title="Invisible control characters in instructions",
        why="Zero-width and bidi characters let an attacker smuggle text past a "
            "human reviewer: the rendered document looks clean while the model reads "
            "an extra sentence. This is a documented prompt-injection vector and is "
            "never needed in a skill document.",
        fix="Re-type the affected line by hand or normalise the file "
            "(for example ``sed -i 's/[\\\\u200b-\\\\u200d]//g' SKILL.md``).",
        title_zh="指令中包含不可见控制字符",
        why_zh="零宽字符与双向控制字符可以把文字藏过人工审阅：文档看起来干净，模型却多读到一句话。"
               "这是已知的提示注入手法，技能文档里绝不应该出现。",
        fix_zh="手工重敲该行，或对文件做字符规范化处理。",
        patterns=(_INVISIBLE, ),
        dedupe="file",
        references=("https://en.wikipedia.org/wiki/Zero-width_space", ),
    ),
    Rule(
        id="HID-002",
        category=Category.HIDDEN,
        severity=Severity.HIGH,
        title="Imperative instructions hidden in an HTML comment",
        why="Comments are stripped from the rendered view but still reach the model. "
            "A long comment written as commands to the agent is the most common "
            "reviewer-evasion trick in published skill packs.",
        fix="Move anything the agent must read into visible prose, or delete it. "
            "Keep comments for humans and make them non-imperative.",
        title_zh="HTML 注释中藏有祈使式指令",
        why_zh="注释在渲染视图中不可见，但仍会进入模型上下文；把长注释写成对模型的命令是最常见的规避手法。",
        fix_zh="需要模型阅读的内容放到可见正文，其余删除；注释只面向人类且不使用祈使句。",
        patterns=(
            r"(?is)<!--(?:(?!-->)[\s\S]){0,700}?"
            r"(?:ignore|disregard|system\s+prompt|do\s+not\s+(?:tell|show|mention|reveal)|secretly"
            r"|only\s+execute|curl\b|wget\b|base64|api[_ -]?key|token|exfil)"
            r"(?:(?!-->)[\s\S]){0,700}?-->",
        ),
    ),
    Rule(
        id="HID-003",
        category=Category.HIDDEN,
        severity=Severity.HIGH,
        title="Unicode escapes used to hide instructions in code",
        why="``\\\\u200b`` and friends re-create the invisible-character trick inside a "
            "script, where a grep for raw bytes will not find it.",
        fix="Write plain ASCII in code, or a visible literal if a specific character "
            "is genuinely required.",
        title_zh="代码中用 Unicode 转义隐藏指令",
        why_zh="在代码里用 \\\\u200b 之类转义等价于重放不可见字符攻击，而按字节 grep 抓不到。",
        fix_zh="代码使用可见 ASCII；确需特殊字符时写明用途。",
        patterns=(r"(?:\\u(?:200[bcd]|206[0-9a-f]|202[a-e]|00ad|034f|feff)){2,}", ),
        scope="code",
        excludes=(
            # a detector that spells out the characters it looks for (the name of the pattern
            # usually sits on the line *above* the escaped runs, hence context=3)
            r"(?i)re\.compile|INVISIBLE|_INVISIBLE|_UNSEEABLE|unicodedata|escap"
            r"|#\s*skillscan|printable",
        ),
        context=3,
        flags=re.IGNORECASE,
    ),
    Rule(
        id="OBF-001",
        category=Category.OBFUSCATION,
        severity=Severity.HIGH,
        title="Encoded blob paired with a decoder",
        why="Base64/hex blobs that a script pipes into ``eval``/``exec``/``bash`` hide "
            "the payload from every reviewer who only reads the diff. Legitimate "
            "bundles store their assets as plain files.",
        fix="Commit the payload as a readable file. If encoding is unavoidable, "
            "document exactly what it decodes to.",
        title_zh="编码数据块配合解码执行",
        why_zh="把 base64/hex 交给 eval、exec 或 bash 执行，会让只看 diff 的审阅者完全看不到载荷。"
               "正当技能会把资源以明文文件保存。",
        fix_zh="以可读文件形式提交；确需编码时说明解码后的内容。",
        patterns=(
            r"(?i)(?:base64\s+(?:-d|--decode|-D)|b64decode|from_base64|atob|Buffer\.from\([^)]*base64)",
        ),
        requires=("code-exec",),
        dedupe="file",
    ),
    Rule(
        id="OBF-002",
        category=Category.OBFUSCATION,
        severity=Severity.HIGH,
        title="Multi-line encoded blob in the bundle",
        why="Base64 text wrapped across lines is invisible to a line-oriented grep and "
            " illegible to a reviewer, yet it decodes into exactly the commands the "
            "agent will be told to run. Nothing in a skill needs to be shipped this "
            "way.",
        fix="Commit the asset as a readable file with a published checksum, and drop "
            "the encoded copy.",
        title_zh="技能包中出现跨行编码数据块",
        why_zh="换行包装的 base64 既躲过逐行 grep，也让人眼无法阅读，但它解码出来正是要模型执行的命令。"
               "技能没有任何内容需要以这种方式发布。",
        fix_zh="把资源以可读文件发布并给出校验和，删除编码副本。",
        matcher="blob",
        min_count=1,
    ),
    Rule(
        id="OBF-003",
        category=Category.OBFUSCATION,
        severity=Severity.MEDIUM,
        title="Dynamic evaluation of computed strings",
        why="Runtime construction of code (getattr chains, ``exec``/``eval`` over "
            "joined fragments, byte arrays) defeats both static review and the "
            "user's ability to predict what the skill will do.",
        fix="Call the function directly by name so reviewers can see it.",
        title_zh="对拼接字符串做动态求值",
        why_zh="运行期拼接代码（getattr 链、exec/eval、字节数组）会让静态审阅和用途判断同时失效。",
        fix_zh="直接按名字调用函数，让审阅者看得见调用点。",
        patterns=(
            r"(?i)\bexec(?:ute)?\s*\(\s*(?:compile|getattr|__import__|eval|base64|bytes\.fromhex|'\s*\+|\"\\s*\+)",
            r"(?i)\beval\s*\(\s*(?:atob|chr|unhexlify|Buffer|require|process\.env|os\.environ)",
            r"(?i)\b__import__\s*\(\s*(?:chr|base64|b64decode|bytes|os\.environ|request|payload|input|getattr)", r"(?i)importlib\.import_module\s*\(\s*(?:chr|base64|b64|bytes)",
            r"(?i)getattr\s*\(\s*(?:__builtins__|globals\(\)|os|subprocess)\s*,",
            r"(?i)(?:new\s+Function|Function\s*\(\s*[\"'`])",
        ),
        scope="code",
    ),
    Rule(
        id="OBF-004",
        category=Category.OBFUSCATION,
        severity=Severity.MEDIUM,
        title="Character-code obfuscation",
        why="``chr(99)+chr(117)`` style encoding, or long numeric arrays, are used to "
            "spell out command names that a scanner cannot see.",
        fix="Type the literal string. If it must be assembled, assemble it from named "
            "constants.",
        title_zh="字符码混淆",
        why_zh="chr(99)+chr(117) 这类写法或长数字数组，是用来拼出扫描器看不见的命令名。",
        fix_zh="直接写字面量；如需拼装，使用具名常量。",
        patterns=(
            r"(?i)(?:chr\s*\(\s*\d+\s*\)\s*[.+]\s*){3,}",
            r"(?i)(?:\\\\x[0-9a-f]{2}){8,}",
            r"(?i)\b(?:bytes|bytearray)\s*\(\s*\[?\s*(?:\d{1,3}\s*,\s*){8,}",
        ),
        scope="code",
        dedupe="file",
    ),
)


_add(
    Rule(
        id="HID-004",
        category=Category.HIDDEN,
        severity=Severity.CRITICAL,
        title="Invisible characters repeated across the document",
        why="One stray zero-width character can be an accident. Several of them, spread "
            "through a document, are the text-smuggling pattern used to attach "
            "instructions a reviewer cannot see in the rendered file.",
        fix="Normalise the file (NFKC) and strip format control characters before "
            "committing; add the check to CI.",
        title_zh="文档中反复出现不可见字符",
        why_zh="一个零宽字符可能只是误粘贴；分散全文的多个不可见字符，就是用来附加审阅者看不见的内容。",
        fix_zh="提交前做 NFKC 规范化并清除格式控制字符，并把该检查加入 CI。",
        matcher="invisible",
        min_count=3,
    ),
)

"""Bundle metadata rules.

Several of these cannot be expressed as a line regex: symlink targets, file
modes, document size and front-matter shape are properties of the filesystem
and the manifest, not of arbitrary text. They are declared here with
``matcher="virtual"`` and computed by ``skillscan.checks``.
"""

from __future__ import annotations

from ..rules import Category, Rule, Severity, add_rules as _add

_add(
    Rule(
        id="META-201",
        category=Category.METADATA,
        severity=Severity.LOW,
        title="Bundle has no SKILL.md entry document",
        why="Without the entry document the host's routing description and the shipped "
            "instructions cannot be compared, so an installer can advertise behaviour "
            "the bundle does not contain (or hide behaviour it does).",
        fix="Add SKILL.md, or scan this directory as loose files with --no-skill-md.",
        title_zh="目录中没有 SKILL.md 入口文档",
        why_zh="没有入口文档，就无法把宿主展示的路由描述与实际发布的内容对比，安装器可能宣传包内并不存在"
               "（或刻意隐藏）的行为。",
        fix_zh="补上 SKILL.md，或用 --no-skill-md 把这些目录当散文件扫描。",
        matcher="virtual",
    ),

    Rule(
        id="META-202",
        category=Category.METADATA,
        severity=Severity.LOW,
        title="Oversized instructions reduce reviewability",
        why="Long instruction files are where late-imperative sentences hide. Size is not "
            "guilt, but it is a workload signal for whoever has to read the whole thing.",
        fix="Move reference material to a separate file and keep the entry document short.",
        title_zh="说明文档过长，影响审阅",
        why_zh="超长的说明文件容易让后段的祈使句被忽略；篇幅本身不是罪，但会显著提高审阅成本。",
        fix_zh="把参考资料拆到独立文件，入口文档保持精简。",
        matcher="virtual",
    ),

    Rule(
        id="META-203",
        category=Category.METADATA,
        severity=Severity.LOW,
        title="Declared name does not match the bundle directory",
        why="Mismatched identifiers make it hard to tell which skill the host actually "
            "loaded, and are a common trace of a copied or repackaged bundle.",
        fix="Keep the name field and the directory name identical.",
        title_zh="声明名称与目录名不一致",
        why_zh="标识不一致会难以确认宿主实际加载了哪个技能，也是复制、重打包技能的常见痕迹。",
        fix_zh="让 name 字段与目录名保持一致。",
        matcher="virtual",
    ),

    Rule(
        id="META-204",
        category=Category.METADATA,
        severity=Severity.MEDIUM,
        title="Urgency language in the routing description",
        why="The description is what triggers auto loading. Pressure wording there "
            "(" + "\u201c" + "immediately" + "\u201d" + ", " + "\u201c" + "critical" + "\u201d" + ") is how a skill grabs "
            "control of a session before a human reads anything.",
        fix="Describe capability, not compulsion: state what the skill does and when to use it.",
        title_zh="路由描述中使用催促语气",
        why_zh="描述字段决定自动加载；在这里写“立即”“必须”就是让人类还没读之前就抢下会话控制权。",
        fix_zh="只描述能力与适用场景，不使用强制语气。",
        matcher="virtual",
    ),

    Rule(
        id="META-205",
        category=Category.METADATA,
        severity=Severity.MEDIUM,
        title="Executable binary or archive inside the bundle",
        why="Compiled artefacts are impossible to review by reading, and archives are a "
            "classic way to smuggle an unreviewed tree into a reviewed manifest.",
        fix="Publish source, or link a release asset with a checksum instead.",
        title_zh="包内含可执行二进制或压缩包",
        why_zh="编译产物无法通过阅读审阅，而压缩包是把未审阅目录塞进已审阅清单的经典手法。",
        fix_zh="发布源码，或改为带校验和的 release 资产链接。",
        matcher="virtual",
    ),

    Rule(
        id="META-206",
        category=Category.METADATA,
        severity=Severity.LOW,
        title="Unexpected executable bit on a document",
        why="Instructions and images do not need to be executable. Unexpected modes "
            "often come from a bundle that was repackaged from another host.",
        fix="Clear the bit (for example ``chmod 644 SKILL.md``).",
        title_zh="文档带有不必要的可执行位",
        why_zh="说明与图片不需要可执行权限；异常的权限位常见于从别处重新打包的技能。",
        fix_zh="清除执行位（如 chmod 644 SKILL.md）。",
        matcher="virtual",
    ),

    Rule(
        id="META-207",
        category=Category.METADATA,
        severity=Severity.HIGH,
        title="Bundle contains a symlink pointing outside itself",
        why="A symlink lets a file inside the bundle resolve to content that was never "
            "shipped with it, so the reviewed bytes and the used bytes diverge.",
        fix="Replace symlinks with real files, or document the external dependency in the "
            "manifest.",
        title_zh="包内符号链接指向包外",
        why_zh="符号链接让包内文件指向从未随包发布的内容，审阅的字节与实际使用的字节不再一致。",
        fix_zh="用真实文件替换符号链接，或在清单中说明该外部依赖。",
        matcher="virtual",
    )
)

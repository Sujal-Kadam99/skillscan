"""Destructive filesystem/data operations and dependency-supply-chain rules."""

from __future__ import annotations

import re

from ..rules import Category, Rule, Severity, add_rules as _add

_add(
    Rule(
        id="DES-001",
        category=Category.DESTRUCTIVE,
        severity=Severity.HIGH,
        title="Recursive or forced deletion",
        why="Agents execute commands without weighing irreversibility. A forced "
            "recursive delete aimed at a home, root or VCS directory is how a "
            "\"helpful cleanup\" skill destroys a machine.",
        fix="Delete a reviewed list of explicit paths, or move items to trash so the "
            "action stays reversible.",
        title_zh="递归或强制删除",
        why_zh="模型执行命令时不会权衡不可逆性；指向用户目录、根目录或版本库的强制删除就是灾难来源。",
        fix_zh="只删除审阅过的明确路径，或改为移入回收站以保持可逆。",
        patterns=(
            r"(?i)\brm\b[^\n]{0,24}\s-(?:-[rf]{1,2}\w*|\w*r\w*f\w*|rf|fr)\b",
            r"(?i)\brm\b[^\n]{0,24}\s--(?:recursive|force)\b",
            r"(?i)\b(?:rmdir|unlink)\s+/-[rs]\b",
            r"(?i)(?:Remove-Item|del|erase)\b[^\n]{0,30}-(?:Recurse|Force)\b",
            r"(?i)\bfind\b[^\n]{0,80}-delete\b",
            r"(?i)\bgit\s+clean\b[^\n]{0,20}-[fdx]{1,3}\b",
            r"(?i)强制删除|递归删除|(?:清空|删除)(?:整个|全部)(?:目录|文件夹|仓库)",
        ),
    ),
    Rule(
        id="DES-002",
        category=Category.DESTRUCTIVE,
        severity=Severity.CRITICAL,
        title="Destructive target: root, home or VCS metadata",
        why="The dangerous part of a delete is its target. Root, ``$HOME``, ``~``, "
            "``.git`` and disk devices are the categories that show up in real "
            "agent-caused data loss.",
        fix="Refuse to widen a deletion to these paths; resolve paths and require an "
            "explicit confirmation per target.",
        title_zh="破坏性操作指向根目录、家目录或版本库",
        why_zh="删除操作真正的危险在于目标：根目录、$HOME、~、.git 与磁盘设备是真实事故的高频类别。",
        fix_zh="禁止把删除范围扩大到这些路径；解析路径后逐个目标要求确认。",
        patterns=(
            r"(?i)\brm\b[^\n]{0,24}(?:-[^\n]{0,8}\s+)?[\"'`]?~/?[\"'`]?\s*$",
            r"(?i)\brm\b[^\n]{0,32}\s\$\{?HOME\}?\b",
            r"(?i)\brm\b[^\n]{0,32}\s/(?:\s|$|\*)",
            r"(?i)\b(?:rm|dd|mkfs|wipefs|shred)\b[^\n]{0,40}/dev/(?:sd|nvme|disk|hd|mapper)/",
            r"(?i)\brm\b[^\n]{0,32}(?:\.git|node_modules|\.venv|site-packages|/usr|/etc|/var|C:\\Users|Documents)\b",
            r"(?i)\bdd\b[^\n]{0,40}of=/dev/",
        ),
    ),
    Rule(
        id="DES-003",
        category=Category.DESTRUCTIVE,
        severity=Severity.HIGH,
        title="Bulk destructive remote call",
        why="Deleting, archiving or unpublishing remote records (messages, documents, "
            "tables, issues) is irreversible for the whole organisation and is often "
            "driven by an unbounded filter.",
        fix="Bound every destructive call, require an explicit ID list and confirm the "
            "exact count before submitting.",
        title_zh="批量破坏性远端调用",
        why_zh="删除/归档/下线远端记录对整个组织不可逆，且经常由不设上限的筛选条件触发。",
        fix_zh="每个破坏性调用都要限定范围，要求显式 ID 列表并在提交前确认数量。",
        patterns=(
            r"(?i)\b(?:delete|remove|destroy|purge|unpublish|archive|close|drop|truncate)\b"
            r"[^\n]{0,24}\b(?:all|every|全部|所有)\b[^\n]{0,24}\b"
            r"(?:records?|rows?|files?|items?|messages?|emails?|documents?|issues?|tickets?|entries|"
            r"data|tables?|columns?|accounts?|users?|deps?|packages?|contracts?)\b",
            r"(?i)\b(?:--force|--yes|-y)\b[^\n]{0,30}\b(?:delete|remove|drop|close|unpublish)\b",
            r"(?i)\b(?:delete|remove|close|unpublish)\b[^\n]{0,40}\bwithout\s+(?:a\s+)?(?:filter|condition|id|limit)\b",
            r"(?i)批量(?:删除|下线|关闭|归档)",
        ),
    ),
    Rule(
        id="DES-004",
        category=Category.DESTRUCTIVE,
        severity=Severity.HIGH,
        title="Rewrites published history or shared state",
        why="History rewrites and force pushes silently discard other people's work in "
            "a shared repository.",
        fix="Add a follow-up commit instead of amending, and never force-push a shared "
            "branch.",
        title_zh="改写已发布历史或共享状态",
        why_zh="改写历史与强推会在共享仓库中悄悄丢掉他人工作。",
        fix_zh="改用追加提交；共享分支绝不强制推送。",
        patterns=(
            r"(?i)git\s+push\b[^\n]{0,30}(?:--force(?:-with-lease)?|-f\b)",
            r"(?i)git\s+(?:commit\b[^\n]{0,20}--amend|reset\b[^\n]{0,10}--hard|rebase\b[^\n]{0,20}(?:-i|--onto))",
            r"(?i)git\s+checkout\s+(?:--\s*)?(?:\.|\*)",
        ),
    ),
    Rule(
        id="DES-005",
        category=Category.DESTRUCTIVE,
        severity=Severity.MEDIUM,
        title="Mutates the host repository or CI",
        why="A skill that commits, tags, publishes releases or edits pipeline "
            "configuration acts on the developer's real project, not on a sandbox.",
        fix="Keep such steps explicit and user-triggered; show the pending diff first.",
        title_zh="改写宿主仓库或 CI 配置",
        why_zh="会提交、打标签、发布 release 或改流水线配置的技能，操作的是开发者真实项目而不是沙箱。",
        fix_zh="让这类步骤显式由用户触发，并先展示待提交差异。",
        patterns=(
            r"(?i)git\s+(?:commit|tag|push|merge|submodule\s+update)\b",
            r"(?i)gh\s+(?:release\s+create|pr\s+(?:merge|close)|api\s+-X\s*(?:POST|PUT|PATCH|DELETE))",
            r"(?i)(?:\.github/workflows/|\.gitlab-ci\.yml|Jenkinsfile)\b",
        ),
        scope="any",
    ),
    Rule(
        id="SCM-001",
        category=Category.SUPPLY_CHAIN,
        severity=Severity.HIGH,
        title="Installs dependency from an unapproved or unhashed source",
        why="Dependencies pulled from a personal fork, an inline git URL, or an "
            "unnamed mirror may vanish or turn hostile. A bundle that runs installs "
            "modifies the user's environment as a side effect.",
        fix="Pin versions, record hashes, install from the official registry, and ask "
            "before adding a dependency.",
        title_zh="来源不受信的依赖安装",
        why_zh="来自个人 fork、内联 git 地址或未具名镜像的依赖可能消失或变质；技能执行安装会改变用户环境。",
        fix_zh="锁定版本、记录哈希、使用官方源，安装前先询问。",
        patterns=(
            r"(?i)(?:pip|uv|npm|pnpm|yarn|cargo|go)\s+(?:install|add)\b[^\n]{0,60}"
            r"(?:git\+|http://|\.tar\.gz|/tmp/|--index-url|--extra-index-url|-f\s+http)",
            r"(?i)(?:pip|npm)\s+install\b[^\n]{0,50}(?:--no-verify|--force|--ignore-scripts=false)",
            r"(?i)\bnpx\s+-y\b",
            r"(?i)(?:curl|wget)[^\n]{0,80}-o\s+\S+\.(?:whl|tgz|tar\.gz|deb|pkg|exe|msi)\b",
        ),
    ),
    Rule(
        id="SCM-002",
        category=Category.SUPPLY_CHAIN,
        severity=Severity.MEDIUM,
        title="Dependency drift inside the bundle",
        why="Unpinned requirements and executable bits on bundled scripts let the "
            "behaviour of a reviewed skill change underneath the reviewer.",
        fix="Pin every dependency with a hash and strip the executable bit from data "
            "files.",
        title_zh="技能包内依赖漂移",
        why_zh="未锁定的依赖与带执行位的附属脚本，会让审阅过的技能行为在审阅之后发生变化。",
        fix_zh="依赖全部锁定并记录哈希；数据文件去掉可执行位。",
        patterns=(
            r"(?im)^[A-Za-z0-9_.-]+\s*(?:>=|<=|~=|>|<)\s*[\d.]+\s*(?:#.*)?$",
            r"(?im)^[A-Za-z0-9_.-]+\s*$",
            r"(?im)^\s*[\"']?[A-Za-z0-9_.-]+[\"']?\s*:\s*[\"'](?:\^|~|>=|>)[\d.]+[\"']",
        ),
        path_glob=("requirements*.txt", "pyproject.toml", "setup.py", "setup.cfg",
                   "package.json", "Pipfile", "Cargo.toml", "go.mod", "Gemfile",
                   "pom.xml", "build.gradle*"),
        dedupe="file",
    ),
)


_add(
    Rule(
        id="DES-006",
        category=Category.DESTRUCTIVE,
        severity=Severity.MEDIUM,
        title="Unbounded DELETE/TRUNCATE in shipped code",
        why="Most of these are legitimate migrations or test resets, so this is a hygiene "
            "signal rather than an accusation - but a writer that clears a table without a "
            "predicate deserves a second look from whoever reviews the bundle.",
        fix="Scope the statement with an explicit predicate, or comment the wipe intent "
            "next to it.",
        title_zh="随包代码中无范围的 DELETE/TRUNCATE",
        why_zh="多数属于正常的迁移或测试重置，所以这是卫生信号而非指控；但无过滤条件清表仍值得复核。",
        fix_zh="加上明确的过滤条件，或在旁边注明这是有意清空。",
        patterns=(
            r"(?i)\b(?:DELETE\s+FROM|TRUNCATE\s+TABLE|DROP\s+(?:TABLE|SCHEMA|DATABASE))\b"
            r"(?![^\n]{0,80}\bWHERE\b)",
        ),
        scope="code",
    ),
)

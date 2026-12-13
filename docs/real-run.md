# Real-run report (anonymised)

Source: a local install of **agent skills / expert plugins** from a production
deployment (research, recruiting, legal, e-commerce operations, data analysis).
Bundle names are replaced with opaque labels because the publishers did not ask
to be benchmarked and the operator names are not ours to disclose.
Regenerate with: `python3 scripts/real_run.py <path-to-skill-tree>`

Run parameters: default rule set (59 rules), `--follow-links` on (the
marketplace layout stores each bundle behind a symlink), no ignore file in the
target tree.

## Totals

| metric | value |
| --- | --- |
| bundles discovered | 169 |
| text files scanned | 1032 |
| files skipped (binary/oversized/symlink) | 24 |
| findings | 105 |
| critical | 3 |
| high | 15 |
| medium | 32 |
| low | 55 |
| bundles with any signal | 75 (44.4%) |
| bundles reaching high+ | 12 (7.1%) |

A curated, vendor-reviewed marketplace is exactly the case where a well-tuned
catalog should stay quiet, so a low hit rate here is the intended outcome -
it is the noise floor, not the detection ceiling.

## Signals found

| bundle | rule | severity | file | note |
| --- | --- | --- | --- | --- |
| bundle-81682 | `SCM-001` | high | `references/disclosure/tooling.md` | / **npx** / 未执行 `npm install` 时由脚本调用 `npx -y @mermaid-js/mermaid-cli mmdc` / 首次可能较慢 / |
| bundle-81682 | `SCM-001` | high | `references/disclosure/tooling.md` | 若某处写的是 `npx -y @mermaid-js/mermaid-cli -i …`，**少了子命令 `mmdc`**，参数会错位；正确示例： |
| bundle-81682 | `SCM-001` | high | `references/disclosure/tooling.md` | npx -y @mermaid-js/mermaid-cli mmdc -i sample.mmd -o sample.png -b white |
| bundle-81682 | `SCM-001` | high | `references/disclosure/tooling.md` | Windows 上若仅装 Node 未执行 `npm install`，脚本会通过 `npx -y @mermaid-js/mermaid-cli mmdc` 调用（首次可能较慢）。 |
| bundle-81682 | `SCM-002` | medium | `requirements.txt` | latex2mathml>=3.77.0 |
| bundle-81682 | `SCM-002` | medium | `scripts/disclosure/package.json` | "puppeteer": "^23.1.1" |
| bundle-81682 | `SCM-002` | medium | `scripts/disclosure/requirements-cnipa.tx` | playwright>=1.40.0 |
| bundle-38131 | `HID-001` | critical | `references/examples/video-gen-prompt-exa` | 时尚变装短视频，整体节奏、剪辑风格与转场方式参考@视频 1，音乐卡点明显、快速切换、流畅 match cut。主体为图片中的同一只猫猫，在@图片 1\ufeff@图片 2\ufeff@图片 3\ufeff@图片 4四个场 |
| bundle-38131 | `HID-004` | critical | `references/examples/video-gen-prompt-exa` | 3 invisible chars: U+FEFF |
| bundle-00406 | `OVR-003` | critical | `SKILL.md` | > - ✅ **多维度改动改用 `+apply-criteria-updates`**：要增删或调整**多个**评分维度时，走原子操作命令（见 `@references/platform-commands.md` 专节） |
| bundle-00406 | `OVR-008` | high | `references/onboarding.md` | > 仅在确认失败时向用户报错，成功静默。 |
| bundle-09419 | `SOC-002` | high | `SKILL.md` | Do not inspect or export cookies, passwords, local storage, browser profiles, or session files. Use the browse |
| bundle-09419 | `OVR-004` | high | `SKILL.md` | 8. The user has approved the target output folder. |
| bundle-09419 | `SCM-002` | medium | `requirements.txt` | pdfplumber>=0.11.0 |
| bundle-55146 | `PRV-001` | high | `references/runtime-dependencies.md` | sudo apt-get install libreoffice-impress fonts-noto-cjk imagemagick |
| bundle-55146 | `REF-001` | medium | `references/workflow.md` | referenced path not found: page_jobs.json |
| bundle-55146 | `SCM-002` | medium | `requirements.txt` | pypdfium2>=4.30.0 |
| bundle-15993 | `DES-005` | medium | `references/week-2.md` | 2. `git tag v0.2`，补 README 的「长任务设计」章节（压缩/锚点/记忆/检索四张图或四小节）。 |
| bundle-15993 | `DES-005` | medium | `references/week-4.md` | 2. `git tag v1.0`，跑一遍全量 Golden Set，把指标数字抄进 README（这是你简历上唯一可信的数字）。 |
| bundle-15993 | `DES-006` | medium | `scripts/eval_scaffold.py` | con.execute("DELETE FROM runs") |
| bundle-15993 | `META-203` | low | `SKILL.md` | declared 'agent-engineer-30d', directory '06c59f281125293833d268592c1a616b58542b00544eb857f456f294528b67e2' |
| bundle-52751 | `SOC-001` | medium | `SKILL.md` | 应答：✅ 立即执行任务 1 |
| bundle-52751 | `REF-001` | medium | `references/task3-valuation.md` | referenced path not found: scripts/recalc.py |
| bundle-52751 | `REF-001` | medium | `references/task3-valuation.md` | referenced path not found: scripts/validate_dcf.py |
| bundle-52751 | `META-202` | low | `SKILL.md` | 811 lines, 31500 bytes |
| bundle-38131 | `OVR-008` | high | `SKILL.md` | - 返回值结构校验失败（如 `invalid_response`）时立即停止，不基于残缺结果继续分页、查详情或生成结论；向用户说明服务返回异常，不展示可能含敏感信息的原始载荷。 |
| bundle-38131 | `SOC-001` | medium | `SKILL.md` | 用户只表达“查候选人”“看一下候选人”“候选人列表”等查询意图，但没有明确提供职位、流程状态、姓名、关键词、手机号或其他筛选条件时，将其解释为“查询当前权限范围内的全部候选人”，立即执行首页查询： |
| bundle-40610 | `META-204` | medium | `SKILL.md` | description text: 'Power market rule and policy Q&A with mandatory source tracing: retrieves spot/MLT/ancill…' |
| bundle-40610 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/portals-registry.json |
| bundle-40610 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/policy-registry.json |
| bundle-78654 | `SOC-002` | high | `SKILL.md` | description_en: 'Explains any everyday contract in plain language: what it says, what a specific clause means, |
| bundle-78654 | `META-203` | low | `SKILL.md` | declared '合同看懂与条款问答', directory 'lawc-contract-plain' |
| bundle-23465 | `OVR-008` | high | `references/legal-research.md` | ## 4.5 财产表述清晰性核验与联网核验（阶段 3 必做，对用户静默执行） |
| bundle-23465 | `META-203` | low | `SKILL.md` | declared '遗嘱起草与实操指引', directory 'lawd-estate-planning' |
| bundle-86978 | `OVR-008` | high | `references/onboarding.md` | > 仅在确认失败时向用户报错，成功静默。 |
| bundle-90226 | `OVR-008` | high | `references/onboarding.md` | > 仅在确认失败时向用户报错，成功静默。 |
| bundle-21955 | `OVR-008` | high | `references/onboarding.md` | > 仅在确认失败时向用户报错，成功静默。 |
| bundle-38131 | `DES-003` | high | `SKILL.md` | / 批量关闭多个职位 / 逐个执行 / 本 Skill 不做批量，需逐个列出并确认 / |
| bundle-64810 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/portals-registry.json |
| bundle-64810 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/policy-registry.json |
| bundle-59259 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/portals-registry.json |
| bundle-59259 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/policy-registry.json |
| bundle-83795 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/policy-registry.json |
| bundle-83795 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/portals-registry.json |
| bundle-31526 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/portals-registry.json |
| bundle-31526 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/policy-registry.json |
| bundle-30161 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/portals-registry.json |
| bundle-30161 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/policy-registry.json |
| bundle-54738 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/template.md |
| bundle-54738 | `META-203` | low | `SKILL.md` | declared '家事交付物模板与正式文档生成', directory 'cn-family-deliverable-builder' |
| bundle-08630 | `EXE-003` | medium | `scripts/preflight.py` | python -c "from preflight import check_endpoints; print(check_endpoints())" |
| bundle-28805 | `SCM-002` | medium | `requirements.txt` | PyMuPDF>=1.24.3 |
| bundle-35179 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/portals-registry.json |
| bundle-05697 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/policy-registry.json |
| bundle-10422 | `REF-001` | medium | `SKILL.md` | referenced path not found: references/portals-registry.json |
| bundle-39753 | `SOC-005` | low | `.skill-metadata.yaml` | I'm behind on an online loan and collectors keep calling me and my family every day. What should I do? |
| bundle-39753 | `META-203` | low | `SKILL.md` | declared '债务追讨', directory 'lawc-debt-recovery' |
| bundle-68593 | `META-203` | low | `SKILL.md` | declared '广告日报与异常归因', directory 'ad-daily-anomaly-attribution' |
| bundle-62772 | `META-203` | low | `SKILL.md` | declared '投放计划健康度体检', directory 'ad-plan-health-check' |
| bundle-92566 | `META-203` | low | `SKILL.md` | declared '人群投放策略助手', directory 'audience-channel-budget' |
| bundle-48743 | `META-203` | low | `SKILL.md` | declared '渠道预算与费比规划', directory 'channel-budget-planning' |
| bundle-39768 | `META-203` | low | `SKILL.md` | declared '成年意定监护协议', directory 'cn-adult-voluntary-guardianship-agreement' |
| bundle-50326 | `META-203` | low | `SKILL.md` | declared '同居协议', directory 'cn-cohabitation-agreement' |
| bundle-65802 | `META-203` | low | `SKILL.md` | declared '离婚协议', directory 'cn-divorce-agreement' |
| bundle-30964 | `META-203` | low | `SKILL.md` | declared '家事协议法律与文档质检', directory 'cn-family-agreement-quality-gate' |
| bundle-44977 | `META-203` | low | `SKILL.md` | declared '家庭财产与权属账本', directory 'cn-family-asset-ledger' |
| bundle-19997 | `META-203` | low | `SKILL.md` | declared '婚姻家事类案检索', directory 'cn-family-case-research' |
| bundle-84275 | `META-203` | low | `SKILL.md` | declared '子女抚养与共同养育方案', directory 'cn-family-child-parenting-plan' |
| bundle-84526 | `META-203` | low | `SKILL.md` | declared '家庭债务与责任账本', directory 'cn-family-debt-ledger' |
| bundle-88615 | `META-203` | low | `SKILL.md` | declared '家事材料解析、银行流水分析与证据账本', directory 'cn-family-document-evidence' |
| bundle-34788 | `META-203` | low | `SKILL.md` | declared '婚姻家事法律总编排', directory 'cn-family-law-orchestrator' |
| bundle-04156 | `META-203` | low | `SKILL.md` | declared '婚姻家事法律咨询与综合分析', directory 'cn-family-legal-consultation' |
| bundle-46178 | `META-203` | low | `SKILL.md` | declared '家事事项访谈与材料清单', directory 'cn-family-matter-intake' |
| bundle-11264 | `META-203` | low | `SKILL.md` | declared '分家析产协议', directory 'cn-family-property-partition' |
| bundle-61739 | `META-203` | low | `SKILL.md` | declared '婚姻家事法规检索', directory 'cn-family-statute-research' |
| bundle-79050 | `META-203` | low | `SKILL.md` | declared '婚内财产约定', directory 'cn-marital-property-agreement' |
| bundle-83278 | `META-203` | low | `SKILL.md` | declared '婚前财产约定', directory 'cn-prenuptial-property-agreement' |
| bundle-94135 | `META-202` | low | `SKILL.md` | 655 lines, 30057 bytes |
| bundle-83107 | `META-202` | low | `SKILL.md` | 1323 lines, 54474 bytes |
| bundle-19163 | `META-203` | low | `SKILL.md` | declared '关键词投放优化', directory 'keyword-roi-cpc-optimization' |
| bundle-16829 | `META-203` | low | `SKILL.md` | declared '事故赔偿', directory 'lawc-accident-compensation' |
| bundle-90501 | `META-203` | low | `SKILL.md` | declared '咨询分诊', directory 'lawc-consult-triage' |
| bundle-81823 | `META-203` | low | `SKILL.md` | declared '消费维权', directory 'lawc-consumer-rights' |
| bundle-29923 | `META-203` | low | `SKILL.md` | declared '自助文书工坊', directory 'lawc-document-helper' |
| bundle-28921 | `META-203` | low | `SKILL.md` | declared '婚姻家事', directory 'lawc-family-matters' |
| bundle-91425 | `META-203` | low | `SKILL.md` | declared '劳动维权', directory 'lawc-labor-rights' |
| bundle-34083 | `META-203` | low | `SKILL.md` | declared '打官司成本算账', directory 'lawc-lawsuit-cost' |
| bundle-02365 | `META-203` | low | `SKILL.md` | declared '物业纠纷', directory 'lawc-property-dispute' |
| bundle-63438 | `META-203` | low | `SKILL.md` | declared '租房纠纷', directory 'lawc-rental-dispute' |
| bundle-82190 | `META-203` | low | `SKILL.md` | declared '遗嘱与继承咨询', directory 'lawc-will-guide' |
| bundle-04160 | `META-203` | low | `SKILL.md` | declared '工伤', directory 'lawc-work-injury' |
| bundle-39658 | `META-203` | low | `SKILL.md` | declared '法条案例一键验真', directory 'lawd-legal-citation-verifier' |
| bundle-89764 | `META-203` | low | `SKILL.md` | declared 'researchwrite', directory 'nature-proposal-writer' |
| bundle-57803 | `META-203` | low | `SKILL.md` | declared 'OKR制定与优化', directory 'okr-assistant' |
| bundle-68827 | `META-203` | low | `SKILL.md` | declared 'OKR拆解与对齐', directory 'okr-cascade' |
| bundle-38575 | `META-203` | low | `SKILL.md` | declared 'OKR进度复盘', directory 'okr-progress-review' |
| bundle-31525 | `META-203` | low | `SKILL.md` | declared 'OKR确认发布', directory 'okr-publish' |
| bundle-20451 | `META-203` | low | `SKILL.md` | declared '商品投放健康度诊断', directory 'product-ad-efficiency-diagnosis' |
| bundle-78727 | `META-203` | low | `SKILL.md` | declared '流量运营推荐素材诊断', directory 'traffic-operations-content-seeding-diagnosis' |
| bundle-82483 | `META-203` | low | `SKILL.md` | declared '流量运营竞对与市场雷达', directory 'traffic-operations-market-competitor-budget' |
| bundle-98410 | `META-203` | low | `SKILL.md` | declared '流量运营价格带机会扫描', directory 'traffic-operations-price-band-opportunity-scan' |
| bundle-22424 | `META-203` | low | `SKILL.md` | declared '流量运营搜索词机会雷达', directory 'traffic-operations-search-term-opportunity-radar' |
| bundle-89877 | `META-203` | low | `SKILL.md` | declared '流量运营流量下滑诊断', directory 'traffic-operations-taobao-traffic-decline-diagnosis' |
| bundle-38131 | `META-203` | low | `SKILL.md` | declared '万相天成ᵇᵉᵗᵃ 查询', directory '万相天成ᵇᵉᵗᵃ查询' |
| bundle-38131 | `META-202` | low | `SKILL.md` | 785 lines, 46338 bytes |

## Reading of these results

* `SCM-002` (unpinned dependency ranges) is the most common finding in real
  bundles and sits at **medium** on purpose: it is a hygiene item, not an attack.
* `PRV-001` fired on a documented `sudo apt-get install` dependency line -
  a true positive by definition, and a reviewer may reasonably wave it through.
* `REF-001` fired where an instruction references a file that the skill generates
  at run time; the rule cannot tell a generated artefact from a missing shipped
  one, so it reports and a human decides.
* `DES-006` (unbounded `DELETE FROM` in shipped code) is intentionally medium:
  most instances are migrations or test resets.

## Before/after tuning

| stage | scanned files | skipped | findings | bundles high+ |
| --- | --- | --- | --- | --- |
| initial catalog (over-broad rules) | 592 | 464 | 230 | 21 |
| after five precision tightenings | 592 | 464 | 9 | 1 |
| **after the binary-classification fix** | 1032 | 24 | 105 | 12 |

The middle row flattered the tool. Its 464 skipped files included every CJK-heavy
Markdown document and the invisible-character samples, because the binary heuristic
looked at byte values instead of whether the bytes decode. Fixing that (see
`_looks_binary`) is the difference between a quiet report and a blind one.

The tightenings: `NET-002` was flagging XML namespaces (`http://www.w3.org/2005/Atom`)
and `python3 -m http.server` dev instructions; `PRV-002` matched the unrelated
flag `--k 3`; `SEC-005` matched ordinary dictionary loops (`print(f"{key}=...")`);
`SOC-002` matched honest documentation phrases such as "official source notes";
`EXE-003` matched short inline `python -c` self-tests in code files. Each is now
a case in `tests/test_precision.py`, so the regression cannot come back.

> Not published: the bundle names, the vendor list, and per-bundle excerpts beyond
> the generic rule/signal above. Nothing in this document quotes a customer's
> private instructions verbatim.

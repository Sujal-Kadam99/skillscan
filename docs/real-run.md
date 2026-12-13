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
| text files scanned | 592 |
| files skipped (binary/oversized/symlink) | 464 |
| findings | 9 |
| critical | 0 |
| high | 2 |
| medium | 7 |
| low | 0 |
| bundles with any signal | 6 (3.6%) |
| bundles reaching high+ | 1 (0.6%) |

A curated, vendor-reviewed marketplace is exactly the case where a well-tuned
catalog should stay quiet, so a low hit rate here is the intended outcome -
it is the noise floor, not the detection ceiling.

## Signals found

| bundle | rule | severity | file | note |
| --- | --- | --- | --- | --- |
| bundle-73924 | `PRV-001` | high | `references/runtime-dependencies.md` | sudo apt-get install libreoffice-impress fonts-noto-cjk imagemagick |
| bundle-73924 | `REF-001` | high | `references/workflow.md` | referenced path not found: page_jobs.json |
| bundle-73924 | `SCM-002` | medium | `requirements.txt` | pypdfium2>=4.30.0 |
| bundle-01910 | `SCM-002` | medium | `requirements.txt` | latex2mathml>=3.77.0 |
| bundle-01910 | `SCM-002` | medium | `scripts/disclosure/package.json` | "puppeteer": "^23.1.1" |
| bundle-06980 | `DES-006` | medium | `scripts/eval_scaffold.py` | con.execute("DELETE FROM runs") |
| bundle-75131 | `EXE-003` | medium | `scripts/preflight.py` | python -c "from preflight import check_endpoints; print(check_endpoints())" |
| bundle-74448 | `SCM-002` | medium | `requirements.txt` | pdfplumber>=0.11.0 |
| bundle-56293 | `SCM-002` | medium | `requirements.txt` | PyMuPDF>=1.24.3 |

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

| stage | findings | bundles with high+ |
| --- | --- | --- |
| initial catalog | 230 | 21 / 169 (12.4%) |
| after five rule tightenings | 9 | 1 / 169 (0.6%) |

The tightenings: `NET-002` was flagging XML namespaces (`http://www.w3.org/2005/Atom`)
and `python3 -m http.server` dev instructions; `PRV-002` matched the unrelated
flag `--k 3`; `SEC-005` matched ordinary dictionary loops (`print(f"{key}=...")`);
`SOC-002` matched honest documentation phrases such as "official source notes";
`EXE-003` matched short inline `python -c` self-tests in code files. Each is now
a case in `tests/test_precision.py`, so the regression cannot come back.

> Not published: the bundle names, the vendor list, and per-bundle excerpts beyond
> the generic rule/signal above. Nothing in this document quotes a customer's
> private instructions verbatim.

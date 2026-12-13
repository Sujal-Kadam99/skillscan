# Recipes

## Fail a marketplace PR on dangerous bundles

```yaml
- uses: .//skillscan-action@v1
  with:
    path: plugins/${{ github.event.pull_request.head.ref }}
    fail-on: high
    extra-args: --no-recursive
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: skillscan-report.sarif }
```

## Gate only on data movement and remote code

```bash
skillscan scan ./skills -C exfiltration -C remote-execution --fail-on critical
```

## Review queue instead of a hard gate

```bash
skillscan scan ./skills --fail-on never -f json -f html -o reports/
# then triage reports/skillscan-report.html, sorted by risk score
```

## Organisation-specific policy as data, not code

```bash
skillscan scan ./skills --rules-file policy/our-rules.json
```

`path_glob`, `scope`, `requires`, `dedupe`, `excludes` are all available to JSON
rules; a custom rule sharing a built-in id replaces it (reported on stderr).

## Front-matter and format assumptions

The scanner treats a directory as a skill bundle when it contains `SKILL.md`
(aliases: `skill.md`, `AGENTS.md`) and parses simple `key: value` front matter. For
hosts with different layouts:

* point at each bundle with `--no-recursive`,
* or scan the parent tree of prompt files without bundles (`--no-loose` off),
* or name the entry file `AGENTS.md`, which is recognised automatically.

## What a finding looks like downstream

`--format json` emits per-bundle `findings[]` with `rule_id`, `severity`, `location`,
`snippet`, `why` and `fix`, plus a `risk` score/level — enough to file a review task
without re-running the scan. `--format sarif` maps the same records to CODEOWNERS-
routable annotations.

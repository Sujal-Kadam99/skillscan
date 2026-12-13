# Security policy

## What this tool is, and what it is not

skillscan is a **static signal detector** for AI agent skill bundles. It reads text
and file metadata; it never executes, imports, sources, unpacks or follows anything
inside the target by default, and never makes a network call.

That design has two consequences you should plan around:

1. **A clean report is not a guarantee of safety.** Regexes cannot reason about
   intent. A bundle whose instructions describe an attack in prose with none of the
   matched tokens will pass.
2. **Detection can be evaded by design choices.** Renaming a phrase, splitting a
   command across lines, or putting the payload in a remote document fetched at run
   time are all straightforward for an author who has read this catalog. Broad rules
   exist to raise the cost of evasion, not to eliminate it.

Treat skillscan as the cheap first pass that catches the large majority of careless
or lazy malicious bundles — useful, and not a substitute for reading the bundle or
for runtime containment (sandboxing, least-privilege credentials, approval prompts).

## Reporting a vulnerability or a bypass

Open a **private security advisory** on the repository (Security → Report a
vulnerability) rather than a public issue. Include:

* the skill bundle or a minimal reduced sample (payloads can be inert; we need the
  *shape*, not working exploit code),
* the version or commit you scanned,
* the command line you ran and the report you got (or did not get).

We aim to respond within 5 business days. Bypass reports are treated as bugs: they
are welcome, and they usually turn into a new rule plus a corpus sample plus a
precision test.

## Hardening guidance

If you run skillscan in CI:

* Pass `--fail-on high` at minimum; consider `medium` for marketplaces with human
  review capacity.
* Keep `--follow-links` **off** unless your layout requires it — otherwise a
  symlinked directory can pull unreviewed paths into the scan.
* Do not auto-install anything based on a clean skillscan report alone.
* Keep the rule catalog up to date; new primitive classes appear in public reports
  every few months.

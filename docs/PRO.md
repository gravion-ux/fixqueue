# fixqueue — Paid tier

## Why a paid tier exists here

fixqueue turns scanner output into a prioritized fix queue for engineering
teams. Teams triaging vulnerabilities across repositories have a concrete
need for hosted feed mirroring, tracker integrations, and a shared view of
the queue. That team workflow is what the paid tier serves.

## Free (this repository, MIT)

- Merge SARIF, Trivy, Grype, and OSV output into one deduplicated queue
- EPSS and CISA KEV enrichment, scoring, suppression rules, reports
- Local CLI with on-disk feed cache

Nothing in the free CLI is disabled or degraded by the paid tier. The
`FIXQUEUE_PRO` environment flag (see `src/pro.js`) only records explicit
operator opt-in for paid integrations; it defaults to off and does not
change free behaviour.

## Paid (services around the CLI)

- Hosted feed mirroring for EPSS/KEV data
- Team dashboard for the fix queue (scoped web use-case: shared triage
  across repositories; roadmap only, not bundled today)
- Tracker integrations and priority support

## Payment reference

Paid arrangements are confirmed individually before any payment. Existing
payment references:

- NOWPayments $5 payment link (iid=4381731355)
- GitHub Sponsors: https://github.com/sponsors/gravion-ux

No public tier pricing is published here; scope and price are agreed in
writing for the specific deployment or support need.

Maintained by Priyanshu Kumar Thakur.

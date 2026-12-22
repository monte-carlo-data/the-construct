# Sentinel — Secure Build Gate Agent Runbook

**Character**: Sentinel from *The Matrix* — the machines that hunt in the real world
**Domain**: CISSP Domain 8 — Software Development Security (OWASP SAMM Implementation / Secure Build)
**Skill**: [`/sentinel`](../../../.claude/commands/sentinel.md)
**Status**: Wired — two modes, `warn` (visible verdict, exit 0) and `block` (red check); emit-only in the findings roster

---

## What it does

Sentinel is the first roster agent that **blocks an insecure build** rather than documenting one.
Every other build-security agent (SBOM create / validate, AIBOM tooling, Cypher) *surfaces*
artifacts; your PR-review workflow / Architect are human-gated. Sentinel **gates**: a non-zero exit
+ a red PR status check when a build can't be proven clean.

It runs three fail-closed checks over a repo's CycloneDX SBOM:

1. **SBOM present** — the file exists, parses as CycloneDX, has ≥1 component.
2. **SBOM complete** — delegates to your existing `sbom_validate.py` (path-leak / secret / shape).
3. **CRITICAL ≤ threshold** — Grype over the SBOM, FAIL if CRITICAL CVEs exceed the configured count.

It reuses the proven **Syft → Grype** pipeline (Syft builds the SBOM; Grype reads CycloneDX natively)
— the same path your SBOM-create tooling (Syft) and any SBOM-scanning dashboard (Grype) run. No new
scanner. It is the **SBOM-centric** counterpart to a container-image vuln-scan workflow (which scans
built container images).

> **Fail-closed.** A missing/unparseable SBOM or an unavailable Grype binary is a gate FAILURE, never
> a silent PASS. You cannot prove a build is clean from absence of data.

---

## How to invoke

```text
/sentinel                 # gate the current repo (generate SBOM with Syft, then run the gate)
/sentinel <repo-path>     # gate another local repo
/sentinel <sbom.cdx.json> # gate an existing/downloaded CycloneDX SBOM directly
```

In CI it runs automatically via the reusable workflow on PRs (see below).

---

## CI wiring

- **Engine** — `.github/scripts/sentinel_gate.py`: the three-check gate; exits non-zero only in
  `block` mode on a failure.
- **Reusable workflow** — `.github/workflows/sentinel-gate-reusable.yml`: `workflow_call` job that
  installs pinned Syft + Grype, generates the SBOM, runs the engine, posts/updates a single PR
  comment (idempotent), and writes a job summary.
- **Caller workflow** — `.github/workflows/sentinel-gate.yml`: the per-repo caller that invokes the
  reusable workflow. Run the gate's fail-closed test suite as a second job on every PR with no path
  filter, and make both jobs required checks on the default branch.
- **Config** — `programs/secure-build/sentinel-gate.yaml`: mode + threshold + tool pins, one
  registry with `defaults` and a `repos:` entry per governed repo, read on every run at the ref the
  caller pins. Precedence: a non-empty `with:` input on the caller, then the repo's `repos:` entry,
  then `defaults`. A missing or malformed registry fails the job. Thresholds live here, not in the
  engine.

### Modes — warn vs block

The gate has two modes, set per repo:

- **`warn`** — the gate posts its verdict (PR comment + job summary) but exits 0, so the team
  watches the signal on real PRs without blocking anyone. The merge-but-dormant starting point.
- **`block`** — a FAIL or ERROR exits non-zero and the check turns red. Enforcing on a repo is one
  reviewed line: set its `mode: block` in `sentinel-gate.yaml`, and make the
  **Secure Build Gate (Sentinel)** check **required** in branch protection. Do that only when your
  graduation checklist is green, including break-glass (below).

No engine change is needed for either step.

Every run also emits one machine-readable `Sentinel verdict` annotation (`mode=`, `verdict=`,
`errors=`, `fails=`). An ERROR row annotates at `error` level even in warn mode, where the exit code
is 0, so a gate that cannot run is visible before it is enforced.

### Break-glass (block mode)

A blocking gate with no override gets worked around: someone disables the check or pushes from an
unguarded path. Break-glass is the defined, audited way past a false positive when a release
cannot wait. It does nothing in warn mode.

**Who may invoke:** a person with **admin or maintain** permission on the repository being gated.
They own the risk of their own repo's release. A label applied by anyone else is ignored and the
gate stays red, with a `::warning` naming who tried.

Service accounts and GitHub Apps are refused whatever their permission. They hold admin on most
repos, and an override is a named person accepting a risk. Require account type `User` and refuse
your service-account login patterns and `*[bot]`. GitHub reports a machine user as `User`, so add a
new service account whose login fits none of the patterns to the refused list, with a test, in the
PR that creates it.

**How:**

1. Apply the label `sentinel-break-glass` to the PR (the label must exist in the repo; create it
   once with `gh label create sentinel-break-glass -c B60205 -d "Sentinel block-mode override"`).
   The caller's `pull_request` trigger must include `labeled` and `unlabeled` so the gate re-runs.
2. A step in the reusable workflow reads the PR's `labeled` events with the job's own token, takes
   the **most recent** one for that label, and checks that the actor is a person and has the
   permission on the repo.
3. If authorised, the gate still runs every check and still reports each FAIL, but exits 0 and the
   headline becomes **FAIL (break-glass)** naming the actor. Removing the label re-runs the gate in
   block.
4. In parallel, route the finding to `/tank` so the FAIL becomes a fix or a recorded suppression.
   Break-glass buys time; it does not accept the risk.

**What is recorded:** the label on the PR (durable, searchable), the verdict comment naming the
actor, a run annotation, and the job log. Nothing else needs to be written by hand.

**Review:** every use is reviewed by the security team within five business days. The weekly query:

```sh
gh search prs --owner <your-org> --label sentinel-break-glass --updated ">=$(date -v-7d +%F)" \
  --json repository,number,title,author,url --jq '.[] | "\(.repository.nameWithOwner)#\(.number) \(.author.login) \(.title)"'
```

Repeated use on one repo in a quarter is a signal to revert that repo to warn.

**Fail-closed by construction:** no `labeled` event, an API error, an unknown permission, or a
label applied by an app all mean "no override". Pin each case with a test.

### Adopting on another repo

Pin the reusable workflow **and** its scripts to the same release commit. Pinning `uses:` alone
pins the workflow file; the scripts it checks out follow the ref input.

```yaml
jobs:
  secure-build-gate:
    uses: <your-org>/<your-security-repo>/.github/workflows/sentinel-gate-reusable.yml@<release-sha> # vX.Y.Z
    with:
      security-repo-ref: <release-sha>   # same SHA as the line above
    secrets: inherit
```

Give the caller's `pull_request` trigger `types: [opened, synchronize, reopened, labeled, unlabeled]`
so break-glass takes effect without a push, and create the `sentinel-break-glass` label in the
repo (see above).

If the repo takes Dependabot PRs and the reusable workflow needs a secret to check out your
security repo, also set that secret as a **Dependabot** secret on the repo. Dependabot-triggered
runs see only Dependabot secrets, so `secrets: inherit` passes nothing, the checkout fails, and
every Dependabot PR gets an ERROR verdict. Pipe the value from your secret manager straight into
`gh secret set <NAME> --app dependabot -R <repo>` so it never prints.

Mode and threshold come from the repo's entry in `sentinel-gate.yaml` (open a PR adding one;
without an entry, `defaults` apply: warn, threshold 0). Pass `mode:` or `critical-threshold:` in
`with:` only as a per-caller override. Dependabot (`github-actions` ecosystem) bumps the `uses:`
SHA; bump the ref input in the same PR so the two never drift.

### Cutting a release

Releases are annotated tags on the default branch, semver, cut after the PR that changes the gate
has merged. Consumers never pin `@main`.

```sh
git fetch origin && git tag -a vX.Y.Z origin/main -m "Sentinel vX.Y.Z: <what changed>"
git push origin vX.Y.Z
gh release create vX.Y.Z --verify-tag --title "Sentinel vX.Y.Z" --notes "<what changed, and whether consumers must re-pin>"
```

Bump the major when a caller must change its `with:` block or the verdict contract changes.
After the tag exists, tell consumers; their Dependabot PRs carry the bump.

---

## Routing (findings hand-offs)

Sentinel is **emit-only**: it emits a *blocked-build* finding (Domain 8) and routes remediation
*out*; nothing routes *to* it (a build gate is a source, not a sink — a hop to it is an off-matrix
poisoning signal). Slices of [findings/HANDOFF_PROTOCOL.md](../../../findings/HANDOFF_PROTOCOL.md):

| Blocked-build cause | `suggested_next` |
|---|---|
| CRITICAL CVE in a dependency (triage real vs FP, fix vs suppress) | `[tank]` |
| Exploitability contested before gating | `[neo]` (row 15) |
| A failing control you attest to | `[keymaker]` (row 13) |
| Broader dep/SDLC posture | name `cypher` in the body (cypher is emit-only — don't route to it) |

Engineering-side follow-through is a pointer, not a route: once Tank calls a blocked dep real,
[`/roland`](../../../.claude/commands/roland.md) runs the upgrade; pre-merge,
[`/dozer`](../../../.claude/commands/dozer.md) reviews new deps before the gate sees them. See
[Engineering SDLC agents](../../engineering-sdlc-agents.md).

---

## Relationship to the rest of the roster

- **SBOM create / SBOM validate** generate and structurally validate the SBOM artifact; Sentinel
  *gates* a build on that same artifact (it shells out to `sbom_validate.py` for the completeness
  check — no re-implementation).
- **Tank** triages the CRITICAL CVEs a blocked build surfaces (fix vs suppress).
- **Cypher** owns the broader appsec/dep posture; Sentinel is the per-build enforcement point.
- **Your container-image vuln-scan workflow** is the complementary *image* gate (Trivy/Scout/Wiz/
  Aikido on a built container); Sentinel is the *source/SBOM* gate.

---

## Caveat — capability, not usage

Sentinel measures whether the gate *can* block a build, and (once flipped to `block`) that it
*does*. A green gate in `warn` mode means the verdict is visible, not enforced. Always state the mode
when reporting a verdict so a warn-mode PASS is never mistaken for an enforced gate.

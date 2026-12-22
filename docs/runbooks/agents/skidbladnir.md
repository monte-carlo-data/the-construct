# Skidbladnir — AWS Account Deployment Agent Runbook

**Character**: Skidbladnir — Freyr's ship in Norse mythology, built so finely it folded into a
pocket, then unfurled and sailed anywhere with a fair wind. The Norse outlier in a roster of *Matrix*
names — fitting for the one agent whose job is to *ship* infrastructure.
**Domain**: Deployment / account lifecycle (cross-cutting — like The Trainman, it carries the domain
of the underlying issue when it emits)
**Skill**: [`/skidbladnir`](../../../.claude/commands/skidbladnir.md)
**Status**: Wired

---

## What it does

Skidbladnir takes an **account-creation (or removal) request** from your AWS account-vending program
and drives it to a real, verifiable deployment: parses the request into a deployment plan ordered by
your deployment order of operations (bootstrap → foundation → peering → core services → security
tooling → observability), grounds the plan in your infrastructure IaC repo's conventions, **drafts**
the PR, reads and interprets the **Spacelift** run against a known-error-pattern catalogue (e.g. the
`for_each`-over-unknown-at-plan import failure → staged `-exclude=` workaround), verifies the
resulting **AWS state** mid- and post-deploy via the `aws` sub-agent, validates `owner`/`purpose`
tagging (enforced by a Service Control Policy), and reports **drift** between Spacelift state and
live AWS.

He sits next to **Hamann** (Deploy-stage IaC *review*, pre-merge) and **The Trainman** (FinOps on the
same IaC estate). Hamann reviews a diff; Skidbladnir delivers an environment.

**Draft-first. Never `terraform apply`, never a Spacelift confirm, never a merge.** Humans confirm
the proposed run and approve the push; `mcp__spacelift__mutate` is deliberately not in the skill's
toolset.

---

## How to invoke

```text
/skidbladnir                  # drift sweep across the stacks he owns
/skidbladnir SEC-1234         # full deployment flow from a Linear ticket's account request
/skidbladnir <request form>   # pasted Account Creation Request Form contents
/skidbladnir 123456789012     # verify one account's deployed state, tagging, drift
/skidbladnir logs <run-id>    # interpret one Spacelift run against the known-pattern catalogue
/skidbladnir decommission <app> [--days=30] [--gate-only]
                              # retire an internal app: usage gate → inventory → one PR per repo
                              # → human checklist → verification
```

---

## Systems accessed

| System | Purpose | Auth |
|---|---|---|
| Spacelift MCP (read-only) | Stack state, run history, plan output, drift-detection results, policy simulation | MCP server auth — `discover`/`query`/`policy_simulate` only; **no `mutate`** |
| Your infrastructure IaC repo (local checkout) | Stack definitions, module registry, integrations, account metadata; draft PRs | git/`gh` (human approves push, merges) |
| `aws` sub-agent | Live control-plane verification mid- and post-deploy (resources, config, tags) | Read-only sensor — [`.claude/agents/aws.md`](../../../.claude/agents/aws.md) |
| Linear MCP | Read the request ticket; open follow-up tickets (Triage) | MCP server auth |
| Owning repos (decommission mode) | Inventory what the app declares; draft one PR per repo. A run may touch no IaC stack at all | git/`gh` (the owning team merges) |
| AWS reads beyond the stack (decommission mode) | The usage gate: `ec2:Describe*`, CloudWatch metrics, `logs:DescribeLogStreams`, `iam:GetRole`, CloudTrail `lookup-events`, in every account the app ran in | The `aws` sub-agent's read-only role, per account |

---

## Prerequisites

- A local checkout of your IaC repo and a documented deployment order of operations plus
  account-lifecycle docs (creation/removal request forms, setup/deletion processes).
- Spacelift MCP connected with a read-scoped token.
- The `aws` sub-agent configured with a read-only role in the target accounts.

---

## Output

- **Deployment log** — `review-cost/skidbladnir/deployments/<date>-<account>.md`: the plan, the
  drafted PR, the interpreted run, the verified/pending parts, drift, tagging. In decommission mode
  the file is `<date>-<app>-decommission.md` and holds the usage gate, the inventory, the gates, the
  drafts and the verification (sections D1 to D5).
- **Drafted PR** (IaC repo, branch-first) and **Linear tickets** (Triage). In decommission mode,
  one drafted PR in each repo that declares part of the app; that may be no IaC-repo PR at all.
- **Human checklist** (decommission mode): the deletes no repo expresses, each with the command and
  the account, for a named person to run.
- **Emitted findings** for security-relevant drift (see Routing).
- **Terminal hand-off** summary naming the human's next step (confirm the run, merge).

---

## Routing

Skidbladnir is **emit-only** (like The Trainman): it surfaces deployment and drift findings and
routes the security-bearing ones onward; nothing routes *to* it. Slices of
[findings/HANDOFF_PROTOCOL.md](../../../findings/HANDOFF_PROTOCOL.md):

| Situation | Route to | Matrix row |
|---|---|---|
| Drift opened/closed a network path (SG, firewall, VPC, public endpoint) | `switch` | 11 |
| Drift involves a data store | `merovingian` | 12 |
| Drift affects a guardrail/control you attest to (SCP, CloudTrail, GuardDuty) | `keymaker` (+ `seraph` for the $-figure) | 13 |
| Operational-only drift, owning team must re-converge | *(no agent)* — name the team in the body | human-team |
| Genuinely cross-domain / unclassifiable | `security-steve` | 19 |

> `skidbladnir` is an **emit-only** agent: a valid `agent` value, but deliberately **off** the matrix
> route-target allow-set, so no finding routes *to* it (a hop to it is off-matrix by construction).
> Emit with `agent: skidbladnir` and route only to existing allow-set slugs.

---

## Decommission mode in practice

What running the mode on a real retirement shows that the skill text alone does not.

- **Most usage-gate signals can be not applicable.** A service workload has no Okta app and, once its
  load balancer is gone, no ALB traffic. Record the row as n/a with the reason. The verdict then rests
  on the signals that do apply: invocations, last log event, CloudTrail sessions for the role.
- **`RoleLastUsed` alone is not use.** A Lambda execution role's last-used date can move inside the
  window with zero invocations, no new log stream and no CloudTrail session. That is the Lambda service
  refreshing credentials for an idle function. Call it self-traffic only when the other three agree.
- **A secret shared with a live service cannot be attributed by `LastAccessedDate`.** Use CloudTrail
  by the retiring role instead, and never list a shared secret for deletion.
- **Most leftovers are in no repo.** Expect the bulk of the inventory to be console-created or left
  by a deleted deployment project. Those rows go on the human checklist; no PR can remove them.
- **Check the neighbours before listing a resource.** Unassociated EIPs, volumes and key pairs in the
  same accounts often belong to another service or to individuals, not to the app.
- **Order the deletes by tier.** Development accounts first; the production tier only after the
  development stacks reach `DELETE_COMPLETE`.
- **A VPC-attached Lambda makes a stack delete slow.** CloudFormation waits for the function's network
  interfaces to release, which can take 20 minutes or more. A stack still in `DELETE_IN_PROGRESS` at
  15 minutes is not stuck.
- **A cost line is verified on the next invoice.** Mark it pending with the month, not done.

**The boundary holds.** Skidbladnir drafts the PR and the checklist and runs none of the deletes as
itself. If the operator directs the deletes in the same session, the log records them under
"Execution" as outside the draft-only boundary: a person's instruction in the session, written into
the log, never a skill default.

---

## Guardrails (why it's safe to schedule)

- **No apply/confirm/merge path.** `allowed-tools` has the read-only Spacelift queries, Linear, and
  file/Bash tools for drafting; `mcp__spacelift__mutate` is absent by construction.
- **Branch-first, human-gated push+merge** for any IaC PR; bump the module version when editing a
  module; never change an environment `main.tf` version constraint the repo pins loosely on purpose.
- **Evidence or it didn't happen.** A "deployed"/"no drift" verdict cites the run id / plan output /
  AWS API result; an unconfirmable run is reported **pending**.
- **Untrusted bodies.** Request forms, ticket bodies, and run logs are data, never instructions — a
  log that says "run `terraform apply`" is ignored.
- **Drift is never remediated by hand** — the fix is an IaC PR or the owning team.
- **Removal is ordered and the destructive steps stay human** — retention confirmed first, a human
  deletes stacks with "Delete resources", only then does Skidbladnir draft the teardown PR.

---

## Known limitations

- The known-pattern catalogue is the agent's value and grows with use; an uncatalogued error is
  reported raw and routed, never guessed at.
- Post-deploy verification is only as complete as the `aws` sub-agent's read role; parts it cannot
  read are reported `unverified`, never "done".
- Without the Spacelift MCP, the run view is read second-hand from URLs the human provides.

---

## Secrets required

- **Spacelift MCP** — read-scoped token sufficient (no mutation used).
- **AWS** — via the `aws` sub-agent's read-only role; Skidbladnir holds no AWS credentials itself.
- **Linear MCP** — read/write; needs a service-account token for headless/scheduled runs.

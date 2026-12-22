#!/usr/bin/env python3
"""On-call triage extractor — the deterministic core behind the /on-call agent.

The motivating shape: an uptime-monitor SMTP/TLS check pages P1 against a *backup* MX
host from datacenter/VPN probe IPs. Inbound mail is never impacted: 4 of 5 probes are
green, the one failing node self-recovers in ~2 min, and a node on a VPN-range probe IP
has been falsely CRITICAL for days — so with Sensitivity=2 a single transient blip crosses
the page threshold. A human reconstructs all of that by hand, every time.

This module reconstructs it MECHANICALLY. Given the alert + check config + per-location
probe status (the shape an uptime-monitor MCP returns) it classifies the page as
`false_positive` / `incident` / `inconclusive` with *cited evidence* — same spec + same
inputs → same verdict every run, no model call, no sampling. That is deliberate: an
on-call classifier that auto-acks pages must be auditable and reproducible, not a
temperature knob. The /on-call skill is the judgment layer on top — it reads the verdict,
emits a finding, and (gated) acts on PagerDuty.

The verdict maps to a finding (`findings/` SCHEMA, domain 7 — Security Operations):
  - false_positive  → suggested_next [],          status resolved   (low blast radius → auto-ackable)
  - incident        → suggested_next [john-wick],  status escalated  (HANDOFF row 1 — never auto-run)
  - inconclusive    → suggested_next [],           status escalated  (human decides)

Four health-dashboard page shapes have their own rule: a latched vendor alarm (end-to-end
passing, last failure >= 1h old → clear the alarm), a self-clearing flag (end-to-end passing,
>= 3 open/close cycles in 24h → leave the alarm alone, fix the probe), a saturated queue
consumer (every slot busy, 0 failed, 0 DLQ, work completing → let it drain) and failed
Spacelift stacks (stacks that never applied failed their first run → fix the run error and
re-trigger; stack count is never an outage). All are false positives in on-call's sense
(nobody should be woken), never auto-actionable, and only fire when every input they need
is present.

Run:  python3 .github/scripts/oncall_triage.py --alert <alert.json>
      python3 .github/scripts/oncall_triage.py --alert <alert.json> --json-out verdict.json
Stdlib only. Exit 0 on a produced verdict, 2 on bad input.

Configuration (optional):
  ONCALL_TARPITTED_PROBE_OWNERS — comma-separated, case-insensitive substrings matched
  against a probe's `ip_owner` / `ip` to mark it as a tarpitted/VPN range (default:
  "vpn,proxy"). Add the hosting/VPN ASNs your monitoring provider's probes sit on.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

# --- Tunables -----------------------------------------------------------------
# A probe that has been CRITICAL longer than this is "stale" — its failure is structural
# (a tarpitted IP range, a decommissioned node), not signal about the monitored service.
# One day is already well past any real outage that would not have been resolved or
# escalated by other means.
STALE_CRITICAL_HOURS = 24.0

# A status flag that stays red after the failure behind it stopped is "latched" — a vendor-side
# alarm that never self-clears (a SIEM log-source alarm re-opened by one reprocessed old object
# while every log type is landing is the canonical case). When the end-to-end signal passes AND
# the last underlying failure is at least this old, the page is a latched alarm: the action is
# to clear the alarm, never to reconfigure the source. One hour is two 30-minute probe cycles —
# long enough that a live failure would have produced a fresh row, short enough to catch it on
# the first on-call run.
LATCHED_ALARM_HOURS = 1.0

# A flag that keeps clearing itself is the opposite of latched: there is never an hour-old
# failure to point at, so the latched rule can't fire and every flip would read `inconclusive`
# (a pull-based log source whose flag drops on one slow poll and comes back on the next, while
# every log type keeps landing). With an observed end-to-end pass, this many cycles in 24h is a
# self-clearing flag, not an outage.
FLAPPING_CYCLES_24H = 3

# Probe IP ranges/owners that monitoring providers' upstreams routinely tarpit or
# rate-limit (hosting / VPN / anti-abuse-flagged ASNs). A timeout from one of these against
# a shared third-party endpoint says more about the probe than the service. Matched as a
# case-insensitive substring against a probe's `ip_owner` / `ip` fields. Not exhaustive;
# extend via ONCALL_TARPITTED_PROBE_OWNERS, and the skill layer can note an unknown owner
# for a human to add.
TARPITTED_PROBE_OWNERS = tuple(
    tok.strip().lower()
    for tok in os.environ.get("ONCALL_TARPITTED_PROBE_OWNERS", "vpn,proxy").split(",")
    if tok.strip()
)

# Failing-probe states that count as "this node is red".
FAILING_STATES = ("critical", "down", "timeout", "error")
HEALTHY_STATES = ("ok", "up", "healthy", "passing")


# --- Inputs (the shape an uptime-monitor MCP / a PagerDuty payload provide) ---------------
@dataclass
class ProbeStatus:
    location: str
    state: str                      # critical | ok | down | timeout | ...
    response_time_s: float | None = None
    ip: str | None = None
    ip_owner: str | None = None     # ASN / hosting-provider name, e.g. "ExampleVPN / AS64496"
    critical_since: str | None = None  # ISO-8601 UTC; how long this node has been red

    def is_failing(self) -> bool:
        return self.state.strip().lower() in FAILING_STATES

    def is_healthy(self) -> bool:
        return self.state.strip().lower() in HEALTHY_STATES

    def is_tarpitted_range(self) -> bool:
        hay = f"{self.ip_owner or ''} {self.ip or ''}".lower()
        return any(tok in hay for tok in TARPITTED_PROBE_OWNERS)

    def stale_critical_hours(self, now: datetime) -> float | None:
        """Hours this probe has been continuously CRITICAL, or None if unknown/not failing."""
        if not self.is_failing() or not self.critical_since:
            return None
        try:
            since = _parse_iso(self.critical_since)
        except ValueError:
            return None
        return max(0.0, (now - since).total_seconds() / 3600.0)


@dataclass
class ConsumerLoad:
    """Queue-consumer state behind a health-dashboard page about an agent's queue.

    Queue depth alone reads the same for a consumer that is saturated by a burst and one that
    is stuck. These are the fields that tell them apart: the queue's `backlog` / `in_flight` /
    `dlq`, the `errors` count, `capacity` = running tasks x per-task concurrency from the
    agent's deployment config, and the observed completion rate from the agent's logs. Any
    field the caller cannot fill stays None and the core stays conservative.

    `in_flight` is summed over every queue the consumer leases from. A two-phase agent that
    runs its second phase off a `<agent>-<env>-response` queue on the same worker pool is
    undercounted by the request queue alone: it reads idle slots against a full pool.
    """
    backlog: int | None = None                   # messages visible in the request queue
    in_flight: int | None = None                 # leased from the request + answers queues
    capacity: int | None = None                  # running tasks x per-task concurrency
    errors: int | None = None                    # failed / timed-out requests in the window
    dlq: int | None = None                       # messages on the dead-letter queue
    drain_rate_per_hour: float | None = None     # completed requests per hour, observed

    def is_saturated(self) -> bool:
        return (self.capacity is not None and self.capacity > 0
                and self.in_flight is not None and self.in_flight >= self.capacity)

    def hours_to_drain(self) -> float | None:
        if self.backlog is None or not self.drain_rate_per_hour or self.drain_rate_per_hour <= 0:
            return None
        return self.backlog / self.drain_rate_per_hour


# Run states a stack passes through before anything touches the cloud. A first run that
# died in one of these changed nothing; a failure in APPLYING (or an unknown phase) may have
# left partial state behind.
PRE_APPLY_PHASES = ("queued", "ready", "preparing", "initializing", "planning", "unconfirmed")


@dataclass
class FailedStack:
    """One stack behind a health-dashboard Failed-stacks page for Spacelift.

    A failed Spacelift stack is a pipeline result, not a reachability probe: the count of
    failed stacks says nothing about whether anything is down. What matters is whether the
    stack had ever applied (a stack that never did cannot have regressed; its failure is a
    rollout error for the change's author) and where the run died. `ever_applied` comes
    from Spacelift's `lastApplyAt` (null = never) or a prior FINISHED run; `phase` and `note`
    from the failed run's history. Any field the caller cannot fill stays None and the core
    stays conservative.
    """
    name: str
    failed_at: str | None = None        # ISO-8601 UTC; when the run failed
    phase: str | None = None            # run state it failed in: INITIALIZING | PLANNING | APPLYING | ...
    note: str | None = None             # the run's failure note / first error line
    ever_applied: bool | None = None    # has this stack ever applied? None = unknown
    change: str | None = None           # the PR / ticket whose run this was, for the reason

    def pre_apply(self) -> bool | None:
        """True when the failure happened before anything reached the cloud; None if unknown."""
        if not self.phase:
            return None
        return self.phase.strip().lower() in PRE_APPLY_PHASES


@dataclass
class Alert:
    check_name: str
    check_type: str                 # SMTP | HTTP | ...
    target: str                     # the monitored host, e.g. mx2.example.com
    fired_at: str                   # ISO-8601 UTC
    probes: list[ProbeStatus]
    sensitivity: int = 1            # # of locations that must fail concurrently to page
    is_backup_target: bool = False  # e.g. a backup MX alias, not the primary
    provider_status_healthy: bool | None = None  # provider's own status page, if known
    service_health_ok: bool | None = None        # end-to-end check (e.g. mailbox delivery)
    last_failure_at: str | None = None           # ISO-8601 UTC; newest underlying failure the
                                                 # red flag reflects (e.g. a classification
                                                 # failure); None when unknown
    flap_cycles_24h: int | None = None           # open/close cycles of this key in 24h, from the
                                                 # ticket's `- Flapping: N open/close cycles` line
    consumer: ConsumerLoad | None = None         # queue-consumer state for an `agents` page
    stacks: list[FailedStack] | None = None      # failed stacks for a `spacelift` page

    def hours_since_last_failure(self, now: datetime) -> float | None:
        """Hours since the newest underlying failure, or None if unknown/unparseable."""
        if not self.last_failure_at:
            return None
        try:
            return max(0.0, (now - _parse_iso(self.last_failure_at)).total_seconds() / 3600.0)
        except ValueError:
            return None


# --- Output -------------------------------------------------------------------
@dataclass
class Verdict:
    classification: str             # false_positive | incident | inconclusive
    confidence: str                 # high | medium | low
    severity: str                   # critical | high | medium | low | informational
    suggested_next: list[str]
    finding_status: str             # resolved | escalated | open
    auto_actionable: bool           # may the skill auto-ack without human approval?
    reasons: list[str] = field(default_factory=list)   # cited evidence, human-readable

    def to_dict(self) -> dict:
        return asdict(self)


def _parse_iso(s: str) -> datetime:
    """Parse an ISO-8601 string to an aware UTC datetime. Accepts a trailing 'Z'."""
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def triage(alert: Alert, now: datetime | None = None) -> Verdict:
    """Classify a page as false_positive / incident / inconclusive with cited evidence.

    The logic mirrors the manual triage an on-call engineer does, made mechanical:
      1. Partition probes into healthy / failing, and within failing distinguish
         *stale-CRITICAL* and *tarpitted-range* nodes whose failure is structural.
      2. The "real" failing signal is failing probes that are NEITHER stale NOR on a
         tarpitted range — those are the only ones that say something about the service.
      3. If a majority of probes are healthy AND no corroborating signal (provider status,
         end-to-end service health) is bad, it's a false positive — and low-blast-radius
         (backup target, recovered/transient) ones are auto-ackable.
      4. If the real failing signal alone meets/exceeds the page sensitivity, or provider
         status / end-to-end health is bad, it's an incident → escalate to john-wick.
      5. Otherwise inconclusive → escalate to a human.
    """
    now = now or datetime.now(timezone.utc)
    reasons: list[str] = []

    total = len(alert.probes)
    if total == 0:
        return Verdict(
            classification="inconclusive", confidence="low", severity="medium",
            suggested_next=[], finding_status="escalated", auto_actionable=False,
            reasons=["No per-location probe data available; cannot assess consensus."],
        )

    healthy = [p for p in alert.probes if p.is_healthy()]
    failing = [p for p in alert.probes if p.is_failing()]

    stale = [p for p in failing if (h := p.stale_critical_hours(now)) is not None and h >= STALE_CRITICAL_HOURS]
    tarpitted = [p for p in failing if p.is_tarpitted_range()]
    # "Real" failing signal: failing, and not explained away as stale or tarpitted.
    structural = {p.location for p in stale} | {p.location for p in tarpitted}
    real_failing = [p for p in failing if p.location not in structural]

    if healthy:
        reasons.append(
            f"{len(healthy)}/{total} probes healthy ("
            + ", ".join(f"{p.location} {p.state}" for p in healthy) + ")."
        )
    for p in stale:
        hrs = p.stale_critical_hours(now)
        reasons.append(
            f"{p.location} has been CRITICAL ~{hrs:.0f}h (>= {STALE_CRITICAL_HOURS:.0f}h "
            "stale threshold) — structural, not fresh signal."
        )
    for p in tarpitted:
        reasons.append(
            f"{p.location} is on a tarpitted/VPN probe range ({p.ip_owner or p.ip}) — "
            "timeouts there reflect probe-IP reputation, not service health."
        )
    if alert.is_backup_target:
        reasons.append(f"Target {alert.target} is a backup/secondary endpoint, not the primary.")
    if alert.provider_status_healthy is True:
        reasons.append("Provider status page is green for the monitored service.")
    if alert.service_health_ok is True:
        reasons.append("End-to-end service health check (e.g. mailbox delivery) is passing.")

    # --- Strong incident signals override everything: corroborated real failure. ---
    if alert.provider_status_healthy is False:
        reasons.append("Provider status page reports a real outage.")
        return _incident(alert, reasons, confidence="high")
    if alert.service_health_ok is False:
        reasons.append("End-to-end service health check is FAILING — user-visible impact.")
        return _incident(alert, reasons, confidence="high")

    # --- Failed Spacelift stacks: pipeline results, not probes. ---
    # Runs before the consensus check on purpose: the skill may list one "probe" per failed
    # stack, and five failed first runs must never read as a five-node outage. Only the two
    # corroborated signals above can make a Failed-stacks page an incident.
    if alert.stacks:
        return _failed_stacks(alert, reasons)

    # --- Consensus among non-structural probes. ---
    real_fail_n = len(real_failing)
    if real_fail_n >= max(alert.sensitivity, 2) and real_fail_n > len(healthy):
        reasons.append(
            f"{real_fail_n} non-structural probe(s) failing concurrently "
            f"(>= sensitivity {alert.sensitivity} and a majority) — outage-shaped."
        )
        return _incident(alert, reasons, confidence="high" if real_fail_n >= 3 else "medium")

    # --- Majority healthy with no corroboration → false positive. ---
    if len(healthy) > real_fail_n:
        # Low blast radius (auto-ackable) when there's no real failing signal at all and the
        # surviving "failures" are all structural — or a single recovered/transient blip on a
        # backup target. Consequential-looking ones stay non-auto (human eyeballs them).
        only_structural = real_fail_n == 0
        single_transient = real_fail_n == 1 and (alert.is_backup_target or len(healthy) >= total - 1)
        auto = only_structural or single_transient
        conf = "high" if only_structural else "medium"
        if only_structural:
            reasons.append("All failing probes are structural (stale and/or tarpitted); no fresh failure.")
        else:
            reasons.append(
                f"{real_fail_n} transient failure against a healthy majority on a "
                f"{'backup ' if alert.is_backup_target else ''}target — below an outage shape."
            )
        sev = "low" if alert.is_backup_target else "medium"
        return Verdict(
            classification="false_positive", confidence=conf, severity=sev,
            suggested_next=[], finding_status="resolved", auto_actionable=auto,
            reasons=reasons,
        )

    # --- Saturated consumer: every slot busy, nothing failing, work completing. ---
    # A queue-depth page on a healthy consumer is load, not a fault: the backlog clears on
    # its own and the probe closes the ticket. The rule needs all of: a known capacity with
    # every slot busy, known-zero failures and DLQ, and evidence of progress (an observed
    # drain rate or an end-to-end pass). Four hung runs look like four busy slots, so busy
    # slots alone never qualify. A DLQ message, failed requests, idle slots or a missing
    # input each leave a reason and fall through to the conservative verdict.
    if alert.consumer is not None:
        saturated = _saturated_consumer(alert, reasons)
        if saturated is not None:
            return saturated

    # --- Latched alarm: the flag is red, the failure behind it is over, the service works. ---
    # Only when the end-to-end signal is observed passing AND we know when the underlying
    # failure last happened; either input missing keeps the conservative verdict below.
    if alert.service_health_ok is True:
        gap = alert.hours_since_last_failure(now)
        flaps = alert.flap_cycles_24h or 0
        if flaps >= FLAPPING_CYCLES_24H and (gap is None or gap < LATCHED_ALARM_HOURS):
            # --- Self-clearing flag: it keeps flipping while data lands. ---
            reasons.append(
                f"The flag went through {flaps} open/close cycles in 24h (>= "
                f"{FLAPPING_CYCLES_24H}) while the end-to-end signal passes — a flag that clears "
                "itself, not an outage. Do not clear the alarm or reconfigure the source; if the "
                "probe trusts the flag alone, fix the probe in a reviewed PR."
            )
            return Verdict(
                classification="false_positive", confidence="medium", severity="low",
                suggested_next=[], finding_status="resolved", auto_actionable=False,
                reasons=reasons,
            )
        if gap is None:
            reasons.append(
                "End-to-end passing but last_failure_at is unknown — cannot tell a latched "
                "alarm from a live one; supply the newest underlying failure time."
            )
        elif gap >= LATCHED_ALARM_HOURS:
            reasons.append(
                f"Last underlying failure at {alert.last_failure_at} is ~{gap:.1f}h old "
                f"(>= {LATCHED_ALARM_HOURS:.0f}h) while the flag is still red — a latched alarm "
                "that does not self-clear, not a live failure. Clear the alarm and confirm the "
                "flag drops; do not reconfigure the source."
            )
            return Verdict(
                classification="false_positive", confidence="high", severity="low",
                suggested_next=[], finding_status="resolved", auto_actionable=False,
                reasons=reasons,
            )
        else:
            reasons.append(
                f"Last underlying failure at {alert.last_failure_at} is only ~{gap * 60:.0f} min "
                f"old (< {LATCHED_ALARM_HOURS:.0f}h) — the alarm may still be live."
            )

    # --- Neither clearly healthy nor clearly an outage. ---
    corroboration = ("no corroborating provider/service signal" if alert.service_health_ok is None
                     else "an end-to-end pass that cannot yet be trusted")
    reasons.append(
        f"Mixed signal: {real_fail_n} non-structural failure(s) vs {len(healthy)} healthy "
        f"with {corroboration} — cannot auto-classify."
    )
    return Verdict(
        classification="inconclusive", confidence="low", severity="medium",
        suggested_next=[], finding_status="escalated", auto_actionable=False,
        reasons=reasons,
    )


def _saturated_consumer(alert: Alert, reasons: list[str]) -> Verdict | None:
    """The saturated-consumer rule. Returns the false_positive verdict when the consumer is saturated,
    clean and demonstrably completing work; otherwise appends why not and returns None."""
    c = alert.consumer
    if c.dlq:
        reasons.append(f"{c.dlq} message(s) on the DLQ — work was dropped; not a load question.")
        return None
    if c.errors:
        reasons.append(
            f"{c.errors} failed request(s) in the window — a fault may be what slows the drain."
        )
        return None
    if c.errors is None or c.dlq is None:
        reasons.append("Failed-request or DLQ count unknown — cannot call the consumer clean.")
        return None
    if c.backlog is None or c.in_flight is None:
        missing = " and ".join(n for n, v in (("backlog", c.backlog), ("in-flight", c.in_flight))
                               if v is None)
        reasons.append(
            f"Consumer {missing} count unknown — cannot tell saturated from stuck; supply the "
            "queue's `backlog` / `in_flight` (SQS ApproximateNumberOfMessages"
            "Visible / NotVisible)."
        )
        return None
    if c.capacity is None:
        reasons.append(
            "Consumer capacity unknown — cannot tell saturated from stuck; supply running tasks "
            "x per-task concurrency (from the agent's deployment config)."
        )
        return None
    if not c.is_saturated():
        reasons.append(
            f"Consumer has idle slots ({c.in_flight}/{c.capacity} busy) while {c.backlog} "
            "message(s) wait — stuck, not saturated; inspect the consumer, do not scale it. "
            "If the agent runs two phases (leasing consolidated answers from "
            "`<agent>-<env>-response`), in_flight must be summed over the request and the "
            "-response queues; the request queue alone undercounts."
        )
        return None

    eta = c.hours_to_drain()
    if eta is None and alert.service_health_ok is not True:
        reasons.append(
            f"All {c.capacity} slots busy but no evidence of progress (no observed drain rate, "
            "no end-to-end pass) — four hung runs look the same; supply the completion rate."
        )
        return None

    drain = (f"drains at ~{c.drain_rate_per_hour:.0f}/h, clear in ~{eta:.1f}h" if eta is not None
             else "drain rate unknown")
    reasons.append(
        f"Consumer saturated, not stuck: {c.in_flight}/{c.capacity} slots busy, 0 failed "
        f"requests, 0 on the DLQ; backlog {c.backlog} {drain}. Burst-shaped load: let it drain, "
        "the ticket closes when the probe reads up. Scale desired_count only if the backlog "
        "still grows after two more probe cycles."
    )
    return Verdict(
        classification="false_positive", confidence="high" if eta is not None else "medium",
        severity="low", suggested_next=[], finding_status="resolved", auto_actionable=False,
        reasons=reasons,
    )


def _failed_stacks(alert: Alert, reasons: list[str]) -> Verdict:
    """The failed-stacks rule. Every failed stack never applied → false_positive (a rollout failure
    for the change's author to fix and re-trigger). A previously applied stack, or one whose
    history is unknown, keeps the page inconclusive with the reason naming which. Never an
    incident, never auto-actionable."""
    stacks = alert.stacks or []
    reasons.append(
        f"{len(stacks)} failed Spacelift stack(s) are pipeline results, not reachability probes: "
        "stack count never makes an outage; only a failing end-to-end signal or the vendor's "
        "status page does."
    )
    unknown = [s for s in stacks if s.ever_applied is None]
    applied = [s for s in stacks if s.ever_applied is True]
    never = [s for s in stacks if s.ever_applied is False]

    def _describe(group: list[FailedStack]) -> str:
        """One line per distinct (phase, note, change): five stacks that died the same way
        read as one sentence, not five."""
        bits = [", ".join(s.name for s in group)]
        s = group[0]
        if s.phase:
            bits.append(f"failed in {s.phase}")
        if s.note:
            bits.append(s.note)
        if s.change:
            bits.append(f"from {s.change}")
        return " — ".join(bits)

    def _grouped(items: list[FailedStack]) -> str:
        groups: dict[tuple, list[FailedStack]] = {}
        for s in items:
            groups.setdefault((s.phase, s.note, s.change), []).append(s)
        return "; ".join(_describe(g) for g in groups.values())

    if unknown:
        reasons.append(
            "Deploy history unknown for " + ", ".join(s.name for s in unknown)
            + " — supply ever_applied (Spacelift lastApplyAt, or a prior FINISHED run) to tell a "
            "first-run rollout failure from a regression."
        )
    if applied:
        reasons.append(
            "Previously applied stack(s) failed — a candidate regression a human reads the run "
            "for, not an outage signal on its own: " + _grouped(applied)
            + ". A failed apply may have left partial state."
        )
    if unknown or applied:
        return Verdict(
            classification="inconclusive", confidence="low", severity="medium",
            suggested_next=[], finding_status="escalated", auto_actionable=False,
            reasons=reasons,
        )

    pre_apply = [s.pre_apply() for s in never]
    clean = all(p is True for p in pre_apply)
    changes = sorted({s.change for s in never if s.change})
    reasons.append(
        f"All {len(never)} failed stack(s) never applied: first-run rollout failure"
        + (f" of {', '.join(changes)}" if changes else "")
        + ", nothing deployed regressed. " + _grouped(never)
        + ". Fix the run error and re-trigger; the ticket closes when the probe reads up."
    )
    if not clean:
        reasons.append(
            "A first run that reached APPLYING (or an unknown phase) may have left partial "
            "state: read the run before re-triggering."
        )
    return Verdict(
        classification="false_positive", confidence="high" if clean else "medium",
        severity="low", suggested_next=[], finding_status="resolved", auto_actionable=False,
        reasons=reasons,
    )


def _incident(alert: Alert, reasons: list[str], confidence: str) -> Verdict:
    """Build an incident verdict. Always routes to john-wick and is NEVER auto-actionable —
    HANDOFF row 1: a confirmed incident is drop-everything human-confirmed response."""
    return Verdict(
        classification="incident", confidence=confidence,
        severity="critical" if confidence == "high" else "high",
        suggested_next=["john-wick"], finding_status="escalated",
        auto_actionable=False, reasons=reasons,
    )


# --- Loading ------------------------------------------------------------------
def alert_from_dict(d: dict) -> Alert:
    probes = [ProbeStatus(**{k: p.get(k) for k in ProbeStatus.__dataclass_fields__ if k in p})
              for p in d.get("probes", [])]
    consumer = None
    if isinstance(d.get("consumer"), dict):
        c = d["consumer"]
        consumer = ConsumerLoad(
            **{k: c.get(k) for k in ConsumerLoad.__dataclass_fields__ if k in c})
    stacks = None
    if isinstance(d.get("stacks"), list):
        stacks = [FailedStack(**{k: s.get(k) for k in FailedStack.__dataclass_fields__ if k in s})
                  for s in d["stacks"] if isinstance(s, dict)]
    nested = ("probes", "consumer", "stacks")
    fields = {k: d[k] for k in Alert.__dataclass_fields__ if k in d and k not in nested}
    return Alert(probes=probes, consumer=consumer, stacks=stacks, **fields)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="On-call page triage extractor.")
    ap.add_argument("--alert", required=True, help="Path to the alert JSON (alert + check + probes).")
    ap.add_argument("--json-out", help="Write the verdict JSON here instead of stdout.")
    ap.add_argument("--now", help="Override 'now' (ISO-8601 UTC) for deterministic stale calc.")
    args = ap.parse_args(argv)

    try:
        raw = json.loads(open(args.alert, encoding="utf-8").read())
        alert = alert_from_dict(raw)
    except (OSError, ValueError, TypeError) as e:
        print(f"error: could not load alert: {e}", file=sys.stderr)
        return 2

    now = _parse_iso(args.now) if args.now else None
    verdict = triage(alert, now=now)
    payload = {"alert": {"check_name": alert.check_name, "target": alert.target}, "verdict": verdict.to_dict()}
    out = json.dumps(payload, indent=2) + "\n"
    if args.json_out:
        open(args.json_out, "w", encoding="utf-8").write(out)
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

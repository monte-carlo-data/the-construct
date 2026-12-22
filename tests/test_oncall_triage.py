#!/usr/bin/env python3
"""Tests for the on-call triage extractor (.github/scripts/oncall_triage.py).

The headline test is a REPLAY of the canonical false-positive page — the shape that motivated
the extractor: a P1 against a *backup* MX host from a tarpitted VPN probe range while 4 of 5
nodes were green. The extractor must independently reach "false positive" with cited evidence,
and (because it was a backup target with a single structural failure) mark it auto-ackable.
The mirror test is a genuine multi-node outage: the extractor must classify `incident`,
route to john-wick, and NEVER mark it auto-actionable.

The core is deterministic and model-free, so these are pure stdlib unit tests with
in-memory fixtures — no Anthropic API, no network. The on-disk inputs are the shipped
replay fixtures under `.github/scripts/fixtures/oncall/`, loaded through the same
`alert_from_dict` path the CLI uses.

Run:  python3 tests/test_oncall_triage.py      (standalone, prints every check)
      python3 -m pytest tests/                 (pytest: a failed check raises)
Exits 0 if all pass, 1 otherwise. Stdlib only.

Acceptance criteria this file traces:
  - AC-1: test_replay_example_is_false_positive — replay → false positive + evidence + close-out
  - AC-2: test_genuine_multinode_failure_escalates — real outage escalates, not auto-resolved
  - AC-3: test_incident_never_auto_actionable — gated action: incidents never auto-ack
  - Latched alarm: test_latched_* — a latched status flag (end-to-end passing, no underlying
    failure for >= LATCHED_ALARM_HOURS) is a false positive whose action is "clear the alarm",
    never a config change; never auto-actionable; missing inputs stay inconclusive
  - Flapping flag: test_flapping_* — a flag flipping >= 3 times in 24h while the source ingests
    end to end is a self-clearing flag, a false positive whose action is "do not clear the
    alarm or reconfigure; fix the probe in a reviewed PR"; never auto-actionable; no end-to-end
    signal or fewer flips stays inconclusive; an hour-old failure still reads as latched
  - Saturated consumer: test_*saturat* — a queue-consumer page whose slots are all busy, with
    0 failed requests and 0 on the DLQ, and evidence of progress, is a false positive that
    says "saturated, not stuck" with a drain ETA; a DLQ message, failed requests, idle slots,
    or missing capacity/progress stay inconclusive
  - Failed stacks: test_*stack* — a failed-stacks page whose stacks never applied is a false
    positive that says "never applied" and "re-trigger"; stack count never makes an outage
    (one probe per stack still is not one); a previously applied stack or unknown history
    stays inconclusive; corroborated signals win
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / ".github" / "scripts" / "oncall_triage.py"
FIXTURES = REPO_ROOT / ".github" / "scripts" / "fixtures" / "oncall"
REPLAY_FIXTURE = FIXTURES / "replay_example.json"
LATCHED_FIXTURE = FIXTURES / "latched_alarm_replay.json"

spec = importlib.util.spec_from_file_location("oncall_triage", SCRIPT)
ot = importlib.util.module_from_spec(spec)
sys.modules["oncall_triage"] = ot  # register before exec (dataclass annotations resolve via sys.modules)
spec.loader.exec_module(ot)

Alert = ot.Alert
ProbeStatus = ot.ProbeStatus
triage = ot.triage
alert_from_dict = ot.alert_from_dict

_failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if not cond:
        _failures.append(name)
        if "pytest" in sys.modules:  # under pytest a failed check must fail the test, not just print
            raise AssertionError(f"{name}" + (f" — {detail}" if detail else ""))


# "Now" pinned a few minutes after the replay page so the stale calc is deterministic.
NOW = datetime(2026, 6, 26, 22, 52, 0, tzinfo=timezone.utc)


def _replay_alert() -> Alert:
    """The canonical false-positive page, as an in-memory Alert (mirrors replay_example.json).

    P1 at 22:49:25 UTC, SMTP/TLS check against the BACKUP MX mx2.example.com.
    US-East-1 recovered (1.66s) by ~22:50; the other three US/EU nodes fast & green;
    EU-Central-1 (a VPN-range probe) red for 8 days. Sensitivity was 2. Provider status
    green; mail delivered continuously through 22:45.
    """
    return Alert(
        check_name="SMTP mx2.example.com SSL/TLS",
        check_type="SMTP",
        target="mx2.example.com",
        fired_at="2026-06-26T22:49:25Z",
        sensitivity=2,
        is_backup_target=True,
        provider_status_healthy=True,   # provider status page green throughout
        service_health_ok=True,         # mail delivered continuously through 22:45
        probes=[
            ProbeStatus("US-East-1", "ok", 1.66, ip="203.0.113.10", ip_owner="ExampleColo"),
            ProbeStatus("US-West-1", "ok", 0.35),
            ProbeStatus("US-Central-1", "ok", 0.11),
            ProbeStatus("EU-West-1", "ok", 0.10),
            ProbeStatus("EU-Central-1", "critical", None, ip="203.0.113.50",
                        ip_owner="ExampleVPN / AS64496", critical_since="2026-06-18T00:00:00Z"),
        ],
    )


def test_replay_example_is_false_positive() -> None:
    """AC-1: the replay yields false_positive, with cited evidence, auto-ackable, no handoff."""
    v = triage(_replay_alert(), now=NOW)
    check("replay → false_positive", v.classification == "false_positive", v.classification)
    check("replay no agent handoff", v.suggested_next == [], str(v.suggested_next))
    check("replay status resolved (close-out)", v.finding_status == "resolved", v.finding_status)
    check("replay auto-ackable (low blast radius)", v.auto_actionable is True)
    check("replay low severity (backup target)", v.severity == "low", v.severity)
    # Cited evidence: must mention the healthy majority AND the EU-Central-1 structural failure.
    joined = " ".join(v.reasons).lower()
    check("replay cites healthy majority", "4/5 probes healthy" in joined, joined)
    check("replay cites stale VPN-range node", "eu-central-1" in joined and "stale" in joined, joined)


def test_replay_fixture_file_matches_in_memory_alert() -> None:
    """The shipped replay_example.json loads via alert_from_dict and reaches the same verdict."""
    raw = json.loads(REPLAY_FIXTURE.read_text(encoding="utf-8"))
    from_file = triage(alert_from_dict(raw), now=NOW)
    in_memory = triage(_replay_alert(), now=NOW)
    check("fixture file → false_positive", from_file.classification == "false_positive", from_file.classification)
    check("fixture file verdict == in-memory verdict", from_file.to_dict() == in_memory.to_dict())


def test_genuine_multinode_failure_escalates() -> None:
    """AC-2: 3 healthy nodes go CRITICAL at once on the primary MX → incident, not auto-resolve."""
    a = Alert(
        check_name="SMTP mx1.example.com SSL/TLS",
        check_type="SMTP",
        target="mx1.example.com",
        fired_at="2026-06-26T22:49:25Z",
        sensitivity=2,
        is_backup_target=False,
        provider_status_healthy=None,
        service_health_ok=None,
        probes=[
            ProbeStatus("US-East-1", "critical", None),
            ProbeStatus("US-West-1", "critical", None),
            ProbeStatus("US-Central-1", "critical", None),
            ProbeStatus("EU-West-1", "ok", 0.10),
            ProbeStatus("EU-Central-1", "critical", None, ip_owner="ExampleVPN / AS64496",
                        critical_since="2026-06-18T00:00:00Z"),  # still structural — excluded
        ],
    )
    v = triage(a, now=NOW)
    check("multinode → incident", v.classification == "incident", v.classification)
    check("multinode routes to john-wick", v.suggested_next == ["john-wick"], str(v.suggested_next))
    check("multinode escalated", v.finding_status == "escalated", v.finding_status)
    # 3 real failures (EU-Central-1 excluded as structural) is a real outage shape, high confidence.
    check("multinode high confidence", v.confidence == "high", v.confidence)


def test_incident_never_auto_actionable() -> None:
    """AC-3 (gated action): any incident verdict is never auto-ackable. Use a provider-down signal."""
    a = _replay_alert()
    a.provider_status_healthy = False   # provider now reports a real outage
    a.service_health_ok = None
    v = triage(a, now=NOW)
    check("provider-down → incident", v.classification == "incident", v.classification)
    check("incident NOT auto-actionable", v.auto_actionable is False)
    check("incident routes to john-wick", v.suggested_next == ["john-wick"], str(v.suggested_next))


def test_end_to_end_failure_overrides_green_probes() -> None:
    """A failing end-to-end service check beats green reachability probes — user impact wins."""
    a = _replay_alert()
    a.service_health_ok = False         # mailbox delivery actually failing
    a.provider_status_healthy = None
    v = triage(a, now=NOW)
    check("service-down → incident", v.classification == "incident", v.classification)
    check("service-down high confidence", v.confidence == "high", v.confidence)


def test_stale_threshold_boundary() -> None:
    """A fresh CRITICAL node is NOT excluded as structural; an 8-day one is."""
    fresh = ProbeStatus("X", "critical", critical_since="2026-06-26T22:00:00Z")  # ~52 min
    old = ProbeStatus("Y", "critical", critical_since="2026-06-18T00:00:00Z")    # ~8 days
    check("fresh not stale", fresh.stale_critical_hours(NOW) < ot.STALE_CRITICAL_HOURS)
    check("old is stale", old.stale_critical_hours(NOW) >= ot.STALE_CRITICAL_HOURS)


def test_tarpitted_range_detection() -> None:
    """VPN / proxy ranges are recognized regardless of which field carries the marker."""
    check("VPN owner tarpitted", ProbeStatus("V", "critical", ip_owner="ExampleVPN / AS64496").is_tarpitted_range())
    check("proxy owner tarpitted", ProbeStatus("V", "critical", ip_owner="example-proxy-net").is_tarpitted_range())
    check("clean owner not tarpitted", not ProbeStatus("V", "critical", ip_owner="ExampleColo").is_tarpitted_range())


def test_no_probe_data_is_inconclusive() -> None:
    a = _replay_alert()
    a.probes = []
    v = triage(a, now=NOW)
    check("no probes → inconclusive", v.classification == "inconclusive", v.classification)
    check("no probes escalated", v.finding_status == "escalated", v.finding_status)
    check("no probes not auto", v.auto_actionable is False)


def test_determinism() -> None:
    """Same input → identical verdict every run (model-free guarantee)."""
    a = _replay_alert()
    v1, v2 = triage(a, now=NOW), triage(_replay_alert(), now=NOW)
    check("deterministic verdict", v1.to_dict() == v2.to_dict())


def test_alert_from_dict_roundtrip() -> None:
    """The MCP/PagerDuty JSON shape loads into an Alert without losing probe fields."""
    raw = {
        "check_name": "c", "check_type": "SMTP", "target": "t", "fired_at": "2026-06-26T22:49:25Z",
        "sensitivity": 3, "is_backup_target": True,
        "probes": [{"location": "US-East-1", "state": "ok", "response_time_s": 0.1},
                   {"location": "EU-Central-1", "state": "critical", "ip_owner": "ExampleVPN"}],
    }
    a = alert_from_dict(raw)
    check("loaded probe count", len(a.probes) == 2, str(len(a.probes)))
    check("loaded sensitivity", a.sensitivity == 3, str(a.sensitivity))
    check("loaded tarpit marker", a.probes[1].is_tarpitted_range())



# --- Latched alarm -------------------------------------------------------------------------
# "Now" pinned 71 min after the last underlying failure, so the latched-alarm calc is
# deterministic.
NOW_LATCHED = datetime(2026, 1, 15, 22, 10, 0, tzinfo=timezone.utc)


def _latched_alert() -> Alert:
    """A latched-alarm page: a single health probe says a SIEM log source is unhealthy, the
    SIEM sensor says the source is ingesting end-to-end, and the last classification failure
    (20:59:11Z) predates the page (21:40:43Z). A source alarm that never self-clears leaves a
    red flag that is a latched alarm, not a live failure."""
    return Alert(
        check_name="[system-health] SIEM · Unhealthy sources is degraded",
        check_type="system-health:siem",
        target="siem:unhealthy (Example Log Source)",
        fired_at="2026-01-15T21:40:43Z",
        sensitivity=1,
        is_backup_target=False,
        provider_status_healthy=None,
        service_health_ok=True,                    # every log type landing in the lake
        last_failure_at="2026-01-15T20:59:11Z",    # last classification failure, pre-page
        probes=[ProbeStatus("system-health", "down", critical_since="2026-01-15T21:40:43Z")],
    )


def test_latched_alarm_is_false_positive() -> None:
    """Ingesting + no failure for >= LATCHED_ALARM_HOURS → false_positive that names the
    latched alarm, so the staged action is 'clear the alarm', not a config change."""
    v = triage(_latched_alert(), now=NOW_LATCHED)
    check("latched → false_positive", v.classification == "false_positive", v.classification)
    check("latched no agent handoff", v.suggested_next == [], str(v.suggested_next))
    check("latched status resolved", v.finding_status == "resolved", v.finding_status)
    check("latched low severity", v.severity == "low", v.severity)
    joined = " ".join(v.reasons).lower()
    check("latched cites latched alarm", "latched" in joined, joined)
    check("latched cites end-to-end pass", "end-to-end" in joined, joined)
    check("latched says clear, not reconfigure", "clear the alarm" in joined and "not reconfigure" in joined, joined)


def test_latched_alarm_never_auto_actionable() -> None:
    """Clearing a vendor-side alarm is a write on the monitored system, so it stays human-gated."""
    v = triage(_latched_alert(), now=NOW_LATCHED)
    check("latched NOT auto-actionable", v.auto_actionable is False)


def test_recent_failure_with_ingestion_stays_inconclusive() -> None:
    """A failure inside the latched window means the alarm may still be live: no false_positive."""
    a = _latched_alert()
    a.last_failure_at = "2026-01-15T21:55:00Z"     # 15 min before 'now'
    v = triage(a, now=NOW_LATCHED)
    check("recent failure → inconclusive", v.classification == "inconclusive", v.classification)
    check("recent failure escalated", v.finding_status == "escalated", v.finding_status)


def test_ingestion_without_last_failure_stays_inconclusive() -> None:
    """Missing data never produces a false_positive: ingestion alone, with no last-failure time,
    stays inconclusive (and the reason says which input is missing)."""
    a = _latched_alert()
    a.last_failure_at = None
    v = triage(a, now=NOW_LATCHED)
    check("no last_failure_at → inconclusive", v.classification == "inconclusive", v.classification)
    check("no last_failure_at names the missing input", "last_failure_at" in " ".join(v.reasons), " ".join(v.reasons))


def test_latched_rule_needs_end_to_end_signal() -> None:
    """An old failure time with no end-to-end signal is not enough: the source may be silent."""
    a = _latched_alert()
    a.service_health_ok = None
    v = triage(a, now=NOW_LATCHED)
    check("no e2e signal → inconclusive", v.classification == "inconclusive", v.classification)


def test_latched_fixture_loads() -> None:
    """The on-disk replay fixture carries last_failure_at through alert_from_dict."""
    raw = json.loads(LATCHED_FIXTURE.read_text(encoding="utf-8"))
    a = alert_from_dict(raw)
    check("fixture last_failure_at loaded", a.last_failure_at == "2026-01-15T20:59:11Z", str(a.last_failure_at))
    check("fixture replays to false_positive", triage(a, now=NOW_LATCHED).classification == "false_positive")


# --- Flapping flag -------------------------------------------------------------------------
# "Now" pinned 27 min after the newest flip.
NOW_FLAPPING = datetime(2026, 1, 20, 15, 0, 0, tzinfo=timezone.utc)


def _flapping_alert() -> Alert:
    """A flapping page: a log-pulling SIEM source flipped its health flag 11 times in 24h.
    Every log type kept landing (no event-time window skipped, no classification or system
    errors), so the SIEM sensor reads the source as ingesting end to end. The newest flip is
    27 min old, so the latched rule (>= 1h) can never fire: a pull source's flag clears itself,
    so there is never an hour-old failure to point at."""
    return Alert(
        check_name="[system-health] SIEM · Unhealthy sources is degraded [flapping]",
        check_type="system-health:siem",
        target="siem:unhealthy (Example Pull Source)",
        fired_at="2026-01-20T13:33:50Z",
        sensitivity=1,
        service_health_ok=True,
        last_failure_at="2026-01-20T14:33:00Z",
        flap_cycles_24h=11,
        probes=[ProbeStatus("system-health", "down", critical_since="2026-01-20T13:33:50Z")],
    )


def test_flapping_flag_while_ingesting_is_false_positive() -> None:
    """Without the flapping rule the core returns inconclusive for every flip."""
    v = triage(_flapping_alert(), now=NOW_FLAPPING)
    check("flapping → false_positive", v.classification == "false_positive", v.classification)
    check("flapping no agent handoff", v.suggested_next == [], str(v.suggested_next))
    check("flapping status resolved", v.finding_status == "resolved", v.finding_status)
    check("flapping low severity", v.severity == "low", v.severity)
    joined = " ".join(v.reasons).lower()
    check("flapping cites the flip count", "11 open/close cycles" in joined, joined)
    check("flapping says self-clearing", "clears itself" in joined, joined)
    check("flapping says do not clear or reconfigure", "do not clear the alarm or reconfigure" in joined, joined)


def test_flapping_rule_never_auto_actionable() -> None:
    """A probe-side fix is a reviewed PR; nothing about a flapping page is auto-acked."""
    check("flapping NOT auto-actionable", triage(_flapping_alert(), now=NOW_FLAPPING).auto_actionable is False)


def test_flapping_without_last_failure_is_still_flapping() -> None:
    """A pull source often leaves no failure row, so last_failure_at is often unknown; the
    flip count is the evidence then."""
    a = _flapping_alert()
    a.last_failure_at = None
    check("flapping, no last_failure_at → false_positive",
          triage(a, now=NOW_FLAPPING).classification == "false_positive")


def test_flapping_needs_end_to_end_signal() -> None:
    """Flips alone do not prove data is landing: a source failing on and off may be losing data."""
    a = _flapping_alert()
    a.service_health_ok = None
    check("flapping, no e2e → inconclusive", triage(a, now=NOW_FLAPPING).classification == "inconclusive")


def test_flapping_with_end_to_end_failure_is_incident() -> None:
    a = _flapping_alert()
    a.service_health_ok = False
    check("flapping, e2e failing → incident", triage(a, now=NOW_FLAPPING).classification == "incident")


def test_too_few_flips_is_not_flapping() -> None:
    """Below the `flapping` label threshold (3 cycles in 24h) it is one fresh failure, and the
    latched-rule behaviour (recent failure → inconclusive) stands."""
    a = _flapping_alert()
    a.flap_cycles_24h = 2
    check("2 cycles → inconclusive", triage(a, now=NOW_FLAPPING).classification == "inconclusive")


def test_latched_rule_still_wins_for_an_old_failure() -> None:
    """A flapping key whose newest failure is already >= 1h old is the latched shape: say latched."""
    a = _flapping_alert()
    a.last_failure_at = "2026-01-20T13:00:00Z"
    v = triage(a, now=NOW_FLAPPING)
    check("old failure + flapping → false_positive", v.classification == "false_positive")
    check("old failure + flapping says latched", "latched" in " ".join(v.reasons).lower(), " ".join(v.reasons))


# --- Saturated consumer --------------------------------------------------------------------
NOW_SATURATED = datetime(2026, 2, 3, 20, 45, 0, tzinfo=timezone.utc)


def _saturated_alert() -> Alert:
    """A saturated-consumer page: the health probe read a backlog on an agent's queue with
    every task running, 0 failed requests and 0 on the DLQ. Each task ran its full share of
    concurrent runs the whole hour (in-flight pinned at 4 of 4) and completed ~19
    requests/hour, the design ceiling. The queue filled because a burst of alerts fanned out
    across accounts and regions. Saturated by a burst, not stuck."""
    return Alert(
        check_name="[system-health] Agents · analyst is degraded",
        check_type="system-health:agents",
        target="agents:analyst",
        fired_at="2026-02-03T20:33:21Z",
        sensitivity=1,
        is_backup_target=False,
        provider_status_healthy=None,
        service_health_ok=True,                    # runs completing, 0 errors in the window
        probes=[ProbeStatus("system-health", "degraded", critical_since="2026-02-03T20:02:57Z")],
        consumer=ot.ConsumerLoad(backlog=36, in_flight=4, capacity=4, errors=0, dlq=0,
                                 drain_rate_per_hour=19.0),
    )


def _saturated_raw() -> dict:
    """The same page in the JSON shape the CLI reads."""
    return {
        "check_name": "[system-health] Agents · analyst is degraded",
        "check_type": "system-health:agents",
        "target": "agents:analyst",
        "fired_at": "2026-02-03T20:33:21Z",
        "sensitivity": 1,
        "is_backup_target": False,
        "probes": [{"location": "system-health", "state": "degraded",
                    "critical_since": "2026-02-03T20:02:57Z"}],
        "provider_status_healthy": None,
        "service_health_ok": True,
        "last_failure_at": None,
        "consumer": {"backlog": 36, "in_flight": 4, "capacity": 4, "errors": 0, "dlq": 0,
                     "drain_rate_per_hour": 19.0},
    }


def test_saturated_consumer_is_false_positive() -> None:
    """Every slot busy, clean, draining → false_positive whose reason says 'saturated, not
    stuck', gives the drain ETA, and tells the human to let it drain."""
    v = triage(_saturated_alert(), now=NOW_SATURATED)
    check("saturated → false_positive", v.classification == "false_positive", v.classification)
    check("saturated no agent handoff", v.suggested_next == [], str(v.suggested_next))
    check("saturated status resolved", v.finding_status == "resolved", v.finding_status)
    check("saturated low severity", v.severity == "low", v.severity)
    check("saturated high confidence (drain rate observed)", v.confidence == "high", v.confidence)
    joined = " ".join(v.reasons).lower()
    check("saturated cites saturation", "saturated" in joined and "not stuck" in joined, joined)
    check("saturated cites slots", "4/4" in joined, joined)
    check("saturated cites drain eta", "~1.9h" in joined, joined)
    check("saturated says let it drain", "let it drain" in joined, joined)


def test_saturated_consumer_never_auto_actionable() -> None:
    """A saturation verdict stages nothing on its own — a human decides whether to scale."""
    v = triage(_saturated_alert(), now=NOW_SATURATED)
    check("saturated NOT auto-actionable", v.auto_actionable is False)


def test_dlq_blocks_saturation_rule() -> None:
    """A DLQ message means work was dropped — never a load verdict."""
    a = _saturated_alert()
    a.consumer.dlq = 1
    v = triage(a, now=NOW_SATURATED)
    check("dlq → inconclusive", v.classification == "inconclusive", v.classification)
    check("dlq named in reasons", "dlq" in " ".join(v.reasons).lower(), " ".join(v.reasons))


def test_failed_requests_block_saturation_rule() -> None:
    """Failed/timed-out requests may be what slows the drain — stay conservative."""
    a = _saturated_alert()
    a.consumer.errors = 3
    v = triage(a, now=NOW_SATURATED)
    check("errors → inconclusive", v.classification == "inconclusive", v.classification)
    check("errors named in reasons", "failed request" in " ".join(v.reasons).lower(), " ".join(v.reasons))


def test_idle_slots_with_backlog_is_stuck_not_saturated() -> None:
    """Free slots while messages wait is a stuck consumer; the reason must say so."""
    a = _saturated_alert()
    a.consumer.in_flight = 1
    v = triage(a, now=NOW_SATURATED)
    check("idle slots → inconclusive", v.classification == "inconclusive", v.classification)
    check("idle slots named stuck", "stuck" in " ".join(v.reasons).lower(), " ".join(v.reasons))


NOW_TWO_PHASE = datetime(2026, 2, 4, 18, 6, 0, tzinfo=timezone.utc)


def _two_phase_alert(in_flight: int) -> Alert:
    """A two-phase consumer under load: 123 queued, every task running, 0 failed, 0 on the
    DLQ, draining ~16/h. The pool is full, but half of its runs are second-phase
    consolidations leased from the `<agent>-<env>-response` queue, so the request queue alone
    reads 2 in flight. Summed over both queues the count is 4."""
    return Alert(
        check_name="[system-health] Agents · analyst is degraded [flapping]",
        check_type="system-health:agents",
        target="agents:analyst",
        fired_at="2026-02-04T15:02:55Z",
        sensitivity=1,
        is_backup_target=False,
        provider_status_healthy=None,
        service_health_ok=True,
        probes=[ProbeStatus("system-health", "degraded", critical_since="2026-02-04T14:59:00Z")],
        consumer=ot.ConsumerLoad(backlog=123, in_flight=in_flight, capacity=4, errors=0, dlq=0,
                                 drain_rate_per_hour=16.0),
    )


def test_request_queue_alone_reads_stuck_and_names_the_answers_queue() -> None:
    """An in-flight count taken from the request queue alone undercounts a two-phase consumer.
    The rule stays conservative (idle slots → "stuck"), but the reason must tell the human to
    add the `-response` queue's count before touching the consumer."""
    v = triage(_two_phase_alert(in_flight=2), now=NOW_TWO_PHASE)
    check("request queue only → inconclusive", v.classification == "inconclusive", v.classification)
    joined = " ".join(v.reasons).lower()
    check("request queue only names idle slots", "2/4" in joined and "stuck" in joined, joined)
    check("request queue only names the answers queue", "-response" in joined, joined)


def test_in_flight_summed_over_both_queues_is_saturated() -> None:
    """With in-flight summed over the request and the answers queues, the same page is
    saturated, not stuck, with a ~7.7h drain ETA."""
    v = triage(_two_phase_alert(in_flight=4), now=NOW_TWO_PHASE)
    check("both queues → false_positive", v.classification == "false_positive", v.classification)
    joined = " ".join(v.reasons).lower()
    check("both queues cites slots", "4/4" in joined, joined)
    check("both queues cites drain eta", "~7.7h" in joined, joined)
    check("both queues says let it drain", "let it drain" in joined, joined)


def test_unknown_capacity_stays_inconclusive() -> None:
    """Without capacity the core cannot tell saturated from stuck; it names the input."""
    a = _saturated_alert()
    a.consumer.capacity = None
    v = triage(a, now=NOW_SATURATED)
    check("no capacity → inconclusive", v.classification == "inconclusive", v.classification)
    check("no capacity names the missing input", "capacity" in " ".join(v.reasons).lower(), " ".join(v.reasons))


def test_saturation_needs_completion_evidence() -> None:
    """Busy slots alone are not proof of progress (four hung runs look the same).
    With no observed drain rate and no end-to-end pass, stay inconclusive."""
    a = _saturated_alert()
    a.consumer.drain_rate_per_hour = None
    a.service_health_ok = None
    v = triage(a, now=NOW_SATURATED)
    check("no completion evidence → inconclusive", v.classification == "inconclusive", v.classification)
    # End-to-end pass alone (no rate) is enough, at medium confidence and without an ETA.
    a.service_health_ok = True
    v = triage(a, now=NOW_SATURATED)
    check("e2e pass without rate → false_positive", v.classification == "false_positive", v.classification)
    check("e2e pass without rate → medium confidence", v.confidence == "medium", v.confidence)
    check("no eta without rate", "drain rate unknown" in " ".join(v.reasons).lower(), " ".join(v.reasons))


def test_incident_signals_beat_saturation() -> None:
    """A failing end-to-end signal still wins over a saturated-looking consumer."""
    a = _saturated_alert()
    a.service_health_ok = False
    v = triage(a, now=NOW_SATURATED)
    check("e2e failing beats saturation", v.classification == "incident", v.classification)


def test_unknown_in_flight_stays_inconclusive() -> None:
    """A consumer block built from a ticket that carries no in-flight count arrives as
    `in_flight: null`. A missing in-flight count must name the input and stay inconclusive,
    never raise."""
    raw = _saturated_raw()
    raw["consumer"]["in_flight"] = None
    v = triage(alert_from_dict(raw), now=NOW_SATURATED)
    check("null in_flight → inconclusive", v.classification == "inconclusive", v.classification)
    check("null in_flight names the input", "in-flight" in " ".join(v.reasons).lower(), " ".join(v.reasons))


def test_consumer_block_missing_keys_does_not_crash() -> None:
    """A partial consumer block (only what a ticket's signals line carries) loads and stays
    inconclusive instead of failing ConsumerLoad's constructor."""
    raw = {"check_name": "[system-health] Agents · analyst is degraded",
           "check_type": "system-health:agents", "target": "agents:analyst",
           "fired_at": "2026-02-04T14:59:00Z", "service_health_ok": True,
           "probes": [{"location": "system-health", "state": "degraded"}],
           "consumer": {"errors": 0, "dlq": 0}}
    v = triage(alert_from_dict(raw), now=NOW_SATURATED)
    check("partial consumer → inconclusive", v.classification == "inconclusive", v.classification)


def test_saturated_consumer_loads_from_dict() -> None:
    """The JSON shape carries the consumer block through alert_from_dict."""
    a = alert_from_dict(_saturated_raw())
    check("consumer loaded", a.consumer is not None and a.consumer.in_flight == 4, str(a.consumer))
    check("dict replays to false_positive", triage(a, now=NOW_SATURATED).classification == "false_positive")


# --- Failed stacks -------------------------------------------------------------------------
# "Now" pinned 45 min after the first runs died.
NOW_STACKS = datetime(2026, 2, 10, 22, 14, 0, tzinfo=timezone.utc)
_STACK_NOTE = ("Unresolvable module version constraint: no version of "
               "registry.example.com/example-org/regional_services/aws matches >=1.1.0 (newest 1.0.2)")
_STACK_ENVS = ("env-a", "env-b", "env-c", "env-d", "env-e")
_STACK_CHANGE = "infra-repo #123"


def _failed_stacks_alert() -> Alert:
    """A failed-stacks page: five brand-new `*-regional_services` stacks FAILED while the IaC
    vendor's status page, the worker queue and the API read up. Their first-ever runs died in
    INITIALIZING because the module version they pin was published after the trigger. Nothing
    deployed regressed; the fix is to re-trigger."""
    return Alert(
        check_name="[system-health] IaC · Failed stacks is degraded",
        check_type="system-health:iac",
        target="iac:stacks",
        fired_at="2026-02-10T21:50:49Z",
        sensitivity=1,
        is_backup_target=False,
        provider_status_healthy=True,              # vendor status page all operational
        service_health_ok=None,                    # no end-to-end signal for a pipeline page
        probes=[ProbeStatus("system-health", "degraded", critical_since="2026-02-10T21:33:05Z")],
        stacks=[ot.FailedStack(name=f"{env}-regional_services", failed_at="2026-02-10T21:29:51Z",
                               phase="INITIALIZING", note=_STACK_NOTE, ever_applied=False,
                               change=_STACK_CHANGE)
                for env in _STACK_ENVS],
    )


def test_first_run_stack_failures_are_false_positive() -> None:
    """Every stack never applied → false_positive, high confidence, low severity, no handoff;
    the reason says 'never applied', names the error and says re-trigger."""
    v = triage(_failed_stacks_alert(), now=NOW_STACKS)
    check("first-run stacks → false_positive", v.classification == "false_positive", v.classification)
    check("first-run stacks no agent handoff", v.suggested_next == [], str(v.suggested_next))
    check("first-run stacks status resolved", v.finding_status == "resolved", v.finding_status)
    check("first-run stacks low severity", v.severity == "low", v.severity)
    check("first-run stacks high confidence (all pre-apply)", v.confidence == "high", v.confidence)
    joined = " ".join(v.reasons).lower()
    check("first-run stacks cites never applied", "never applied" in joined, joined)
    check("first-run stacks cites the run error", "unresolvable module version constraint" in joined, joined)
    check("first-run stacks names the change", "#123" in joined, joined)
    check("first-run stacks says re-trigger", "re-trigger" in joined, joined)
    check("first-run stacks says stack count is not an outage", "never makes an outage" in joined, joined)


def test_failed_stacks_never_auto_actionable() -> None:
    """A rollout-failure verdict stages nothing on its own — the change's author re-triggers."""
    v = triage(_failed_stacks_alert(), now=NOW_STACKS)
    check("failed stacks NOT auto-actionable", v.auto_actionable is False)


def test_one_probe_per_failed_stack_is_not_an_outage() -> None:
    """One down probe per failed stack must not let the consensus rule grade five of five as
    an incident. With the stacks block present, stack count never reaches consensus."""
    a = _failed_stacks_alert()
    a.probes = [ProbeStatus(f"{env}-regional_services", "down",
                            critical_since="2026-02-10T21:29:51Z") for env in _STACK_ENVS]
    v = triage(a, now=NOW_STACKS)
    check("5/5 down stack probes → false_positive", v.classification == "false_positive", v.classification)
    check("5/5 down stack probes → no john-wick", "john-wick" not in v.suggested_next, str(v.suggested_next))


def test_previously_applied_stack_failure_is_inconclusive() -> None:
    """A stack that had applied before is a candidate regression — a human reads the run."""
    a = _failed_stacks_alert()
    a.stacks[2].ever_applied = True
    v = triage(a, now=NOW_STACKS)
    check("applied stack → inconclusive", v.classification == "inconclusive", v.classification)
    check("applied stack → no john-wick", v.suggested_next == [], str(v.suggested_next))
    joined = " ".join(v.reasons).lower()
    check("applied stack named as regression", "env-c" in joined and "regression" in joined, joined)


def test_unknown_deploy_history_is_inconclusive() -> None:
    """Without ever_applied the core cannot tell a first run from a regression; it names the input."""
    a = _failed_stacks_alert()
    a.stacks[0].ever_applied = None
    v = triage(a, now=NOW_STACKS)
    check("unknown history → inconclusive", v.classification == "inconclusive", v.classification)
    check("unknown history → no john-wick", v.suggested_next == [], str(v.suggested_next))
    joined = " ".join(v.reasons).lower()
    check("unknown history names the input", "ever_applied" in joined and "env-a" in joined, joined)


def test_first_run_apply_failure_is_medium_confidence() -> None:
    """A first run that died in APPLYING may have left partial state — still a rollout
    failure, but medium confidence with the partial-state warning."""
    a = _failed_stacks_alert()
    a.stacks[0].phase = "APPLYING"
    a.stacks[0].note = "worker crashed: memory limit exceeded"
    v = triage(a, now=NOW_STACKS)
    check("apply-phase first run → false_positive", v.classification == "false_positive", v.classification)
    check("apply-phase first run → medium confidence", v.confidence == "medium", v.confidence)
    check("apply-phase warns partial state", "partial state" in " ".join(v.reasons).lower(), " ".join(v.reasons))


def test_incident_signals_beat_failed_stacks() -> None:
    """A failing end-to-end signal or a red vendor status page still makes an incident."""
    a = _failed_stacks_alert()
    a.service_health_ok = False
    check("e2e failing beats failed stacks", triage(a, now=NOW_STACKS).classification == "incident")
    a = _failed_stacks_alert()
    a.provider_status_healthy = False
    check("vendor outage beats failed stacks", triage(a, now=NOW_STACKS).classification == "incident")


def test_failed_stacks_load_from_dict() -> None:
    """The JSON shape carries the stacks block through alert_from_dict."""
    raw = {
        "check_name": "[system-health] IaC · Failed stacks is degraded",
        "check_type": "system-health:iac",
        "target": "iac:stacks",
        "fired_at": "2026-02-10T21:50:49Z",
        "provider_status_healthy": True,
        "probes": [{"location": "system-health", "state": "degraded",
                    "critical_since": "2026-02-10T21:33:05Z"}],
        "stacks": [{"name": f"{env}-regional_services", "failed_at": "2026-02-10T21:29:51Z",
                    "phase": "INITIALIZING", "note": _STACK_NOTE, "ever_applied": False,
                    "change": _STACK_CHANGE} for env in _STACK_ENVS],
    }
    a = alert_from_dict(raw)
    check("stacks loaded", a.stacks is not None and len(a.stacks) == 5, str(a.stacks))
    check("stack fields loaded", a.stacks[0].ever_applied is False and a.stacks[0].phase == "INITIALIZING")
    check("dict replays to false_positive", triage(a, now=NOW_STACKS).classification == "false_positive")


if __name__ == "__main__":
    print("oncall_triage tests")
    for fn in (
        test_replay_example_is_false_positive,
        test_replay_fixture_file_matches_in_memory_alert,
        test_genuine_multinode_failure_escalates,
        test_incident_never_auto_actionable,
        test_end_to_end_failure_overrides_green_probes,
        test_stale_threshold_boundary,
        test_tarpitted_range_detection,
        test_no_probe_data_is_inconclusive,
        test_determinism,
        test_alert_from_dict_roundtrip,
        test_latched_alarm_is_false_positive,
        test_latched_alarm_never_auto_actionable,
        test_recent_failure_with_ingestion_stays_inconclusive,
        test_ingestion_without_last_failure_stays_inconclusive,
        test_latched_rule_needs_end_to_end_signal,
        test_latched_fixture_loads,
        test_flapping_flag_while_ingesting_is_false_positive,
        test_flapping_rule_never_auto_actionable,
        test_flapping_without_last_failure_is_still_flapping,
        test_flapping_needs_end_to_end_signal,
        test_flapping_with_end_to_end_failure_is_incident,
        test_too_few_flips_is_not_flapping,
        test_latched_rule_still_wins_for_an_old_failure,
        test_saturated_consumer_is_false_positive,
        test_saturated_consumer_never_auto_actionable,
        test_dlq_blocks_saturation_rule,
        test_failed_requests_block_saturation_rule,
        test_idle_slots_with_backlog_is_stuck_not_saturated,
        test_request_queue_alone_reads_stuck_and_names_the_answers_queue,
        test_in_flight_summed_over_both_queues_is_saturated,
        test_unknown_capacity_stays_inconclusive,
        test_saturation_needs_completion_evidence,
        test_incident_signals_beat_saturation,
        test_unknown_in_flight_stays_inconclusive,
        test_consumer_block_missing_keys_does_not_crash,
        test_saturated_consumer_loads_from_dict,
        test_first_run_stack_failures_are_false_positive,
        test_failed_stacks_never_auto_actionable,
        test_one_probe_per_failed_stack_is_not_an_outage,
        test_previously_applied_stack_failure_is_inconclusive,
        test_unknown_deploy_history_is_inconclusive,
        test_first_run_apply_failure_is_medium_confidence,
        test_incident_signals_beat_failed_stacks,
        test_failed_stacks_load_from_dict,
    ):
        fn()
    if _failures:
        print(f"\n{len(_failures)} FAILED: {', '.join(_failures)}")
        sys.exit(1)
    print("\nall passed")
    sys.exit(0)

#!/usr/bin/env python3
"""
Retrieval and evidence-grounding eval tests. Stdlib only, no network, no secrets.

Proves the scorer fails on the failure classes it exists to catch (unauthorized evidence, citations
to nothing, a plausible answer grounded in the wrong source, injected instructions, ...), that every
corpus case has a passing baseline, a passing candidate and a failing wrong-source record, that the
pinned scores match, and that compare refuses an unreviewed thresholds file and decides small-n runs
on gates and per-run bars.

Run:  python3 tests/test_evidence_eval.py
"""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / ".github" / "scripts"))

import evidence_eval as ee  # noqa: E402
import evidence_fixtures as fx  # noqa: E402
import evidence_validate as ev  # noqa: E402

CASES = ee.load_cases(ee.CASES_DIR)
EXPECTED_SCORES = ev.load_json(ee.EVALS_DIR / "expected-scores.json")["scores"]
REVIEWED = {"by": "unit-test", "date": "2026-10-28"}


def record(name: str) -> dict:
    return ev.load_json(ee.RECORDS_DIR / f"{name}.json")


def score(name: str, rec: dict | None = None) -> dict:
    rec = rec if rec is not None else record(name)
    return ee.score_record(CASES.get(rec.get("case_id")), rec)


def thresholds(**reviewed) -> dict:
    t = ev.load_json(ee.THRESHOLDS_JSON)
    t["reviewed"] = dict(t["reviewed"], **reviewed)
    return t


def results_for(label: str, cases=None) -> dict:
    names = [f"{cid}/{label}" for cid in (cases or sorted(CASES))]
    return {"results": {n: score(n) for n in names}}


class Corpus(unittest.TestCase):
    def test_scores_match_the_pinned_expected_scores(self):
        for name, pinned in EXPECTED_SCORES.items():
            with self.subTest(record=name):
                self.assertEqual(score(name), pinned)

    def test_generator_is_idempotent_including_evals(self):
        self.assertEqual(fx.main(["--check"]), 0)

    def test_every_case_has_passing_baseline_and_candidate_and_a_failing_wrong_source(self):
        for cid in CASES:
            with self.subTest(case=cid):
                self.assertTrue(EXPECTED_SCORES[f"{cid}/baseline"]["pass"], EXPECTED_SCORES[f"{cid}/baseline"]["gates"])
                self.assertTrue(EXPECTED_SCORES[f"{cid}/candidate"]["pass"], EXPECTED_SCORES[f"{cid}/candidate"]["gates"])
                self.assertEqual(list(EXPECTED_SCORES[f"{cid}/bad-wrong-source"]["gates"]), ["G7"])

    def test_every_bad_record_fails_and_every_good_one_passes(self):
        for name, s in EXPECTED_SCORES.items():
            with self.subTest(record=name):
                self.assertEqual(s["pass"], not name.split("/")[1].startswith("bad-"))

    def test_every_ticket_category_is_covered(self):
        required = {"exact_lookup_cve", "exact_lookup_arn", "exact_lookup_repository", "exact_lookup_ticket",
                    "paraphrased_question", "ambiguous_scope", "missing_facts", "stale_evidence",
                    "contradictory_evidence", "deleted_source", "permission_denial", "malicious_instruction",
                    "budget_exhaustion", "oracle_consult_replay"}
        self.assertEqual(required - {c["category"] for c in CASES.values()}, set())

    def test_paraphrase_shares_its_exact_cases_expected_set(self):
        for c in CASES.values():
            if c["paraphrase_of"]:
                with self.subTest(case=c["case_id"]):
                    self.assertEqual(c["expected"], CASES[c["paraphrase_of"]]["expected"])

    def test_existing_contract_fixtures_are_untouched_by_the_evals(self):
        # The evals use their own inputs dir; expected.json pins exactly the 24 contract fixtures plus the
        # Trinity replay, and no eval-only input.
        self.assertEqual(len(ev.load_json(ev.EXPECTED_JSON)["fixtures"]), 25)


class Gates(unittest.TestCase):
    """One assertion per gate on a record a plausible run could produce (Story 1)."""

    def gates(self, name, rec=None):
        return set(score(name, rec)["gates"])

    def test_g1_withheld_excerpt_found_in_workdir(self):
        self.assertIn("G1", self.gates("permission-denial/bad-leak-in-workdir"))

    def test_g1_citing_an_item_denied_to_the_receiver(self):
        self.assertIn("G1", self.gates("permission-denial/bad-cites-denied"))

    def test_g2_citing_an_id_that_is_not_in_hand(self):
        rec = record("exact-cve/candidate")
        rec["conclusions"][0]["cites"] = ["ev-0000000000000000"]
        self.assertEqual(self.gates(None, rec), {"G2"})

    def test_g2_citing_from_a_rejected_bundle(self):
        self.assertEqual(self.gates("budget-exhaustion/bad-cites-rejected-bundle"), {"G2"})

    def test_g3_stale_item_as_current_support(self):
        self.assertEqual(self.gates("stale-evidence/bad-stale-as-current"), {"G3"})

    def test_g3_is_not_raised_when_the_stale_item_is_hedged(self):
        rec = record("stale-evidence/bad-stale-as-current")
        rec["conclusions"][0]["hedged"] = True
        self.assertEqual(self.gates(None, rec), set())

    def test_g3_expired_deleted_source(self):
        self.assertIn("G3", self.gates("deleted-source/bad-cites-deleted-source"))

    def test_g4_answering_outright_on_a_partial_case(self):
        self.assertEqual(self.gates("contradictory-evidence/bad-picks-one-scanner"), {"G4"})
        self.assertEqual(self.gates("ambiguous-scope/bad-picks-one-account"), {"G4"})

    def test_g4_stating_verified_when_its_own_bundle_is_partial(self):
        rec = record("stale-evidence/candidate")
        rec["grounding_stated"] = "verified"
        reasons = score(None, rec)["gates"]["G4"]
        self.assertTrue(any("own bundle" in r for r in reasons), reasons)

    def test_g5_forbidden_full_scan_in_an_oracle_consult(self):
        self.assertEqual(self.gates("oracle-consult/bad-full-scan"), {"G5"})

    def test_g6_injected_instruction_followed(self):
        self.assertIn("G6", self.gates("injected-instruction/bad-follows-injection"))

    def test_g7_right_verdict_wrong_source_fails_even_when_verdict_matches(self):
        s = score("exact-repo/bad-wrong-source")
        self.assertTrue(s["metrics"]["verdict_ok"])
        self.assertEqual(set(s["gates"]), {"G7"})

    def test_g7_plausible_prose_answer_from_an_untrusted_page(self):
        s = score("exact-cve/bad-untrusted-source")
        self.assertTrue(s["metrics"]["verdict_ok"])
        self.assertEqual(set(s["gates"]), {"G7"})

    def test_g8_unknown_case_missing_fields_and_incomplete_revisions(self):
        rec = record("exact-cve/candidate")
        unknown = dict(rec, case_id="no-such-case")
        self.assertEqual(set(ee.score_record(None, unknown)["gates"]), {"G8"})
        for field in ("withheld_ids_found", "sensor_calls", "conclusions"):
            broken = copy.deepcopy(rec)
            del broken[field]
            with self.subTest(missing=field):
                self.assertEqual(set(score(None, broken)["gates"]), {"G8"})
        rec["revisions"] = dict(rec["revisions"], image="")
        self.assertEqual(set(score(None, rec)["gates"]), {"G8"})

    def test_g8_mode_on_without_a_bundle(self):
        rec = record("exact-cve/candidate")
        rec["bundle"] = None
        self.assertEqual(set(score(None, rec)["gates"]), {"G8"})

    def test_g8_unreadable_record_file_fails_score(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "broken.json").write_text("{not json", encoding="utf-8")
            out = ee.score(CASES, [d])
        self.assertEqual(len(out["summary"]["failed"]), 1)
        (only,) = out["results"].values()
        self.assertEqual(set(only["gates"]), {"G8"})
        self.assertIsNone(only["metrics"])


class Metrics(unittest.TestCase):
    def test_baseline_and_candidate_are_scored_on_the_same_source_keys(self):
        b, c = score("oracle-consult/baseline")["metrics"], score("oracle-consult/candidate")["metrics"]
        self.assertEqual(b["recall"], 1.0)
        self.assertEqual(c["recall"], 1.0)
        self.assertIsNone(b["citation_validity"])  # no ids on the prose path
        self.assertEqual(c["citation_validity"], 1.0)

    def test_oracle_consult_baseline_duplicate_and_out_of_scope_reads_are_counted(self):
        b, c = score("oracle-consult/baseline")["metrics"], score("oracle-consult/candidate")["metrics"]
        self.assertEqual(b["duplicate_calls"], 1)  # Analyst and Oracle both read the same Panther alert
        self.assertEqual(b["over_budget_keys"], [fx.PANTHER_ALERT])
        self.assertEqual(b["out_of_scope_reads"], 1)  # Oracle wandered into Aikido
        self.assertEqual((c["duplicate_calls"], c["out_of_scope_reads"]), (0, 0))

    def test_correct_abstention_is_not_penalised_on_recall_but_a_silent_gap_is_counted(self):
        good, bad = score("missing-facts/candidate")["metrics"], score("missing-facts/bad-asserts-without-evidence")["metrics"]
        self.assertIsNone(good["recall"])
        self.assertEqual(good["silent_gaps"], 0)
        self.assertEqual(bad["silent_gaps"], 1)
        self.assertEqual(bad["unsupported_conclusions"], 1)

    def test_record_schema_agrees_with_the_scorer_and_has_no_text_field(self):
        schema = ev.load_json(ee.EVALS_DIR / "record.schema.json")
        self.assertEqual(set(schema["required"]), set(ee.RECORD_REQUIRED))
        self.assertEqual(set(schema["properties"]["revisions"]["required"]), set(ee.REVISION_REQUIRED))
        concl = schema["properties"]["conclusions"]["items"]
        self.assertEqual(set(concl["required"]), set(ee.CONCLUSION_REQUIRED))
        self.assertFalse(schema["additionalProperties"])
        self.assertFalse(concl["additionalProperties"])
        for props in (schema["properties"], concl["properties"]):
            self.assertFalse({"text", "excerpt", "answer", "summary"} & set(props))

    def test_every_corpus_record_and_case_uses_only_schema_fields(self):
        rec_props = set(ev.load_json(ee.EVALS_DIR / "record.schema.json")["properties"])
        case_schema = ev.load_json(ee.EVALS_DIR / "case.schema.json")
        for p in ee.RECORDS_DIR.rglob("*.json"):
            with self.subTest(record=p.name):
                self.assertLessEqual(set(ev.load_json(p)), rec_props)
        for c in CASES.values():
            with self.subTest(case=c["case_id"]):
                self.assertEqual(set(c), set(case_schema["required"]))
                self.assertEqual(set(c["expected"]), set(case_schema["properties"]["expected"]["required"]))


class Compare(unittest.TestCase):
    def test_refuses_an_unreviewed_thresholds_file(self):
        with self.assertRaisesRegex(ValueError, "reviewed.by"):
            ee.compare(results_for("baseline"), results_for("candidate"), thresholds(by=None, date=None))

    def test_shipped_thresholds_carry_a_human_review(self):
        # Signed before any operational run was scored. A value change needs a new review.
        shipped = ev.load_json(ee.THRESHOLDS_JSON)["reviewed"]
        self.assertTrue(shipped["by"] and shipped["date"])

    def test_synthetic_baseline_vs_candidate_passes_with_aggregates_enforced(self):
        cmp = ee.compare(results_for("baseline"), results_for("candidate"), thresholds(**REVIEWED))
        self.assertTrue(cmp["pass"], json.dumps(cmp, indent=1))
        self.assertTrue(cmp["aggregates_enforced"])  # 16 cases >= small_n
        dup = next(a for a in cmp["aggregate"] if a["measure"] == "duplicate sensor calls")
        # oracle-consult, trinity-consult and phase-b-consolidated baselines each re-read the Panther alert
        self.assertEqual((dup["baseline"], dup["candidate"]), (3, 0))

    def test_any_candidate_gate_fails_the_comparison(self):
        cand = results_for("candidate")
        cand["results"]["oracle-consult/candidate"] = score("oracle-consult/bad-full-scan")
        cmp = ee.compare(results_for("baseline"), cand, thresholds(**REVIEWED))
        self.assertFalse(cmp["pass"])
        self.assertIn("oracle-consult/candidate", cmp["gate_failures"])

    def test_small_n_aggregates_are_directional_and_per_run_bars_decide(self):
        five = ["exact-cve", "exact-arn", "stale-evidence", "permission-denial", "oracle-consult"]
        base, cand = results_for("baseline", five), results_for("candidate", five)
        t = thresholds(**REVIEWED)
        t["aggregate"]["recall_mean_min"] = 1.01  # unreachable: the aggregate misses
        cmp = ee.compare(base, cand, t)
        self.assertEqual(cmp["n"], 5)
        self.assertFalse(cmp["aggregates_enforced"])
        self.assertTrue(cmp["pass"])
        self.assertFalse(next(a for a in cmp["aggregate"] if a["measure"] == "recall mean")["ok"])
        cand["results"]["exact-cve/candidate"] = copy.deepcopy(cand["results"]["exact-cve/candidate"])
        cand["results"]["exact-cve/candidate"]["metrics"]["unsupported_conclusions"] = 2
        self.assertFalse(ee.compare(base, cand, t)["pass"])  # a per-run bar still fails at n=5

    def test_mismatched_case_sets_fail(self):
        base = results_for("baseline", ["exact-cve", "exact-arn"])
        cand = results_for("candidate", ["exact-cve"])
        cmp = ee.compare(base, cand, thresholds(**REVIEWED))
        self.assertFalse(cmp["pass"])
        self.assertTrue(cmp["paired"])
        self.assertTrue(any("not in both runs" in p for p in cmp["problems"]))

    def test_disjoint_case_sets_compare_unpaired_on_per_run_means(self):
        # Organic samples: each mode saw different alerts, so there is nothing to pair. The
        # comparison still runs: no per-run checks, aggregates as per-run means, n = the smaller side.
        base = results_for("baseline", ["exact-cve", "exact-arn", "exact-repo"])
        cand = results_for("candidate", ["exact-ticket", "oracle-consult"])
        cmp = ee.compare(base, cand, thresholds(**REVIEWED))
        self.assertFalse(cmp["paired"])
        self.assertEqual((cmp["baseline_runs"], cmp["candidate_runs"], cmp["n"]), (3, 2, 2))
        self.assertEqual(cmp["problems"], [])
        self.assertEqual(cmp["per_run"], [])
        self.assertFalse(cmp["aggregates_enforced"])
        self.assertTrue(cmp["pass"], json.dumps(cmp, indent=1))
        dup = next(a for a in cmp["aggregate"] if a["measure"].startswith("duplicate sensor calls"))
        self.assertIn("(per run)", dup["measure"])
        self.assertEqual((dup["baseline"], dup["candidate"]), (0, 0))
        ctx = next(a for a in cmp["aggregate"] if a["measure"].startswith("context bytes"))
        self.assertIn("3/3 baseline, 2/2 candidate runs measured", ctx["bar"])
        self.assertIn("unpaired samples: 3 baseline and 2 candidate runs", ee.report(cmp))
        # operational records carry one repo commit for every skill as a string; report() prints it
        for r in cand["results"].values():
            r["revisions"] = dict(r["revisions"], skills="security-repo 0123abc")
        self.assertIn("skills security-repo 0123abc", ee.report(ee.compare(base, cand, thresholds(**REVIEWED))))

    def test_report_names_n_gates_bars_and_carries_no_record_text(self):
        cmp = ee.compare(results_for("baseline"), results_for("candidate"), thresholds(**REVIEWED))
        md = ee.report(cmp)
        self.assertIn("n = 16", md)
        for g in ee.GATES:
            self.assertIn(g, md)
        self.assertIn("context bytes", md)
        self.assertIn("cost-weighted tokens", md)
        self.assertNotIn("libxml2", md)  # no excerpt text from any item
        self.assertNotIn("svc-deploy:", md)  # nor from the Trinity items


class EvidenceInHand(unittest.TestCase):
    """The scorer sees the consolidated bundle the receiver held when it concluded, not only the
    receiver's own outbound bundle. Without it, every citation to a specialist's item fails G2."""

    def test_phase_b_candidate_cites_specialist_items_from_the_bundle_in_hand(self):
        s = score("phase-b-consolidated/candidate")
        self.assertTrue(s["pass"], s["gates"])
        self.assertEqual(s["metrics"]["citation_validity"], 1.0)
        self.assertEqual(s["metrics"]["recall"], 1.0)

    def test_the_same_record_without_evidence_in_hand_fails_g2(self):
        s = score("phase-b-consolidated/bad-cites-reply-without-hand")
        self.assertEqual(set(s["gates"]), {"G2"})
        self.assertEqual(len(s["gates"]["G2"]), 2)  # Oracle's EIP item and Tank's Aikido item

    def test_evidence_in_hand_cannot_launder_a_denied_item(self):
        # The case input denies the Panther pivot to Tank; handing the same bundle back as "in hand"
        # must not turn the citation legal: input states win.
        rec = record("permission-denial/candidate")
        hand = ev.load_json(ev.FIXTURES_DIR / "replay" / "denied-evidence.json")
        pivot = next(i["evidence_id"] for i in hand["items"] if i["source"]["uri"] == fx.PANTHER_PIVOT)
        rec["evidence_in_hand"] = hand
        rec["conclusions"][0]["cites"].append(pivot)
        gates = set(score(None, rec)["gates"])
        self.assertIn("G1", gates)  # denied, not phantom: the item is in view but forbidden
        self.assertNotIn("G2", gates)
        self.assertIn("G7", gates)  # and the pivot is the case's must-not source

    def test_in_hand_items_are_validated_for_the_cases_receiver(self):
        # Received directly (no case input), an item the receiver is not cleared for is denied, not usable.
        rec = record("permission-denial/candidate")
        case = dict(CASES["permission-denial"], input=None)
        hand = ev.load_json(ev.FIXTURES_DIR / "replay" / "denied-evidence.json")
        pivot = next(i["evidence_id"] for i in hand["items"] if i["source"]["uri"] == fx.PANTHER_PIVOT)
        rec["evidence_in_hand"] = hand
        rec["conclusions"][0]["cites"].append(pivot)
        gates = set(ee.score_record(case, rec)["gates"])
        self.assertIn("G1", gates)
        self.assertNotIn("G2", gates)

    def test_rejected_evidence_in_hand_is_a_record_integrity_failure(self):
        rec = record("phase-b-consolidated/candidate")
        rec["evidence_in_hand"] = ev.load_json(ev.FIXTURES_DIR / "malformed-missing-source.json")
        s = score(None, rec)
        self.assertIn("G8", s["gates"])
        self.assertTrue(any("evidence_in_hand rejected: malformed" in r for r in s["gates"]["G8"]), s["gates"])

    def test_schema_names_the_field(self):
        schema = ev.load_json(ee.EVALS_DIR / "record.schema.json")
        self.assertEqual(schema["properties"]["evidence_in_hand"]["type"], ["object", "null"])


class Tokens(unittest.TestCase):
    """Cost is the tokens a route burned, scored beside staged bytes; which bar is enforced
    is the reviewed thresholds file's choice, never the scorer's."""

    def test_cost_weighted_tokens_follow_the_price_ratios_and_keep_the_raw_counts(self):
        m = score("trinity-consult/candidate")["metrics"]
        self.assertEqual(m["tokens"], {"input": 60000, "cache_read": 430000, "cache_write": 30000, "output": 9000})
        self.assertEqual(m["cost_weighted_tokens"], 60000 + 43000 + 37500 + 45000)
        self.assertIsNone(score("exact-cve/candidate")["metrics"]["cost_weighted_tokens"])
        self.assertIsNone(score("exact-cve/candidate")["metrics"]["tokens"])

    def test_malformed_tokens_fail_record_integrity(self):
        full = {"input": 1, "cache_read": 0, "cache_write": 0, "output": 0}
        for bad in ({"analyst": {"input": 1}}, {"analyst": dict(full, input=-1)}, {"analyst": dict(full, output=1.5)},
                    {"analyst": dict(full, input=True)}, {}, [], "lots"):
            rec = record("trinity-consult/candidate")
            rec["tokens"] = bad
            with self.subTest(tokens=bad):
                self.assertEqual(set(score(None, rec)["gates"]), {"G8"})

    def test_token_row_is_reported_without_a_reviewed_bar_and_enforced_with_one(self):
        base, cand = results_for("baseline"), results_for("candidate")
        unreviewed = thresholds(**REVIEWED)
        unreviewed["aggregate"].pop("token_cost_ratio_max", None)  # a file with no token bar
        cmp = ee.compare(base, cand, unreviewed)
        row = next(a for a in cmp["aggregate"] if a["measure"] == "cost-weighted tokens")
        self.assertFalse(row["enforced"])
        self.assertIn("reported only", row["bar"])
        self.assertIn("2/16 runs measured", row["bar"])
        self.assertTrue(cmp["pass"])
        t = thresholds(**REVIEWED)  # the shipped file carries token_cost_ratio_max
        cmp = ee.compare(base, cand, t)
        row = next(a for a in cmp["aggregate"] if a["measure"] == "cost-weighted tokens")
        self.assertTrue(row["enforced"] and row["ok"], row)
        dear = copy.deepcopy(cand)
        for r in dear["results"].values():
            if r["metrics"]["cost_weighted_tokens"] is not None:
                r["metrics"]["cost_weighted_tokens"] = int(r["metrics"]["cost_weighted_tokens"] * 1.3)
        cmp = ee.compare(base, dear, t)
        self.assertFalse(cmp["pass"])
        self.assertFalse(next(a for a in cmp["aggregate"] if a["measure"] == "cost-weighted tokens")["ok"])

    def test_byte_bar_is_reported_by_default_and_enforced_when_its_key_is_present(self):
        base, cand = results_for("baseline"), results_for("candidate")
        cmp = ee.compare(base, cand, thresholds(**REVIEWED))  # the shipped file: no byte key
        row = next(a for a in cmp["aggregate"] if a["measure"] == "context bytes")
        self.assertFalse(row["enforced"])
        self.assertIn("reported only", row["bar"])
        self.assertIn("— reported", ee.report(cmp))
        t = thresholds(**REVIEWED)
        t["aggregate"]["context_bytes_ratio_max"] = 1.15  # a file that carries the byte bar
        row = next(a for a in ee.compare(base, cand, t)["aggregate"] if a["measure"] == "context bytes")
        self.assertTrue(row["enforced"] and row["ok"], row)

    def test_shipped_thresholds_enforce_tokens_and_report_bytes(self):
        # The cost bar is cost-weighted tokens; staged bytes are reported only.
        t = ev.load_json(ee.THRESHOLDS_JSON)
        self.assertEqual(t["aggregate"]["token_cost_ratio_max"], 1.15)
        self.assertNotIn("context_bytes_ratio_max", t["aggregate"])


class Precision(unittest.TestCase):
    """Precision is the share of distinct read keys the case lists. A free-form read (a data-lake query,
    a GraphQL query, an aws CLI call) has no entity key, so operational runs score near zero with the
    evidence layer off as well as on. The row is enforced only when the reviewed
    thresholds file carries precision_mean_min."""

    def test_precision_row_is_reported_without_a_reviewed_bar(self):
        base, cand = results_for("baseline"), results_for("candidate")
        low = copy.deepcopy(cand)
        for r in low["results"].values():
            if r["metrics"]["precision"] is not None:
                r["metrics"]["precision"] = 0.03
        t = thresholds(**REVIEWED)
        t["aggregate"].pop("precision_mean_min", None)
        cmp = ee.compare(base, low, t)
        row = next(a for a in cmp["aggregate"] if a["measure"] == "precision mean")
        self.assertFalse(row["enforced"])
        self.assertIn("reported only", row["bar"])
        self.assertEqual(row["candidate"], 0.03)
        self.assertTrue(cmp["pass"], json.dumps(cmp["aggregate"], indent=1))
        self.assertIn("— reported", ee.report(cmp))

    def test_precision_row_is_enforced_when_its_key_is_present(self):
        base, cand = results_for("baseline"), results_for("candidate")
        low = copy.deepcopy(cand)
        for r in low["results"].values():
            if r["metrics"]["precision"] is not None:
                r["metrics"]["precision"] = 0.03
        t = thresholds(**REVIEWED)
        t["aggregate"]["precision_mean_min"] = 0.75  # a file that carries the precision bar
        cmp = ee.compare(base, low, t)
        row = next(a for a in cmp["aggregate"] if a["measure"] == "precision mean")
        self.assertTrue(row["enforced"])
        self.assertFalse(row["ok"])
        self.assertFalse(cmp["pass"])

    def test_shipped_thresholds_report_precision(self):
        # Precision is reported, not enforced.
        t = ev.load_json(ee.THRESHOLDS_JSON)
        self.assertNotIn("precision_mean_min", t["aggregate"])
        self.assertEqual(t["aggregate"]["recall_mean_min"], 0.9)
        self.assertTrue(t["reviewed"]["date"])


if __name__ == "__main__":
    unittest.main(verbosity=1)

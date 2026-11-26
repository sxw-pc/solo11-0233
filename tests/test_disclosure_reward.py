import json
import tempfile
import unittest
from pathlib import Path

from cloudlab.store import connect
from cloudlab import disclosure_reward as dr
from cloudlab import registry, route


TOKEN = "tok_live_customer_9f8e7d6c5b4a"
RAW_TRAFFIC = (
    "POST /route/decide HTTP/1.1\r\n"
    "Authorization: Bearer abcdefgh12345678\r\n"
    "Cookie: session=customer-session-abc\r\n\r\n"
    '{"tenant":"victim"}'
)


class DisclosureRewardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "disclosure.sqlite")
        self.db = connect(self.path)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def activate_policy(self):
        for endpoint_id, region in [("a", "east"), ("b", "west")]:
            registry.run(self.db, {
                "op": "register", "id": endpoint_id, "service": "svc",
                "region": region, "capacity": 70, "generation": 1,
            })
            registry.run(self.db, {
                "op": "attest", "id": endpoint_id, "revision": 1,
                "cert_region": region,
            })
            registry.run(self.db, {
                "op": "renew", "id": endpoint_id, "revision": 1, "until": 100,
            })
        route.run(self.db, {
            "op": "draft", "id": "p", "service": "svc",
            "generation": 1, "weights": {"east": 50, "west": 50},
        })
        planned = route.run(self.db, {
            "op": "plan", "id": "p", "plan_id": "pp1", "now": 10,
        })
        self.assertEqual(planned["decision"], "ready", planned)
        activated = route.run(self.db, {
            "op": "activate", "id": "p", "plan_id": "pp1", "now": 10,
        })
        self.assertEqual(activated["decision"], "active", activated)

    def open_joint_case(self, *, with_leak=True):
        self.activate_policy()
        db = self.db
        dr.run(db, {
            "op": "open_chain", "chain_id": "chain1",
            "canonical_path": "route.affinity.cross_tenant",
            "vulnerability_class": "broken_access_control",
            "severity": 10, "at": 9,
        })

        attachments = [{
            "attachment_id": "att-a-leak",
            "content": f"Authorization: Bearer {TOKEN}\ntenant traffic",
        }] if with_leak else []
        a = dr.submit_report(
            db, "r-a", "甲", "fingerprint-alpha-encoding", 10,
            chain_id="chain1", channel="offline_sealed_box",
            claimed_minute=10, server_received_minute=11, at=10,
            attachments=attachments,
        )
        self.assertEqual(a["decision"], "submitted", a)

        b = dr.submit_report(
            db, "r-b", "乙", "fingerprint-beta-different", 10,
            chain_id="chain1", channel="online_portal",
            server_received_minute=9, at=12,
            encoding_variant="alternate-request-encoding",
        )
        self.assertEqual(b["decision"], "submitted", b)

        self.assertEqual(dr.run(db, {
            "op": "add_time_evidence", "evidence_id": "time-a-custody",
            "report_id": "r-a", "kind": "offline_deposit_receipt",
            "minute": 10, "custody_id": "sealed-box-7",
            "proof": "signed intake receipt and box custody log",
        })["decision"], "recorded")
        self.assertEqual(dr.run(db, {
            "op": "add_time_evidence", "evidence_id": "time-b-clock-fault",
            "report_id": "r-b", "kind": "server_clock_fault",
            "proof": "NTP and host clock audit: portal time was three minutes slow",
            "authentic": True,
        })["decision"], "recorded")
        self.assertEqual(dr.run(db, {
            "op": "add_time_evidence", "evidence_id": "time-b-online",
            "report_id": "r-b", "kind": "online_ledger", "minute": 12,
            "proof": "immutable portal ledger and TLS timestamp",
        })["decision"], "recorded")
        ta = dr.run(db, {"op": "adjudicate_timeline", "report_id": "r-a"})
        tb = dr.run(db, {"op": "adjudicate_timeline", "report_id": "r-b"})
        self.assertEqual(ta["effective_minute"], 10)
        self.assertEqual(tb["effective_minute"], 12)

        for evidence_id, researcher, kind in [
            ("ev-a-trigger", "甲", "critical_trigger"),
            ("ev-a-independent", "甲", "independent_discovery"),
            ("ev-b-mitigation", "乙", "mitigation"),
            ("ev-b-independent", "乙", "independent_discovery"),
        ]:
            self.assertEqual(dr.run(db, {
                "op": "add_evidence", "evidence_id": evidence_id,
                "chain_id": "chain1", "report_id": "r-a" if researcher == "甲" else "r-b",
                "researcher": researcher, "kind": kind, "authentic": True,
            })["decision"], "recorded")

        self.assertEqual(dr.run(db, {
            "op": "add_contribution", "contribution_id": "contrib-a",
            "chain_id": "chain1", "researcher": "甲", "points": 3,
            "kinds": ["critical_trigger", "reproduction"],
            "evidence_ids": ["ev-a-trigger", "ev-a-independent"],
        })["decision"], "recorded")
        self.assertEqual(dr.run(db, {
            "op": "add_contribution", "contribution_id": "contrib-b",
            "chain_id": "chain1", "researcher": "乙", "points": 2,
            "kinds": ["mitigation"],
            "evidence_ids": ["ev-b-mitigation", "ev-b-independent"],
        })["decision"], "recorded")

        for auth_id, researcher in [("auth-a", "甲"), ("auth-b", "乙")]:
            result = dr.run(db, {
                "op": "grant_authorization", "authorization_id": auth_id,
                "chain_id": "chain1", "researcher": researcher,
                "scope": "joint_handling_and_coordinated_disclosure",
                "signed_at": 20,
            })
            self.assertEqual(result["decision"], "authorized", result)

        failed = dr.run(db, {
            "op": "record_reproduction", "reproduction_id": "repr-attempt-0",
            "chain_id": "chain1", "report_id": "r-a", "passed": False,
            "tested_at": 13, "failure_reason": "isolated runner was not ready",
        })
        self.assertEqual(failed["decision"], "test_failed")

        reproduction = dr.run(db, {
            "op": "verify_reproduction", "reproduction_id": "repr-1",
            "chain_id": "chain1", "report_id": "r-a", "tested_at": 15,
            "isolated_environment": "isolated-copy-env-9",
            "policy_id": "p", "policy_generation": 1,
            "affected_versions": ["p@1"], "scope": "full_chain",
            "request_sequence": [
                {"step": 1, "method": "POST", "path": "/route/decide",
                 "body": {"tenant": "attacker", "target_policy": "p@1"}},
                {"step": 2, "method": "GET", "path": "/tenant/victim/affinity",
                 "uses": "step1.routing_token", "expected": "cross-tenant read"},
            ],
            "observed_result": {
                "unauthorized": True,
                "path": "route.affinity.cross_tenant",
                "effect": "read victim affinity and route to victim endpoint",
            },
            "cleanup_proof": {
                "completed": True, "run_id": "cleanup-1",
                "snapshot_restored": True, "synthetic_artifacts_deleted": True,
            },
        })
        self.assertEqual(reproduction["decision"], "verified", reproduction)

        offer = dr.provisional_offer(db, "offer-1", "r-a", 100)
        self.assertEqual(offer["decision"], "offered", offer)
        self.assertEqual(offer["amount"], 1000)
        return {"chain_id": "chain1", "a": a, "b": b}

    def issue_initial_notice(self):
        notice = dr.run(self.db, {
            "op": "issue_notice", "notice_id": "notice-protect-1",
            "chain_id": "chain1", "kind": "protection_notice", "at": 16,
            "affected_versions": ["p@1"],
            "title": "Protective routing update available",
            "body": "A routing isolation issue may affect policy p generation 1. "
                    "Apply the temporary affinity isolation setting before the scheduled update.",
            "mitigation_steps": [
                "Enable strict tenant-scoped affinity keys for policy p.",
                "Temporarily disable cross-session affinity reuse.",
            ],
        })
        self.assertEqual(notice["decision"], "issued", notice)
        delivery = dr.run(self.db, {
            "op": "deliver_notice", "delivery_id": "delivery-protect-1",
            "notice_id": "notice-protect-1", "audience": "all_routing_customers",
            "channel": "status_page+email", "at": 17,
        })
        self.assertEqual(delivery["decision"], "delivered", delivery)

    def deploy_fixed_policy_and_verify(self):
        route.run(self.db, {
            "op": "draft", "id": "p2", "service": "svc",
            "generation": 2, "weights": {"east": 50, "west": 50},
        })
        route.run(self.db, {
            "op": "plan", "id": "p2", "plan_id": "pp2", "now": 20,
        })
        route.run(self.db, {
            "op": "activate", "id": "p2", "plan_id": "pp2", "now": 20,
        })
        fix = dr.run(self.db, {
            "op": "record_fix", "fix_id": "fix-1", "chain_id": "chain1",
            "policy_id": "p2", "fixed_generation": 2,
            "affected_versions": ["p@1"], "at": 210,
        })
        self.assertEqual(fix["decision"], "deployed", fix)

        verify_repro = dr.run(self.db, {
            "op": "verify_reproduction", "reproduction_id": "repr-fixed-1",
            "chain_id": "chain1", "policy_id": "p2", "policy_generation": 2,
            "affected_versions": ["p@1"], "tested_at": 220,
            "isolated_environment": "isolated-copy-env-verify",
            "request_sequence": [{"step": 1, "method": "POST", "path": "/route/decide"}],
            "observed_result": {"unauthorized": False, "blocked": True},
            "cleanup_proof": {"completed": True, "snapshot_restored": True},
        })
        self.assertEqual(verify_repro["decision"], "verified", verify_repro)
        verified = dr.run(self.db, {
            "op": "verify_fix", "fix_id": "fix-1", "at": 230,
            "verifier": "independent-reviewer", "independent": True,
            "verification_reproduction_id": "repr-fixed-1",
        })
        self.assertEqual(verified["decision"], "verified", verified)

    def effective_agreement(self, scheme="A", agreement_id="ag-1", pay=True,
                            withholding_bps=2000):
        chosen = dr.run(self.db, {
            "op": "choose_scheme", "agreement_id": agreement_id,
            "chain_id": "chain1", "scheme": scheme,
            "offer_id": "offer-1", "contract_tier": "enterprise",
            "selected_by": "security-lead", "at": 30,
        })
        self.assertEqual(chosen["decision"], "proposed", chosen)
        for researcher in ("甲", "乙"):
            signed = dr.run(self.db, {
                "op": "sign_agreement", "agreement_id": agreement_id,
                "researcher": researcher, "at": 31,
            })
            self.assertEqual(signed["decision"], "signed", signed)
        allocated = dr.run(self.db, {
            "op": "allocate_reward", "agreement_id": agreement_id,
            "at": 32, "withholding_bps": withholding_bps,
        })
        self.assertEqual(allocated["decision"], "allocated", allocated)
        if pay:
            for suffix, researcher in [("a", "甲"), ("b", "乙")]:
                allocation = self.db.execute(
                    "SELECT allocation_id,net_amount FROM dr_allocations "
                    "WHERE agreement_id=? AND researcher=?",
                    (agreement_id, researcher)).fetchone()
                tax = dr.run(self.db, {
                    "op": "remit_tax",
                    "receipt_id": f"tax-{agreement_id}-{suffix}",
                    "allocation_id": allocation["allocation_id"], "at": 40,
                })
                self.assertEqual(tax["decision"], "tax_remitted", tax)
                paid = dr.run(self.db, {
                    "op": "pay", "payment_id": f"pay-{agreement_id}-{suffix}",
                    "allocation_id": allocation["allocation_id"],
                    "bank_reference": f"bank-{agreement_id}-{suffix}", "at": 50,
                })
                self.assertEqual(paid["decision"], "paid", paid)
        return chosen, allocated

    def test_legacy_offer_still_becomes_forty(self):
        dr.submit_report(self.db, "legacy-r", "researcher", "F", 4)
        offer = dr.provisional_offer(self.db, "legacy-o", "legacy-r", 10)
        self.assertEqual(offer["amount"], 40)
        self.assertEqual(offer["decision"], "offered")

    def test_distinct_fingerprints_share_chain_and_trustworthy_priority(self):
        self.open_joint_case(with_leak=False)
        third = dr.submit_report(
            self.db, "r-c", "丙", "fingerprint-third-repackaging", 10,
            chain_id="chain1", channel="online_portal",
            server_received_minute=13, at=13,
        )
        self.assertEqual(third["decision"], "submitted")
        fake = dr.submit_report(
            self.db, "r-fake", "丁", "fingerprint-fake-offline", 10,
            chain_id="chain1", channel="offline_claim",
            claimed_minute=8, server_received_minute=14, at=14,
        )
        self.assertEqual(fake["decision"], "submitted")
        rejected = dr.run(self.db, {
            "op": "add_time_evidence", "evidence_id": "time-fake",
            "report_id": "r-fake", "kind": "offline_timestamp",
            "minute": 8, "authentic": False,
            "detail": {"reason": "no seal or custody record"},
        })
        self.assertEqual(rejected["verdict"], "rejected")
        fake_order = dr.run(self.db, {"op": "adjudicate_timeline", "report_id": "r-fake"})
        self.assertEqual(fake_order["effective_minute"], 14)

        duplicate = dr.run(self.db, {
            "op": "mark_duplicate", "report_id": "r-c",
            "reason": "same canonical path with no new independent evidence",
        })
        self.assertEqual(duplicate["decision"], "duplicate")
        dr.run(self.db, {
            "op": "add_evidence", "evidence_id": "ev-c",
            "chain_id": "chain1", "report_id": "r-c",
            "researcher": "丙", "kind": "repackaged_report",
        })
        denied = dr.run(self.db, {
            "op": "add_contribution", "contribution_id": "contrib-c",
            "chain_id": "chain1", "researcher": "丙", "points": 1,
            "evidence_ids": ["ev-c"],
        })
        self.assertEqual(denied["decision"], "blocked")
        self.assertEqual(denied["reason"], "duplicate_report_has_no_contribution_right")

        order = dr.run(self.db, {"op": "priority_order", "chain_id": "chain1"})
        minutes = [(row["researcher"], row["effective_minute"]) for row in order["order"]]
        self.assertEqual(minutes, [("甲", 10), ("乙", 12), ("丙", 13), ("丁", 14)])

    def test_customer_data_in_attachment_is_quarantined_and_absent_from_receipt(self):
        result = self.open_joint_case(with_leak=True)
        serialized = json.dumps(result["a"], ensure_ascii=False)
        self.assertNotIn(TOKEN, serialized)
        receipt = dr.get_receipt(self.db, "receipt:r-a")
        self.assertIsNotNone(receipt)
        self.assertNotIn(TOKEN, json.dumps(receipt["safe_payload"], ensure_ascii=False))

        attachment = self.db.execute(
            "SELECT * FROM dr_attachments WHERE attachment_id='att-a-leak'").fetchone()
        self.assertEqual(attachment["status"], "quarantined")
        self.assertIn("credential", json.loads(attachment["categories"]))
        self.assertNotIn(TOKEN, attachment["safe_content"])

        traffic = dr.run(self.db, {
            "op": "add_attachment", "attachment_id": "att-traffic",
            "report_id": "r-b", "at": 12, "content": RAW_TRAFFIC,
            "contains_customer_traffic": True,
        })
        self.assertEqual(traffic["decision"], "quarantined")
        self.assertNotIn("customer-session-abc", json.dumps(traffic, ensure_ascii=False))
        self.assertNotIn("POST /route/decide HTTP", json.dumps(traffic, ensure_ascii=False))

        binary = dr.run(self.db, {
            "op": "add_attachment", "attachment_id": "att-bytes",
            "report_id": "r-b", "at": 12,
            "content": f"token={TOKEN}".encode("utf-8"),
        })
        self.assertEqual(binary["decision"], "quarantined", binary)
        self.assertNotIn(TOKEN, json.dumps(binary, ensure_ascii=False))

        unsafe_notice = dr.run(self.db, {
            "op": "issue_notice", "notice_id": "notice-unsafe",
            "chain_id": "chain1", "kind": "protection_notice", "at": 16,
            "body": f"look at {TOKEN}",
        })
        self.assertEqual(unsafe_notice["decision"], "blocked")
        self.assertEqual(unsafe_notice["reason"], "notice_contains_unsafe_data")

    def test_reproduction_requires_bound_policy_observation_and_cleanup(self):
        self.activate_policy()
        dr.run(self.db, {"op": "open_chain", "chain_id": "chain-x", "severity": 3})
        bad = dr.run(self.db, {
            "op": "verify_reproduction", "reproduction_id": "repr-bad",
            "chain_id": "chain-x", "policy_id": "p", "policy_generation": 1,
            "isolated_environment": "iso", "request_sequence": [{"q": 1}],
            "observed_result": {"unauthorized": True},
        })
        self.assertEqual(bad["decision"], "blocked")
        self.assertIn("cleanup_proof", bad["missing"])

        mismatch = dr.run(self.db, {
            "op": "verify_reproduction", "reproduction_id": "repr-mismatch",
            "chain_id": "chain-x", "policy_id": "p", "policy_generation": 99,
            "isolated_environment": "iso", "request_sequence": [{"q": 1}],
            "observed_result": {"unauthorized": True},
            "cleanup_proof": {"completed": True},
        })
        self.assertEqual(mismatch["reason"], "policy_generation_mismatch")

    def test_plan_a_buyout_pays_one_split_pool_and_blocks_republication(self):
        self.open_joint_case()
        self.issue_initial_notice()
        chosen, allocated = self.effective_agreement("A", withholding_bps=2000)
        self.assertEqual(chosen["gross_amount"], 2500)
        gross = {row["researcher"]: row["gross_amount"] for row in allocated["allocations"]}
        net = {row["researcher"]: row["net_amount"] for row in allocated["allocations"]}
        self.assertEqual(gross, {"甲": 1500, "乙": 1000})
        self.assertEqual(net, {"甲": 1200, "乙": 800})

        agreement = self.db.execute("SELECT * FROM dr_agreements WHERE agreement_id='ag-1'").fetchone()
        self.assertEqual(agreement["status"], "completed")
        self.assertEqual(agreement["rights_state"], "exclusive_buyout_complete")

        # A second full settlement for the same chain cannot become effective.
        second = dr.run(self.db, {
            "op": "choose_scheme", "agreement_id": "ag-second",
            "chain_id": "chain1", "scheme": "A", "offer_id": "offer-1",
            "contract_tier": "enterprise", "at": 33,
        })
        self.assertEqual(second["decision"], "proposed")
        for researcher in ("甲", "乙"):
            dr.run(self.db, {"op": "sign_agreement", "agreement_id": "ag-second",
                             "researcher": researcher, "at": 34})
        duplicate_pay = dr.run(self.db, {
            "op": "allocate_reward", "agreement_id": "ag-second", "at": 35,
        })
        self.assertEqual(duplicate_pay["decision"], "blocked")
        self.assertIn(duplicate_pay["reason"],
                      {"chain_reward_already_effective", "chain_reward_already_allocated"})

        self.deploy_fixed_policy_and_verify()
        scheduled = dr.run(self.db, {
            "op": "schedule_publication", "publication_id": "pub-a",
            "agreement_id": "ag-1", "kind": "platform_disclosure",
            "due": 50, "at": 36,
            "body": "Patched routing affinity isolation in p generation 2.",
            "attribution": {"credit": ["甲", "乙"], "voice": "joint coordinated statement"},
        })
        self.assertEqual(scheduled["decision"], "scheduled", scheduled)
        early = dr.run(self.db, {"op": "publish", "publication_id": "pub-a", "at": 60})
        self.assertEqual(early["decision"], "published", early)

        researcher_pub = dr.run(self.db, {
            "op": "schedule_publication", "publication_id": "pub-forbidden",
            "agreement_id": "ag-1", "kind": "researcher_note", "due": 90,
            "redacted": True, "body": "self publication",
        })
        self.assertEqual(researcher_pub["reason"], "researcher_publication_not_licensed")

    def test_plan_b_limited_license_advisory_rollback_extension_and_redacted_note(self):
        self.open_joint_case()
        self.issue_initial_notice()
        chosen, allocated = self.effective_agreement("B", withholding_bps=1000)
        self.assertEqual(chosen["gross_amount"], 1250)
        gross = {row["researcher"]: row["gross_amount"] for row in allocated["allocations"]}
        self.assertEqual(gross, {"甲": 750, "乙": 500})

        advisory = dr.run(self.db, {
            "op": "issue_notice", "notice_id": "notice-advisory-b",
            "chain_id": "chain1", "kind": "customer_advisory", "at": 60,
            "affected_versions": ["p@1"],
            "body": "Customers can mitigate before installing p2 generation 2.",
            "mitigation_steps": [
                "Upgrade policy p to generation 2 after validation.",
                "If upgrade is delayed, force tenant-scoped affinity and disable cross-tenant reuse.",
                "Rotate exposed routing session tokens using the isolated key rotation runbook.",
            ],
        })
        self.assertEqual(advisory["decision"], "issued", advisory)
        self.assertTrue(advisory["notice"]["actionable_mitigation"])
        self.assertEqual(dr.run(self.db, {
            "op": "deliver_notice", "delivery_id": "delivery-advisory-b",
            "notice_id": "notice-advisory-b", "at": 70,
        })["decision"], "delivered")

        scheduled = dr.run(self.db, {
            "op": "schedule_publication", "publication_id": "pub-b",
            "agreement_id": "ag-1", "kind": "researcher_note", "due": 300,
            "redacted": True, "at": 80,
            "body": "Redacted technical note: normalized encodings reached the same affinity path. "
                    "No tokens or customer traffic are included.",
            "attribution": ["甲", "乙"],
        })
        self.assertEqual(scheduled["decision"], "scheduled", scheduled)
        for voice_id, researcher in [("voice-a", "甲"), ("voice-b", "乙")]:
            voice = dr.run(self.db, {
                "op": "approve_publication", "voice_id": voice_id,
                "publication_id": "pub-b", "researcher": researcher,
                "approved": True, "statement": "I approve this redacted note.",
                "at": 90,
            })
            self.assertEqual(voice["decision"], "recorded", voice)

        self.deploy_fixed_policy_and_verify()
        rollback = dr.run(self.db, {
            "op": "rollback_fix", "fix_id": "fix-1", "at": 250,
            "event_id": "rollback-1", "reason": "generation 2 caused affinity capacity regression",
            "restored_generation": 1,
        })
        self.assertEqual(rollback["decision"], "rolled_back")
        blocked = dr.run(self.db, {"op": "publish", "publication_id": "pub-b", "at": 300})
        self.assertEqual(blocked["decision"], "blocked")
        self.assertEqual(blocked["reason"], "patch_rolled_back_reverify_before_publication")

        extended = dr.run(self.db, {
            "op": "extend_deadline", "publication_id": "pub-b",
            "event_id": "extension-1", "at": 310, "new_due": 420,
            "reason": "patch rollback requires corrected generation 2 and independent reverification",
        })
        self.assertEqual(extended["decision"], "extended", extended)

        # A late duplicate report must not move the date or replace the notice.
        dr.run(self.db, {
            "op": "mark_duplicate", "report_id": "r-b",
            "discovery_status": "co_discoverer",
        })
        unchanged = self.db.execute(
            "SELECT original_due,current_due FROM dr_publications WHERE publication_id='pub-b'"
        ).fetchone()
        self.assertEqual((unchanged["original_due"], unchanged["current_due"]), (300, 420))

        self.assertEqual(dr.run(self.db, {
            "op": "redeploy_fix", "fix_id": "fix-1", "at": 360,
            "event_id": "redeploy-1",
        })["decision"], "deployed")
        self.assertEqual(dr.run(self.db, {
            "op": "verify_reproduction", "reproduction_id": "repr-fixed-2",
            "chain_id": "chain1", "policy_id": "p2", "policy_generation": 2,
            "affected_versions": ["p@1"], "tested_at": 390,
            "isolated_environment": "iso-reverify",
            "request_sequence": [{"step": 1}],
            "observed_result": {"unauthorized": False, "blocked": True},
            "cleanup_proof": {"completed": True},
        })["decision"], "verified")
        reverified = dr.run(self.db, {
            "op": "verify_fix", "fix_id": "fix-1", "at": 400,
            "event_id": "reverify-1", "verifier": "independent-reviewer-2",
            "independent": True, "verification_reproduction_id": "repr-fixed-2",
        })
        self.assertEqual(reverified["decision"], "verified", reverified)
        published = dr.run(self.db, {"op": "publish", "publication_id": "pub-b", "at": 420})
        self.assertEqual(published["decision"], "published", published)
        self.assertEqual(published["publication"]["license"], "limited_internal_use")

        replayed = dr.replay(self.path)
        self.assertTrue(replayed["verified"], replayed["divergences"])

    def test_bounced_payment_does_not_complete_buyout_until_reissue(self):
        self.open_joint_case(with_leak=False)
        self.issue_initial_notice()
        self.effective_agreement("A", withholding_bps=0)
        bounced = dr.run(self.db, {
            "op": "bounce_payment", "payment_id": "pay-ag-1-b",
            "at": 60, "reason": "recipient account closed",
        })
        self.assertEqual(bounced["decision"], "bounced", bounced)
        self.assertFalse(bounced["buyout_complete"])

        agreement = self.db.execute("SELECT * FROM dr_agreements WHERE agreement_id='ag-1'").fetchone()
        self.assertEqual(agreement["status"], "payment_exception")
        self.assertIn("not_vested", agreement["rights_state"])
        vested = {r["researcher"]: r["rights_vested"] for r in self.db.execute(
            "SELECT researcher,rights_vested FROM dr_allocations WHERE agreement_id='ag-1'")}
        self.assertEqual(vested, {"甲": 1, "乙": 0})
        rights = dr.rights_view(self.db, "chain1")
        self.assertFalse(rights["buyout_complete"])
        self.assertTrue(rights["researchers"]["甲"]["rights_vested"])
        self.assertFalse(rights["researchers"]["乙"]["rights_vested"])

        dr.run(self.db, {
            "op": "choose_scheme", "agreement_id": "ag-after-bounce",
            "chain_id": "chain1", "scheme": "A", "offer_id": "offer-1", "at": 61,
        })
        replacement = dr.run(self.db, {"op": "allocate_reward", "agreement_id": "ag-after-bounce"})
        self.assertEqual(replacement["decision"], "blocked")
        self.assertEqual(replacement["reason"], "chain_reward_already_allocated")

        self.deploy_fixed_policy_and_verify()
        dr.run(self.db, {
            "op": "schedule_publication", "publication_id": "pub-bounce",
            "agreement_id": "ag-1", "kind": "platform_disclosure", "due": 55,
            "body": "Coordinated advisory.",
        })
        blocked = dr.run(self.db, {"op": "publish", "publication_id": "pub-bounce", "at": 70})
        self.assertEqual(blocked["reason"], "cleared_reward_and_rights_required")

        reissued = dr.run(self.db, {
            "op": "reissue_payment", "payment_id": "pay-b2",
            "reissue_of": "pay-ag-1-b", "bank_reference": "bank-b2", "at": 80,
        })
        self.assertEqual(reissued["decision"], "paid", reissued)
        agreement = self.db.execute("SELECT * FROM dr_agreements WHERE agreement_id='ag-1'").fetchone()
        self.assertEqual(agreement["rights_state"], "exclusive_buyout_complete")
        published = dr.run(self.db, {"op": "publish", "publication_id": "pub-bounce", "at": 90})
        self.assertEqual(published["decision"], "published", published)

        successful = self.db.execute(
            "SELECT COUNT(*) AS count, COALESCE(SUM(amount),0) AS total "
            "FROM dr_payments WHERE agreement_id='ag-1' AND status='paid'").fetchone()
        self.assertEqual(successful["count"], 2)
        self.assertEqual(successful["total"], 2500)
        old = self.db.execute("SELECT status,detail FROM dr_payments WHERE payment_id='pay-ag-1-b'").fetchone()
        # replaced_by is stored in detail JSON.
        self.assertEqual(old["status"], "bounced")
        self.assertEqual(json.loads(old["detail"])["replaced_by"], "pay-b2")
        replayed = dr.replay(self.path)
        self.assertTrue(replayed["verified"], replayed["divergences"])

    def test_withdrawal_blocks_then_restores_original_protocol(self):
        self.open_joint_case(with_leak=False)
        proposed = dr.run(self.db, {
            "op": "choose_scheme", "agreement_id": "ag-w",
            "chain_id": "chain1", "scheme": "B", "offer_id": "offer-1", "at": 30,
        })
        self.assertEqual(proposed["decision"], "proposed")
        withdrawn = dr.run(self.db, {
            "op": "withdraw_authorization", "authorization_id": "auth-a",
            "event_id": "withdraw-a", "at": 31, "reason": "needs legal review",
        })
        self.assertEqual(withdrawn["decision"], "withdrawn")
        sign_blocked = dr.run(self.db, {
            "op": "sign_agreement", "agreement_id": "ag-w", "researcher": "甲", "at": 32,
        })
        self.assertEqual(sign_blocked["reason"], "valid_joint_authorization_required")
        allocate_blocked = dr.run(self.db, {"op": "allocate_reward", "agreement_id": "ag-w"})
        self.assertEqual(allocate_blocked["decision"], "blocked")
        self.assertIn(allocate_blocked["reason"],
                      {"authorization_withdrawn", "all_contributor_signatures_required"})

        restored = dr.run(self.db, {
            "op": "restore_authorization", "authorization_id": "auth-a",
            "event_id": "restore-a", "at": 33, "reason": "legal terms explained and re-signed",
        })
        self.assertEqual(restored["decision"], "authorized")
        for researcher in ("甲", "乙"):
            self.assertEqual(dr.run(self.db, {
                "op": "sign_agreement", "agreement_id": "ag-w",
                "researcher": researcher, "at": 34,
            })["decision"], "signed")
        allocated = dr.run(self.db, {"op": "allocate_reward", "agreement_id": "ag-w", "at": 35})
        self.assertEqual(allocated["decision"], "allocated")
        events = [r["kind"] for r in self.db.execute(
            "SELECT kind FROM dr_auth_events WHERE authorization_id='auth-a' ORDER BY rowid")]
        self.assertEqual(events, ["signed", "withdrawn", "restored"])

    def test_reward_calculation_uses_scope_public_material_tier_and_scheme(self):
        full = dr.calculate_reward(
            base_amount=1000, scope="full_chain",
            prior_public_materials=[{"id": "public-writeup", "overlap_bps": 2000}],
            contract_tier="enterprise", scheme="A",
        )
        self.assertEqual(full["decision"], "calculated")
        # 1000 * 100% scope * 80% novelty * 125% tier * 200% buyout = 2000.
        self.assertEqual(full["amount"], 2000)

        limited = dr.calculate_reward(
            base_amount=1000, scope_bps=5000, public_overlap_bps=2000,
            tier_bps=12500, scheme="B",
        )
        # 1000 * 50% * 80% * 125% * 100% = 500.
        self.assertEqual(limited["amount"], 500)
        self.assertLess(limited["amount"], full["amount"])

        split = dr.allocate_by_points(100, [
            {"contribution_id": "c1", "researcher": "甲", "points": 1},
            {"contribution_id": "c2", "researcher": "乙", "points": 1},
            {"contribution_id": "c3", "researcher": "丙", "points": 1},
        ])
        self.assertEqual(sum(item["amount"] for item in split), 100)
        self.assertEqual(sorted(item["amount"] for item in split), [33, 33, 34])

    def test_two_phase_bank_transfer_only_becomes_actual_payment_on_confirmation(self):
        self.open_joint_case(with_leak=False)
        self.effective_agreement("B", pay=False, withholding_bps=0)
        allocation = self.db.execute(
            "SELECT allocation_id,net_amount FROM dr_allocations WHERE researcher='甲'").fetchone()
        sent = dr.run(self.db, {
            "op": "pay", "payment_id": "pay-sent",
            "allocation_id": allocation["allocation_id"],
            "bank_reference": "bank-sent", "at": 50, "confirmed": False,
        })
        self.assertEqual(sent["decision"], "sent", sent)
        self.assertEqual(sent["rights_state"], "rights_partially_vested_payment_pending")
        confirmed = dr.run(self.db, {"op": "confirm_payment", "payment_id": "pay-sent", "at": 51})
        self.assertEqual(confirmed["decision"], "paid", confirmed)
        paid_ledger = self.db.execute(
            "SELECT COUNT(*) FROM dr_ledger WHERE ledger_id='ledger:paid:pay-sent'").fetchone()[0]
        self.assertEqual(paid_ledger, 1)

    def test_cleared_payment_clawback_revokes_vested_right(self):
        self.open_joint_case(with_leak=False)
        self.issue_initial_notice()
        self.effective_agreement("B", withholding_bps=0)
        returned = dr.run(self.db, {
            "op": "clawback_payment", "payment_id": "pay-ag-1-a",
            "event_id": "clawback-a", "at": 70, "reason": "post-payment authorization defect",
        })
        self.assertEqual(returned["decision"], "returned", returned)
        self.assertEqual(returned["rights_state"], "full_rights_not_vested_payment_returned")
        allocation = self.db.execute(
            "SELECT status,rights_vested FROM dr_allocations WHERE researcher='甲'").fetchone()
        self.assertEqual(allocation["status"], "returned")
        self.assertEqual(allocation["rights_vested"], 0)

    def test_full_protocol_replays_from_audit_events(self):
        self.open_joint_case(with_leak=True)
        self.issue_initial_notice()
        self.effective_agreement("A", withholding_bps=2000)
        self.deploy_fixed_policy_and_verify()
        dr.run(self.db, {
            "op": "schedule_publication", "publication_id": "pub-replay",
            "agreement_id": "ag-1", "kind": "platform_disclosure", "due": 50,
            "body": "Safe coordinated disclosure summary.",
        })
        self.assertEqual(dr.run(self.db, {
            "op": "publish", "publication_id": "pub-replay", "at": 60,
        })["decision"], "published")

        result = dr.replay(self.path)
        self.assertTrue(result["verified"], result["divergences"])


if __name__ == "__main__":
    unittest.main()

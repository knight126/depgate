import unittest

from engine import discover
from semantic_dependency import assert_disjoint


SRC, DST, OTHER = "tenant/front", "tenant/backend", "other/backend"
MODEL = dict(schema_version="semantic-weights-v1", feature_order=["object", "business", "reachable", "time"],
             weights=[0.25, 0.35, 0.25, 0.15], theta_c=0.94, theta_p=0)


def observation():
    return {
        "window_id": "one",
        "services": [{"id": name} for name in (SRC, DST, OTHER)],
        "operations": {DST: {"business": ["query"], "nonbusiness": ["health"]}},
        "network": [{"id": "net1", "src": SRC, "dst": DST, "protocol": "TCP", "port": 80,
                     "time": 10, "request_id": "req1"}],
        "logs": [{"id": "log1", "caller": SRC, "callee": DST, "operation": "query",
                  "outcome": "business_failure", "time": 10.5, "request_id": "req1"}],
    }


class DiscoveryTests(unittest.TestCase):
    def test_conflict_is_local_to_one_request(self):
        b = observation()
        b["logs"].append(dict(b["logs"][0], id="probe", operation="health"))
        edge, = discover(b, MODEL)["edges"]
        self.assertEqual((edge["state"], edge["reason"]), ("pending", "conflicting_request_evidence"))
        self.assertEqual(edge["conflicts"][0]["network_id"], "net1")
        b["network"].append(dict(b["network"][0], id="net2", request_id="req2"))
        b["logs"].append(dict(b["logs"][0], id="independent", request_id="req2"))
        edge, = discover(b, MODEL)["edges"]
        self.assertEqual(edge["state"], "confirmed")
        self.assertEqual(edge["confirming_source"]["network_id"], "net2")

    def test_complementary_logs_share_one_request(self):
        b = observation()
        end = dict(b["logs"][0], id="end", operation=None)
        b["logs"][0].pop("outcome")
        b["logs"].append(end)
        edge, = discover(b, MODEL)["edges"]
        self.assertEqual(edge["state"], "confirmed")
        self.assertIn("end", edge["confirming_source"]["source"])
        end["request_id"] = "unrelated"
        self.assertEqual(discover(b, MODEL)["edges"][0]["state"], "pending")

    def test_missing_request_blocks_edge_exclusion(self):
        b = observation()
        b["logs"][0]["operation"] = "health"
        b["network"].append(dict(b["network"][0], id="net2", request_id="req2"))
        edge, = discover(b, MODEL)["edges"]
        self.assertEqual((edge["state"], edge["uncovered_network_ids"]), ("pending", ["net2"]))
        b["network"].pop()
        b["network"][0]["count"] = 20
        b["logs"].append(dict(b["logs"][0], id="duplicate-observation"))
        edge, = discover(b, MODEL)["edges"]
        self.assertEqual((edge["state"], edge["covered_count"], edge["uncovered_count"]), ("pending", 1, 19))

    def test_application_split_requires_distinct_named_apps(self):
        a = {"samples": [], "application_id": "orders"}
        for app in ("orders", None, " "):
            with self.subTest(app=app), self.assertRaisesRegex(ValueError, "application_id"):
                assert_disjoint([a, dict(a, application_id=app)])
        assert_disjoint([a, dict(a, application_id="billing")])

    def test_single_observation_with_business_error_confirms(self):
        edge, = discover(observation(), MODEL)["edges"]
        self.assertEqual((edge["state"], edge["count"]), ("confirmed", 1))
        self.assertEqual(edge["evidence"][0]["features"], [1, 1, 1, 0.9])

    def test_id_disambiguates_neighbors_and_wrong_id_never_pairs(self):
        b = observation()
        b["logs"].append(dict(b["logs"][0], id="stray", request_id="different", operation="health"))
        result = discover(b, MODEL)
        self.assertEqual(result["diagnostics"]["unmatched_logs"], ["stray"])
        self.assertEqual(result["edges"][0]["state"], "confirmed")
        del b["network"][0]["request_id"]
        result = discover(b, MODEL)
        self.assertEqual(result["edges"][0]["state"], "pending")
        self.assertEqual(len(result["diagnostics"]["ambiguous_links"]), 2)

    def test_concurrent_inverse_link_and_sibling_port_ambiguity(self):
        b = observation()
        # Both events share the same request ID and differ only by port.
        b["network"].append(dict(b["network"][0], id="net2", port=81))
        self.assertEqual([e["state"] for e in discover(b, MODEL)["edges"]], ["pending", "pending"])
        b["logs"][0].update(protocol="tcp", port=80)
        self.assertEqual([e["state"] for e in discover(b, MODEL)["edges"]], ["confirmed", "pending"])

    def test_end_to_end_id_may_cover_two_hops(self):
        b = observation()
        b["network"].append(dict(b["network"][0], id="hop2", src=DST, dst=OTHER))
        states = {e["dst"]: e["state"] for e in discover(b, MODEL)["edges"]}
        self.assertEqual(states, {DST: "confirmed", OTHER: "pending"})

    def test_unidentified_log_keeps_ambiguity_despite_adjacent_confirmed_event(self):
        b = observation()
        b["network"].append(dict(b["network"][0], id="port81", port=81, request_id=None))
        b["logs"].append(dict(b["logs"][0], id="missing-id-log", request_id=None))
        result = discover(b, MODEL)
        front, sibling = result["edges"]
        self.assertEqual([front["state"], sibling["state"]], ["confirmed", "pending"])
        self.assertEqual([len(e["evidence"]) for e in result["edges"]], [2, 1])
        self.assertEqual(sibling["reason"], "ambiguous_attribution")

    def test_native_ambiguity_blocks_exclusion_and_retains_positive_fact(self):
        b = observation()
        b["ambiguous_attributions"] = [{"network_id": "net1", "source": "rasp.json#/3"}]
        self.assertEqual(discover(b, MODEL)["edges"][0]["state"], "confirmed")
        b["logs"][0]["operation"] = "health"
        result = discover(b, MODEL)
        edge, = result["edges"]
        self.assertEqual(edge["state"], "pending")
        self.assertEqual(edge["evidence"][0]["hard_reasons"], ["explicit_nonbusiness_operation"])
        self.assertEqual(edge["ambiguous_attributions"], b["ambiguous_attributions"])

    def test_no_network_and_missing_time_do_not_confirm(self):
        b = observation()
        b["network"][0].pop("time")
        self.assertEqual(discover(b, MODEL)["edges"][0]["state"], "pending")
        b["network"].clear()
        self.assertEqual(discover(b, MODEL)["edges"], [])

    def test_time_window_is_strict_and_missing_log_is_pending(self):
        b = observation()
        b["logs"][0]["time"] = 15
        edge, = discover(b, MODEL)["edges"]
        self.assertEqual((edge["state"], edge["evidence"]), ("pending", []))

    def test_hard_exclusions_and_partial_observations(self):
        for changes, expected in [
            ({"operation": "health"}, "excluded"),
            ({"outcome": "explicit_not_arrived"}, "excluded"),
            ({"caller": OTHER}, "excluded"),
            ({"outcome": "caller_timeout"}, "pending"),
            ({"operation": None}, "pending"),
        ]:
            with self.subTest(changes=changes):
                b = observation()
                b["logs"][0].update(changes)
                self.assertEqual(discover(b, MODEL)["edges"][0]["state"], expected)

    def test_count_cannot_promote_missing_evidence(self):
        b = observation()
        b["logs"] = []
        b["network"][0]["count"] = 100000
        self.assertEqual(discover(b, MODEL)["edges"][0]["state"], "pending")

    def test_identity_validity_and_ambiguity(self):
        b = observation()
        b["network"][0].pop("dst")
        b["network"][0]["dst_endpoint"] = "10.0.1.3"
        b["identities"] = [{"endpoint": "10.0.1.3", "service": svc, "start": a, "end": z}
                           for svc, a, z in [(OTHER, 0, 10), (DST, 10, 11)]]
        self.assertEqual(discover(b, MODEL)["edges"][0]["dst"], DST)
        b["identities"][0]["end"] = 10.1
        result = discover(b, MODEL)
        self.assertEqual(result["edges"], [])
        self.assertEqual(result["diagnostics"]["unresolved_network"][0]["dst_issue"], "ambiguous_mapping")
        b["network"][0]["time"] = 11
        self.assertEqual(discover(b, MODEL)["diagnostics"]["unresolved_network"][0]["dst_issue"], "no_active_mapping")

    def test_closed_verification_binds_a_low_score_to_exact_edge(self):
        b = observation()
        b["logs"][0].update(operation=None, caller=None, callee=None, outcome=None)
        model = dict(MODEL, theta_p=0.8)
        self.assertEqual(discover(b, model)["edges"][0]["state"], "pending")
        b["verification_exhausted_edges"] = [dict(src=SRC, dst=DST, protocol="TCP", port=80,
                                                  source="review/record-12")]
        self.assertEqual(discover(b, model)["edges"][0]["state"], "excluded")

    def test_rejects_duplicate_ids_empty_request_id_and_invalid_port(self):
        b = observation()
        b["network"].extend(b["network"])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            discover(b, MODEL)
        b = observation()
        b["logs"][0]["request_id"] = " "
        with self.assertRaisesRegex(ValueError, "request_id"):
            discover(b, MODEL)
        b = observation()
        b["network"][0]["port"] = True
        with self.assertRaisesRegex(ValueError, "port"):
            discover(b, MODEL)

    def test_archived_evidence_cannot_invent_network_or_exclusion(self):
        b = observation()
        b["logs"] = []
        archived = dict(network_id="missing", source="audit#/10", request_id="q", features=[1, 1, 1, 1],
                        hard_reasons=[], complete=True)
        b["archived_evidence"] = [archived]
        with self.assertRaisesRegex(ValueError, "unknown network"):
            discover(b, MODEL)
        archived["network_id"] = "net1"
        archived["request_id"] = "different"
        with self.assertRaisesRegex(ValueError, "Conflicting archived attribution"):
            discover(b, MODEL)
        archived["request_id"] = b["network"][0]["request_id"]
        self.assertEqual(discover(b, MODEL)["edges"][0]["state"], "confirmed")
        archived.update(complete=False, hard_reasons=["explicit_nonbusiness_operation"])
        with self.assertRaisesRegex(ValueError, "contradict"):
            discover(b, MODEL)

    def test_unresolved_endpoint_cannot_make_sibling_port_unique(self):
        b = observation()
        first = b["network"][0]
        candidate = dict(first, id="net2", dst_endpoint="ip:unknown", port=81)
        candidate.pop("dst")
        b["network"].append(candidate)
        result = discover(b, MODEL)
        self.assertEqual(result["edges"][0]["state"], "pending")
        self.assertEqual(result["diagnostics"]["ambiguous_links"][0]["unresolved_competitors"], ["net2"])
        b["logs"][0]["port"] = 80
        self.assertEqual(discover(b, MODEL)["edges"][0]["state"], "confirmed")


if __name__ == "__main__":
    unittest.main()

import unittest

if __package__:
    from .policy import generate
else:
    from policy import generate


def service(identity, selector, *ports):
    return {"id": identity, "selector": selector,
            "pod_ports": [{"protocol": proto, "port": number} for proto, number in ports]}


def dependency(port=9200, protocol="TCP", state="confirmed"):
    return {"src": "front/gateway", "dst": "core/auth", "port": port,
            "protocol": protocol, "state": state}


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.gateway = service("front/gateway", {"app": "gateway"})
        self.auth = service("core/auth", {"app": "auth"}, ("TCP", 9200), ("UDP", 9200))
        self.graph = {"nodes": [self.gateway, self.auth], "edges": [dependency()]}

    def test_direction_namespace_port_and_state(self):
        self.graph["edges"] += [dependency(protocol="UDP", state="pending"),
                                dependency(port=9300, state="excluded")]
        result, audit = generate(self.graph)
        self.assertEqual([r["action"] for r in audit], ["generated", "withheld", "withheld"])
        self.assertEqual(len(result["items"]), 2)
        for p in result["items"]:
            ns = p["metadata"]["namespace"]
            direction, local, peer, peer_ns = ("ingress", "auth", "gateway", "front") if ns == "core" else (
                "egress", "gateway", "auth", "core")
            self.assertEqual(p["spec"]["podSelector"], {"matchLabels": {"app": local}})
            self.assertEqual(p["spec"]["policyTypes"], [direction.title()])
            self.assertEqual(p["spec"][direction], [{
                "ports": [{"protocol": "TCP", "port": 9200}],
                "from" if direction == "ingress" else "to": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": peer_ns}},
                    "podSelector": {"matchLabels": {"app": peer}},
                }],
            }])
            self.assertIn(ns + "/" + p["metadata"]["name"], audit[0]["policy_names"])

    def test_selectors_must_identify_known_workload_in_namespace(self):
        for selector, reason in [({}, "missing_pod_selector"), ({"bad/key/?": "x"}, "invalid_pod_selector")]:
            with self.subTest(selector=selector):
                self.auth["selector"] = selector
                result, audit = generate(self.graph)
                self.assertEqual(result["items"], [])
                self.assertEqual(audit[0]["reason"], reason)
        self.auth["selector"] = {"app": "auth"}
        self.graph["nodes"].append(service("core/unknown", {"tier": "backend"}))
        self.assertEqual(generate(self.graph)[1][0]["reason"], "overlapping_pod_selectors")
        self.graph["nodes"][-1]["id"] = "other/unknown"
        self.assertEqual(generate(self.graph)[1][0]["action"], "generated")

    def test_target_port_resolution(self):
        for ports, reason in [
            ([{"port": 9200, "protocol": "UDP"}], "unresolved_pod_target_port"),
            ([{"port": True, "protocol": "TCP"}], "unresolved_pod_target_port"),
            ([{"port": "http", "protocol": "TCP"}], "unresolved_pod_target_port"),
            ([{"port": 9200, "protocol": "TCP"}] * 2, "ambiguous_pod_target_port"),
        ]:
            with self.subTest(ports=ports):
                self.auth["pod_ports"] = ports
                result, audit = generate(self.graph)
                self.assertEqual(result["items"], [])
                self.assertEqual(audit[0]["reason"], reason)

    def test_duplicates_and_invalid_ids(self):
        self.graph["edges"].append(dependency(state="excluded"))
        self.assertEqual(generate(self.graph)[0]["items"], [])
        self.graph["edges"] = [dependency()]
        self.graph["edges"][0]["dst"] = "any/*"
        self.assertEqual(generate(self.graph)[1][0]["reason"], "invalid_service_identity")
        self.graph["edges"][0]["dst"] = "core/absent"
        self.assertEqual(generate(self.graph)[1][0]["reason"], "unknown_service_identity")

    def test_policies_are_stable_under_permutation(self):
        self.graph["edges"].append(dependency(protocol="UDP"))
        before = generate(self.graph)[0]["items"]
        self.graph["edges"].reverse()
        self.graph["nodes"].reverse()
        self.assertEqual(generate(self.graph)[0]["items"], before)
        self.assertEqual(len({p["metadata"]["name"] for p in before}), 4)


if __name__ == "__main__":
    unittest.main()

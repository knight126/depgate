import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from adapters import import_archive, import_flow


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(value).encode()
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class AdapterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inventory_path = self.root / "inventory.json"
        self.flow_path = self.root / "flows.json"
        self.inventory = {
            "schema_version": "qymh-k8s-inventory-v1", "namespace": "demo",
            "services": [
                {"name": "frontend", "selector": {"app": "front"}, "ports": []},
                {"name": "backend", "selector": {"app": "back"},
                 "ports": [{"port": 80, "target_port": 8080}, {"port": 443, "target_port": "https"}]},
            ],
        }
        flow = {"src": "demo/frontend", "dst": "demo/backend", "protocol": "TCP", "port": 80, "count": 2}
        self.flows = {
            "namespace": "demo", "window_id": "w", "schema_version": "qymh-runtime-flow-v1",
            "runtime_flows": [flow, dict(flow, dst="ip:192.0.2.2"), dict(flow, dst="other/backend")],
        }
        write_json(self.inventory_path, self.inventory)
        write_json(self.flow_path, self.flows)

    def test_socket_scope_and_target_ports(self):
        bundle = import_flow(self.inventory_path, self.flow_path)
        self.assertEqual(len(bundle["network"]), 1)
        self.assertEqual(bundle["network"][0]["count"], 2)
        self.assertNotIn("time", bundle["network"][0])
        self.assertEqual(bundle["services"][0]["pod_ports"], [{"protocol": "TCP", "port": 8080}])
        self.assertEqual([r["reason"] for r in bundle["provenance"]["skipped"]], ["external_ip", "unmapped_endpoint"])

    def test_namespace_and_window_mismatch(self):
        for flows in (dict(self.flows, namespace="other"), dict(self.flows, runtime_flows=[
            dict(self.flows["runtime_flows"][0], window_id="other"),
        ])):
            write_json(self.flow_path, flows)
            with self.assertRaises(ValueError):
                import_flow(self.inventory_path, self.flow_path)

    def test_archive_projection_and_checksum(self):
        edge = ["front", "back", "TCP", 8080]
        evaluation = self.root / "evaluation"
        network = {"events": [{"batch": 1, "window_id": "w", "edge": edge, "rpc_count": 1,
                               "label": "unused", "state": "unused"}]}
        audit = [{"event_id": "w", "matched": True, "edge": edge, "request_id": "r",
                  "features": [1, 1, 1, 1], "complete": True, "hard_reasons": [],
                  "association": "socket_path_time"}]
        manifest = {name: write_json(evaluation / name, data) for name, data in
                    [("network-only-ablation.json", network), ("ours-association-audit.json", audit)]}
        write_json(evaluation / "SHA256.json", manifest)
        services = [{"metadata": {"name": n, "namespace": "d"},
                     "spec": {"selector": {"app": n}, "ports": [{"port": 8080}]}} for n in ("front", "back")]
        batch = self.root / "batch-1"
        digest = write_json(batch / "identity.json", {"services": {"items": services}})
        write_json(batch / "SHA256.json", {"identity.json": digest})
        bundle = import_archive(self.root, "w")
        self.assertNotIn("unused", json.dumps(bundle))
        self.assertEqual(bundle["network"][0]["dst"], "d/back")
        self.assertEqual(bundle["archived_evidence"][0]["network_id"], bundle["network"][0]["id"])
        with self.assertRaisesRegex(ValueError, "Unknown archive window"):
            import_archive(self.root, "unknown")
        write_json(evaluation / "ours-association-audit.json", [])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            import_archive(self.root, "w")


if __name__ == "__main__":
    unittest.main()

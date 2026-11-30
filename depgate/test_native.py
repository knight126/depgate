import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from engine import discover
from native import import_native
from policy import generate


class NativeCaptureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.model = json.loads(Path(__file__).with_name("model.json").read_text(encoding="utf-8"))

    def capture(self, wires, logs):
        pods, services = [], []
        for name, ip in [("front", "192.0.2.1"), ("ruoyi-auth", "192.0.2.2"), ("ruoyi-system", "192.0.2.3")]:
            meta = {"namespace": "test", "name": name, "labels": {"app": name},
                    "creationTimestamp": "1970-01-01T00:00:00Z"}
            services.append({"metadata": meta, "spec": {"selector": {"app": name}, "ports": [{"port": 80}]}})
            pods.append({"metadata": dict(meta, name=name+"-pod"), "status": {"podIP": ip}})
        files = {"windows.json": [{"window_id": "w", "start": 100, "end": 110}],
                 "identity.json": {"pods": pods, "services": {"items": services}},
                 "operation-registry.json": {"ruoyi-auth": {"business": ["GET /user/{name}"],
                                                             "nonbusiness": ["GET /health"]}},
                 "ruoyi-auth-rasp-events.json": logs, "ruoyi-system-rasp-events.json": []}
        content = {name: json.dumps(value).encode() for name, value in files.items()}
        content["native-scoped-l7.jsonl"] = b"".join(json.dumps(row).encode()+b"\n" for row in wires)
        for name, data in content.items():
            (self.root / name).write_bytes(data)
        digests = {name: hashlib.sha256(data).hexdigest() for name, data in content.items()}
        (self.root / "SHA256.json").write_text(json.dumps(digests), encoding="utf-8")

    def wire(self, seq=1, path="/user/example", t=101):
        return {"ip_src": "192.0.2.1", "ip_dst": "192.0.2.2", "port_src": 49152, "port_dst": 80,
                "req_tcp_seq": seq, "request_resource": path, "request_type": "GET", "msg_type": "Request",
                "protocol": 6, "start_time": t * 1_000_000}

    def event(self, rid="a", kind="request_start", path="/user/example", t=101.1):
        return {"rasp_event": {"operation": kind}, "time": {"event_time_unix_ms": t * 1000},
                "request": {"method": "GET", "path": path, "server_port": 80},
                "environment": {"host_id": "ruoyi-auth-pod"}, "correlation": {"request_id": rid},
                "identity": {"client_ip": "192.0.2.1", "client_port": 49152}}

    def test_unique_socket_and_missing_end(self):
        self.capture([self.wire(), self.wire()], [self.event()])
        result = discover(import_native(self.root, "w"), self.model)
        self.assertEqual(result["edges"][0]["count"], 1)
        self.assertEqual(result["edges"][0]["state"], "pending")
        evidence = result["edges"][0]["evidence"][0]
        self.assertEqual(evidence["operation"], "GET /user/{name}")
        self.assertIsNone(evidence["outcome"])
        self.assertEqual(evidence["association"], "peer_socket_method_path_time")
        self.assertEqual(evidence["caller"], "test/front")
        (self.root / "native-scoped-l7.jsonl").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            import_native(self.root, "w")

    def test_imports_additional_service_logs_from_manifest(self):
        wire = dict(self.wire(), ip_dst="192.0.2.1", ip_src="192.0.2.2")
        self.capture([wire], [])
        events = [self.event(), self.event(kind="request_end")]
        for event in events:
            event["environment"]["host_id"] = "front-pod"
            event["identity"]["client_ip"] = wire["ip_src"]
        registry = {"front": {"business": ["GET /user/{name}"]}}
        manifest = self.root / "SHA256.json"
        hashes = json.loads(manifest.read_bytes())
        for name, value in [("front-rasp-events.json", events), ("operation-registry.json", registry)]:
            data = json.dumps(value).encode()
            (self.root / name).write_bytes(data)
            hashes[name] = hashlib.sha256(data).hexdigest()
        manifest.write_text(json.dumps(hashes), encoding="utf-8")
        bundle = import_native(self.root, "w")
        self.assertEqual(bundle["provenance"]["rasp_log_files"]["front"], "front-rasp-events.json")
        self.assertEqual(discover(bundle, self.model)["edges"][0]["state"], "confirmed")

    def test_competing_physical_calls_prevent_exclusion(self):
        wires = [self.wire(seq=1, path="/health"), self.wire(seq=2), self.wire(seq=3)]
        logs = [self.event(rid="h", path="/health"), self.event(rid="h", kind="request_end", path="/health"),
                self.event(), self.event(kind="request_end")]
        self.capture(wires, logs)
        bundle = import_native(self.root, "w")
        self.assertEqual(len(bundle["ambiguous_attributions"]), 2)
        edge = discover(bundle, self.model)["edges"][0]
        self.assertEqual(edge["state"], "pending")
        self.assertEqual(edge["reason"], "ambiguous_attribution")
        self.assertEqual(edge["evidence"][0]["hard_reasons"], ["explicit_nonbusiness_operation"])

    def test_capture_boundary_and_completed_call(self):
        wires = [self.wire(seq=1, t=99), self.wire(seq=1, t=100), self.wire(seq=2)]
        self.capture(wires, [self.event(), self.event(kind="request_end")])
        bundle = import_native(self.root, "w")
        self.assertEqual([r["id"] for r in bundle["network"]], ["wire-3"])
        self.assertEqual(discover(bundle, self.model)["edges"][0]["state"], "confirmed")

    def test_conflicting_request_end_or_parent_cannot_confirm(self):
        start = self.event()
        start["correlation"].update(trace_id="trace", span_id="start", parent_span_id="parent")
        end = self.event(kind="request_end", path="/health", t=101.2)
        end["correlation"].update(trace_id="other", span_id="end")
        self.capture([self.wire()], [start, end])
        graph = discover(import_native(self.root, "w"), self.model)
        self.assertEqual(graph["edges"][0]["state"], "pending")
        self.assertFalse(generate(graph)[0]["items"])
        wire = dict(self.wire(), trace_ids=["trace"], span_id="different-parent")
        end = dict(start, rasp_event={"operation": "request_end"})
        self.capture([wire], [start, end])
        self.assertEqual(discover(import_native(self.root, "w"), self.model)["edges"][0]["state"], "pending")

    def test_missing_business_request_id_stays_pending_with_health_check(self):
        start = self.event()
        start["correlation"].pop("request_id")
        health = self.event(rid="h", path="/health", t=104.1)
        self.capture([self.wire(), self.wire(seq=2, path="/health", t=104)],
                     [start, health, dict(health, rasp_event={"operation": "request_end"})])
        edge = discover(import_native(self.root, "w"), self.model)["edges"][0]
        self.assertEqual(edge["state"], "pending")
        self.assertEqual(edge["associated_count"], 2)

    def update_identity(self, change):
        path = self.root / "identity.json"
        value = json.loads(path.read_bytes())
        change(value)
        data = json.dumps(value).encode()
        path.write_bytes(data)
        manifest = self.root / "SHA256.json"
        hashes = json.loads(manifest.read_bytes())
        hashes[path.name] = hashlib.sha256(data).hexdigest()
        manifest.write_text(json.dumps(hashes), encoding="utf-8")

    def test_vip_frontend_port_compiles_to_backend_port(self):
        def configure(doc):
            doc["services"]["items"][1]["spec"].update(
                clusterIP="192.0.2.20",
                ports=[{"port": 80, "targetPort": 8080}, {"port": 9000, "targetPort": 80}])

        start = self.event()
        start["request"]["server_port"] = 8080
        self.capture([dict(self.wire(), ip_dst="192.0.2.20")],
                     [start, dict(start, rasp_event={"operation": "request_end"})])
        self.update_identity(configure)
        graph = discover(import_native(self.root, "w"), self.model)
        self.assertEqual([(e["port"], e["state"]) for e in graph["edges"]], [(8080, "confirmed")])
        policies, _ = generate(graph)
        self.assertEqual(len(policies["items"]), 2)
        for policy in policies["items"]:
            spec = policy["spec"]
            self.assertEqual(spec[spec["policyTypes"][0].lower()][0]["ports"], [{"protocol": "TCP", "port": 8080}])

    def test_log_from_another_replica_cannot_confirm(self):
        def add_replica(doc):
            doc["pods"].append({
                "metadata": dict(doc["pods"][1]["metadata"], name="auth-other"),
                "status": {"podIP": "192.0.2.44"},
            })

        start = dict(self.event(), environment={"host_id": "auth-other"})
        self.capture([self.wire()], [start, dict(start, rasp_event={"operation": "request_end"})])
        self.update_identity(add_replica)
        graph = discover(import_native(self.root, "w"), self.model)
        self.assertEqual(graph["edges"][0]["state"], "pending")
        self.assertFalse(generate(graph)[0]["items"])


if __name__ == "__main__":
    unittest.main()

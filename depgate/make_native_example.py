"""Project the packaged b1-t000 native example from its original QYMH batch."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from engine import discover
from native import import_native, WIRE_FILE


WINDOW = "b1-t000"
RASP_FILES = ("ruoyi-auth-rasp-events.json", "ruoyi-system-rasp-events.json")


class Projection:
    def __init__(self):
        self.aliases = {}

    def alias(self, family, prefix, raw):
        if not raw:
            return raw
        lookup = self.aliases.setdefault(family, {})
        if raw not in lookup:
            lookup[raw] = f"{prefix}{len(lookup) + 1}"
        return lookup[raw]

    def ip(self, raw):
        if raw == "None":
            return raw
        return self.alias("address", "192.0.2.", raw)

    def path(self, raw):
        if not raw:
            return raw
        clean = raw.split("?", 1)[0]
        if clean.startswith("/user/info/") and clean.count("/") == 3:
            return "/user/info/" + self.alias("user", "user-", clean.rsplit("/", 1)[1])
        if clean in {"/login", "/actuator/health", "/auth/login", "/code"}:
            return clean
        return "/other/" + self.alias("path", "route-", clean)

    def identity(self, raw):
        def metadata(meta):
            return {k: meta[k] for k in ("namespace", "creationTimestamp", "deletionTimestamp") if k in meta}

        pods, services = [], []
        for svc in raw["services"]["items"]:
            spec, meta = svc["spec"], svc["metadata"]
            ports = [{k: p[k] for k in ("port", "targetPort", "protocol") if k in p}
                     for p in spec.get("ports", [])]
            services.append({"metadata": dict(metadata(meta), name=meta["name"]),
                             "spec": {"clusterIP": self.ip(spec.get("clusterIP")),
                                      "clusterIPs": [self.ip(ip) for ip in spec.get("clusterIPs", [])],
                                      "selector": spec.get("selector"), "ports": ports}})
        keys = {k for s in services for k in (s["spec"]["selector"] or {})}
        for pod in raw["pods"]:
            meta = pod["metadata"]
            labels = {k: v for k, v in meta.get("labels", {}).items() if k in keys}
            status = pod["status"]
            pods.append({"metadata": dict(metadata(meta), name=self.alias("pod", "pod-", meta["name"]), labels=labels),
                         "spec": {"hostNetwork": pod.get("spec", {}).get("hostNetwork", False)},
                         "status": {"podIP": self.ip(status.get("podIP")), "hostIP": self.ip(status.get("hostIP")),
                                    "podIPs": [{"ip": self.ip(entry["ip"])} for entry in status.get("podIPs", [])]}})
        return {"pods": pods, "services": {"items": services}}

    def wire(self, r):
        fields = ("start_time", "protocol", "msg_type", "port_src", "port_dst", "req_tcp_seq", "request_type")
        result = {k: r[k] for k in fields if k in r}
        result.update(ip_src=self.ip(r["ip_src"]), ip_dst=self.ip(r["ip_dst"]),
                      request_resource=self.path(r.get("request_resource")))
        if r.get("trace_ids"):
            result["trace_ids"] = [self.alias("token", "id-", t) for t in r["trace_ids"]]
        if r.get("span_id"):
            result["span_id"] = self.alias("token", "id-", r["span_id"])
        return result

    def app(self, event):
        kind = event["rasp_event"]["operation"]
        out = {"rasp_event": {"operation": kind},
               "time": {"event_time_unix_ms": event["time"]["event_time_unix_ms"]}}
        if kind in {"request_start", "request_end"}:
            out["environment"] = {"host_id": self.alias("pod", "pod-", event["environment"]["host_id"])}
            out["correlation"] = {k: self.alias("token", "id-", event["correlation"][k])
                                  for k in ("request_id", "trace_id", "span_id", "parent_span_id")
                                  if event["correlation"].get(k) is not None}
            req = event.get("request", {})
            out["request"] = {"method": req.get("method"), "server_port": req.get("server_port"),
                              "path": self.path(req.get("path"))}
            if event["time"].get("request_start_time") is not None:
                out["time"]["request_start_time"] = event["time"]["request_start_time"]
        if kind == "request_start":
            caller = event["identity"]
            out["identity"] = {"client_ip": self.ip(caller.get("client_ip")), "client_port": caller.get("client_port")}
        return out


def make(batch, output):
    model = json.loads(Path(__file__).with_name("model.json").read_bytes())
    original = import_native(batch, WINDOW)
    start, end = original["provenance"]["interval_seconds"]
    output.mkdir(parents=True, exist_ok=False)
    def save(name, data):
        (output / name).write_bytes((json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode())

    transform = Projection()
    source_indices = {}
    save("windows.json", [{"window_id": WINDOW, "start": start, "end": end}])
    save("operation-registry.json", json.loads((batch / "operation-registry.json").read_bytes()))
    save("identity.json", transform.identity(json.loads((batch / "identity.json").read_bytes())))
    source_indices[WIRE_FILE] = []
    with (batch / WIRE_FILE).open("rb") as src, (output / WIRE_FILE).open("wb") as wire:
        for line_no, line in enumerate(src, 1):
            row = json.loads(line)
            if start <= row["start_time"] / 1e6 < end:
                source_indices[WIRE_FILE].append(line_no)
                wire.write((json.dumps(transform.wire(row), separators=(",", ":")) + "\n").encode())
    for name in RASP_FILES:
        rows = json.loads((batch / name).read_bytes())
        selected = [i for i, row in enumerate(rows) if start <= row["time"]["event_time_unix_ms"] / 1000 < end]
        source_indices[name] = selected
        save(name, [transform.app(rows[i]) for i in selected])
    save("provenance.json", {
        "original_capture": "outputs/real_scaled_capture_20261026/combined-v3/batch-1",
        "original_sha256": original["provenance"]["sha256"], "window_id": WINDOW,
        "scope": "All in-window wire taps and all in-window RASP events in the two captured applications; full projected batch identity snapshot.",
        "selection": "start <= observation_time < end; source wire line numbers start at 1 and RASP array indices at 0.",
        "source_indices": source_indices,
        "projection": "Whitelist of importer fields; input order and timestamps retained. For each distinct IP, Pod, correlation token, user path segment and unregistered route, an ordinal alias is assigned on first use within its category. Query strings are removed. Service names, selector keys/values, registry operations, ports, TCP sequence and event kinds retained. Workload transaction records, payloads, headers, account values and original identifier mappings omitted.",
        "builder": "make_native_example.py",
    })
    save("SHA256.json", {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(output.iterdir())})
    projected = import_native(output, WINDOW)
    def decisions(bundle):
        fields = ("src", "dst", "protocol", "port", "state", "reason", "count", "confidence")
        return [tuple(edge[k] for k in fields) for edge in discover(bundle, model)["edges"]]
    before, after = decisions(original), decisions(projected)
    if before != after:
        raise ValueError("Projection changed native discovery results")
    print(dict(Counter(row[4] for row in after)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    make(args.batch, args.output)

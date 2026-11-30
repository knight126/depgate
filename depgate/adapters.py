"""Import offline QYMH collector snapshots and checksum-verified replay windows."""

import hashlib
import json
from pathlib import Path


def _load(path, digests, label, expected=None):
    data = path.read_bytes()
    checksum = hashlib.sha256(data).hexdigest()
    if expected is not None and checksum != expected.get(path.name):
        raise ValueError(f"{label}: SHA-256 mismatch or missing manifest entry")
    digests[label] = checksum
    return json.loads(data.decode("utf-8-sig"))


def _name(value, field):
    if not isinstance(value, str) or not value or "/" in value or value != value.strip():
        raise ValueError(f"Invalid {field}: {value!r}")
    return value


def _integer(value, field, minimum, maximum=None):
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f"Invalid {field}: {value!r}")
    return value


def _protocol(value):
    if not isinstance(value, str) or value.upper() not in {"TCP", "UDP", "SCTP"}:
        raise ValueError(f"Unsupported transport: {value!r}")
    return value.upper()


def _service(namespace, name, selector, ports, target_key):
    service_id = f"{_name(namespace, 'namespace')}/{_name(name, 'service')}"
    if selector is None:
        selector = {}
    if not isinstance(selector, dict):
        raise ValueError(f"{service_id}: selector must be a label map")
    pod_ports = set()
    for entry in ports:
        service_port = _integer(entry["port"], "service port", 1, 65535)
        target = entry.get(target_key)
        if target is None:
            target = service_port
        # A named targetPort requires Pod-specific resolution.
        if isinstance(target, str):
            continue
        pod_ports.add((_protocol(entry.get("protocol", "TCP")), _integer(target, "target port", 1, 65535)))
    return {
        "id": service_id,
        "selector": selector,
        "pod_ports": [{"protocol": protocol, "port": port} for protocol, port in sorted(pod_ports)],
    }


def _bundle(window, services, mode, digests):
    if len({s["id"] for s in services}) != len(services):
        raise ValueError("Duplicate services in inventory")
    return {
        "window_id": window,
        "services": sorted(services, key=lambda s: s["id"]),
        "network": [],
        "logs": [],
        "operations": {},
        "archived_evidence": [],
        "provenance": {"adapter": mode, "sha256": digests, "skipped": []},
    }


def import_archive(root: Path, window: str, *, loader=_load):
    """Replay the archived observed edges and pre-associated features of one window."""
    root = Path(root)
    digests = {}
    evaluation = root / "evaluation"
    manifest = loader(evaluation / "SHA256.json", digests, "evaluation/SHA256.json")
    network_name = "network-only-ablation.json"
    network = loader(evaluation / network_name, digests, f"evaluation/{network_name}", manifest)
    selected = [(i, r) for i, r in enumerate(network["events"]) if r["window_id"] == window]
    if not selected:
        raise ValueError(f"Unknown archive window: {window}")
    batches = {_integer(row["batch"], "batch", 1) for _, row in selected}
    if len(batches) != 1:
        raise ValueError(f"Window {window} occurs in multiple batches")
    batch = f"batch-{batches.pop()}"
    manifest_batch = loader(root / batch / "SHA256.json", digests, f"{batch}/SHA256.json")
    identity = loader(root / batch / "identity.json", digests, f"{batch}/identity.json", manifest_batch)
    services = [
        _service(s["metadata"]["namespace"], s["metadata"]["name"], s["spec"].get("selector"),
                 s["spec"].get("ports", []), "targetPort")
        for s in identity["services"]["items"]
    ]
    namespaces = {s["id"].split("/")[0] for s in services}
    if len(namespaces) != 1:
        raise ValueError("Archive requires a single service namespace for unqualified edge names")
    namespace = namespaces.pop()
    ids = {s["id"] for s in services}
    bundle = _bundle(window, services, "qymh-archive", digests)
    bundle["provenance"].update(
        observation_unit="deduplicated_rpc_count",
        scope="archive experiment candidate edges in a single observation window",
        association="replayed archived log/network association features",
    )
    references = {}
    for i, row in selected:
        src, dst, protocol, port = row["edge"]
        count = _integer(row["rpc_count"], "rpc_count", 0)
        if count == 0:
            bundle["provenance"]["skipped"].append({"row": i, "reason": "zero_observed_rpc"})
            continue
        source, target = f"{namespace}/{src}", f"{namespace}/{dst}"
        if source not in ids or target not in ids:
            raise ValueError(f"Unmapped service for archive edge {row['edge']}")
        key = tuple(row["edge"])
        if key in references:
            raise ValueError(f"Duplicate RPC count for {key}")
        ref = f"rpc-{i}"
        references[key] = ref
        bundle["network"].append({
            "id": ref, "src": source, "dst": target, "protocol": _protocol(protocol),
            "port": _integer(port, "port", 1, 65535), "count": count,
        })

    audit_name = "ours-association-audit.json"
    audit = loader(evaluation / audit_name, digests, f"evaluation/{audit_name}", manifest)
    for i, row in enumerate(audit):
        if row["event_id"] != window:
            continue
        if row["matched"] is False:
            bundle["provenance"]["skipped"].append({"audit_row": i, "reason": "unmatched_log"})
            continue
        if row["matched"] is not True:
            raise ValueError(f"Invalid match flag in audit row {i}")
        ref = references.get(tuple(row["edge"]))
        if ref is None:
            raise ValueError(f"Audit row {i} has no observed network edge")
        bundle["archived_evidence"].append({
            "network_id": ref, "request_id": row["request_id"], "features": row["features"],
            "hard_reasons": row["hard_reasons"], "complete": row["complete"],
            "source": f"evaluation/{audit_name}#/{i} ({row['association']})",
        })
    return bundle


def import_flow(inventory_path: Path, flow_path: Path):
    """Import a single QYMH socket-sampling window without synthesizing timestamps."""
    digests = {}
    inventory = _load(Path(inventory_path), digests, "inventory")
    report = _load(Path(flow_path), digests, "flows")
    if inventory.get("schema_version") != "qymh-k8s-inventory-v1":
        raise ValueError("Expected qymh-k8s-inventory-v1")
    if report.get("schema_version") != "qymh-runtime-flow-v1":
        raise ValueError("Expected qymh-runtime-flow-v1")
    namespace = _name(inventory["namespace"], "namespace")
    if namespace != report["namespace"]:
        raise ValueError("Inventory and flow namespaces differ")
    services = []
    for row in inventory["services"]:
        if row.get("namespace", namespace) != namespace:
            raise ValueError(f"Inventory namespace mismatch for {row['name']}")
        services.append(_service(namespace, row["name"], row.get("selector"), row.get("ports", []), "target_port"))
    service_ids = {s["id"] for s in services}
    window = report["window_id"]
    if not isinstance(window, str) or not window.strip():
        raise ValueError("Empty window_id")
    bundle = _bundle(window, services, "qymh-runtime-flow-v1", digests)
    bundle["provenance"].update(observation_unit="observed_socket_count", scope=namespace)
    for i, row in enumerate(report["runtime_flows"]):
        if row.get("window_id", window) != window:
            raise ValueError(f"Flow row {i} has a different window_id")
        src, dst = row["src"], row["dst"]
        count = _integer(row["count"], "socket count", 1)
        protocol = _protocol(row["protocol"])
        port = _integer(row["port"], "port", 1, 65535)
        if src not in service_ids or dst not in service_ids:
            reason = "external_ip" if str(dst).startswith("ip:") else "unmapped_endpoint"
            bundle["provenance"]["skipped"].append({
                "row": i, "src": src, "dst": dst, "protocol": protocol, "port": port,
                "count": count, "reason": reason,
            })
            continue
        bundle["network"].append({
            "id": f"flow-{i}", "src": src, "dst": dst, "protocol": protocol,
            "port": port, "count": count,
        })
    return bundle

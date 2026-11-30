"""Build candidates and semantic evidence directly from a QYMH capture batch."""

import hashlib
import json
import math
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from adapters import _bundle, _load, _service
from semantic_dependency import extract_evidence


ASSOCIATION_SECONDS = 5.0
WIRE_FILE = "native-scoped-l7.jsonl"


def _seconds(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Kubernetes identity timestamps must have a time zone")
    return parsed.timestamp()


def _catalog(identity):
    services = []
    addresses = defaultdict(list)
    vips = defaultdict(list)
    instances = defaultdict(list)
    lifetimes = {}
    for svc in identity["services"]["items"]:
        meta, spec = svc["metadata"], svc["spec"]
        service = _service(meta["namespace"], meta["name"], spec.get("selector"),
                           spec.get("ports", []), "targetPort")
        services.append(service)
        interval = _interval(meta, service["id"])
        lifetimes[service["id"]] = interval[:2]
        for ip in set(spec.get("clusterIPs") or [spec.get("clusterIP")]) - {None, "None", ""}:
            addresses[ip].append(interval)
            vips[ip].append((*interval, spec.get("ports", [])))
    namespaces = {s["id"].split("/")[0] for s in services}
    if len(namespaces) != 1:
        raise ValueError("QYMH native capture expects one service namespace")
    namespace = namespaces.pop()
    for pod in identity["pods"]:
        meta = pod["metadata"]
        if meta["namespace"] != namespace:
            raise ValueError("Mixed namespaces in capture Pod inventory")
        labels = meta.get("labels", {})
        status = pod["status"]
        for svc in services:
            selector = svc["selector"]
            if selector and all(labels.get(k) == v for k, v in selector.items()):
                pod_start, pod_end, service_id = _interval(meta, svc["id"])
                svc_start, svc_end = lifetimes[service_id]
                interval = (max(pod_start, svc_start), min(pod_end, svc_end), service_id)
                addresses[meta["name"]].append(interval)
                ips = {p["ip"] for p in status.get("podIPs", [])} | {status.get("podIP")}
                for ip in ips - {None, "", status.get("hostIP")}:
                    if not pod.get("spec", {}).get("hostNetwork"):
                        addresses[ip].append(interval)
                        instances[ip].append((*interval, meta["name"]))
    return namespace, services, addresses, vips, instances


def _interval(meta, identity):
    start = _seconds(meta["creationTimestamp"])
    end = _seconds(meta["deletionTimestamp"]) if meta.get("deletionTimestamp") else math.inf
    return start, end, identity


def _resolve(addresses, key, stamp):
    matches = {name for start, end, name in addresses.get(key, []) if start <= stamp < end}
    return next(iter(matches)) if len(matches) == 1 else None


def _destination(ip, frontend_port, stamp, service, vips, instances):
    active_vips = [row for row in vips.get(ip, ()) if row[0] <= stamp < row[1]]
    if not active_vips:
        pods = {host for start, end, name, host in instances.get(ip, ())
                if name == service and start <= stamp < end}
        return frontend_port, pods
    targets = [p.get("targetPort", p["port"]) for _, _, _, ports in active_vips
               for p in ports if p.get("protocol", "TCP") == "TCP" and p["port"] == frontend_port]
    if len(active_vips) != 1 or len(targets) != 1 or type(targets[0]) is not int:
        return frontend_port, set()
    pods = {host for entries in instances.values() for start, end, name, host in entries
            if name == service and start <= stamp < end}
    return targets[0], pods


def _read_network(root, start, end, manifest, digests, addresses, vips, instances, bundle):
    checksum = hashlib.sha256()
    groups = defaultdict(list)
    prior = set()
    skipped = bundle["provenance"]["skipped"]
    with (root / WIRE_FILE).open("rb") as stream:
        for line_no, line in enumerate(stream, 1):
            checksum.update(line)
            if not line.strip():
                continue
            row = json.loads(line)
            stamp = row["start_time"] / 1_000_000
            if stamp >= end:
                continue
            if row.get("protocol") != 6 or row.get("msg_type") != "Request":
                if stamp >= start:
                    skipped.append({"wire_line": line_no, "reason": "outside_tcp_request_scope"})
                continue
            seq = row.get("req_tcp_seq")
            sock = (row["ip_src"], row["ip_dst"], row["port_src"], row["port_dst"])
            if stamp < start:
                if seq is not None:
                    prior.add((*sock, seq))
                continue
            src = _resolve(addresses, row["ip_src"], stamp)
            dst = _resolve(addresses, row["ip_dst"], stamp)
            if not src or not dst:
                skipped.append({"wire_line": line_no, "reason": "unresolved_service_identity"})
                continue
            # Without a sequence number, keep the tap as an observation only.
            key = (src, dst, *sock, ("seq", seq) if seq is not None else ("line", line_no))
            groups[key].append((line_no, row))
    if checksum.hexdigest() != manifest.get(WIRE_FILE):
        raise ValueError(f"{WIRE_FILE}: SHA-256 mismatch or missing manifest entry")
    digests[WIRE_FILE] = checksum.hexdigest()
    rpcs = []
    for (src, dst, ip_src, ip_dst, port_src, port_dst, marker), taps in groups.items():
        line_no, earliest = min(taps, key=lambda tap: tap[1]["start_time"])
        if marker[0] == "seq" and (ip_src, ip_dst, port_src, port_dst, marker[1]) in prior:
            skipped.append({"wire_line": line_no, "reason": "rpc_started_before_window"})
            continue
        net = {"id": f"wire-{line_no}", "src": src, "dst": dst, "protocol": "TCP", "port": port_dst,
               "time": earliest["start_time"] / 1_000_000, "count": 1}
        net["port"], pods = _destination(ip_dst, port_dst, net["time"], dst, vips, instances)
        bundle["network"].append(net)
        if len(pods) != 1:
            skipped.append({"network_id": net["id"], "reason": "unresolved_destination_pod_or_target_port"})
            bundle["ambiguous_attributions"].append({"network_id": net["id"], "source": f"{WIRE_FILE} line {line_no}"})
            continue
        if marker[0] == "line":
            skipped.append({"network_id": net["id"], "reason": "missing_tcp_sequence_for_attribution"})
            continue
        # Distinct method/path observations on a single physical key are ambiguous.
        signatures = {(r.get("request_type"), r.get("request_resource")) for _, r in taps}
        if len(signatures) != 1:
            skipped.append({"network_id": net["id"], "reason": "inconsistent_rpc_taps"})
            bundle["ambiguous_attributions"].append({"network_id": net["id"], "source": f"{WIRE_FILE} line {line_no}"})
            continue
        method, path = signatures.pop()
        if method and path:
            rpcs.append({"net": net, "ip_src": ip_src, "port_src": port_src,
                         "host": next(iter(pods)), "method": method.upper(), "path": path, "taps": taps})
    return rpcs


def _rpc_index(rpcs):
    index = defaultdict(list)
    for rpc in rpcs:
        net = rpc["net"]
        key = (net["dst"], rpc["host"], net["port"], rpc["port_src"], rpc["path"], rpc["method"])
        index[key].append((net["time"], rpc))
    for rows in index.values():
        rows.sort(key=lambda entry: entry[0])
    return index


def _options(event, callee, stamp, index):
    req, peer, correlation = event["request"], event["identity"], event["correlation"]
    client_port = peer.get("client_port")
    if not client_port or not req.get("method") or not req.get("path"):
        return []
    direct, proxied = [], []
    key = (callee, event.get("environment", {}).get("host_id"), req.get("server_port"),
           client_port, req["path"], req["method"].upper())
    rows = index.get(key, ())
    left = bisect_right(rows, stamp - ASSOCIATION_SECONDS, key=lambda entry: entry[0])
    right = bisect_left(rows, stamp + ASSOCIATION_SECONDS, key=lambda entry: entry[0])
    for _, rpc in rows[left:right]:
        trace, parent = correlation.get("trace_id"), correlation.get("parent_span_id")
        pairs = {(t, row.get("span_id")) for _, row in rpc["taps"] for t in (row.get("trace_ids") or [])}
        if trace and pairs and trace not in {t for t, _ in pairs}:
            continue
        comparable_spans = {span for t, span in pairs if t == trace and span}
        if parent and comparable_spans and parent not in comparable_spans:
            continue
        if rpc["ip_src"] == peer.get("client_ip"):
            direct.append((rpc, "peer_socket_method_path_time"))
        elif trace and parent and (trace, parent) in pairs:
            proxied.append((rpc, "trace_parent_socket_method_path_time"))
    return direct + proxied


def _compatible_end(start, end):
    for section, fields in (("correlation", ("trace_id", "span_id", "parent_span_id")),
                            ("request", ("method", "path", "server_port")),
                            ("time", ("request_start_time",))):
        for key in fields:
            left, right = start.get(section, {}).get(key), end.get(section, {}).get(key)
            if key == "method" and left and right:
                left, right = left.upper(), right.upper()
            if left is not None and right is not None and left != right:
                return False
    return True


def _operation(method, path, registry):
    concrete = f"{method.upper()} {path}"
    operations = registry.get("business", []) + registry.get("nonbusiness", [])
    if concrete in operations:
        return concrete
    hits = []
    for operation in operations:
        parts = operation.split("/")
        pattern = "/".join(r"[^/]+" if re.fullmatch(r"\{[^{}]+\}", part) else re.escape(part) for part in parts)
        if re.fullmatch(pattern, concrete):
            hits.append(operation)
    return hits[0] if len(hits) == 1 else None


def import_native(root: Path, window: str):
    """Read one batch-* directory, replay all scoped native TCP request records in a window."""
    root, digests = Path(root), {}
    manifest = _load(root / "SHA256.json", digests, "SHA256.json")

    def checked(name):
        return _load(root / name, digests, name, manifest)

    windows = [row for row in checked("windows.json") if row["window_id"] == window]
    if len(windows) != 1:
        raise ValueError(f"Missing or duplicate capture window: {window}")
    start, end = windows[0]["start"], windows[0]["end"]
    if not math.isfinite(start) or not math.isfinite(end) or not start < end:
        raise ValueError("Invalid capture interval")
    namespace, services, addresses, vips, instances = _catalog(checked("identity.json"))
    bundle = _bundle(window, services, "qymh-native", digests)
    bundle["ambiguous_attributions"] = []
    bundle["provenance"].update(
        capture_namespace=namespace, interval_seconds=[start, end], association_seconds=ASSOCIATION_SECONDS,
        observation_unit="physical TCP requests; missing-sequence taps retained unassociated",
    )
    rpc_index = _rpc_index(_read_network(root, start, end, manifest, digests, addresses, vips, instances, bundle))
    registry = checked("operation-registry.json")
    bundle["operations"] = {f"{namespace}/{name}": table for name, table in registry.items()}
    skipped = bundle["provenance"]["skipped"]
    proposals = defaultdict(list)
    ambiguous = set()
    log_sources = {}
    bundle["provenance"]["rasp_log_files"] = log_sources
    for service in services:
        app = service["id"].split("/")[1]
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", app):
            raise ValueError(f"Invalid capture service name: {app}")
        file = f"{app}-rasp-events.json"
        log_sources[app] = file if file in manifest else None
        if file not in manifest:
            continue
        events = checked(file)
        starts, ends = [], defaultdict(list)
        for index, event in enumerate(events):
            kind = event["rasp_event"].get("operation")
            if kind not in ("request_start", "request_end"):
                continue
            stamp = event["time"]["event_time_unix_ms"] / 1000
            if not start <= stamp < end:
                continue
            key = (event.get("environment", {}).get("host_id"), event["correlation"].get("request_id"))
            if kind == "request_start":
                starts.append((index, event, stamp, key))
            else:
                ends[key].append((stamp, index))
        occurrences = Counter(key for _, _, _, key in starts)
        for index, event, stamp, key in starts:
            host, request_id = key
            callee = _resolve(addresses, host, stamp)
            ref = f"{file}#/{index}"
            if callee != f"{namespace}/{app}":
                skipped.append({"log": ref, "reason": "unresolved_emitter_or_request"})
                continue
            options = _options(event, callee, stamp, rpc_index)
            if len(options) != 1 or (request_id and occurrences[key] != 1):
                ambiguous.update(rpc["net"]["id"] for rpc, _ in options)
                bundle["ambiguous_attributions"].extend(
                    {"network_id": rpc["net"]["id"], "source": ref} for rpc, _ in options)
                skipped.append({"log": ref, "reason": "ambiguous_rpc" if options else "no_matching_rpc",
                                "candidate_ids": [rpc["net"]["id"] for rpc, _ in options]})
                continue
            rpc, association = options[0]
            net = rpc["net"]
            caller = (_resolve(addresses, event["identity"].get("client_ip"), stamp)
                      if association == "peer_socket_method_path_time" else net["src"])
            req = event["request"]
            op = _operation(req["method"], req["path"], registry.get(app, {}))
            completed = [i for finish, i in ends[key] if request_id and finish >= stamp
                         and _compatible_end(event, events[i])]
            if len(completed) != 1:
                completed = []
            refs = f"{ref}; {WIRE_FILE} line {net['id'].split('-')[1]}; {association}"
            if completed:
                refs += f"; end {file}#/{completed[0]}"
            raw = dict(net, caller=caller, callee=callee, operation=op, outcome="processed" if completed else None,
                       network_time=net["time"], log_time=stamp, request_id=request_id, source=refs)
            features = extract_evidence(raw, bundle["operations"], ASSOCIATION_SECONDS)
            proposals[net["id"]].append({
                "network_id": net["id"], "request_id": request_id, "source": refs,
                "features": features["features"], "hard_reasons": features["hard_reasons"],
                "complete": features["complete"], "caller": caller, "callee": callee,
                "operation": op, "outcome": raw["outcome"], "network_time": net["time"],
                "log_time": stamp, "association_method": association,
            })
    for net_id, candidates in proposals.items():
        if len(candidates) == 1 and net_id not in ambiguous:
            bundle["archived_evidence"].extend(candidates)
        else:
            bundle["ambiguous_attributions"].extend(
                {"network_id": net_id, "source": candidate["source"]} for candidate in candidates)
            skipped.append({"network_id": net_id, "reason": "multiple_matching_logs",
                            "log_refs": [row["source"] for row in candidates]})
    return bundle

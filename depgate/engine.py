"""Window-scoped dependency discovery on normalized observation records."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
import math

from semantic_dependency import classify, extract_evidence, validate_evidence, validate_model


def _text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _time(value, field):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError(f"{field} must be a finite timestamp in seconds")
    return value


def _rows(data, key):
    rows = data.get(key, [])
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError(f"{key} must be an array of objects")
    return rows


def _index(rows, section):
    index = {}
    for row in rows:
        key = _text(row.get("id"), f"{section}.id")
        if key in index:
            raise ValueError(f"Duplicate {section} id: {key}")
        index[key] = row
    return index


def _port(value):
    if type(value) != int or not 1 <= value <= 65535:
        raise ValueError("port must be an integer from 1 to 65535")
    return value


def _protocol(value):
    proto = _text(value, "protocol").upper()
    if proto not in ("TCP", "UDP", "SCTP"):
        raise ValueError(f"Unsupported transport protocol: {proto}")
    return proto


def _registry(data, services):
    if not isinstance(data, dict):
        raise ValueError("operations must be keyed by service id")
    for name, entries in data.items():
        if name not in services or not isinstance(entries, dict):
            raise ValueError(f"Unknown service or invalid operation registry: {name}")
        for kind in ("business", "nonbusiness"):
            values = entries.get(kind, [])
            if not isinstance(values, list):
                raise ValueError(f"operations.{name}.{kind} must be an array")
            for value in values:
                _text(value, "operation")
        if set(entries.get("business", [])) & set(entries.get("nonbusiness", [])):
            raise ValueError(f"Conflicting operation types for {name}")
    return data


def _identities(bundle, services):
    mappings = defaultdict(list)
    for row in _rows(bundle, "identities"):
        endpoint = _text(row.get("endpoint"), "identities.endpoint")
        start = _time(row.get("start"), "identities.start")
        end = _time(row.get("end"), "identities.end")
        service = _text(row.get("service"), "identities.service")
        if start >= end or service not in services:
            raise ValueError(f"Invalid identity binding for {endpoint}")
        mappings[endpoint].append((start, end, service))
    return mappings


def _resolve(row, side, mappings, services):
    service, endpoint = row.get(side), row.get(side + "_endpoint")
    if service is not None:
        _text(service, side)
    if endpoint is None:
        return (service, None) if service in services else (None, "unknown_service")
    _text(endpoint, side + "_endpoint")
    stamp = row.get("time")
    if stamp is None:
        return None, "missing_identity_timestamp"
    active = {name for start, end, name in mappings[endpoint] if start <= stamp < end}
    if len(active) != 1:
        return None, "ambiguous_mapping" if active else "no_active_mapping"
    observed = active.pop()
    if service is not None and service != observed:
        return None, "mapping_conflict"
    return observed, None


def _links(events, logs, delta):
    """Return candidate pairings. Shared request IDs may span several hops."""
    by_request = defaultdict(list)
    timed_pairs = defaultdict(list)
    for nid, event in events.items():
        if event.get("request_id") is not None:
            by_request[event["request_id"]].append(nid)
        if event.get("time") is not None:
            timed_pairs[event["src"], event["dst"]].append((event["time"], nid))
    for rows in timed_pairs.values():
        rows.sort()
    proposals = defaultdict(list)
    for lid, log in logs.items():
        rid, stamp = log.get("request_id"), log.get("time")
        def transport_matches(nid):
            event = events[nid]
            return ((log.get("port") is None or log["port"] == event["port"]) and
                    (log.get("protocol") is None or log["protocol"].upper() == event["protocol"]))

        same_id = [nid for nid in by_request.get(rid, []) if transport_matches(nid) and
                   (stamp is None or events[nid].get("time") is None or
                    abs(events[nid]["time"] - stamp) < delta)]
        # Request IDs may be shared by different hops. Prefer matching
        # direction before attributing a conflicting object to another hop.
        matching_hop = [nid for nid in same_id if
                        (log.get("caller") is None or log["caller"] == events[nid]["src"]) and
                        (log.get("callee") is None or log["callee"] == events[nid]["dst"])]
        if matching_hop:
            for nid in matching_hop:
                proposals[nid].append((lid, "request_id"))
            continue
        fallback = []
        if stamp is not None:
            rows = timed_pairs.get((log.get("caller"), log.get("callee")), [])
            start = bisect_right(rows, stamp - delta, key=lambda entry: entry[0])
            end = bisect_left(rows, stamp + delta, key=lambda entry: entry[0])
            fallback = [nid for _, nid in rows[start:end] if transport_matches(nid)
                        and (rid is None or events[nid].get("request_id") is None)]
        if fallback:
            for nid in fallback:
                proposals[nid].append((lid, "service_direction_time"))
        else:
            for nid in same_id:
                proposals[nid].append((lid, "request_id"))
    # Keep weaker alternatives for the ambiguity check in both directions.
    # Removing a nearby log just because this event has better ID evidence
    # would incorrectly make it a unique match for a different network event.
    return proposals


def _unresolved_match(log, event, delta):
    for log_field, net_field in (("caller", "src"), ("callee", "dst"), ("port", "port")):
        if log.get(log_field) is not None and event.get(net_field) is not None and log[log_field] != event[net_field]:
            return False
    if log.get("protocol") and log["protocol"].upper() != event["protocol"]:
        return False
    left, right = log.get("request_id"), event.get("request_id")
    log_time, net_time = log.get("time"), event.get("time")
    if left is not None and right is not None:
        return left == right and (None in (log_time, net_time) or abs(log_time - net_time) < delta)
    return (log.get("caller") is not None and log.get("callee") is not None
            and None not in (log_time, net_time) and abs(log_time - net_time) < delta)


def _check_model(model):
    if not isinstance(model, dict) or not isinstance(model.get("weights"), list):
        raise ValueError("A semantic-weights-v1 model object is required")
    for number in [*model["weights"], model.get("theta_p"), model.get("theta_c")]:
        if type(number) not in (int, float) or not math.isfinite(number):
            raise ValueError("Weights and thresholds must be finite numbers")
    validate_model(model)


def _competing_events(unresolved, logs, log_targets, delta):
    by_id = defaultdict(list)
    timed = sorted((row["time"], row["id"], row) for row in unresolved if row.get("time") is not None)
    for row in unresolved:
        if row.get("request_id") is not None:
            by_id[row["request_id"]].append(row)
    result = {}
    for lid in log_targets:
        log = logs[lid]
        rid, stamp = log.get("request_id"), log.get("time")
        candidates = list(by_id.get(rid, ()))
        if stamp is not None and log.get("caller") and log.get("callee"):
            left = bisect_right(timed, stamp - delta, key=lambda entry: entry[0])
            right = bisect_left(timed, stamp + delta, key=lambda entry: entry[0])
            candidates.extend(row for _, _, row in timed[left:right]
                              if rid is None or row.get("request_id") is None)
        result[lid] = sorted(row["id"] for row in candidates if _unresolved_match(log, row, delta))
    return result


def _combine_request_logs(records, event):
    """Join complementary fields only when logs identify one physical request."""
    rid = event.get("request_id")
    if (event.get("count", 1) != 1 or not rid or len(records) < 2
            or any(r["complete"] or r["hard_reasons"] or r.get("association") != "request_id"
                   or r.get("request_id") != rid or r.get("log_time") is None for r in records)
            or event.get("time") is None):
        return None
    for field in ("operation", "caller", "callee"):
        if len({r[field] for r in records if r.get(field) is not None}) > 1:
            return None
    # Require at least one log with independently resolved caller and callee.
    features = [max(r["features"][i] for r in records) for i in range(3)]
    if features != [1, 1, 1]:
        return None
    features.append(min(r["features"][3] for r in records))
    return dict(records[0], features=features, complete=True, association="request_lifecycle",
                source=" + ".join(str(r["source"]) for r in records),
                component_log_ids=[r["log_id"] for r in records])


def _decide_edge(edge, events, model):
    groups = defaultdict(list)
    for record in edge["evidence"]:
        if record["associated"] and not record["ambiguous"]:
            nid = record["network_id"]
            # An archive network row can summarize several distinct requests.
            rid = record.get("request_id") if events[nid].get("count", 1) > 1 else None
            groups[nid, rid].append(record)
    conflicts = []
    eligible = []
    usable_count = 0
    covered = defaultdict(int)
    for (nid, rid), records in groups.items():
        conflict = any({0, 1} <= {r["features"][i] for r in records} for i in range(3))
        if conflict:
            conflicts.append({"network_id": nid, "request_id": rid,
                              "sources": [r["source"] for r in records]})
        else:
            eligible.extend(records)
            usable_count += sum(not r["hard_reasons"] for r in records)
            joined = _combine_request_logs(records, events[nid])
            if joined is not None:
                eligible.append(joined)
            # Count a request once. Anonymous records in an aggregate cannot
            # establish how many distinct requests were covered.
            if events[nid].get("count", 1) == 1 or rid is not None:
                covered[nid] += 1
    coverage = sum(min(covered[nid], events[nid].get("count", 1)) for nid in edge["network_ids"])
    edge.update(conflicts=conflicts, covered_count=coverage, uncovered_count=edge["count"] - coverage)
    edge["uncovered_network_ids"] = [nid for nid in edge["network_ids"]
                                     if covered[nid] < events[nid].get("count", 1)]
    decision = classify({"records": eligible, "verification_exhausted": "verification_source" in edge}, model)
    decision.pop("best_evidence")
    winner = decision.pop("confirming_evidence")
    if winner is not None:
        decision["confirming_source"] = {k: winner.get(k) for k in ("network_id", "request_id", "source")}
        if "component_log_ids" in winner:
            decision["confirming_source"]["component_log_ids"] = winner["component_log_ids"]
    if decision["state"] != "confirmed":
        if conflicts:
            decision.update(state="pending", reason="conflicting_request_evidence")
        elif edge.get("ambiguous_attributions") or any(r["ambiguous"] for r in edge["evidence"]):
            decision.update(state="pending", reason="ambiguous_attribution")
        elif decision["state"] == "excluded" and edge["uncovered_count"]:
            decision.update(state="pending", reason="incomplete_request_coverage")
    decision["associated_count"] = sum(r["associated"] for r in edge["evidence"])
    decision["usable_count"] = usable_count
    edge.update(decision)


def discover(bundle, model, delta=5.0):
    """Infer directed dependencies for one window; all timestamps are seconds."""
    _check_model(model)
    if _time(delta, "delta") <= 0:
        raise ValueError("delta must be positive")
    if not isinstance(bundle, dict):
        raise ValueError("Expected one observation window object")
    window = _text(bundle.get("window_id"), "window_id")
    for field in ("services", "network"):
        if field not in bundle:
            raise ValueError(f"Missing required field {field}")
    services = _index(_rows(bundle, "services"), "service")
    for name in services:
        parts = name.split("/")
        if len(parts) != 2 or not all(part.strip() for part in parts):
            raise ValueError(f"Service id must be namespace/name: {name}")
    operations = _registry(bundle.get("operations", {}), services)
    mappings = _identities(bundle, services)
    logs = _index(_rows(bundle, "logs"), "log")
    network = _index(_rows(bundle, "network"), "network")
    for row in [*network.values(), *logs.values()]:
        if row.get("window_id", window) != window:
            raise ValueError(f"Event {row['id']} belongs to another window")
        if row.get("request_id") is not None:
            _text(row["request_id"], "request_id")
        if row.get("time") is not None:
            _time(row["time"], "time")
    for log in logs.values():
        for field in ("caller", "callee", "operation", "outcome"):
            if log.get(field) is not None:
                _text(log[field], field)
        if log.get("port") is not None:
            _port(log["port"])
        if log.get("protocol") is not None:
            _protocol(log["protocol"])

    unresolved, unresolved_events, events, edges = [], [], {}, {}
    for nid, row in sorted(network.items()):
        protocol, port = _protocol(row.get("protocol")), _port(row.get("port"))
        count = row.get("count", 1)
        if type(count) != int or count < 1:
            raise ValueError(f"Expected positive integer count in {nid}")
        src, src_err = _resolve(row, "src", mappings, services)
        dst, dst_err = _resolve(row, "dst", mappings, services)
        if src_err or dst_err:
            unresolved.append({"network_id": nid, "src_issue": src_err, "dst_issue": dst_err})
            unresolved_events.append(dict(row, src=src, dst=dst, protocol=protocol))
            continue
        key = (src, dst, protocol, port)
        events[nid] = dict(row, src=src, dst=dst, protocol=protocol, key=key)
        edge = edges.setdefault(key, dict(src=src, dst=dst, protocol=protocol, port=port,
                                          count=0, network_ids=[], evidence=[]))
        edge["count"] += count
        edge["network_ids"].append(nid)

    links = _links(events, logs, delta)
    log_targets = defaultdict(list)
    for nid, pairs in links.items():
        for lid, _ in pairs:
            log_targets[lid].append(nid)
    ambiguous = []
    competing = _competing_events(unresolved_events, logs, log_targets, delta)
    for nid, pairs in sorted(links.items()):
        net = events[nid]
        for lid, method in sorted(pairs):
            log = logs[lid]
            record = dict(log, src=net["src"], dst=net["dst"], network_time=net.get("time"),
                          log_time=log.get("time"), network_request_id=net.get("request_id"),
                          source=log.get("source") or lid)
            item = extract_evidence(record, operations, delta)
            uncertain = (bool(competing[lid]) or len(log_targets[lid]) > 1
                         or (method != "request_id" and len(pairs) > 1))
            if uncertain:
                item["complete"] = False
                diagnostic = {"network_id": nid, "log_id": lid}
                if competing[lid]:
                    diagnostic["unresolved_competitors"] = competing[lid]
                ambiguous.append(diagnostic)
            item.update(network_id=nid, log_id=lid, association=method, ambiguous=uncertain,
                        operation=log.get("operation"), outcome=log.get("outcome"),
                        caller=log.get("caller"), callee=log.get("callee"),
                        network_request_id=net.get("request_id"),
                        network_time=net.get("time"), log_time=log.get("time"))
            edges[net["key"]]["evidence"].append(item)

    archived = _rows(bundle, "archived_evidence")
    if archived and delta != 5:
        raise ValueError("Archived association features require the original 5-second delta")
    for row in archived:
        if row.get("window_id", window) != window:
            raise ValueError("Archived evidence belongs to another window")
        nid = _text(row.get("network_id"), "archived_evidence.network_id")
        if nid not in events:
            raise ValueError(f"Evidence references unresolved or unknown network event {nid}")
        method = _text(row.get("association_method", "archived"), "association_method")
        net_id, log_id = events[nid].get("request_id"), row.get("request_id")
        if (row.get("associated", True) is not True or row.get("ambiguous", False) is not False
                or net_id is not None and log_id is not None and net_id != log_id):
            raise ValueError(f"Conflicting archived attribution for {nid}")
        item = dict(row, associated=True, association=method, ambiguous=False)
        _text(item.get("source"), "archived_evidence.source")
        xs = item.get("features")
        if not isinstance(xs, list) or any(type(x) not in (int, float) for x in xs):
            raise ValueError("Archived features must be an array of numbers")
        if not isinstance(item.get("hard_reasons"), list) or type(item.get("complete")) != bool:
            raise ValueError("Archived evidence requires hard_reasons and complete")
        allowed_reasons = {"object_or_direction_conflict", "explicit_nonbusiness_operation", "explicit_not_arrived"}
        if any(not isinstance(reason, str) or reason not in allowed_reasons for reason in item["hard_reasons"]):
            raise ValueError("Invalid archived hard exclusion reason")
        validate_evidence(item)
        reasons = ("object_or_direction_conflict", "explicit_nonbusiness_operation", "explicit_not_arrived")
        if any(x not in (0, 0.5, 1) or ((x == 0) != (reason in item["hard_reasons"]))
               for x, reason in zip(xs[:3], reasons)):
            raise ValueError("Archived semantic components contradict the hard reasons")
        edges[events[nid]["key"]]["evidence"].append(item)

    external_ambiguity = _rows(bundle, "ambiguous_attributions")
    for record in external_ambiguity:
        if record.get("window_id", window) != window:
            raise ValueError("Ambiguous attribution belongs to another window")
        nid = _text(record.get("network_id"), "ambiguous_attributions.network_id")
        if nid not in events:
            raise ValueError(f"Ambiguous attribution references unknown network event {nid}")
        _text(record.get("source"), "ambiguous_attributions.source")
        edges[events[nid]["key"]].setdefault("ambiguous_attributions", []).append(record)

    for record in _rows(bundle, "verification_exhausted_edges"):
        if record.get("window_id", window) != window:
            raise ValueError("Verification belongs to another window")
        key = (_text(record.get("src"), "src"), _text(record.get("dst"), "dst"),
               _protocol(record.get("protocol")), _port(record.get("port")))
        if key not in edges:
            raise ValueError(f"Verification references unknown edge {key}")
        edges[key]["verification_source"] = _text(record.get("source"), "verification source")

    for edge in edges.values():
        _decide_edge(edge, events, model)
    return {"window_id": window, "nodes": [services[name] for name in sorted(services)],
            "edges": [edges[key] for key in sorted(edges)], "diagnostics": {
                "unresolved_network": unresolved, "unmatched_logs": sorted(set(logs) - set(log_targets)),
                "ambiguous_links": ambiguous, "ambiguous_attributions": external_ambiguity}}

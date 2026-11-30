"""Compile confirmed Pod-to-Pod dependencies into reviewable NetworkPolicies."""

from collections import Counter, defaultdict
from hashlib import sha256
import re


DNS_LABEL = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
LABEL_NAME = re.compile(r"[A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?")
PROTOCOLS = ("TCP", "UDP", "SCTP")


def _valid_id(identity):
    if not isinstance(identity, str):
        return False
    parts = identity.split("/")
    return len(parts) == 2 and all(DNS_LABEL.fullmatch(part) for part in parts)


def _valid_label(key, value):
    if not isinstance(key, str) or not isinstance(value, str):
        return False
    prefix, slash, name = key.rpartition("/")
    if slash and (len(prefix) > 253 or not all(DNS_LABEL.fullmatch(x) for x in prefix.split("."))):
        return False
    return LABEL_NAME.fullmatch(name) and (value == "" or LABEL_NAME.fullmatch(value))


def _selector_issues(nodes):
    """Equality selectors intersect unless a shared label has conflicting values."""
    issues = {}
    by_namespace = defaultdict(list)
    for node in nodes:
        identity = node.get("id")
        if not _valid_id(identity):
            continue
        selector = node.get("selector")
        if not isinstance(selector, dict) or not selector:
            issues[identity] = "missing_pod_selector"
        elif not all(_valid_label(k, v) for k, v in selector.items()):
            issues[identity] = "invalid_pod_selector"
        else:
            by_namespace[identity.split("/")[0]].append((identity, selector))
    for entries in by_namespace.values():
        for index, (identity, selector) in enumerate(entries):
            for other_id, other in entries[index + 1:]:
                if all(selector[k] == other[k] for k in selector.keys() & other.keys()):
                    issues[identity] = issues[other_id] = "overlapping_pod_selectors"
    return issues


def _port_issue(node, protocol, port):
    if protocol not in PROTOCOLS or type(port) is not int or not 1 <= port <= 65535:
        return "invalid_transport_or_port"
    matches = [
        p for p in node.get("pod_ports") or []
        if isinstance(p, dict) and type(p.get("port")) is int
        and p["port"] == port and p.get("protocol") == protocol
    ]
    if not matches:
        return "unresolved_pod_target_port"
    if len(matches) > 1:
        return "ambiguous_pod_target_port"
    return None


def _rule(local, remote, direction, edge, token):
    namespace = local["id"].split("/")[0]
    peer_namespace = remote["id"].split("/")[0]
    peer = {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": peer_namespace}},
        "podSelector": {"matchLabels": dict(remote["selector"])},
    }
    rule = {
        "from" if direction == "Ingress" else "to": [peer],
        "ports": [{"protocol": edge["protocol"], "port": edge["port"]}],
    }
    name = f"depgate-{direction.lower()}-{token}"
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "depgate"},
            "annotations": {
                "depgate/source-service": edge["src"],
                "depgate/destination-service": edge["dst"],
            },
        },
        "spec": {
            "podSelector": {"matchLabels": dict(local["selector"])},
            "policyTypes": [direction],
            direction.lower(): [rule],
        },
    }


def generate(graph):
    """Return a Kubernetes List and one decision per input edge, without cluster I/O.

    Numeric ports in the graph describe the observed destination Pod port.
    A Service's frontend port alone cannot establish that port.
    """
    nodes = {}
    duplicates = set()
    for node in graph["nodes"]:
        identity = node.get("id")
        if _valid_id(identity):
            if identity in nodes:
                duplicates.add(identity)
            nodes[identity] = node
    issues = _selector_issues(graph["nodes"])
    issues.update(dict.fromkeys(duplicates, "duplicate_service_identity"))
    edges = graph["edges"]
    fields = ("src", "dst", "protocol", "port")
    valid_keys = Counter(
        tuple(edge.get(k) for k in fields) for edge in edges
        if _valid_id(edge.get("src")) and _valid_id(edge.get("dst"))
        and edge.get("protocol") in PROTOCOLS and type(edge.get("port")) is int
    )
    policies, audit = [], []
    for edge in edges:
        row = {k: edge.get(k) for k in (*fields, "state")}
        src, dst, protocol, port = (row[k] for k in fields)
        reason = None
        if row["state"] != "confirmed":
            reason = "dependency_not_confirmed"
        elif not _valid_id(src) or not _valid_id(dst):
            reason = "invalid_service_identity"
        elif src not in nodes or dst not in nodes:
            reason = "unknown_service_identity"
        elif src in issues or dst in issues:
            reason = issues.get(src) or issues[dst]
        else:
            reason = _port_issue(nodes[dst], protocol, port)
            if reason is None and valid_keys[src, dst, protocol, port] > 1:
                reason = "duplicate_dependency_tuple"
        names = []
        if reason is None:
            token = sha256(f"{src}|{dst}|{protocol}|{port}".encode()).hexdigest()[:20]
            for local, remote, direction in ((src, dst, "Egress"), (dst, src, "Ingress")):
                doc = _rule(nodes[local], nodes[remote], direction, row, token)
                policies.append(doc)
                names.append(doc["metadata"]["namespace"] + "/" + doc["metadata"]["name"])
        row.update(action="generated" if names else "withheld",
                   reason=reason or "confirmed_with_resolved_selectors_and_port",
                   policy_names=names)
        audit.append(row)
    policies.sort(key=lambda p: (p["metadata"]["namespace"], p["metadata"]["name"]))
    return {"apiVersion": "v1", "kind": "List", "items": policies}, audit

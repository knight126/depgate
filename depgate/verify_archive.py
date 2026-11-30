"""Replay each QYMH archive window and verify its decisions against the archived reference."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

from adapters import import_archive
from engine import discover


class VerifiedFiles:
    """Keep one parsed copy of each reused archive file and verify every requested digest."""

    def __init__(self):
        self.cache = {}
        self.hashes = {}

    def read(self, path, digests, label, expected=None):
        if path not in self.cache:
            raw = path.read_bytes()
            self.cache[path] = json.loads(raw.decode("utf-8-sig")), sha256(raw).hexdigest()
        value, digest = self.cache[path]
        if expected is not None and expected.get(path.name) != digest:
            raise ValueError(f"Missing or mismatched SHA-256 for {label}")
        digests[label] = self.hashes[label] = digest
        return value


def verify(root, model_path):
    files = VerifiedFiles()
    evaluation = root / "evaluation"
    manifest = files.read(evaluation / "SHA256.json", {}, "evaluation/SHA256.json")
    def evaluation_file(name):
        return files.read(evaluation / name, {}, "evaluation/" + name, manifest)

    reference = defaultdict(dict)
    for row in evaluation_file("ours-predictions.json"):
        window, edge = row["window_id"], tuple(row["edge"])
        if edge in reference[window]:
            raise ValueError(f"Duplicate reference for {window}: {edge}")
        reference[window][edge] = (row["state"], row["score"], row["reason"])
    windows = {row["window_id"] for row in evaluation_file("network-only-ablation.json")["events"]}
    if not windows or windows != set(reference):
        raise ValueError("Observation and prediction reference window sets differ or are empty")
    model = files.read(model_path, {}, "model.json")
    states, matches = Counter(), Counter()
    mismatches = []
    unique_edges = set()
    key_differences = evaluated = 0
    for window in sorted(windows):
        bundle = import_archive(root, window, loader=files.read)
        actual = {}
        for row in discover(bundle, model)["edges"]:
            # The archive commit identifies a single namespace per batch.
            edge = (row["src"].split("/")[1], row["dst"].split("/")[1], row["protocol"], row["port"])
            actual[edge] = (row["state"], row["confidence"], row["reason"])
            states[row["state"]] += 1
        expected = reference[window]
        unique_edges.update(actual)
        evaluated += len(actual)
        key_differences += len(actual.keys() ^ expected.keys())
        for edge in sorted(actual.keys() | expected.keys()):
            actual_value, expected_value = actual.get(edge), expected.get(edge)
            if actual_value is not None and expected_value is not None:
                for field, left, right in zip(("state", "score", "reason"), actual_value, expected_value):
                    matches[field] += left == right
            if actual_value != expected_value and len(mismatches) < 10:
                mismatches.append(dict(window=window, edge=edge, expected=expected_value, actual=actual_value))
    return {
        "status": "mismatch" if mismatches else "matched",
        "windows": len(windows),
        "observed_edge_windows": evaluated,
        "reference_edge_windows": sum(len(group) for group in reference.values()),
        "distinct_edge_keys": len(unique_edges),
        "state_counts": dict(sorted(states.items())),
        "matching_fields": dict(sorted(matches.items())),
        "missing_or_extra_keys": key_differences,
        "first_mismatches": mismatches,
        "sha256": dict(sorted(files.hashes.items())),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="combined-v3 archive directory")
    parser.add_argument("--model", type=Path, default=Path(__file__).with_name("model.json"))
    args = parser.parse_args()
    try:
        result = verify(args.root, args.model)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(2, f"Archive validation failed: {exc}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(result["status"] != "matched")


if __name__ == "__main__":
    sys.exit(main())

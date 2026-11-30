"""Offline service dependency discovery and NetworkPolicy review."""
import argparse
import hashlib
import json
import math
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from adapters import import_archive, import_flow
from engine import discover
from native import import_native
from policy import generate
from report import render


ROOT = Path(__file__).resolve().parent
VERSION = "1.0.2"


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode()


def read(path):
    try:
        raw = path.read_bytes()
        return json.loads(raw.decode("utf-8-sig")), hashlib.sha256(raw).hexdigest()
    except (ValueError, UnicodeError) as exc:
        raise ValueError(f"{path}: {exc}") from exc


def publish(directory, files):
    """Publish a complete new run, or accept an identical existing result."""
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory.parent, prefix=".depgate-") as temporary:
        staged = Path(temporary) / "result"
        staged.mkdir()
        for name, data in files.items():
            (staged / name).write_bytes(data)
        if not directory.exists():
            try:
                staged.rename(directory)
                return
            except OSError:
                if not directory.exists():
                    raise
        if directory.is_dir() and {p.name for p in directory.iterdir()} == files.keys():
            if all((directory / k).is_file() and (directory / k).read_bytes() == v for k, v in files.items()):
                return
        raise ValueError(f"输出位置已存在，内容与本次运行不同。请指定新的 --out 目录：{directory}")


def run(args):
    bundle, input_hash = read(args.input)
    model, model_hash = read(args.model)
    if not math.isfinite(args.delta) or args.delta <= 0:
        raise ValueError("--delta 必须是有限正数")
    if not isinstance(bundle, dict) or not isinstance(model, dict):
        raise ValueError("输入包和模型必须为 JSON 对象")
    if bundle.get("archived_evidence") and args.delta != 5:
        raise ValueError("归档特征已按 5 秒关联窗口计算，请使用 --delta 5")
    extra_hashes = []
    for path in args.logs:
        rows, digest = read(path)
        if not isinstance(rows, list):
            raise ValueError(f"{path} 需要 JSON 日志数组")
        bundle.setdefault("logs", []).extend(rows)
        extra_hashes.append(digest)
    graph = discover(bundle, model, args.delta)
    policies, decisions = generate(graph)
    states = Counter(e["state"] for e in graph["edges"])
    summary = {
        "version": VERSION, "window_id": graph["window_id"],
        "services": len(graph["nodes"]), "candidates": len(graph["edges"]),
        "states": {key: states[key] for key in ("confirmed", "pending", "excluded")},
        "generated_edges": sum(d["action"] == "generated" for d in decisions),
        "policy_objects": len(policies["items"]), "deployment_status": "offline_candidate",
        "bundle_sha256": input_hash, "extra_logs_sha256": extra_hashes, "model_sha256": model_hash,
        "delta_seconds": args.delta, "weights": model["weights"],
        "theta_p": model["theta_p"], "theta_c": model["theta_c"],
        "provenance": bundle.get("provenance", {}),
    }
    confirmed = [{k: edge[k] for k in ("src", "dst", "protocol", "port", "confidence")}
                 for edge in graph["edges"] if edge["state"] == "confirmed"]
    files = {
        "dependencies.json": encode({"window_id": graph["window_id"], "nodes": graph["nodes"], "edges": confirmed}),
        "evidence.json": encode(graph),
        "networkpolicies.json": encode(policies),
        "gate-audit.json": encode(decisions),
        "summary.json": encode(summary),
        "report.html": render(graph, summary, decisions).encode(),
    }
    publish(args.out, files)
    return (f"{graph['window_id']}  候选 {len(graph['edges'])}  确认 {states['confirmed']}  "
            f"待判定 {states['pending']}  排除 {states['excluded']}  策略对象 {len(policies['items'])}\n{args.out.resolve()}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="服务依赖发现与门控策略生成（离线）")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("run", help="发现依赖、生成策略和审查报告")
    scan.add_argument("--input", type=Path, required=True, help="单窗口输入包 JSON")
    scan.add_argument("--model", type=Path, default=ROOT / "model.json")
    scan.add_argument("--delta", type=float, default=5.0, help="关联时间窗（秒）")
    scan.add_argument("--logs", type=Path, action="append", default=[], help="本窗口补充日志数组，可重复")
    scan.add_argument("--out", type=Path, required=True, help="结果目录")
    archive = sub.add_parser("import-archive", help="导入 QYMH combined-v3 已归属证据")
    archive.add_argument("--root", type=Path, required=True)
    archive.add_argument("--window", required=True)
    native = sub.add_parser("import-native", help="关联 QYMH 原始 DeepFlow 和 RASP 采集记录")
    native.add_argument("--batch", type=Path, required=True)
    native.add_argument("--window", required=True)
    flow = sub.add_parser("import-flow", help="导入 QYMH 采集器的窗口流量和服务清单")
    flow.add_argument("--inventory", type=Path, required=True)
    flow.add_argument("--flow", type=Path, required=True)
    for command in (archive, flow, native):
        command.add_argument("--out", type=Path, required=True, help="存放 input.json 的目录")
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            print(run(args))
        else:
            if args.command == "import-native":
                bundle = import_native(args.batch, args.window)
            elif args.command == "import-archive":
                bundle = import_archive(args.root, args.window)
            else:
                bundle = import_flow(args.inventory, args.flow)
            publish(args.out, {"input.json": encode(bundle)})
            print((args.out / "input.json").resolve())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(2, f"depgate: {exc}\n")


if __name__ == "__main__":
    main()

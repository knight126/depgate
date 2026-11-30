"""Render an offline, self-contained Chinese review page for one window."""
import json
from html import escape


LABEL = {"confirmed": "已确认", "pending": "待判定", "excluded": "已排除"}
REASONS = {
    "conflicting_request_evidence": "同一次请求的证据相互冲突",
    "incomplete_request_coverage": "部分观测缺少可归属的证据",
    "complete_business_evidence_above_threshold": "完整业务证据达到确认阈值",
    "all_associated_records_hard_excluded": "每条已关联证据均有明确排除原因",
    "below_lower_threshold_and_verification_exhausted": "已完成核验，分数低于排除阈值",
    "insufficient_or_ambiguous_evidence": "证据不足或归属尚有歧义",
    "ambiguous_attribution": "多条记录之间存在归属歧义",
    "unresolved_pod_target_port": "目标 Pod 端口尚未核实",
    "overlapping_pod_selectors": "同命名空间中的选择器可能选中相同 Pod",
    "missing_pod_selector": "缺少 Pod 选择器",
    "dependency_not_confirmed": "仅记录审查结论",
}


def h(value):
    return escape(str(value), quote=True)


def pretty(value):
    return h(json.dumps(value, ensure_ascii=False, indent=2))


def endpoint(value):
    ns, name = value.split("/", 1)
    return f"<span><strong>{h(name)}</strong><small>{h(ns)}</small></span>"


def feature_table(evidence):
    if not evidence:
        return "<p>本窗口没有可归属到这条边的业务日志。</p>"
    rows = []
    for record in evidence[:10]:
        operation = record.get("operation") or "见来源记录"
        cells = "".join(f"<td>{float(value):.3f}</td>" for value in record["features"])
        rows.append(f"<tr><td>{h(operation)}</td>{cells}</tr>")
    return ("<div class='scores'><table><caption>逐条证据分量（最多显示 10 条）</caption>"
            "<thead><tr><th>登记操作</th><th>对象</th><th>业务</th><th>到达</th><th>时间</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>")


def render(graph, summary, decisions):
    cards = []
    gates = {(d["src"], d["dst"], d["protocol"], d["port"]): d for d in decisions}
    for e in graph["edges"]:
        gate = gates[e["src"], e["dst"], e["protocol"], e["port"]]
        state = e["state"]
        reason = REASONS.get(e["reason"], e["reason"])
        gate_reason = ("已生成出站与入站策略" if gate["action"] == "generated"
                       else REASONS.get(gate["reason"], gate["reason"]))
        score = "无可评分记录" if e["confidence"] is None else f'{e["confidence"]:.4f}'
        basis = ""
        if e.get("confirming_source"):
            source = e["confirming_source"]
            basis = (f"<p>确认依据 {h(source['network_id'])} · {h(source['source'])} · "
                     f"完整证据得分 {e['complete_score']:.4f} / 阈值 {summary['theta_c']:.4f}</p>")
        if e["conflicts"]:
            basis += f"<p>冲突记录</p><pre>{pretty(e['conflicts'])}</pre>"
        if e["uncovered_network_ids"]:
            basis += f"<details><summary>覆盖不完整的观测</summary><pre>{pretty(e['uncovered_network_ids'])}</pre></details>"
        if state == "excluded":
            refs = [{k: r.get(k) for k in ("network_id", "source", "hard_reasons")}
                    for r in e["evidence"] if r["associated"] and not r["ambiguous"]]
            basis += f"<details><summary>排除依据</summary><pre>{pretty(refs)}</pre></details>"
            if "verification_source" in e:
                basis += f"<p>独立核验来源 {h(e['verification_source'])}</p>"
        cards.append(f"""<details class="edge" data-state="{state}"><summary>
        <span class="pair">{endpoint(e['src'])}<b aria-label="调用">→</b>{endpoint(e['dst'])}</span>
        <code>{h(e['protocol'])} / {e['port']}</code><span class="state {state}">{LABEL[state]}</span>
        <span class="detail">查看依据</span></summary><section><p>{h(reason)}。{h(gate_reason)}。</p>
        <p>观测计数 {e['count']} · 关联记录 {e['associated_count']} · 证据分数 {score}</p>
        <p>有可归属证据 {e['covered_count']} · 缺少可归属证据或存在冲突 {e['uncovered_count']}</p>{basis}
        {feature_table(e['evidence'])}
        <details><summary>证据、来源与规则名称</summary><pre>{pretty({'network_ids': e['network_ids'], 'evidence': e['evidence'], 'policy_names': gate['policy_names']})}</pre></details></section></details>""")
    stats = [("候选依赖", summary["candidates"])] + [
        (label, summary["states"][key]) for key, label in LABEL.items()] + [
        ("策略对象", summary["policy_objects"])]
    metrics = "".join(f"<div><small>{label}</small><strong>{number}</strong></div>" for label, number in stats)
    options = "".join(f'<option value="{k}">{v}</option>' for k, v in LABEL.items())
    diagnostics = {**graph["diagnostics"], "import": summary["provenance"]}
    return f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>服务依赖审查 · {h(graph['window_id'])}</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;color:#153334;background:#f3f5f1;font:16px/1.6 'Source Sans 3','Microsoft YaHei',sans-serif}}
main{{max-width:1100px;margin:36px auto;padding:0 22px}}header{{padding:32px;color:#fff;background:#103f40;border-radius:12px}}
h1{{font-size:clamp(26px,4vw,40px);line-height:1.15;margin:12px 0}}h2{{font-size:21px;margin:0}}header p{{color:#d0e8df;margin:0}}
.metrics{{display:flex;flex-wrap:wrap;background:white;margin:16px 0 32px;border:1px solid #d4dfd9;border-radius:9px}}
.metrics div{{flex:1;min-width:90px;padding:14px 19px}}.metrics strong{{font:600 28px monospace}}small{{display:block;color:#516968}}
.bar,.pair,summary{{display:flex;align-items:center;gap:18px}}.bar{{justify-content:space-between;margin:18px 0 12px}}
select{{padding:6px 10px;font:inherit}}.edge{{background:#fff;border:1px solid #d4dfd9;border-radius:7px;margin-bottom:8px}}
summary{{padding:14px;cursor:pointer}}.pair{{flex:1;flex-wrap:wrap}}.pair b{{color:#607e78}}code{{font-size:14px}}
.state{{font-size:13px;border-radius:5px;padding:2px 9px}}.confirmed{{background:#daf4e8;color:#165041}}
.pending{{background:#ffedc6;color:#754c00}}.excluded{{background:#eee6e6;color:#704848}}.detail{{font-size:13px;color:#54696b}}
section{{padding:0 16px 12px;border-top:1px solid #ecf0ed}}pre{{font-size:13px;background:#eff4f1;padding:12px;overflow:auto;max-height:380px}}
a{{color:#135d54}}footer{{margin:22px 0}}.edge[hidden]{{display:none}}@media(max-width:700px){{.edge>summary{{flex-wrap:wrap;gap:10px}}.pair{{flex-basis:100%}}.detail{{margin-left:auto}}}}
.scores{{overflow:auto}}table{{border-collapse:collapse;font-size:14px}}caption{{text-align:left;color:#516968}}
th,td{{padding:6px 12px 6px 0;text-align:left;border-bottom:1px solid #dde4df}}
</style><main><header>服务依赖发现系统<h1>依赖与门控审查</h1>
<p>窗口 {h(graph['window_id'])} · {summary['services']} 个服务 · 离线候选策略</p></header>
<div class="metrics">{metrics}</div><div class="bar"><h2>候选依赖与判定依据</h2>
<label>状态 <select id="filter"><option value="">全部</option>{options}</select></label></div>
{''.join(cards) or '<p>当前窗口没有可归属到服务的网络候选。</p>'}
<details><summary>数据来源与关联诊断</summary><pre>{pretty(diagnostics)}</pre></details>
<footer><a href="dependencies.json">确认依赖图</a> · <a href="evidence.json">完整证据</a> ·
<a href="networkpolicies.json">Kubernetes 策略清单</a> · <a href="gate-audit.json">门控审计</a></footer>
</main><script>document.querySelector('#filter').addEventListener('change',function(){{for(const e of document.querySelectorAll('.edge'))e.hidden=Boolean(this.value&&this.value!==e.dataset.state)}})</script></html>"""

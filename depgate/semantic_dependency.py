"""Train constrained semantic weights and classify dependencies without cluster writes.

Inputs are normalized, attributed network/log evidence, not arbitrary log text.
All timestamps are seconds on a common clock; service names are canonical identities.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path

FEATURES = ('object', 'business', 'reachable', 'time')


def finite(value):
    value = float(value)
    if not math.isfinite(value):
        raise ValueError('Expected a finite number')
    return value


def extract_evidence(record, operations, delta=5.0):
    """Module A: extract four components from an attributed network/log pair.

    src/dst/protocol/port identify the NETWORK edge; caller/callee identify the
    LOG objects. This separation is essential for detecting object conflicts.
    Operations must be classified by an explicit target-service registry.
    """
    if finite(delta) <= 0:
        raise ValueError('delta must be positive')
    reasons = []
    objects = []
    for log_key, network_key in (('caller', 'src'), ('callee', 'dst')):
        value = record.get(log_key)
        objects.append(0.5 if value is None else float(value == record[network_key]))
    eo = min(objects)
    if eo == 0:
        reasons.append('object_or_direction_conflict')
    registry = operations.get(record['dst'], {})
    business = set(registry.get('business', []))
    nonbusiness = set(registry.get('nonbusiness', []))
    if business & nonbusiness:
        raise ValueError('Operation registry has conflicting classifications')
    op = record.get('operation')
    eb = 1.0 if op in business else 0.0 if op in nonbusiness else 0.5
    if eb == 0:
        reasons.append('explicit_nonbusiness_operation')
    # Business errors indicate arrival. Caller-only timeouts do NOT prove denial.
    outcome = record.get('outcome')
    er = (1.0 if outcome in ('received', 'processed', 'success', 'business_failure')
          else 0.0 if outcome in ('connection_refused', 'explicit_not_arrived') else 0.5)
    if er == 0:
        reasons.append('explicit_not_arrived')
    tn, tl = record.get('network_time'), record.get('log_time')
    et = 0.5 if tn is None or tl is None else max(0.0, 1.0-abs(finite(tn)-finite(tl))/delta)
    matched_time = tn is not None and tl is not None and abs(finite(tn)-finite(tl)) < delta
    net_id, log_id = record.get('network_request_id'), record.get('request_id')
    if net_id is not None and log_id is not None and net_id != log_id:
        raise ValueError('Unrelated request identifiers cannot be paired')
    # Out-of-window observations are unassociated, not negative dependency evidence.
    associated = matched_time or (tn is None or tl is None) and net_id is not None and net_id == log_id
    return {
        'features': [eo, eb, er, et], 'hard_reasons': reasons,
        'associated': bool(associated),
        'complete': eo == eb == er == 1 and matched_time,
        'request_id': log_id, 'source': record.get('source'),
    }


def validate_evidence(record):
    xs = record['features']
    if len(xs) != 4 or any(not 0 <= finite(x) <= 1 for x in xs):
        raise ValueError('Four feature values in [0,1] required')
    if not isinstance(record['hard_reasons'], list):
        raise ValueError('hard_reasons must be a list')
    if type(record['associated']) is not bool or type(record['complete']) is not bool:
        raise ValueError('associated and complete must be booleans')
    if record['complete'] and (list(xs[:3]) != [1, 1, 1] or xs[3] <= 0 or record['hard_reasons']):
        raise ValueError('Complete evidence contradicts semantic components')


def usable(sample):
    for record in sample['records']:
        validate_evidence(record)
    return [r for r in sample['records'] if r['associated'] and not r['hard_reasons']]


def score(sample, weights):
    records = usable(sample)
    if not records:
        return None, None
    best = max(records, key=lambda r: sum(w*x for w, x in zip(weights, r['features'])))
    return sum(w*x for w, x in zip(weights, best['features'])), best


def validate_model(model):
    if model.get('schema_version') != 'semantic-weights-v1' or model.get('feature_order') != list(FEATURES):
        raise ValueError('Unsupported semantic model schema')
    ws = model['weights']
    if len(ws) != 4 or any(finite(w) < 0 for w in ws) or abs(sum(ws)-1) > 1e-7 or ws[3] > 0.2+1e-7:
        raise ValueError('Weights must be nonnegative, sum to one, and time weight <= .2')
    p, c = finite(model['theta_p']), finite(model['theta_c'])
    if not 0 <= p < c <= 1:
        raise ValueError('Invalid decision thresholds')


def classify(sample, model):
    """Module B: score never overrides hard exclusion or completeness."""
    validate_model(model)
    available = usable(sample)
    def evidence_score(record):
        return sum(w*x for w, x in zip(model['weights'], record['features']))
    best = max(available, key=evidence_score, default=None)
    q = evidence_score(best) if best else None
    associated = [r for r in sample['records'] if r['associated']]
    winner = max((r for r in available if r['complete']), key=evidence_score, default=None)
    complete_q = evidence_score(winner) if winner else None
    if complete_q is not None and complete_q >= model['theta_c']:
        state, reason = 'confirmed', 'complete_business_evidence_above_threshold'
    elif associated and all(r['hard_reasons'] for r in associated):
        state, reason = 'excluded', 'all_associated_records_hard_excluded'
    elif q is not None and q < model['theta_p'] and sample.get('verification_exhausted') is True:
        state, reason = 'excluded', 'below_lower_threshold_and_verification_exhausted'
    else:
        state, reason = 'pending', 'insufficient_or_ambiguous_evidence'
    return {'state': state, 'confidence': q, 'reason': reason,
            'complete_score': complete_q, 'best_evidence': best,
            'confirming_evidence': winner if state == 'confirmed' else None,
            'associated_count': len(associated), 'usable_count': len(available)}


def simplex(values, total=1.0):
    ordered = sorted(values, reverse=True)
    cumulative = 0.0
    theta = 0.0
    for i, value in enumerate(ordered):
        cumulative += value
        trial = (cumulative-total)/(i+1)
        if value > trial:
            theta = trial
    return [max(v-theta, 0.0) for v in values]


def project(values):
    weights = simplex(values)
    if weights[3] > 0.2:
        weights = simplex(values[:3], 0.8) + [0.2]
    return weights


def loss_gradient(samples, weights, prior=None, strength=0.0):
    loss, grad, count = 0.0, [0.0]*4, 0
    for sample in samples:
        q, best = score(sample, weights)
        if best is None:
            continue  # No trainable score; still included in evaluation.
        y = sample['label']
        # Numerically smooth BCE at endpoints, retaining a useful gradient.
        eps = 1e-7
        p = eps + (1-2*eps)*q
        loss -= y*math.log(p)+(1-y)*math.log1p(-p)
        factor = (1-2*eps)*(p-y)/(p*(1-p))
        grad = [g+factor*x for g, x in zip(grad, best['features'])]
        count += 1
    if not count:
        raise ValueError('No trainable semantic evidence')
    loss, grad = loss/count, [g/count for g in grad]
    if prior is not None and strength:
        loss += strength*sum((w-p)**2 for w, p in zip(weights, prior))
        grad = [g+2*strength*(w-p) for g, w, p in zip(grad, weights, prior)]
    return loss, grad


def train_weights(samples, iterations=1000, prior=None, strength=0.0):
    if strength < 0 or not math.isfinite(strength) or (strength and prior is None):
        raise ValueError('Finite nonnegative prior strength and prior weights required')
    if prior is not None:
        if len(prior) != 4 or any(abs(a-b) > 1e-7 for a, b in zip(project(prior), prior)):
            raise ValueError('Prior must satisfy the same semantic weight constraints')
    labels = {s['label'] for s in samples if usable(s)}
    if labels != {0, 1}:
        raise ValueError('Training needs independently labeled positives AND negatives with usable evidence')
    weights = list(prior) if prior is not None else [0.3, 0.3, 0.3, 0.1]
    initial, _ = loss_gradient(samples, weights, prior, strength)
    loss = initial
    for step in range(iterations):
        loss, grad = loss_gradient(samples, weights, prior, strength)
        rate = 1.0
        for _ in range(50):
            candidate = project([w-rate*g for w, g in zip(weights, grad)])
            new_loss, _ = loss_gradient(samples, candidate, prior, strength)
            if new_loss <= loss+1e-12:
                break
            rate *= 0.5
        if max(abs(a-b) for a, b in zip(weights, candidate)) < 1e-9:
            break
        weights = candidate
    return weights, {'initial_loss': initial, 'final_loss': loss_gradient(samples, weights, prior, strength)[0],
        'final_data_loss': loss_gradient(samples, weights)[0], 'iterations': step+1,
        'prior_weights': prior, 'prior_strength': strength,
        'training_kind': 'prior_regularized' if strength else 'data_only'}


def evaluate(samples, model):
    counts = {k: 0 for k in ('tp', 'fp', 'tn', 'fn', 'pending_positive', 'pending_negative')}
    for s in samples:
        state = classify(s, model)['state']
        key = ('tp' if s['label'] else 'fp') if state == 'confirmed' else (
            ('fn' if s['label'] else 'tn') if state == 'excluded' else
            ('pending_positive' if s['label'] else 'pending_negative'))
        counts[key] += 1
    tp, fp, tn, fn = (counts[k] for k in ('tp', 'fp', 'tn', 'fn'))
    positive = tp+fn+counts['pending_positive']
    precision = tp/(tp+fp) if tp+fp else 0.0
    recall = tp/positive if positive else 0.0
    negative = tn+fp+counts['pending_negative']
    return dict(counts, precision=precision, recall=recall,
                f1=2*precision*recall/(precision+recall) if precision+recall else 0.0,
                false_confirmation_rate=fp/negative if negative else 0.0,
                pending_rate=(counts['pending_positive']+counts['pending_negative'])/len(samples),
                coverage=(tp+fp+tn+fn)/len(samples),
                exclusion_precision=tn/(tn+fn) if tn+fn else None)


def select_thresholds(samples, weights, min_precision=.95):
    best = None
    # Validation-only search. Hard exclusions and completeness participate.
    model = {'schema_version': 'semantic-weights-v1', 'feature_order': list(FEATURES), 'weights': weights}
    for lower in range(0, 100, 5):
        for upper in range(lower+5, 101, 5):
            trial = dict(model, theta_p=lower/100, theta_c=upper/100)
            metrics = evaluate(samples, trial)
            ep = metrics['exclusion_precision']
            if metrics['tp']+metrics['fp'] == 0 or metrics['precision'] < min_precision or ep is not None and ep < min_precision:
                continue
            rank = (metrics['recall'], metrics['coverage'], -lower, upper)
            if best is None or rank > best[0]:
                best = rank, trial, metrics
    if best is None:
        raise ValueError('No validation thresholds meet precision targets with nonempty confirmations')
    return best[1], best[2]


def load_dataset(path):
    data = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    samples = data['samples']
    if not samples:
        raise ValueError('Empty dataset')
    ids = set()
    for sample in samples:
        if 'network_logs' in sample:
            if 'records' in sample:
                raise ValueError('Supply network_logs or extracted records, not both')
            sample['records'] = [extract_evidence(r, data['operation_registry'], data.get('association_window', 5.0))
                                 for r in sample['network_logs']]
        if sample['sample_id'] in ids:
            raise ValueError('Duplicate sample_id')
        ids.add(sample['sample_id'])
        if not sample.get('group_id') or not sample.get('label_source') or type(sample['label']) is not int or sample['label'] not in (0, 1):
            raise ValueError('Independent label_source, group_id, binary integer label required')
        usable(sample)
    if {s['label'] for s in samples} != {0, 1}:
        raise ValueError('Each dataset must contain both label classes')
    return data


def assert_disjoint(datasets, split_mode='application'):
    if split_mode == 'application':
        applications = [d.get('application_id') for d in datasets]
        if any(not isinstance(app, str) or not app.strip() for app in applications):
            raise ValueError('Cross-application splits require an explicit application_id per dataset')
        if len({app.strip() for app in applications}) != len(applications):
            raise ValueError('Split leakage: overlapping application_id')
    if split_mode == 'single-application-temporal':
        applications = {d.get('application_id') for d in datasets}
        if len(applications) != 1 or None in applications:
            raise ValueError('Temporal pilot needs one explicitly named application')
        intervals = [(finite(d['interval']['start']), finite(d['interval']['end'])) for d in datasets]
        if any(a >= b for a, b in intervals) or any(a[1] >= b[0] for a, b in zip(intervals, intervals[1:])):
            raise ValueError('Temporal splits must be ordered and nonoverlapping')
    for i, a in enumerate(datasets):
        for b in datasets[i+1:]:
            for key in (('group_id', 'sample_id') if split_mode == 'application' else ('sample_id',)):
                if {s[key] for s in a['samples']} & {s[key] for s in b['samples']}:
                    raise ValueError('Split leakage: overlapping '+key)
            ids_a = {r['request_id'] for s in a['samples'] for r in s['records'] if r.get('request_id')}
            ids_b = {r['request_id'] for s in b['samples'] for r in s['records'] if r.get('request_id')}
            if ids_a & ids_b:
                raise ValueError('Split leakage: overlapping request_id')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--train', required=True, type=Path)
    parser.add_argument('--validation', required=True, type=Path)
    parser.add_argument('--test', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--iterations', type=int, default=1000)
    parser.add_argument('--min-precision', type=float, default=.95)
    parser.add_argument('--split-mode', choices=['application', 'single-application-temporal'], default='application')
    parser.add_argument('--prior-weights', type=float, nargs=4, metavar=('WO', 'WB', 'WR', 'WT'))
    parser.add_argument('--prior-strength', type=float, default=0.0)
    args = parser.parse_args()
    if args.iterations < 1 or not 0 < args.min_precision <= 1:
        parser.error('positive iterations and min-precision in (0,1] required')
    paths = [args.train, args.validation]+([args.test] if args.test else [])
    datasets = [load_dataset(p) for p in paths]
    assert_disjoint(datasets, args.split_mode)
    weights, fit = train_weights(datasets[0]['samples'], args.iterations, args.prior_weights, args.prior_strength)
    model, validation = select_thresholds(datasets[1]['samples'], weights, args.min_precision)
    model['training'] = dict(fit, validation_metrics=validation, min_precision=args.min_precision,
        split_mode=args.split_mode,
        generalization_scope='single_application_temporal_pilot' if args.split_mode != 'application' else 'held_out_applications',
        train_metrics=evaluate(datasets[0]['samples'], model),
        trainable_samples=sum(bool(usable(s)) for s in datasets[0]['samples']),
        score_kind='constrained_evidence_score_not_calibrated_probability',
        data_kind=[d.get('data_kind', 'unspecified') for d in datasets],
        files=[{'path': str(p), 'sha256': hashlib.sha256(p.read_bytes()).hexdigest(),
                'samples': len(d['samples'])} for p, d in zip(paths, datasets)])
    if args.test:
        model['training']['test_metrics'] = evaluate(datasets[2]['samples'], model)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(model, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    print(json.dumps({'weights': weights, 'validation': validation}, indent=2))


if __name__ == '__main__':
    main()

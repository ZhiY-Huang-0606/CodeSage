#!/usr/bin/env python3
"""Read V2/V3/V4 audit checkpoints without API calls or .env access.

Bundled in V4 before runs start; never install this file into a frozen older run.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import copy
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile

VERSION = 'mdzs-api-review-v4'
METHODS = {'api-analysis-context-judge-v2', 'api-analysis-context-verify-v3', 'api-analysis-full-guide-v4', 'mdzs-final200-v1'}
FINAL = {'completed', 'uncertain', 'failed'}
IN_PROGRESS = {'pending', 'analysis_complete', 'context_complete', 'review_complete',
               'followup_context_complete', 'empty_response_retry_pending'}
API_FIELDS = {'requested_model', 'returned_model', 'thinking', 'reasoning_effort',
              'max_tokens', 'finish_reason', 'reasoning_tokens', 'reasoning_present', 'json_mode', 'retry_events'}
REPORT_FIELDS = {'method', 'source_sha256', 'language', 'source_code', 'status',
    'predicted', 'analysis', 'judgment', 'error', 'context_identity', 'context_requests',
    'context_warnings', 'context', 'context_rounds', 'provisional_judgment',
    'review_requests', 'review_warnings', 'followup_requests', 'empty_retry_counts',
    'manual_retries', 'failure_history', 'failed_stage', 'budgets', 'usage', 'seconds',
    'coverage', 'interruption_notes', 'audit_guide'}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def file_digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for part in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(part)
    return h.hexdigest()


def read_json(path):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate JSON key in ' + str(path))
            result[key] = value
        return result
    def bad(value):
        raise ValueError('Non-finite JSON in ' + str(path))
    return json.loads(Path(path).read_text(encoding='utf-8'),
                      object_pairs_hook=pairs, parse_constant=bad)


def safe_child(root, *parts):
    root = Path(root).resolve()
    result = root.joinpath(*parts)
    resolved = result.resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError('Path outside run directory')
    return result


def metadata(root):
    value = read_json(Path(root) / 'run.json')
    config = value['config']
    if config.get('method') not in METHODS:
        raise ValueError('Only signed API audit V2/V3/V4 runs are supported')
    if value.get('signature') != digest(canonical(config)):
        raise ValueError('run.json configuration/signature mismatch')
    selected, identities, sources = [], set(), set()
    names = set()
    for cohort in config['cohorts']:
        name = cohort['name']
        if not isinstance(name, str) or not name or name in {'.', '..'} or Path(name).name != name or name in names:
            raise ValueError('Invalid/duplicate cohort name')
        names.add(name)
        for row in cohort['selected']:
            if type(row.get('label')) is not int or row['label'] not in (0, 1):
                raise ValueError('Invalid frozen label')
            if any(not isinstance(row.get(k), str) or not row[k] for k in ('dataset', 'split', 'source_sha256')):
                raise ValueError('Invalid frozen sample identity')
            sha = row['source_sha256']
            if len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
                raise ValueError('Invalid frozen source digest')
            identity = row['dataset'], str(row['id'])
            if identity in identities or sha in sources:
                raise ValueError('Duplicate frozen sample')
            identities.add(identity)
            sources.add(sha)
            selected.append((name, row))
    if not selected or config.get('expected_samples', len(selected)) != len(selected):
        raise ValueError('Invalid expected sample count')
    return value, selected


def clean_report(report):
    # Project secrets and internal reasoning text are never pulled into exports.
    result = {key: copy.deepcopy(value) for key, value in report.items() if key in REPORT_FIELDS}
    result['traces'] = []
    for trace in report.get('traces', []):
        result['traces'].append({key: copy.deepcopy(trace[key]) for key in
            ('stage', 'stage_call', 'empty_retry', 'response', 'error', 'system_prompt_sha256',
             'user_message_sha256', 'audit_guide_sha256', 'audit_guide_mode', 'audit_guide_chars_sent', 'request_attempts') if key in trace} |
            {'api': {key: value for key, value in trace.get('api', {}).items() if key in API_FIELDS}})
    return result


def verify_checkpoint(value, meta, row):
    unhashed = {k: v for k, v in value.items() if k != 'integrity_sha256'}
    if value.get('signature') != meta['signature'] or value.get('integrity_sha256') != digest(canonical(unhashed)):
        raise ValueError('Checkpoint integrity/signature mismatch for ' + str(row['id']))
    truth = value['sample']
    if any(truth.get(k) != row[k] for k in ('id', 'dataset', 'split', 'label', 'source_sha256')):
        raise ValueError('Checkpoint identity/label mismatch')
    attempts = value.get('attempts')
    if not isinstance(attempts, list) or not attempts:
        raise ValueError('Checkpoint has no report')
    for report in attempts:
        if meta['config'].get('audit_guide') and report.get('audit_guide') != meta['config']['audit_guide']:
            raise ValueError('Checkpoint audit guide differs from frozen run')
        if (report.get('method') != meta['config']['method'] or
            report.get('source_sha256') != row['source_sha256'] or
            not isinstance(report.get('source_code'), str) or
            digest(report['source_code']) != row['source_sha256']):
            raise ValueError('Checkpoint source/method mismatch')
        status = report.get('status')
        if status not in FINAL | IN_PROGRESS | {'paused'}:
            raise ValueError('Unknown checkpoint status: ' + str(status))
        judgment = report.get('judgment') or {}
        if status == 'completed':
            if type(report.get('predicted')) is not bool or judgment.get('verdict') != ('defect' if report['predicted'] else 'no_defect'):
                raise ValueError('Completed status/prediction/verdict mismatch')
        elif status == 'uncertain':
            if report.get('predicted') is not None or judgment.get('verdict') != 'uncertain':
                raise ValueError('Uncertain status/prediction/verdict mismatch')
        elif report.get('predicted') is not None:
            raise ValueError('Nonfinal/error checkpoint cannot have a binary prediction')
        usage = report.get('usage', {})
        if not isinstance(usage, dict) or any(type(v) is not int or v < 0 for v in usage.values()):
            raise ValueError('Invalid cumulative usage')
    return [clean_report(r) for r in attempts]


def process_observation(root, proc_root=Path('/proc')):
    value = {'pid_record': None, 'verified_worker': False, 'lock_busy': None,
             'observation': 'unknown', 'notes': []}
    root = Path(root).resolve()
    lock = root / '.run.lock'
    if lock.exists():
        try:
            with lock.open('rb') as stream:
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    value['lock_busy'] = True
                else:
                    value['lock_busy'] = False
                    fcntl.flock(stream, fcntl.LOCK_UN)
        except OSError:
            value['notes'].append('Cannot read existing run lock')
    pid_file = root / 'process.pid'
    if pid_file.exists():
        try:
            pid = int(pid_file.read_text().strip())
            if pid <= 0:
                raise ValueError('Invalid PID')
            value['pid_record'] = pid
            argv = (Path(proc_root) / str(pid) / 'cmdline').read_bytes().split(b'\0')
            if b'--output' in argv and argv[argv.index(b'--output') + 1] == str(root).encode():
                worker = next((a for a in argv if a.endswith(b'/run_api_eval.py')), None)
                value['verified_worker'] = worker is not None
            if not value['verified_worker']:
                value['notes'].append('PID record does not identify this experiment worker')
        except FileNotFoundError:
            value['notes'].append('PID record is stale')
        except (ValueError, OSError, IndexError):
            value['notes'].append('PID could not be verified')
    if value['lock_busy'] is True:
        value['observation'] = 'active' if value['verified_worker'] else 'busy_unverified'
    elif value['verified_worker']:
        value['observation'] = 'worker_present_lock_unconfirmed'
    elif value['lock_busy'] is False:
        value['observation'] = 'inactive'
    return value


def next_stage(report):
    if report['status'] in FINAL:
        return None
    c = report.get('coverage') or {}
    if not c.get('analysis_completed'):
        return 'analysis'
    if not c.get('context_completed'):
        return 'context'
    if not c.get('review_completed') and not c.get('judge_completed'):
        return 'judge'
    if report.get('followup_requests'):
        if not c.get('followup_context_completed'):
            return 'context_followup'
        if not c.get('judge_completed'):
            return 'judge_followup'
    return 'finalize'


def diagnostics(report):
    context = report.get('context') or {}
    lookups = context.get('lookups', [])
    flags = []
    if report['status'] == 'uncertain':
        if context.get('status') not in {'ready', 'ready_consensus'}:
            flags.append('context_not_ready')
        if not report.get('context_requests') and not report.get('review_requests'):
            flags.append('uncertain_without_executable_lookup')
        if len(report.get('context_rounds', [])) > 1:
            flags.append('uncertain_after_followup')
    if context and not context.get('snippets'):
        flags.append('no_context_snippets')
    for lookup in lookups:
        if lookup.get('supplied', 0) == 0:
            flags.append('lookup_supplied_nothing')
        if lookup.get('file_limit_reached') or lookup.get('parse_limit_reached'):
            flags.append('bounded_search_limit')
        if lookup.get('read_errors'):
            flags.append('context_read_errors')
        if lookup.get('skipped', 0):
            flags.append('context_units_skipped')
        if lookup.get('ambiguous_units_withheld', 0) or lookup.get('snapshot_consensus') == 'lookup_incomplete':
            flags.append('candidate_version_units_withheld')
        roles = {s.get('role') for s in context.get('snippets', []) if
                 s.get('symbol') == lookup.get('symbol') and s.get('kind') == lookup.get('kind')}
        if lookup.get('kind') == 'definition' and 'declaration' in roles and 'implementation' not in roles:
            flags.append('declaration_without_implementation')
    if report.get('context_warnings') or report.get('review_warnings'):
        flags.append('lookup_request_warnings')
    if any(t.get('api', {}).get('finish_reason') == 'length' for t in report.get('traces', [])):
        flags.append('truncated_response_seen')
    return {'flags': sorted(set(flags)), 'meaning': 'Observed routing/coverage facts, not inferred causes or verdict gates',
        'missing_evidence': (report.get('judgment') or {}).get('unresolved_questions', []),
        'context_requests': report.get('context_requests', []),
        'review_requests': report.get('review_requests', []),
        'followup_requests': report.get('followup_requests', []),
        'lookup_results': lookups,
        'empty_final_responses': sum('response' in t and
            (t['response'] is None or isinstance(t['response'], str) and not t['response'].strip()) and
            t.get('api', {}).get('finish_reason') == 'stop' for t in report.get('traces', [])),
        'actual_trace_count': len(report.get('traces', [])),
        'next_stage_from_saved_coverage': next_stage(report),
        'failed_stage': report.get('failed_stage')}


def outcome(row):
    if row['status'] != 'completed':
        return row['status']
    return {(1, True): 'TP', (0, True): 'FP', (1, False): 'FN', (0, False): 'TN'}[(row['label'], row['predicted'])]


def progress(rows):
    counts = Counter(r['status'] for r in rows)
    terminal = sum(counts[s] for s in FINAL)
    return {'selected': len(rows), 'finalized': terminal,
        'judged': counts['completed'], 'uncertain': counts['uncertain'], 'technical_failed': counts['failed'],
        'checkpoint_paused': counts['paused'],
        'checkpoint_in_progress': sum(counts[s] for s in IN_PROGRESS),
        'no_checkpoint_yet': counts['no_checkpoint'], 'remaining_to_finalize': len(rows) - terminal,
        'no_checkpoint_note': 'No persisted report; may be unstarted or the first API phase may not have saved yet. Never infer zero paid requests.',
        'completion_fraction': terminal / len(rows) if rows else None,
        'all_finalized': bool(rows) and terminal == len(rows),
        'status_counts': dict(sorted(counts.items()))}


def metrics(rows):
    done = [r for r in rows if r['status'] in FINAL]
    judged = [r for r in done if r['status'] == 'completed']
    counts = Counter(outcome(r) for r in judged)
    ratio = lambda a, b: a / b if b else None
    tp, fp, fn, tn = (counts[s] for s in ('TP', 'FP', 'FN', 'TN'))
    positive = sum(r['label'] == 1 for r in done)
    return {'denominator_note': 'Conditional metrics exclude uncertain/errors/nonfinal; all_final metrics include uncertain/errors, never pending',
        'finalized_samples': len(done), 'judged_samples': len(judged),
        'uncertain_samples': sum(r['status'] == 'uncertain' for r in done),
        'technical_failed_samples': sum(r['status'] == 'failed' for r in done),
        'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn,
        'conditional_precision': ratio(tp, tp + fp), 'conditional_recall': ratio(tp, tp + fn),
        'conditional_f1': ratio(2 * tp, 2 * tp + fp + fn),
        'conditional_accuracy': ratio(tp + tn, len(judged)),
        'decision_coverage_of_finalized': ratio(len(judged), len(done)),
        'recall_over_finalized_positives': ratio(tp, positive),
        'accuracy_with_unjudged_as_incorrect_over_finalized': ratio(tp + tn, len(done)),
        'finalized_positive_samples': positive, 'finalized_negative_samples': len(done) - positive,
        'uncertain_positive_samples': sum(r['label'] == 1 and r['status'] == 'uncertain' for r in done),
        'uncertain_negative_samples': sum(r['label'] == 0 and r['status'] == 'uncertain' for r in done)}


def code_check(meta, tool):
    if tool is None:
        return {'checked': False, 'note': 'No tool directory supplied'}
    tool = Path(tool).resolve()
    expected = meta['config']['method_code_sha256']
    checks = {}
    for name, sha in expected.items():
        if Path(name).name != name or not name.endswith('.py'):
            raise ValueError('Invalid frozen method filename')
        p = tool / name
        checks[name] = p.is_file() and file_digest(p) == sha
    extras = sorted(p.name for p in tool.glob('*.py') if p.name not in expected)
    guide = meta['config'].get('audit_guide', {})
    if guide.get('mode') == 'full':
        guide_path = Path(guide['path'])
        checks['audit_guide'] = guide_path.is_file() and file_digest(guide_path) == guide['sha256']
    return {'checked': True, 'directory': str(tool), 'all_match': all(checks.values()) and not extras,
            'per_file_match': checks, 'extra_python_files': extras,
            'scope': 'Audit tool Python and full guide if enabled. Runner also checks project, packages, manifests, endpoint and context.'}


def snapshot(root, tool=None):
    root = Path(root).resolve()
    meta, selected = metadata(root)
    guide = meta['config'].get('audit_guide', {})
    if guide.get('mode') == 'full':
        frozen_guide = root / 'audit_guide.txt'
        if not frozen_guide.is_file() or file_digest(frozen_guide) != guide['sha256']:
            raise ValueError('Frozen guide is missing or altered')
    rows, details, usage, checkpoints = [], [], Counter(), set()
    for cohort, truth in selected:
        key = digest(truth['dataset'] + '\0' + str(truth['id']))
        path = safe_child(root, cohort, 'checkpoints', key + '.json')
        row = dict(truth, cohort=cohort, status='no_checkpoint', predicted=None,
                   verdict=None, reason=None, checkpoint_relative=None)
        if path.exists():
            checkpoints.add(path.resolve())
            reports = verify_checkpoint(read_json(path), meta, truth)
            last = reports[-1]
            judgment = last.get('judgment') or {}
            row.update(status=last['status'], predicted=last.get('predicted'),
                verdict=judgment.get('verdict'), reason=judgment.get('reason'),
                checkpoint_relative=str(path.relative_to(root)), context_status=(last.get('context') or {}).get('status'),
                diagnostic=diagnostics(last), usage=last.get('usage', {}),
                seconds=last.get('seconds', 0), attempt=len(reports))
            details.append({'sample': dict(truth, cohort=cohort), 'attempts': reports})
            for r in reports:
                usage.update({k: v for k, v in r.get('usage', {}).items() if k in
                    {'requests', 'input_tokens', 'output_tokens', 'reasoning_tokens'}})
        row['outcome_by_dataset_label'] = outcome(row)
        rows.append(row)
    for path in root.glob('*/checkpoints/*.json'):
        safe_child(root, str(path.relative_to(root)))
        if path.resolve() not in checkpoints:
            raise ValueError('Unexpected checkpoint outside frozen selection: ' + str(path.relative_to(root)))
    # Records are secondary exports; trust signed checkpoints for status. Still
    # detect a deleted checkpoint that a prior export says was already paid for.
    for cohort in meta['config']['cohorts']:
        record_path = safe_child(root, cohort['name'], 'records.jsonl')
        if record_path.exists():
            frozen = {(r['dataset'], str(r['id'])): r for r in cohort['selected']}
            seen = set()
            for line in record_path.read_text(encoding='utf-8').splitlines():
                if not line.strip():
                    continue
                record = json.loads(line)
                identity = record['dataset'], str(record['id'])
                if identity in seen or identity not in frozen:
                    raise ValueError('Duplicate/unselected exported record')
                seen.add(identity)
                if any(record.get(k) != frozen[identity][k] for k in ('label', 'split', 'source_sha256')):
                    raise ValueError('Exported record differs from frozen truth/source')
                path = safe_child(root, cohort['name'], 'checkpoints', digest(identity[0] + '\0' + identity[1]) + '.json')
                if path.resolve() not in checkpoints:
                    raise ValueError('A recorded checkpoint is missing; do not silently rerun a paid sample')
    p = progress(rows)
    observation = process_observation(root)
    if observation['observation'] in {'active', 'busy_unverified', 'worker_present_lock_unconfirmed'}:
        lifecycle = 'running_or_busy'
    elif observation['observation'] == 'inactive':
        lifecycle = 'finished' if p['all_finalized'] else 'stopped_incomplete'
    else:
        lifecycle = 'process_unverified'
    original_path = root / 'suite_summary.json'
    original = read_json(original_path) if original_path.exists() else None
    if original is not None and original.get('signature') != meta['signature']:
        raise ValueError('Original summary belongs to another run')
    summary = {'review_version': VERSION, 'run_directory': str(root),
        'signature': meta['signature'], 'method': meta['config']['method'], 'model': meta['config']['model'],
        'observed_at': datetime.now(timezone.utc).isoformat(), 'lifecycle_observation': lifecycle,
        'process': observation, 'progress': p, 'metrics': metrics(rows),
        'cohorts': {}, 'usage_all_known_checkpoints': dict(usage),
        'token_note': 'reasoning_tokens is a subset of output_tokens; interrupted requests may have unknown server usage',
        'metric_scope': 'Development diagnostics when split=dev; this is not a final test result',
        'audit_python_integrity': code_check(meta, tool),
        'legacy_summary_updated_at': (original or {}).get('updated_at'),
        'legacy_stop_reason': (original or {}).get('stop_reason'),
        'notes': ['A nonfinal saved stage does not prove that the worker is paused.',
                  'stop_reason=null does not prove completion or inactivity.',
                  'Live exports read individually atomic checkpoints; they are best-effort snapshots, not a transaction across samples.',
                  'Uncertain is preserved; observed coverage flags do not change API verdicts.']}
    for cohort in meta['config']['cohorts']:
        rr = [r for r in rows if r['cohort'] == cohort['name']]
        summary['cohorts'][cohort['name']] = {'progress': progress(rr), 'metrics': metrics(rr),
            'context_status_finalized': dict(Counter(r.get('context_status') or 'context_not_recorded' for r in rr if r['status'] in FINAL)),
            'context_not_yet_recorded_nonfinal': sum(r.get('context_status') is None for r in rr if r['status'] not in FINAL)}
    summary['review_cases'] = [dict(cohort=r['cohort'], id=r['id'],
        source_sha256=r['source_sha256'], label=r['label'], status=r['status'],
        outcome=r['outcome_by_dataset_label'], reason=r.get('reason'), diagnostic=r.get('diagnostic'))
        for r in rows if r['status'] in FINAL and r['outcome_by_dataset_label'] not in {'TP', 'TN'}]
    return {'metadata': meta, 'original_summary': original, 'summary': summary, 'rows': rows, 'details': details}


def compare(left, right):
    key = lambda r: (r['dataset'], str(r['id']), r['source_sha256'])
    a, b = {key(r): r for r in left['rows']}, {key(r): r for r in right['rows']}
    common = sorted(set(a) & set(b))
    for k in common:
        if (a[k]['label'], a[k]['split']) != (b[k]['label'], b[k]['split']):
            raise ValueError('Same source has different truth/split; comparison refused')
    paired = [k for k in common if a[k]['status'] in FINAL and b[k]['status'] in FINAL]
    groups = defaultdict(list)
    for k in paired:
        groups[a[k]['dataset'], a[k]['split']].append(k)
    ac, bc = left['metadata']['config'], right['metadata']['config']
    differences = [k for k in ('method', 'model', 'backend', 'controls', 'method_code_sha256',
        'project_code_sha256', 'context_index_sha256', 'endpoint_sha256', 'packages', 'python',
        'seed', 'limit_per_manifest') if ac.get(k) != bc.get(k)]
    guide_modes = {ac.get('audit_guide', {}).get('mode'), bc.get('audit_guide', {}).get('mode')}
    return {'baseline_run': left['summary']['run_directory'],
        'checklist_only_comparison': (not differences and guide_modes == {'full', 'off'} and
                                     len(common) == len(a) == len(b)),
        'other_configuration_differences': differences,
        'current_run': right['summary']['run_directory'], 'same_selected_sources': len(common),
        'same_sources_finalized_in_both': len(paired), 'shared_sources_pending_either': len(common) - len(paired),
        'comparison_note': 'Only the exact shared finalized sources are scored, by dataset/split; no different-sized aggregate comparison',
        'groups': [{'dataset': d, 'split': s,
            'baseline_metrics': metrics([a[k] for k in kk]), 'current_metrics': metrics([b[k] for k in kk]),
            'transitions': dict(Counter(a[k]['outcome_by_dataset_label'] + ' -> ' + b[k]['outcome_by_dataset_label'] for k in kk)),
            'paired_samples': [{'id': k[1], 'source_sha256': k[2], 'label': a[k]['label'],
                'baseline_status': a[k]['status'], 'baseline_outcome': a[k]['outcome_by_dataset_label'],
                'current_status': b[k]['status'], 'current_outcome': b[k]['outcome_by_dataset_label']}
                for k in kk]} for (d, s), kk in sorted(groups.items())]}


def export_bundle(data, output_parent=None, comparisons=()):
    root = Path(data['summary']['run_directory'])
    parent = Path(output_parent).resolve() if output_parent else root / 'review_exports'
    parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    out = Path(tempfile.mkdtemp(prefix='review_v4_' + stamp + '_', dir=parent))
    summary = copy.deepcopy(data['summary'])
    summary['comparisons'] = list(comparisons)
    def write_json(name, value):
        (out / name).write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n', encoding='utf-8')
    write_json('run.json', data['metadata'])
    if data['metadata']['config'].get('audit_guide', {}).get('mode') == 'full':
        (out / 'audit_guide.txt').write_bytes((root / 'audit_guide.txt').read_bytes())
    if data['original_summary'] is not None:
        write_json('legacy_suite_summary.json', data['original_summary'])
    write_json('review_summary.json', summary)
    (out / 'review_samples.jsonl').write_text(''.join(canonical(r) + '\n' for r in data['rows']), encoding='utf-8')
    write_json('review_cases.json', summary['review_cases'])
    text = ['码盾智审 V4 逐样本诊断（不调用API）',
        '断点校验通过；数据集标签只用于事后评分。',
        '内部思维链未导出；保留已保存的最终content、阶段分析和源码。',
        '汇总：\n' + json.dumps(summary, ensure_ascii=False, indent=2)]
    detail_root = out / 'samples'
    detail_root.mkdir()
    for item in data['details']:
        row = item['sample']
        token = digest(row['dataset'] + '\0' + str(row['id']))
        folder = detail_root / row['cohort']
        folder.mkdir(exist_ok=True)
        (folder / (token + '.json')).write_text(json.dumps(item, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        text.append('\n样本：' + json.dumps(row, ensure_ascii=False))
        for i, report in enumerate(item['attempts'], 1):
            text.append('尝试：' + str(i) + '\n' + json.dumps(report, ensure_ascii=False, indent=2))
    (out / 'api_diagnostics.txt').write_text('\n'.join(text) + '\n', encoding='utf-8')
    checksums = ''.join(file_digest(p) + '  ' + p.relative_to(out).as_posix() + '\n'
        for p in sorted(out.rglob('*')) if p.is_file())
    (out / 'SHA256SUMS.txt').write_text(checksums, encoding='utf-8')
    bundle = out / 'api_review_bundle.zip'
    with zipfile.ZipFile(bundle, 'x', compression=zipfile.ZIP_DEFLATED) as z:
        for p in sorted(out.rglob('*')):
            if p.is_file() and p != bundle:
                z.write(p, p.relative_to(out).as_posix())
    return out, bundle


def print_status(summary):
    p = summary['progress']
    print('模型：' + summary['model'])
    print('进程观察：' + summary['lifecycle_observation'])
    print(f"计划 {p['selected']} | 已结束 {p['finalized']} | 二分类 {p['judged']} | 不确定 {p['uncertain']} | 技术失败 {p['technical_failed']}")
    print(f"断点为处理中 {p['checkpoint_in_progress']} | 断点为暂停 {p['checkpoint_paused']} | 无断点记录 {p['no_checkpoint_yet']} | 待结束 {p['remaining_to_finalize']}")
    print('无断点记录可能是未开始，也可能是首阶段尚未保存；不能据此断言没有产生API费用。')
    m = summary['metrics']
    pct = lambda x: '无分母' if x is None else f'{100*x:.2f}%'
    print(f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']} | 已判定准确率={pct(m['conditional_accuracy'])} | 全部已结束样本正确率={pct(m['accuracy_with_unjudged_as_incorrect_over_finalized'])}")
    print('未结束样本不计为阴性、漏报或正确。开发样本统计不等于最终测试准确率。')
    check = summary['audit_python_integrity']
    if check.get('checked'):
        print('原审计Python文件/清单与本次运行一致：' + ('是' if check['all_match'] else '否；先解决差异，勿绕过续跑校验'))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('status', 'export'))
    p.add_argument('--run', type=Path, required=True)
    p.add_argument('--tool', type=Path)
    p.add_argument('--output-parent', type=Path, help='Fresh export directory; original results are never overwritten')
    p.add_argument('--baseline', type=Path, action='append', default=[])
    args = p.parse_args(argv)
    data = snapshot(args.run, args.tool)
    print_status(data['summary'])
    if args.action == 'export':
        comparisons = [compare(snapshot(path), data) for path in args.baseline]
        out, bundle = export_bundle(data, args.output_parent, comparisons)
        print('新增诊断目录：' + str(out))
        print('请回传这个文件：' + str(bundle))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('诊断停止：' + str(exc), file=sys.stderr)
        raise SystemExit(2)

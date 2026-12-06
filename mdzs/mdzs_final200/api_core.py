"""API decides semantics; this module only routes complete, readable decisions.

Python 3.10+, standard library. Dataset labels never enter audit_source().
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time

from prompts import ANALYSIS_PROMPT, JUDGE_PROMPT, FINAL_PROMPT
from audit_guide import load_guide, extend_prompt

METHOD = "mdzs-final200-v1"


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def numbered(source):
    return "\n".join(f"{i}: {line}" for i, line in enumerate(source.splitlines(), 1))


def parse_object(text):
    value = text.strip()
    if value.startswith("```"):
        match = re.fullmatch(r"```(?:json)?\s*\n?([\s\S]*?)\n?```", value, re.I)
        if not match:
            raise ValueError("Unclosed judgment JSON fence")
        value = match.group(1)
    def bad_constant(value):
        raise ValueError("Non-finite JSON value: " + value)
    def unique_pairs(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("Duplicate JSON field: " + key)
            result[key] = item
        return result
    data = json.loads(value, parse_constant=bad_constant, object_pairs_hook=unique_pairs)
    if not isinstance(data, dict):
        raise ValueError("API response needs a JSON object")
    return data


def parse_judgment(text):
    """Validate transport shape, never evidence confidence/quotes/CWE semantics."""
    data = parse_object(text)
    if not isinstance(data, dict) or not isinstance(data.get("verdict"), str) or data["verdict"] not in {"defect", "no_defect", "uncertain"}:
        raise ValueError("API judgment needs a valid verdict; invalid output is not a negative prediction")
    if not isinstance(data.get("reason"), str) or not data["reason"].strip():
        raise ValueError("API judgment needs a nonempty reason")
    return data


def parse_analysis(text):
    data = parse_object(text)
    if not isinstance(data.get("analysis"), str) or not data["analysis"].strip():
        raise ValueError("API analysis needs nonempty analysis text")
    requests, warnings = parse_requests(data.get("context_requests", []), limit=6)
    return data["analysis"], requests, warnings


KIND_ALIASES = {
    'definition': 'definition', 'macro_definition': 'definition', 'type_definition': 'definition',
    'references': 'references', 'callers': 'references', 'caller': 'references',
    'assignment': 'references', 'assignments': 'references', 'allocation': 'references',
    'initialization': 'references', 'initializer': 'references',
}
IDENTIFIER = r'[A-Za-z_][A-Za-z_0-9]{0,127}'
SELECTOR = re.compile(IDENTIFIER + r'(?:\s*(?:->|\.)\s*' + IDENTIFIER + r')*')


def request_key(request):
    # A later assignment query is useful even after a general references query.
    intent = request.get('lookup_intent', '')
    group = 'writes' if intent in {'assignment', 'assignments', 'allocation', 'initialization', 'initializer'} else ''
    return (request['symbol'], request['kind'], group)


def parse_requests(supplied, *, limit=6):
    requests, warnings, seen = [], [], set()
    if not isinstance(supplied, list):
        supplied = []
        warnings.append("context_requests ignored: not an array")
    for item in supplied:
        if not isinstance(item, dict):
            warnings.append("An invalid context lookup was ignored; no semantic verdict was changed")
            continue
        raw_symbol, raw_kind = item.get('symbol'), item.get('kind', 'definition')
        if (not isinstance(raw_symbol, str) or len(raw_symbol) > 512 or
                not SELECTOR.fullmatch(raw_symbol.strip()) or
                not isinstance(raw_kind, str) or raw_kind not in KIND_ALIASES):
            warnings.append("An invalid context lookup was ignored; no semantic verdict was changed")
            continue
        symbol = re.findall(IDENTIFIER, raw_symbol)[-1]
        kind = KIND_ALIASES[raw_kind]
        request = {'symbol': symbol, 'kind': kind}
        if raw_kind != kind:
            request['lookup_intent'] = raw_kind
        if raw_symbol != symbol:
            request['requested_symbol'] = raw_symbol
        key = request_key(request)
        if key in seen:
            continue
        seen.add(key)
        if len(requests) == limit:
            warnings.append("Context lookup budget reached")
            break
        question = item.get("question", "")
        request['question'] = question[:600] if isinstance(question, str) else ''
        requests.append(request)
    return requests, warnings


def _api_metadata(client):
    keys = ("requested_model", "returned_model", "thinking", "reasoning_effort",
            "max_tokens", "finish_reason", "reasoning_tokens", "reasoning_present", "json_mode", "retry_events")
    value = getattr(client, "last_response_metadata", {})
    return {key: value[key] for key in keys if key in value}


def _usage(client):
    values = getattr(client, "stats", {})
    return {key: value for key, value in values.items()
            if key in {"requests", "input_tokens", "output_tokens", "reasoning_tokens"}
            and isinstance(value, int) and not isinstance(value, bool) and value >= 0}


def predicted_cwes(judgment):
    """Optional reporting only: a missing/odd CWE never rejects a defect."""
    if not judgment:
        return []
    values = judgment.get("cwe_ids", [])
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        return []
    result = set()
    for value in values:
        if isinstance(value, str):
            for number in re.findall(r"\bCWE-(\d+)\b", value, re.I):
                result.add("CWE-" + str(int(number)))
    return sorted(result)


def merge_context(first, second, *, max_chars):
    """Preserve whole units, unique references and the total context size budget."""
    value = copy.deepcopy(first)
    seen = {(s.get('tokens_sha256', s.get('sha256', digest(s['code']))),
             s.get('role'), tuple(s.get('guards', []))) for s in value.get('snippets', [])}
    used = sum(len(s['code']) for s in value.get('snippets', []))
    added = 0
    for item in second.get('snippets', []):
        key = (item.get('tokens_sha256', item.get('sha256', digest(item['code']))),
               item.get('role'), tuple(item.get('guards', [])))
        if key in seen:
            continue
        if used + len(item['code']) > max_chars:
            value.setdefault('notes', []).append('补证据总字符预算不足；完整片段未提供，未截断。')
            continue
        snippet = copy.deepcopy(item)
        snippet['ref'] = 'C' + str(len(value.setdefault('snippets', [])) + 1)
        value['snippets'].append(snippet)
        seen.add(key)
        used += len(snippet['code'])
        added += 1
    references = {(s.get('tokens_sha256', s.get('sha256', digest(s['code']))),
                   s.get('role'), tuple(s.get('guards', []))): s for s in value.get('snippets', [])}
    for original in second.get('lookups', []):
        lookup = copy.deepcopy(original)
        matched = []
        for item in second.get('snippets', []):
            if (item.get('ref') in lookup.get('supplied_refs', []) or
                    (not lookup.get('supplied_refs') and item.get('symbol') == lookup.get('symbol')
                     and item.get('kind') == lookup.get('kind'))):
                key = (item.get('tokens_sha256', item.get('sha256', digest(item['code']))),
                       item.get('role'), tuple(item.get('guards', [])))
                if key in references:
                    matched.append(references[key])
        lookup['retrieved_units'] = lookup.get('supplied', 0)
        lookup['supplied'] = len({s['ref'] for s in matched})
        lookup['supplied_refs'] = list(dict.fromkeys(s['ref'] for s in matched))
        lookup['implementation_supplied'] = any(s.get('role') == 'implementation' for s in matched)
        lookup['supplied_roles'] = sorted({s.get('role', 'unknown') for s in matched})
        value.setdefault('lookups', []).append(lookup)
    value['notes'] = list(dict.fromkeys(value.get('notes', []) + second.get('notes', [])))
    value['supplied_chars'] = used
    value['followup_new_snippets'] = added
    return value


class Paused(Exception):
    pass


def audit_source(source, language, client, *, max_tokens=16384, thinking="enabled",
                 max_input_chars=160000, previous=None, checkpoint=None, stop=None,
                 context_provider=None, context_identity="function_only", max_context_chars=24000,
                 max_requests=30, max_output_tokens=65536, empty_retries=1, retry_failed=False,
                 audit_guide=None, max_stage_requests=10):
    """Two API stages, at most one model-requested follow-up. No truth enters here.

    Failed stages can resume without repeating completed analysis/context. All
    prior responses and paid usage remain in the same immutable-source report.
    """
    guide = audit_guide if audit_guide is not None else load_guide()
    report = copy.deepcopy(previous) if previous else {
        "method": METHOD, "source_sha256": digest(source), "language": language,
        "audit_guide": copy.deepcopy(guide['metadata']),
        "source_code": source, "status": "pending", "predicted": None,
        "analysis": None, "judgment": None, "error": None, "traces": [],
        "context_identity": context_identity, "context_requests": [], "context_warnings": [],
        "context": None,
        "context_rounds": [], "provisional_judgment": None, "review_requests": [],
        "review_warnings": [], "followup_requests": [], "empty_retry_counts": {},
        "manual_retries": 0, "failure_history": [], "failed_stage": None,
        "budgets": {"max_requests": max_requests, "max_output_tokens": max_output_tokens,
                    "empty_retries": empty_retries, "max_context_chars": max_context_chars,
                    "max_stage_requests": max_stage_requests},
        "usage": {}, "seconds": 0.0,
        "coverage": {"source_chars": len(source), "total_lines": len(source.splitlines()),
                     "input_complete": False, "analysis_completed": False,
                     "context_completed": False, "judge_completed": False},
    }
    if report["source_sha256"] != digest(source) or report["language"] != language or report["method"] != METHOD:
        raise ValueError("Saved analysis belongs to a different source/language/method")
    if report["context_identity"] != context_identity:
        raise ValueError("Saved analysis belongs to different context inputs")
    if report.get('audit_guide') != guide['metadata']:
        raise ValueError('Saved analysis uses a different audit guide; use a new run')
    budgets = dict(max_requests=max_requests, max_output_tokens=max_output_tokens,
                   empty_retries=empty_retries, max_context_chars=max_context_chars,
                   max_stage_requests=max_stage_requests)
    if report['budgets'] != budgets:
        raise ValueError('Saved analysis uses different request/context budgets')
    if report["status"] in {"completed", "uncertain"}:
        return report
    if report['status'] == 'failed':
        if not retry_failed:
            return report
        report['manual_retries'] += 1
        report['empty_retry_counts'][report.get('failed_stage') or 'judge'] = 0
        report['status'], report['error'] = 'retrying_failed_stage', None
    checkpoint = checkpoint or (lambda report: None)
    stop = stop or (lambda: False)

    stage = 'analysis'

    def pause_if_requested():
        if stop():
            raise Paused()

    if hasattr(client, 'set_stop_callback'):
        client.set_stop_callback(pause_if_requested)

    def call(current_stage, system, user):
        system = extend_prompt(system, guide)
        while True:
            pause_if_requested()
            remaining = max_requests - report['usage'].get('requests', 0)
            used_in_stage = sum(t.get('request_attempts', 0) for t in report['traces']
                                if t['stage'] == current_stage)
            remaining = min(remaining, max_stage_requests - used_in_stage)
            token_remaining = max_output_tokens - report['usage'].get('output_tokens', 0)
            if remaining <= 0 or token_remaining < 1024:
                raise RuntimeError('Per-sample or per-stage API request/output-token budget exhausted; saved stages retained')
            if hasattr(client, 'set_request_budget'):
                client.set_request_budget(remaining)
            start, before = time.perf_counter(), _usage(client)
            trace = {'stage': current_stage,
                     'system_prompt_sha256': digest(system), 'user_message_sha256': digest(user),
                     'audit_guide_sha256': guide['metadata']['sha256'],
                     'audit_guide_mode': guide['metadata']['mode'],
                     'audit_guide_chars_sent': len(guide['text']),
                     'empty_retry': report['empty_retry_counts'].get(current_stage, 0) > 0,
                     'stage_call': 1 + sum(t['stage'] == current_stage for t in report['traces'])}
            try:
                text = client.chat(system_prompt=system, user_message=user,
                    temperature=0.1, max_tokens=min(max_tokens, token_remaining), thinking=thinking)
                trace['response'] = text
                finish = _api_metadata(client).get('finish_reason')
                if finish != 'stop':
                    raise RuntimeError(f'API response incomplete: finish_reason={finish}')
                if not isinstance(text, str) or not text.strip():
                    trace['error'] = 'ValueError: API returned no final text'
                    is_empty = True
                else:
                    is_empty = False
            except Exception as exc:
                trace['error'] = f'{type(exc).__name__}: {exc}'
                raise
            finally:
                trace['api'] = _api_metadata(client)
                report['traces'].append(trace)
                after = _usage(client)
                trace['request_attempts'] = max(0, after.get('requests', 0) - before.get('requests', 0))
                for key in set(before) | set(after):
                    report['usage'][key] = report['usage'].get(key, 0) + max(0, after.get(key, 0) - before.get(key, 0))
                report['seconds'] += time.perf_counter() - start
            if not is_empty:
                return text
            used = report['empty_retry_counts'].get(current_stage, 0)
            if used >= empty_retries:
                raise ValueError('API returned no final text; bounded stage retry exhausted')
            report['empty_retry_counts'][current_stage] = used + 1
            report['status'] = 'empty_response_retry_pending'
            checkpoint(report)
            # Retry only this stage. No analysis/context is redone and no negative
            # verdict is manufactured from an empty or incomplete response.
            user = user + '\n请将最终结论放入content，返回符合上述格式的非空JSON对象。'

    try:
        if not source.strip():
            raise ValueError("Empty source")
        if len(source) > max_input_chars:
            raise ValueError("Full source exceeds MAX_INPUT_CHARS; not silently truncated")
        pause_if_requested()
        supplied = f"Language: {language}\n完整函数源码（行号仅便于定位）：\n{numbered(source)}"
        if not report["coverage"]["analysis_completed"]:
            raw_analysis = call("analysis", ANALYSIS_PROMPT, supplied)
            report["analysis"], report["context_requests"], report["context_warnings"] = parse_analysis(raw_analysis)
            report["coverage"]["input_complete"] = True
            report["coverage"]["analysis_completed"] = True
            report["status"] = "analysis_complete"
            checkpoint(report)
        pause_if_requested()
        stage = 'context'
        if not report["coverage"]["context_completed"]:
            report["context"] = context_provider(report["context_requests"]) if context_provider else {
                "status": "function_only", "snippets": [], "notes": ["未提供匹配版本的仓库上下文。"]}
            report["coverage"]["context_completed"] = True
            report['context_rounds'].append(copy.deepcopy(report['context']))
            report["status"] = "context_complete"
            checkpoint(report)
        pause_if_requested()
        from context_store import model_context
        stage = 'judge'
        if not report['coverage'].get('review_completed'):
            response = call('judge', JUDGE_PROMPT, supplied + '\n\n按需检索的补充源码：\n' +
                model_context(report['context']) + '\n\n待核查的初步分析：\n' + report['analysis'])
            report['provisional_judgment'] = parse_judgment(response)
            report['review_requests'], report['review_warnings'] = parse_requests(
                report['provisional_judgment'].get('context_requests', []), limit=3)
            seen = {request_key(q) for q in report['context_requests']}
            report['followup_requests'] = [q for q in report['review_requests'] if request_key(q) not in seen]
            report['coverage']['review_completed'] = True
            report['status'] = 'review_complete'
            checkpoint(report)
        pause_if_requested()
        judgment = report['provisional_judgment']
        followup = (report['followup_requests'] and context_provider is not None and
                    report['context']['status'] in {'ready', 'ready_consensus'})
        if followup:
            stage = 'context_followup'
            if not report['coverage'].get('followup_context_completed'):
                extra = context_provider(report['followup_requests'])
                report['context_rounds'].append(copy.deepcopy(extra))
                report['context'] = merge_context(report['context'], extra, max_chars=max_context_chars)
                report['coverage']['followup_context_completed'] = True
                report['status'] = 'followup_context_complete'
                checkpoint(report)
            pause_if_requested()
            stage = 'judge_followup'
            response = call('judge_followup', FINAL_PROMPT, supplied + '\n\n两轮补充源码及检索限制：\n' +
                model_context(report['context']) + '\n\n待复核的初步分析：\n' + report['analysis'] +
                '\n\n上一轮候选结论（不是证据）：\n' + json.dumps(judgment, ensure_ascii=False))
            judgment = parse_judgment(response)
        report["judgment"] = judgment
        report["coverage"]["judge_completed"] = True
        report["predicted"] = {"defect": True, "no_defect": False, "uncertain": None}[judgment["verdict"]]
        report["status"] = "uncertain" if judgment["verdict"] == "uncertain" else "completed"
        report["error"] = None
        report['failed_stage'] = None
    except Paused:
        report['status'] = 'paused'
    except KeyboardInterrupt:
        # Keep known HTTP attempts even when a second stop signal interrupts an
        # in-flight request. Its server-side completion/token usage may be unknown.
        report['status'] = 'paused'
        report.setdefault('interruption_notes', []).append(
            'Current stage interrupted; known request counts saved, server completion may be unknown')
    except Exception as exc:
        report["status"] = "failed"
        report["predicted"] = None
        report["error"] = f"{type(exc).__name__}: {exc}"
        report['failed_stage'] = stage
        report['failure_history'].append({'stage': stage, 'error': report['error'],
            'requests_so_far': report['usage'].get('requests', 0)})
    checkpoint(report)
    return report


def calculate_metrics(records):
    """Report uncertainty separately and expose performance on all attempts."""
    finished = [r for r in records if r["status"] in {"completed", "uncertain", "failed"}]
    judged = [r for r in finished if r["status"] == "completed" and isinstance(r["predicted"], bool)]
    ratio = lambda a, b: a / b if b else None
    tp = sum(r["label"] == 1 and r["predicted"] for r in judged)
    fp = sum(r["label"] == 0 and r["predicted"] for r in judged)
    fn = sum(r["label"] == 1 and not r["predicted"] for r in judged)
    tn = sum(r["label"] == 0 and not r["predicted"] for r in judged)
    positives = sum(r["label"] == 1 for r in finished)
    return {
        "submitted": len(finished), "judged_samples": len(judged),
        "audit_errors": sum(r["status"] == "failed" for r in finished),
        "uncertain_samples": sum(r["status"] == "uncertain" for r in finished),
        "paused_samples": sum(r["status"] not in {"completed", "uncertain", "failed"} for r in records),
        "decision_coverage": ratio(len(judged), len(finished)),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn), "accuracy": ratio(tp + tn, len(judged)),
        "positive_samples": positives, "negative_samples": len(finished) - positives,
        "uncertain_positive_samples": sum(r["label"] == 1 and r["status"] == "uncertain" for r in finished),
        "uncertain_negative_samples": sum(r["label"] == 0 and r["status"] == "uncertain" for r in finished),
        "failed_positive_samples": sum(r["label"] == 1 and r["status"] == "failed" for r in finished),
        "failed_negative_samples": sum(r["label"] == 0 and r["status"] == "failed" for r in finished),
        "recall_over_attempted_positives": ratio(tp, positives),
        "accuracy_with_unjudged_as_incorrect": ratio(tp + tn, len(finished)),
    }

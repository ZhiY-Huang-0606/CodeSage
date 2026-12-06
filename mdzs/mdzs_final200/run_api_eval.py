#!/usr/bin/env python3
"""Final API-led experiment using standalone project configuration."""
from __future__ import annotations

import argparse
from collections import Counter
import copy
from datetime import datetime, timezone
import fcntl
import hashlib
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import platform
import random
import signal
import sys
import tempfile

from api_core import METHOD, audit_source, calculate_metrics, digest, predicted_cwes
from context_store import ContextProvider, READY, read_index
from audit_guide import load_guide, DEFAULT_GUIDE
from public_results import POLICY, public_decision, metrics as public_metrics, build_presentation

sys.dont_write_bytecode = True
FILES = ("devign_dev_all.jsonl", "local_collection_dev_all.jsonl",
         "devign_test_all.jsonl", "local_collection_test_all.jsonl")
FINAL = {"completed", "uncertain", "failed"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def file_digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for part in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(part)
    return value.hexdigest()


def atomic_text(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".api-write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def atomic_json(path, value):
    atomic_text(path, json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n")


def load_and_select(path, limit, seed):
    """Match existing choose_samples(): proportional label sampling and seed."""
    rows, ids, hashes = [], set(), set()
    with Path(path).open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            for key in ("id", "dataset", "split", "label", "code", "language", "cwe_ids"):
                if key not in row:
                    raise ValueError(f"{path}:{line_number}: missing {key}")
            if isinstance(row["label"], bool) or not isinstance(row["label"], int) or row["label"] not in (0, 1):
                raise ValueError(f"{path}:{line_number}: expected integer label 0/1")
            if not isinstance(row["code"], str) or not row["code"].strip():
                raise ValueError(f"{path}:{line_number}: missing source")
            if not all(isinstance(row[key], str) and row[key] for key in ("dataset", "split", "language")):
                raise ValueError(f"{path}:{line_number}: invalid metadata")
            source_hash = digest(row["code"])
            if row.get("source_sha256", source_hash) != source_hash:
                raise ValueError(f"{path}:{line_number}: source checksum mismatch")
            key = row["dataset"], str(row["id"])
            if key in ids or source_hash in hashes:
                raise ValueError(f"{path}:{line_number}: duplicate ID or source")
            ids.add(key)
            hashes.add(source_hash)
            rows.append(dict(row, source_sha256=source_hash))
    if not rows:
        raise ValueError(f"Empty manifest: {path}")
    sort_key = lambda row: (row["dataset"], str(row["id"]))
    if limit >= len(rows):
        chosen = sorted(rows, key=sort_key)
    else:
        rng = random.Random(seed)
        groups = {label: sorted((row for row in rows if row["label"] == label), key=sort_key)
                  for label in (0, 1)}
        for group in groups.values():
            rng.shuffle(group)
        positive_count = round(limit * len(groups[1]) / len(rows))
        chosen = groups[0][:limit - positive_count] + groups[1][:positive_count]
        rng.shuffle(chosen)
    return chosen, len(rows)


def load_runtime(project, args):
    project = project.resolve()
    if Path(__file__).resolve().parent != project / "mdzs_final200":
        raise ValueError("Final runtime does not belong to --project")
    os.environ["MADUN_ENV_FILE"] = str(project / ".env")
    from api_client import DeepSeekJSONClient
    from runtime_config import load_settings, source_fingerprint
    settings = load_settings(project)
    packages = {}
    for name in ("httpx", "pydantic", "pydantic-settings", "tree-sitter", "tree-sitter-c", "tree-sitter-cpp"):
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            packages[name] = None
    return {"factory": lambda: DeepSeekJSONClient(key=settings.deepseek_api_key,
                base_url=settings.deepseek_base_url, model=args.model, effort=args.effort,
                timeout=args.timeout, max_attempts=args.http_attempts),
            "fingerprint": lambda: source_fingerprint(project), "settings": settings,
            "packages": packages}


def prepare(args, runtime):
    if not args.context_index and not args.function_only:
        raise ValueError("Provide --context-index from prepare_context.py, or explicitly use --function-only")
    context_index = read_index(args.context_index) if args.context_index else {"entries": {}}
    context_hash = file_digest(args.context_index) if args.context_index else None
    paths = [Path(value).resolve() for value in args.manifest] if args.manifest else [args.clean_dir / name for name in FILES]
    cohorts, stems, selected_hashes, selected_ids = [], set(), set(), set()
    for path in paths:
        path = path.resolve()
        if path.stem in stems:
            raise ValueError("Manifest names must be distinct")
        stems.add(path.stem)
        before = file_digest(path)
        rows, total = load_and_select(path, args.limit, args.seed)
        if before != file_digest(path):
            raise ValueError("Manifest changed while selecting samples")
        groups = {(row["dataset"], row["split"]) for row in rows}
        if len(groups) != 1:
            raise ValueError("One input file must have exactly one dataset and split")
        for row in rows:
            identity = row["dataset"], str(row["id"])
            if identity in selected_ids or row["source_sha256"] in selected_hashes:
                raise ValueError("Duplicate selected sample across manifests")
            selected_ids.add(identity)
            selected_hashes.add(row["source_sha256"])
            entry = context_index["entries"].get(row["source_sha256"],
                {"status": "function_only" if args.function_only else "not_indexed"})
            if entry.get("status") in READY:
                if (entry.get("project") != row.get("project") or
                        entry.get("dataset_commit") != row.get("commit_id")):
                    raise ValueError("Context project/commit differs from the current sample metadata")
                ContextProvider(entry, row["code"], max_chars=args.max_context_chars)([])
            row["audit_context"] = entry
        dataset, split = next(iter(groups))
        cohorts.append({"name": path.stem, "path": str(path), "manifest_sha256": before,
                        "available_samples": total, "dataset": dataset, "split": split, "samples": rows})
    sample_count = sum(len(c['samples']) for c in cohorts)
    if args.selection:
        from selection import read_sealed, KEYS
        frozen = read_sealed(args.selection, 'mdzs-prepared200-v1')
        before = {c['name']:c for c in frozen['cohorts']}
        if set(before) != {c['name'] for c in cohorts} or sample_count != 200:
            raise ValueError('Final run must use exactly the frozen four cohorts / 200 samples')
        for c in cohorts:
            expected = before[c['name']]
            actual = sorted(canonical({k:r[k] for k in KEYS}) for r in c['samples'])
            wanted = sorted(canonical(r) for r in expected['selected'])
            if actual != wanted or c['manifest_sha256'] != expected['manifest_sha256']:
                raise ValueError('Selected samples differ from frozen final200 inputs')
        if context_hash != frozen['context_index_sha256']:
            raise ValueError('Final200 context differs from frozen preparation')
    if args.expected_samples is not None and sample_count != args.expected_samples:
        raise ValueError(f'Expected {args.expected_samples} selected samples, found {sample_count}; no API calls started')
    settings = runtime["settings"]
    controls = {"thinking": args.thinking, "reasoning_effort": args.effort,
                "max_tokens": args.max_tokens, "timeout": args.timeout,
                "llm_max_attempts": args.http_attempts, "max_stage_requests": args.http_attempts,
                "max_input_chars": settings.max_input_chars, "max_context_chars": args.max_context_chars,
                "json_mode": True, "max_context_requests": 6, "max_followup_requests": 3,
                "max_context_rounds": 2, "empty_response_retries": args.empty_retries,
                "max_requests_per_sample": args.max_requests, "max_output_tokens_per_sample": args.max_output_tokens,
                "max_consecutive_errors": args.max_consecutive_errors}
    config = {"method": METHOD, "backend": "deepseek", "model": args.model,
              "decision_policy": POLICY,
              "selection_file": str(args.selection.resolve()) if args.selection else None,
              "selection_sha256": file_digest(args.selection) if args.selection else None,
              "audit_guide": load_guide(args.audit_guide, args.guide_file)['metadata'],
              'expected_samples': sample_count,
              "seed": args.seed, "limit_per_manifest": args.limit,
              "decision_basis": "API analysis with fixed conservative-positive policy; no confidence/CWE/quote gates",
              "input_mode": "full_function_then_bounded_context_and_path_verification", "controls": controls,
              "context_index": str(args.context_index.resolve()) if args.context_index else None,
              "context_index_sha256": context_hash,
              "endpoint_sha256": digest(settings.deepseek_base_url.rstrip("/")),
              "project_code_sha256": runtime["fingerprint"](),
              "method_code_sha256": {path.name: file_digest(path)
                                     for path in sorted(Path(__file__).parent.glob("*.py"))},
              "python": platform.python_version(), "packages": runtime["packages"],
              "cohorts": [{key: value for key, value in cohort.items() if key != "samples"} |
                          {"selected": [{key: row[key] for key in ("id", "dataset", "split", "label", "source_sha256")}
                                        for row in cohort["samples"]]} for cohort in cohorts]}
    return cohorts, config, digest(canonical(config))


def sample_key(row):
    return digest(row["dataset"] + "\0" + str(row["id"]))


def seal(envelope):
    value = copy.deepcopy({key: value for key, value in envelope.items() if key != "integrity_sha256"})
    value["integrity_sha256"] = digest(canonical(value))
    return value


def validate_envelope(envelope, signature, row):
    value = {key: value for key, value in envelope.items() if key != "integrity_sha256"}
    if envelope.get("integrity_sha256") != digest(canonical(value)) or envelope.get("signature") != signature:
        raise ValueError("Checkpoint integrity/signature mismatch; refusing a silent rerun")
    truth = envelope["sample"]
    if any(truth[key] != row[key] for key in ("id", "dataset", "split", "label", "source_sha256")):
        raise ValueError("Checkpoint belongs to a different selected sample")
    if not envelope.get("attempts"):
        raise ValueError("Checkpoint has no attempt")
    for report in envelope["attempts"]:
        if report["source_sha256"] != row["source_sha256"] or report["source_code"] != row["code"] or report["language"] != row["language"]:
            raise ValueError("Checkpoint source mismatch")


def record_of(envelope, report_path):
    report = envelope["attempts"][-1]
    return {**envelope["sample"], **public_decision(report), "error": report.get("error"),
            "predicted_cwes": predicted_cwes(report.get("judgment")), "usage": report["usage"],
            "seconds": report["seconds"], "attempt": len(envelope["attempts"]), "report": report_path,
            "context_status": (report.get("context") or {}).get("status"),
            "context_snippets": len((report.get("context") or {}).get("snippets", [])),
            "context_requests": len(report.get("context_requests", [])) + len(report.get('followup_requests', [])),
            "context_rounds": len(report.get('context_rounds', [])),
            "followup_new_snippets": (report.get('context') or {}).get('followup_new_snippets', 0),
            "failed_stage": report.get('failed_stage'), "manual_retries": report.get('manual_retries', 0),
            "automatic_empty_retries": sum(bool(t.get('empty_retry')) for t in report.get('traces', []))}


def usage_all(states):
    counts = Counter()
    for envelope in states.values():
        for report in envelope["attempts"]:
            counts.update(report["usage"])
    return dict(counts)


def export(out, cohorts, states, signature, stop_reason=None):
    suite = {"signature": signature, "method": METHOD, "expected_samples": sum(len(c["samples"]) for c in cohorts),
             "cohorts": {}, "by_split": {}, "usage_all_attempts": usage_all(states),
             "stop_reason": stop_reason, "updated_at": datetime.now(timezone.utc).isoformat()}
    split_records = {}
    all_records = []
    for cohort in cohorts:
        records = []
        for row in cohort["samples"]:
            key = (cohort["name"], sample_key(row))
            if key in states:
                records.append(dict(record_of(states[key], f"checkpoints/{key[1]}.json"), cohort=cohort['name']))
        cohort_states = {key: value for key, value in states.items() if key[0] == cohort["name"]}
        metrics = public_metrics(records, len(cohort['samples']))
        summary = {"signature": signature, "method": METHOD, "dataset": cohort["dataset"], "split": cohort["split"],
                   "expected_samples": len(cohort["samples"]), "metrics": metrics,
                   "pending_samples": len(cohort["samples"]) - metrics["submitted"],
                   "usage_all_attempts": usage_all(cohort_states),
                   "context_status_counts": dict(Counter(r["context_status"] for r in records)),
                   "samples_with_context_snippets": sum(r["context_snippets"] > 0 for r in records),
                   "samples_with_followup": sum(r['context_rounds'] > 1 for r in records),
                   "automatic_empty_retries": sum(r['automatic_empty_retries'] for r in records),
                   "manual_stage_retries": sum(r['manual_retries'] for r in records),
                   "failure_stage_counts": dict(Counter(r['failed_stage'] for r in records if r['status'] == 'failed'))}
        atomic_json(out / cohort["name"] / "summary.json", summary)
        atomic_text(out / cohort["name"] / "records.jsonl", "".join(canonical(record) + "\n" for record in records))
        suite["cohorts"][cohort["name"]] = summary
        split_records.setdefault(cohort["split"], []).extend(records)
        all_records.extend(records)
    suite["by_split"] = {split: public_metrics(records,
        sum(len(c['samples']) for c in cohorts if c['split']==split)) for split, records in split_records.items()}
    suite["processed_samples"] = sum(row["status"] in FINAL for row in all_records)
    suite["pending_samples"] = suite["expected_samples"] - suite["processed_samples"]
    suite["audit_errors"] = sum(row["status"] == "failed" for row in all_records)
    suite["policy_positive_count"] = sum(row.get('policy_promoted', False) for row in all_records)
    suite['decision_policy'] = POLICY
    suite['all_binary_complete'] = sum(row['status']=='completed' for row in all_records) == suite['expected_samples']
    suite["all_samples_attempted"] = suite["pending_samples"] == 0
    atomic_json(out / "suite_summary.json", suite)
    metadata = json.loads((out / 'run.json').read_text(encoding='utf-8'))
    for name, text in build_presentation(all_records, cohorts, suite['usage_all_attempts'], signature,
                                         metadata['config']['model']).items():
        atomic_text(out / name, text)
    return suite


class Stop:
    def __init__(self):
        self.reason = None
    def __call__(self):
        return self.reason is not None
    def signal(self, signum, frame):
        if self.reason:
            raise KeyboardInterrupt
        self.reason = "收到停止信号；当前API请求完成后保存，不启动下一阶段或下一样本"
        print(self.reason, flush=True)


def run(args, runtime):
    cohorts, config, signature = prepare(args, runtime)
    guide = load_guide(args.audit_guide, args.guide_file)
    if guide['metadata'] != config['audit_guide']:
        raise ValueError('Audit guide changed during planning')
    if args.plan:
        print(json.dumps({"method": METHOD, "model": args.model, "controls": config["controls"],
                          "decision_policy": POLICY,
                          "audit_guide": config['audit_guide'],
                          "total_selected": sum(len(c["samples"]) for c in cohorts),
                          "cohorts": [{"file": c["path"], "available": c["available_samples"],
                                       "selected": len(c["samples"]),
                                       "context_status_counts": dict(Counter(row["audit_context"]["status"] for row in c["samples"])),
                                       "labels": dict(Counter(row["label"] for row in c["samples"]))}
                                      for c in cohorts]}, ensure_ascii=False, indent=2))
        return 0
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with (out / ".run.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("This output directory is already running")
        metadata_path = out / "run.json"
        if metadata_path.exists():
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            if not args.resume or metadata["signature"] != signature:
                raise ValueError("Existing output/config/code/inputs changed; use a new directory")
        else:
            if args.resume:
                raise ValueError("--resume needs an existing run.json")
            if any(out.glob("*/checkpoints/*.json")):
                raise ValueError("Checkpoints exist without metadata")
            atomic_json(metadata_path, {"signature": signature, "config": config,
                                       "started_at": datetime.now(timezone.utc).isoformat()})
        guide_copy = out / 'audit_guide.txt'
        if guide['metadata']['mode'] == 'full':
            if guide_copy.exists() and file_digest(guide_copy) != guide['metadata']['sha256']:
                raise ValueError('Frozen audit guide copy differs; restore the original or use a new run')
            if not guide_copy.exists():
                with guide_copy.open('xb') as stream:
                    stream.write(guide['text'].encode('utf-8'))
        states = {}
        for cohort in cohorts:
            atomic_json(out / cohort["name"] / "run.json", {"signature": signature, "config": config})
            for row in cohort["samples"]:
                token = sample_key(row)
                path = out / cohort["name"] / "checkpoints" / (token + ".json")
                if path.exists():
                    envelope = json.loads(path.read_text(encoding="utf-8"))
                    validate_envelope(envelope, signature, row)
                    states[(cohort["name"], token)] = envelope
            record_path = out / cohort["name"] / "records.jsonl"
            if record_path.exists():
                for line in record_path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        old_record = json.loads(line)
                        if (cohort["name"], sample_key(old_record)) not in states:
                            raise ValueError("A recorded checkpoint is missing; refusing a silent paid rerun")
        stop = Stop()
        old_handlers = {value: signal.signal(value, stop.signal) for value in (signal.SIGINT, signal.SIGTERM)}
        pid_path = out / "process.pid"
        atomic_text(pid_path, str(os.getpid()) + "\n")
        total, ordinal, consecutive_errors = sum(len(c["samples"]) for c in cohorts), 0, 0
        try:
            export(out, cohorts, states, signature)
            for cohort in cohorts:
                for row in cohort["samples"]:
                    ordinal += 1
                    if stop():
                        break
                    token = sample_key(row)
                    key = (cohort["name"], token)
                    envelope = states.get(key)
                    previous = envelope["attempts"][-1] if envelope else None
                    retry_this = False
                    if previous and previous["status"] in FINAL:
                        if not (args.retry_failed and previous["status"] == "failed"):
                            continue
                        retry_this = True
                    if runtime["fingerprint"]() != config["project_code_sha256"]:
                        raise ValueError("Project source changed; paused before another API request")
                    if args.context_index and file_digest(args.context_index) != config["context_index_sha256"]:
                        raise ValueError("Context index changed; use a new result directory")
                    if any(file_digest(Path(__file__).parent / name) != value for name, value in config["method_code_sha256"].items()):
                        raise ValueError("API method source changed; paused before another API request")
                    if load_guide(args.audit_guide, args.guide_file)['metadata'] != config['audit_guide']:
                        raise ValueError('Audit guide changed; use a new result directory')
                    if args.selection and file_digest(args.selection) != config['selection_sha256']:
                        raise ValueError('Frozen 200-sample selection changed')
                    if envelope is None:
                        envelope = {"signature": signature, "sample": {key: row[key] for key in
                                    ("id", "dataset", "split", "label", "source_sha256", "cwe_ids")}, "attempts": []}
                    path = out / cohort["name"] / "checkpoints" / (token + ".json")
                    new_attempt = previous is None
                    first_checkpoint = True
                    def checkpoint(report):
                        nonlocal first_checkpoint
                        if new_attempt and first_checkpoint:
                            envelope["attempts"].append(copy.deepcopy(report))
                        else:
                            envelope["attempts"][-1] = copy.deepcopy(report)
                        first_checkpoint = False
                        saved = seal(envelope)
                        atomic_json(path, saved)
                        states[key] = saved
                        export(out, cohorts, states, signature, stop.reason)
                    client = runtime["factory"]()
                    try:
                        report = audit_source(row["code"], row["language"], client,
                                              audit_guide=guide,
                                              max_tokens=args.max_tokens, thinking=args.thinking,
                                              max_input_chars=runtime["settings"].max_input_chars,
                                              max_context_chars=args.max_context_chars,
                                              max_requests=args.max_requests, max_output_tokens=args.max_output_tokens,
                                              empty_retries=args.empty_retries, retry_failed=retry_this,
                                              max_stage_requests=args.http_attempts,
                                              previous=previous, checkpoint=checkpoint, stop=stop,
                                              context_provider=ContextProvider(row["audit_context"], row["code"],
                                                  max_chars=args.max_context_chars),
                                              context_identity=digest(canonical(row["audit_context"])))
                    finally:
                        client.close()
                    decision = public_decision(report)
                    result_text = ('有漏洞' if decision['predicted'] is True else '无漏洞'
                                   if decision['predicted'] is False else '技术失败待重试'
                                   if decision['status']=='failed' else '已暂停')
                    print(f'[{ordinal}/{total}] {cohort["name"]} label={row["label"]} '
                          f'判定={result_text} predicted={decision["predicted"]} '
                          f'status={decision["status"]} 疑似按阳性计={decision["policy_promoted"]} '
                          f'time={report["seconds"]:.1f}s requests={report["usage"].get("requests", 0)}', flush=True)
                    if report.get("error"):
                        print("样本失败：" + report["error"], flush=True)
                    if report["status"] == "failed":
                        consecutive_errors += 1
                        if any(code in report["error"] for code in ("HTTP 400", "HTTP 401", "HTTP 402", "HTTP 403", "HTTP 404", "HTTP 422", "Missing DEEPSEEK_API_KEY")):
                            stop.reason = "API鉴权、余额、请求参数或模型配置错误；保存后暂停"
                        elif consecutive_errors >= args.max_consecutive_errors:
                            stop.reason = "连续技术失败达到上限；保存后暂停"
                    elif report["status"] in {"completed", "uncertain"}:
                        consecutive_errors = 0
                if stop():
                    break
        except KeyboardInterrupt:
            stop.reason = "再次收到中断信号；已保存的阶段保留，正在进行的请求可能需要重试"
        finally:
            suite = export(out, cohorts, states, signature, stop.reason)
            for value, handler in old_handlers.items():
                signal.signal(value, handler)
            if pid_path.exists() and pid_path.read_text().strip() == str(os.getpid()):
                pid_path.unlink()
        print("结果目录：", out, flush=True)
        if stop():
            return 3
        return 2 if suite["audit_errors"] else 0


def inspect(out, show_source):
    out = out.resolve()
    metadata = json.loads((out / "run.json").read_text(encoding="utf-8"))
    print("运行配置：", json.dumps(metadata["config"], ensure_ascii=False, indent=2))
    print("汇总：", (out / "suite_summary.json").read_text(encoding="utf-8"))
    for path in sorted(out.glob("*/checkpoints/*.json")):
        envelope = json.loads(path.read_text(encoding="utf-8"))
        print("\n样本：", json.dumps(envelope["sample"], ensure_ascii=False))
        for number, report in enumerate(envelope["attempts"], 1):
            print("尝试：", number, "状态：", report["status"], "预测：", report["predicted"])
            print("最终分析：", report.get("analysis"))
            print("API判断：", json.dumps(report.get("judgment"), ensure_ascii=False))
            print("复核阶段候选判断：", json.dumps(report.get('provisional_judgment'), ensure_ascii=False))
            print("补证据请求：", json.dumps(report.get('followup_requests', []), ensure_ascii=False))
            print("上下文请求：", json.dumps(report.get("context_requests"), ensure_ascii=False))
            print("上下文记录：", json.dumps(report.get("context"), ensure_ascii=False))
            print("错误：", report.get("error"), "使用量：", report["usage"])
            print("失败阶段：", report.get('failed_stage'), "手动阶段重试：", report.get('manual_retries', 0))
            print("历史失败：", json.dumps(report.get('failure_history', []), ensure_ascii=False))
            print("响应记录：", json.dumps(report["traces"], ensure_ascii=False, indent=2))
        if show_source:
            print("源码：\n" + envelope["attempts"][-1]["source_code"])
    return 0


def parser():
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--project", type=Path, default=Path("/data2/hzy/mdzs"))
    value.add_argument("--clean-dir", type=Path, default=Path("/data2/hzy/mdzs/experiments/cleaned_20261003T112323Z_kx1r1_lj"))
    value.add_argument("--manifest", action="append", help="Optional repeatable custom manifest instead of the four defaults")
    value.add_argument("--model", default="deepseek-v4-pro")
    value.add_argument('--audit-guide', choices=('full', 'off'), default='full')
    value.add_argument('--guide-file', type=Path, default=DEFAULT_GUIDE)
    value.add_argument('--selection', type=Path, help='Frozen final200 provenance file')
    value.add_argument("--limit", type=int, default=100, help="Selected samples per manifest")
    value.add_argument("--seed", type=int, default=42)
    value.add_argument('--expected-samples', type=int, help='Refuse to start if frozen selection has a different total size')
    context = value.add_mutually_exclusive_group()
    context.add_argument("--context-index", type=Path)
    context.add_argument("--function-only", action="store_true", help="Explicit ablation: use no repository context")
    value.add_argument("--max-context-chars", type=int, default=24000)
    value.add_argument('--max-requests', type=int, default=30, help='HTTP attempts per sample, including automatic/manual retries')
    value.add_argument('--http-attempts', type=int, default=10, choices=range(1,11),
                       help='Maximum request attempts per stage, including the first and all resumes')
    value.add_argument('--max-output-tokens', type=int, default=65536, help='Shared output token budget per sample; reasoning is included')
    value.add_argument('--empty-retries', type=int, choices=(0, 1), default=1)
    value.add_argument("--thinking", choices=("enabled", "disabled"), default="enabled")
    value.add_argument("--effort", choices=("low", "high", "max"), default="low")
    value.add_argument("--max-tokens", type=int, default=16384)
    value.add_argument("--timeout", type=float, default=180)
    value.add_argument("--output", type=Path)
    value.add_argument("--plan", action="store_true")
    value.add_argument("--resume", action="store_true")
    value.add_argument("--retry-failed", action="store_true")
    value.add_argument("--max-consecutive-errors", type=int, default=5)
    value.add_argument("--status", action="store_true")
    value.add_argument("--inspect", type=Path)
    value.add_argument("--show-source", action="store_true")
    return value


def main(argv=None):
    value = parser()
    args = value.parse_args(argv)
    if args.inspect:
        return inspect(args.inspect, args.show_source)
    if args.status:
        if args.output is None:
            value.error("--status requires --output")
        print((args.output / "suite_summary.json").read_text(encoding="utf-8"))
        return 0
    if sys.version_info[:2] != (3, 10):
        value.error("Run experiments with the existing Python 3.10 environment")
    if (args.limit < 1 or args.max_consecutive_errors < 1 or args.timeout <= 0 or
            (args.expected_samples is not None and args.expected_samples < 1) or
            not 1024 <= args.max_tokens <= 393216 or not 1000 <= args.max_context_chars <= 60000 or
            not 2 <= args.max_requests <= 32 or not 2048 <= args.max_output_tokens <= 393216):
        value.error("Invalid limit/timeout/token budget/error limit")
    if args.retry_failed and not args.resume:
        value.error("--retry-failed requires --resume")
    if not args.plan and args.output is None:
        value.error("Experiments require --output")
    runtime = load_runtime(args.project, args)
    return run(args, runtime)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError) as exc:
        print("已停止：" + str(exc), file=sys.stderr)
        raise SystemExit(2)

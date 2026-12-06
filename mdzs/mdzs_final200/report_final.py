#!/usr/bin/env python3
"""Verify checkpoints, publish binary metrics and bundle raw audit evidence separately."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import zipfile

import review_run
from public_results import build_presentation, public_decision
from run_api_eval import atomic_text, file_digest


def generate(root):
    root = Path(root).resolve()
    data = review_run.snapshot(root, Path(__file__).parent)
    if data['metadata']['config']['method'] != 'mdzs-final200-v1':
        raise ValueError('Use this reporter only for final200 runs')
    reports = {(d['sample']['dataset'], str(d['sample']['id'])):d['attempts'][-1] for d in data['details']}
    rows = []
    for row in data['rows']:
        report = reports.get((row['dataset'],str(row['id'])), {'status':'pending'})
        rows.append({k:row[k] for k in ('cohort','id','dataset','split','label','source_sha256')} |
                    public_decision(report) | {'error':report.get('error'), 'seconds':report.get('seconds',0)})
    artifacts = build_presentation(rows, data['metadata']['config']['cohorts'],
        data['summary']['usage_all_known_checkpoints'],data['metadata']['signature'],data['metadata']['config']['model'])
    parent = root/'reports'; parent.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='final200_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_',dir=parent))
    for name,text in artifacts.items():
        atomic_text(out/name,text)
    private = out/'audit_evidence'; private.mkdir()
    atomic_text(private/'run.json',json.dumps(data['metadata'],ensure_ascii=False,indent=2)+'\n')
    atomic_text(private/'raw_reports.json',json.dumps(data['details'],ensure_ascii=False,indent=2)+'\n')
    guide = root/'audit_guide.txt'
    if guide.exists():
        (private/'audit_guide.txt').write_bytes(guide.read_bytes())
    selection = data['metadata']['config'].get('selection_file')
    if selection:
        path = Path(selection)
        if file_digest(path)!=data['metadata']['config']['selection_sha256']:
            raise ValueError('Prepared provenance changed')
        (private/'prepared.json').write_bytes(path.read_bytes())
    checks = ''.join(file_digest(p)+'  '+p.relative_to(out).as_posix()+'\n' for p in sorted(out.rglob('*')) if p.is_file())
    (out/'SHA256SUMS.txt').write_text(checks)
    bundle = out/'mdzs_final200_results.zip'
    with zipfile.ZipFile(bundle,'x',compression=zipfile.ZIP_DEFLATED) as z:
        for p in sorted(out.rglob('*')):
            if p.is_file() and p != bundle:
                z.write(p,p.relative_to(out).as_posix())
    atomic_text(root/'latest_report.txt',str(bundle)+'\n')
    summary = json.loads(artifacts['final_summary.json'])
    print_status(summary)
    print('报告包：'+str(bundle))
    return bundle


def print_status(summary):
    m=summary['overall']
    print(f"完成 {m['completed']}/{m['selected']} | 技术失败 {m['technical_failed']} | 待结束 {m['pending']} | 疑似按阳性计 {m['policy_positive_count']}")
    print(f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']}")
    print('完整200条可用于展示：'+('是' if summary['ready_for_ppt'] else '尚未完成，当前指标仅为进度'))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--run',type=Path,required=True)
    try:
        generate(p.parse_args().run)
    except (OSError,ValueError,KeyError) as exc:
        raise SystemExit('报告停止：'+str(exc))

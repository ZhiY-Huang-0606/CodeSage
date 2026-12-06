#!/usr/bin/env python3
"""Build immutable 4x50 inputs and a verified local context index, without APIs."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from context_store import SCHEMA, resolve_target, read_index
from prepare_context import repository_for
from run_api_eval import atomic_json, file_digest
from selection import KEYS, canonical, choose_half, read_sealed, seal


def validate_prepared(path):
    data = read_sealed(path, 'mdzs-prepared200-v1')
    for c in data['cohorts']:
        if file_digest(c['path']) != c['manifest_sha256']:
            raise ValueError('Prepared manifest changed: '+c['path'])
    if file_digest(data['context_index']) != data['context_index_sha256']:
        raise ValueError('Prepared context index changed')
    read_index(Path(data['context_index']))
    return data


def hydrate(path, reference_cohort, selection_cohort):
    wanted = {(r['dataset'],str(r['id'])):r for r in reference_cohort['selected']}
    found, digest = {}, hashlib.sha256()
    with path.open('rb') as stream:
        for raw in stream:
            digest.update(raw)
            if not raw.strip():
                continue
            row = json.loads(raw)
            key = (row.get('dataset'), str(row.get('id')))
            if key not in wanted:
                continue
            if key in found:
                raise ValueError('Duplicate original selected ID')
            actual = hashlib.sha256(row['code'].encode('utf-8')).hexdigest()
            if actual != wanted[key]['source_sha256'] or any(row.get(k) != wanted[key][k] for k in KEYS):
                raise ValueError('Original selected sample changed: '+str(row.get('id')))
            found[key] = row
    if digest.hexdigest() != reference_cohort['manifest_sha256'] or len(found) != 100:
        raise ValueError('Original manifest checksum/100 selected samples mismatch: '+str(path))
    return [found[r['dataset'],str(r['id'])] for r in selection_cohort['selected']]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project',type=Path,default=Path('/data2/hzy/mdzs'))
    p.add_argument('--clean-dir',type=Path)
    p.add_argument('--repo-root',type=Path)
    p.add_argument('--repo-map',type=Path)
    p.add_argument('--tool',type=Path,default=Path(__file__).resolve().parent)
    p.add_argument('--fetch-missing',action='store_true',help='Fetch selected public QEMU/FFmpeg commits into tool-owned caches')
    args = p.parse_args(argv)
    tool = args.tool.resolve()
    target = tool/'inputs'
    prepared = target/'prepared.json'
    if prepared.exists():
        data = validate_prepared(prepared)
        print('已准备固定200条，输入校验通过；未重新抽样。')
        if args.fetch_missing:
            print('上下文已冻结，本次不再次下载或更换上下文。')
        print(json.dumps(data['counts'],ensure_ascii=False,indent=2))
        return 0
    reference = read_sealed(tool/'reference_400.json','mdzs-original400-v1')
    selected = read_sealed(tool/'selection_200.json','mdzs-selection200-v1')
    if selected != choose_half(reference):
        raise ValueError('Bundled 200 selection does not match original 400 and frozen rule')
    clean = args.clean_dir or args.project/'experiments/cleaned_20261003T112323Z_kx1r1_lj'
    rows_by_group = []
    for old, new in zip(reference['cohorts'],selected['cohorts']):
        path = clean/new['source_file']
        print('核验原100条并保留50条：'+str(path),flush=True)
        rows = hydrate(path,old,new)
        rows_by_group.append((new,rows))
    target.mkdir(parents=True,exist_ok=True)
    cohorts = []
    for c, rows in rows_by_group:
        dst = target/(c['name']+'.jsonl')
        raw = ''.join(canonical(r)+'\n' for r in rows).encode('utf-8')
        if dst.exists() and dst.read_bytes()!=raw:
            raise ValueError('Existing prepared input differs; no overwrite')
        if not dst.exists():
            with dst.open('xb') as stream:
                stream.write(raw)
        cohorts.append(dict(name=c['name'],dataset=c['dataset'],split=c['split'],path=str(dst),
                            manifest_sha256=file_digest(dst),selected=c['selected']))
    repo_root = args.repo_root or args.project/'source_repos'
    if args.fetch_missing:
        command = [sys.executable,str(tool/'fetch_sources.py'),'--repo-root',str(repo_root),'--limit','50']
        for c in cohorts:
            command += ['--manifest',c['path']]
        result = subprocess.run(command)
        if result.returncode:
            print('部分源码获取未成功；索引会如实记录缺失，不使用其他版本替代。',flush=True)
    mapping = json.loads(args.repo_map.read_text()) if args.repo_map else {}
    entries = {}
    rows = [r for _, rr in rows_by_group for r in rr]
    for i,row in enumerate(rows,1):
        repo = repository_for(row.get('project',''),repo_root,mapping)
        entry = resolve_target(row,repo)
        entries[row['source_sha256']] = entry
        print(f'上下文 {i}/200 {row.get("project", "unknown")}：{entry["status"]}',flush=True)
    index = dict(schema=SCHEMA,entries=entries,api_requests=0,
                 status_counts=dict(Counter(e['status'] for e in entries.values())))
    index = seal(index)
    index_path = target/'context200.json'
    atomic_json(index_path,index)
    counts = [dict(file=c['name'],selected=len(rr),labels=dict(Counter(r['label'] for r in rr)),
        context_status_counts=dict(Counter(entries[r['source_sha256']]['status'] for r in rr))) for c,rr in rows_by_group]
    observed = tool/'development_history.json'
    history = json.loads(observed.read_text()) if observed.exists() else {'source_sha256':[]}
    overlap = sorted(set(entries)&set(history['source_sha256']))
    data = seal(dict(schema='mdzs-prepared200-v1',selection_sha256=file_digest(tool/'selection_200.json'),
        reference_sha256=file_digest(tool/'reference_400.json'),cohorts=cohorts,counts=counts,
        context_index=str(index_path),context_index_sha256=file_digest(index_path),
        known_development_overlap_count=len(overlap),known_development_overlap_sources=overlap,
        protocol='100 development + 100 test; all 200 are a mixed validation set; prior exposure is not claimed absent',
        api_requests=0))
    atomic_json(prepared,data)
    print(json.dumps({'prepared':str(prepared),'counts':counts,'known_development_overlap':len(overlap),
                      'api_requests':0},ensure_ascii=False,indent=2))
    return 0


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,KeyError,ImportError) as exc:
        print('准备停止：'+str(exc),file=sys.stderr)
        raise SystemExit(2)

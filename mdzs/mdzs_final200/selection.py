"""Deterministic half of the original 4x100, stratified without using predictions."""
import hashlib
import json

KEYS = ('id', 'dataset', 'split', 'label', 'source_sha256')


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def seal(value):
    value = {k:v for k,v in value.items() if k != 'integrity_sha256'}
    return dict(value, integrity_sha256=hashlib.sha256(canonical(value).encode()).hexdigest())


def read_sealed(path, schema):
    value = json.loads(path.read_text(encoding='utf-8'))
    if value.get('schema') != schema or seal(value) != value:
        raise ValueError('Invalid frozen input schema/checksum: '+str(path))
    return value


def choose_half(reference):
    if len(reference['cohorts']) != 4:
        raise ValueError('Expected exactly four original cohorts')
    result, seen, names = [], set(), set()
    for cohort in reference['cohorts']:
        name = cohort['name']
        if name in names or name not in {'devign_dev_all','local_collection_dev_all','devign_test_all','local_collection_test_all'}:
            raise ValueError('Unexpected or duplicate cohort')
        names.add(name)
        rows = cohort['selected']
        if len(rows) != 100:
            raise ValueError('Each original cohort must contain exactly 100 samples')
        for r in rows:
            if type(r['label']) is not int or r['label'] not in (0,1) or r['source_sha256'] in seen:
                raise ValueError('Invalid label or duplicate original source')
            seen.add(r['source_sha256'])
        rank = lambda r: hashlib.sha256(('mdzs-final200-v1\0seed42\0'+name+'\0'+str(r['id'])+'\0'+r['source_sha256']).encode()).hexdigest()
        positive = round(sum(r['label']==1 for r in rows)/2)
        selected = sorted([r for r in rows if r['label']==1],key=rank)[:positive]
        selected += sorted([r for r in rows if r['label']==0],key=rank)[:50-positive]
        selected.sort(key=rank)
        result.append(dict(name=name, dataset=cohort['dataset'], split=cohort['split'],
            source_file=cohort['name']+'.jsonl', source_manifest_sha256=cohort['manifest_sha256'],
            original_count=100, selected=[{k:r[k] for k in KEYS} for r in selected]))
    return seal(dict(schema='mdzs-selection200-v1', seed=42,
        rule='Within each original 100: proportional labels; SHA256 rank independent of past model outcomes',
        reference_integrity_sha256=reference['integrity_sha256'], cohorts=result))

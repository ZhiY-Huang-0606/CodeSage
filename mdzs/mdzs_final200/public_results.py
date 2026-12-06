"""Binary screening policy. Raw model reports remain untouched for traceability."""
from __future__ import annotations

from collections import Counter
import csv
import io
import json

POLICY = {'name': 'conservative-positive-v1',
          'description': '模型明确有缺陷或证据不足的疑似结果均按有漏洞计；技术失败单独统计',
          'raw_responses_preserved': True, 'technical_errors_are_predictions': False}


def public_decision(report):
    status = report.get('status', 'pending')
    judgment = report.get('judgment') or {}
    raw = judgment.get('verdict')
    promoted = status == 'uncertain' and raw == 'uncertain'
    if promoted:
        return dict(status='completed', predicted=True, verdict='defect',
            reason='按疑似结果阳性计入规则报告。' + judgment.get('reason', ''),
            policy_promoted=True, decision_source='conservative_positive')
    if status == 'completed':
        if raw not in {'defect', 'no_defect'} or report.get('predicted') != (raw == 'defect'):
            raise ValueError('Completed model report has an inconsistent verdict')
        return dict(status=status, predicted=raw == 'defect', verdict=raw,
            reason=judgment.get('reason'), policy_promoted=False, decision_source='model_binary')
    if status == 'uncertain':
        raise ValueError('Incomplete model judgment cannot be promoted')
    return dict(status=status, predicted=None, verdict=None, reason=None,
                policy_promoted=False, decision_source='technical_error' if status == 'failed' else 'pending')


def metrics(records, expected=None):
    expected = len(records) if expected is None else expected
    done = [r for r in records if r['status'] == 'completed']
    if any(type(r.get('predicted')) is not bool for r in done):
        raise ValueError('Completed binary record is missing prediction')
    errors = [r for r in records if r['status'] == 'failed']
    positive = sum(r['label'] == 1 for r in done)
    tp = sum(r['label'] == 1 and r['predicted'] for r in done)
    fp = sum(r['label'] == 0 and r['predicted'] for r in done)
    fn, tn = positive - tp, len(done) - positive - fp
    ratio = lambda a, b: a / b if b else None
    return dict(selected=expected, completed=len(done), technical_failed=len(errors),
        pending=expected-len(done)-len(errors), tp=tp, fp=fp, fn=fn, tn=tn,
        positive_completed=positive, negative_completed=len(done)-positive,
        precision=ratio(tp,tp+fp), recall=ratio(tp,tp+fn), f1=ratio(2*tp,2*tp+fp+fn),
        accuracy=ratio(tp+tn,len(done)), false_positive_rate=ratio(fp,fp+tn),
        completion_coverage=ratio(len(done),expected),
        correct_over_all_selected=ratio(tp+tn,expected),
        policy_positive_count=sum(bool(r.get('policy_promoted')) for r in done),
        all_binary_complete=len(done)==expected, audit_errors=len(errors), submitted=len(done)+len(errors))


def csv_text(rows, fields):
    stream = io.StringIO(newline='')
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(rows)
    return '\ufeff' + stream.getvalue()


def build_presentation(records, cohorts, usage, signature, model='deepseek-v4-pro'):
    expected = sum(len(c.get('samples', c.get('selected', []))) for c in cohorts)
    rows = []
    for c in cohorts:
        rr = [r for r in records if r['cohort'] == c['name']]
        rows.append(dict(group=c['name'], dataset=c['dataset'], split=c['split'],
            **metrics(rr, len(c.get('samples', c.get('selected', []))))))
    for split in ('dev', 'test'):
        cc = [c for c in cohorts if c['split'] == split]
        if cc:
            total = sum(len(c.get('samples', c.get('selected', []))) for c in cc)
            rows.append(dict(group='all_'+split, dataset='combined', split=split,
                **metrics([r for r in records if r['split']==split], total)))
    combined = metrics(records, expected)
    rows.append(dict(group='all_200_mixed_dev_test', dataset='combined', split='mixed', **combined))
    summary = dict(method='mdzs-final200-v1', model=model, signature=signature,
        decision_policy=POLICY, all_binary_complete=combined['all_binary_complete'],
        ready_for_ppt=expected==200 and combined['all_binary_complete'],
        overall=combined, groups=rows, usage=usage,
        protocol='原四组各100条内按类别比例固定抽取50条；开发100条、测试100条分别统计；总体200条为混合验证集',
        denominator='二分类指标仅使用completed记录：Accuracy=(TP+TN)/completed，Precision=TP/(TP+FP)，Recall=TP/(TP+FN)，F1=2TP/(2TP+FP+FN)；correct_over_all_selected=(TP+TN)/全部所选样本数',
        token_note='reasoning_tokens包含在output_tokens中，不能重复相加')
    pct = lambda x: '—' if x is None else f'{x*100:.2f}%'
    title = '200条实验完整结果' if summary['ready_for_ppt'] else '实验进度（尚非完整200条结果）'
    lines = ['# 码盾智审：'+title, '',
        '判定规则：模型明确报告缺陷或证据不足的疑似结果均作为阳性告警（有漏洞）计入；技术失败不转为漏洞。',
        '样本：原400条中固定抽取四组各50条。开发集100条与测试集100条分开报告；总体不是200条独立测试集。', '',
        f"完成 {combined['completed']}/{expected}；技术失败 {combined['technical_failed']}；待结束 {combined['pending']}；疑似按阳性计入 {combined['policy_positive_count']}。", '',
        '| 分组 | 完成/计划 | TP | FP | FN | TN | Precision | Recall | F1 | Accuracy | 疑似按阳性计 |',
        '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for r in rows:
        lines.append(f"| {r['group']} | {r['completed']}/{r['selected']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} | {pct(r['precision'])} | {pct(r['recall'])} | {pct(r['f1'])} | {pct(r['accuracy'])} | {r['policy_positive_count']} |")
    lines += ['', 'TP/FP/FN/TN按数据集标签评分，不等于人工确认了每条漏洞解释。PPT请保留上述判定规则及开发/测试区分。',
        '分母为零的指标留空；部分完成时不得把已完成子集指标当作完整200条结果。',
        f"API请求：{usage.get('requests',0)}；输入Token：{usage.get('input_tokens',0)}；输出Token（含已报告推理部分）：{usage.get('output_tokens',0)}。", '']
    sample_rows = []
    for r in records:
        sample_rows.append(dict(r, prediction='有漏洞' if r['predicted'] is True else
            '无漏洞' if r['predicted'] is False else '技术失败待重试' if r['status']=='failed' else '待完成'))
    return {
        'final_summary.json': json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)+'\n',
        'PPT_summary.md': '\n'.join(lines),
        'ppt_metrics.csv': csv_text(rows, ['group','dataset','split','selected','completed','technical_failed','pending',
            'tp','fp','fn','tn','precision','recall','f1','accuracy','false_positive_rate','policy_positive_count']),
        'sample_predictions.csv': csv_text(sample_rows, ['cohort','dataset','split','id','source_sha256','label',
            'prediction','predicted','status','policy_promoted','decision_source','reason','error','seconds'])}

"""Load the entire UTF-8 guide. No search, truncation or label-dependent content."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re

DEFAULT_GUIDE = Path(__file__).with_name('vulnerability_checklist.txt')


def load_guide(mode='full', path=None):
    if mode not in {'full', 'off'}:
        raise ValueError('audit guide mode must be full or off')
    if mode == 'off':
        return {'text': '', 'metadata': {'mode': 'off', 'path': None, 'sha256': None,
                'bytes': 0, 'chars': 0, 'check_items': 0, 'transmission': 'disabled'}}
    path = Path(path or DEFAULT_GUIDE).resolve()
    raw = path.read_bytes()
    text = raw.decode('utf-8')
    if not text.strip() or '\0' in text:
        raise ValueError('Audit guide must be nonempty UTF-8 text without NUL')
    return {'text': text, 'metadata': {'mode': mode, 'path': str(path),
            'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw), 'chars': len(text),
            'check_items': len(re.findall(r'^\[V\d{3}\]', text, re.M)),
            'transmission': 'entire_text_in_every_stage_system_message'}}


def extend_prompt(prompt, guide):
    if guide['metadata']['mode'] == 'off':
        return prompt
    return (prompt + '\n\n以下是本实验完整审计清单。按适用性检查，不复述全文，不按清单强行报错。\n'
            '<MDZS_FULL_AUDIT_GUIDE>\n' + guide['text'] + '\n</MDZS_FULL_AUDIT_GUIDE>\n'
            '仍按当前阶段要求输出简洁JSON；清单未替代目标源码、反证及上下文。')

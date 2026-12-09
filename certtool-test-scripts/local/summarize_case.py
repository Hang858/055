#!/usr/bin/env python3
"""从一个证书用例结果目录提取一行可读的实测结果。"""
import glob
import json
import os
import sys

case_dir = sys.argv[1]
reports = sorted(glob.glob(os.path.join(case_dir, '**', 'report.json'), recursive=True))
if not reports:
    print('执行完成，未找到 report.json')
    sys.exit(0)

chains = []
verified = 0
for path in reports:
    try:
        d = json.load(open(path, encoding='utf-8'))
    except Exception:
        continue
    certs = d.get('certificates') or []
    if certs:
        chains.append(' -> '.join(f"{c.get('name')}({c.get('algorithm')})" for c in certs))
    if d.get('verified') is True:
        verified += 1

if not chains:
    print('执行完成，report.json 中无证书条目')
    sys.exit(0)

if len(chains) > 1:
    text = f'{len(chains)} 组配置；示例 {chains[0]}'
else:
    text = chains[0]
text += f'；verify={str(verified == len(reports)).lower()}'
print(text)

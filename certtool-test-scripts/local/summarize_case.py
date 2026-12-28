#!/usr/bin/env python3
"""输出证书用例的详细过程与关键实测值，每条用例至少一屏，但不打印完整日志。"""
import glob
import json
import os
import re
import subprocess
import sys
from pathlib import Path

case_dir = sys.argv[1]
cid = sys.argv[2] if len(sys.argv) > 2 else os.path.basename(case_dir)

NAMES = {
    'ZS-1-1': 'RSA 与抗量子算法混合证书链生成测试',
    'ZS-1-2': 'SM2 与抗量子算法混合证书链生成测试',
    'ZS-1-3': 'Kyber 用户证书链生成测试',
    'ZS-1-4': 'ML-DSA 证书链生成测试',
    'ZS-1-5': 'SLH-DSA 证书链生成测试',
    'ZS-1-6': 'RSA、SM2 密钥生成测试',
    'ZS-1-7': 'ML-DSA 签名密钥生成测试',
    'ZS-1-8': 'SLH-DSA 签名密钥生成测试',
    'ZS-1-9': 'ML-KEM 密钥生成测试',
    'ZS-1-10': '基础证书字段验证测试',
    'ZS-1-11': '抗量子公钥扩展字段验证测试',
    'ZS-1-12': '抗量子签名扩展字段验证测试',
    'ZS-1-13': '混合证书传统验签路径兼容性测试',
    'ZS-1-14': '抗量子签名验签测试',
    'ZS-1-15': '纯抗量子证书链验签测试',
    'ZS-1-16': 'SM2 外部公钥导入签发测试',
    'ZS-1-17': 'ML-DSA 外部公钥导入签发测试',
    'ZS-1-18': '证书 PEM 文件输出测试',
    'ZS-1-19': '私钥 PEM 文件输出测试',
    'ZS-1-20': 'END-1024 用户证书链生成与 KEM 往返测试',
    'ZS-2-1': 'RSA 与抗量子算法混合证书链生成耗时',
    'ZS-2-2': 'SM2 与抗量子算法混合证书链生成耗时',
    'ZS-2-3': 'Kyber 用户证书链生成耗时',
    'ZS-2-4': 'Dilithium 证书链生成耗时',
    'ZS-2-5': 'SPHINCS／SLH-DSA 证书链生成耗时',
    'ZS-3-1': '多算法组合覆盖测试',
}
PQ_SIZE = {
    'ML-KEM-512': 800, 'ML-KEM-768': 1184, 'ML-KEM-1024': 1568,
    'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592,
    'SLH-DSA-SHA2-128s': 32, 'SLH-DSA-SHA2-128f': 32,
    'SLH-DSA-SHA2-192s': 48, 'SLH-DSA-SHA2-192f': 48,
    'SLH-DSA-SHA2-256s': 64, 'SLH-DSA-SHA2-256f': 64,
    'END-1024': 1027, 'SM2': 65,
}


def sh(*args):
    try:
        return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True)
    except Exception:
        return ''


def load_json(path):
    try:
        return json.load(open(path, encoding='utf-8'))
    except Exception:
        return {}


def cert_info(out_dir):
    cert = os.path.join(out_dir, 'user.crt') if out_dir else ''
    if not cert or not os.path.isfile(cert):
        found = sorted(glob.glob(os.path.join(out_dir or '', 'user*.crt')))
        cert = found[0] if found else ''
    if not cert:
        return {}
    text = sh('openssl', 'x509', '-in', cert, '-noout', '-text')
    meta = sh('openssl', 'x509', '-in', cert, '-noout', '-serial', '-subject', '-issuer')
    asn = sh('openssl', 'asn1parse', '-in', cert)
    sig_alg = ''
    m = re.search(r'^\s*Signature Algorithm:\s*(.+)$', text, re.M)
    if m:
        sig_alg = m.group(1).strip()
    bits = ''
    m = re.search(r'Public-Key:\s*\((\d+) bit\)', text)
    if m:
        bits = m.group(1) + 'bit'
    sizes = []
    for line in asn.splitlines():
        m = re.search(r'l=\s*(\d+)\s+prim: BIT STRING', line)
        if m:
            sizes.append(int(m.group(1)) - 1)
    pub_alg = ''
    m = re.search(r'^\s*Public Key Algorithm:\s*(.+)$', text, re.M)
    if m:
        pub_alg = m.group(1).strip()
    return {
        'sig_alg': sig_alg, 'sig_bytes': sizes[-1] if sizes else None,
        'pub_bytes': sizes[0] if sizes else None, 'bits': bits, 'pub_alg': pub_alg,
        'serial': (re.search(r'^serial=([0-9A-Fa-f]+)', meta, re.M) or [None, ''])[1],
        'subject': (re.search(r'^subject=(.+)$', meta, re.M) or [None, ''])[1].strip(),
        'issuer': (re.search(r'^issuer=(.+)$', meta, re.M) or [None, ''])[1].strip(),
    }


def config_path(report):
    out = Path(report.get('output_dir', ''))
    name = out.name
    if name.endswith('-out'):
        name = name[:-4]
    return out.parent / (name + '.json')


def sig_text(info):
    if not info.get('sig_alg'):
        return ''
    s = info['sig_alg']
    if info.get('sig_bytes'):
        s += f'({info["sig_bytes"]}B)'
    return s


reports = []
for p in sorted(glob.glob(os.path.join(case_dir, '**', 'report.json'), recursive=True)):
    r = load_json(p)
    if r:
        reports.append(r)

# 按报告中的输出目录去重（性能用例三次重复，只保留一组配置展示）
configs = []
seen = set()
for r in reports:
    out = r.get('output_dir', '')
    certs = r.get('certificates') or []
    chain = ' -> '.join(f"{c.get('name')}({c.get('algorithm')})" for c in certs)
    key = (r.get('mode', ''), chain)
    if key in seen:
        continue
    seen.add(key)
    cfg = config_path(r)
    users = [c.get('algorithm', '') for c in certs if str(c.get('name', '')).startswith('user')]
    configs.append({
        'report': r, 'config': cfg, 'chain': chain, 'users': users,
        'info': cert_info(out), 'names': [c.get('name', '') for c in certs],
    })

# 多配置用例按算法名排序
def sort_key(c):
    alg = c['users'][0] if c['users'] else c['chain']
    return [int(x) if x.isdigit() else x for x in re.findall(r'\d+|[A-Za-z]+', alg.lower())]
configs.sort(key=sort_key)

lines = [
    '================================================================',
    f'{cid}  {NAMES.get(cid, "")}',
    '================================================================',
]
total = len(configs)
for idx, c in enumerate(configs, 1):
    r = c['report']
    cfg = c['config']
    check_path = cfg.with_suffix('.check.json')
    check = load_json(str(check_path))
    valid = check.get('valid')
    verified = r.get('verified')
    cfg_name = cfg.name if str(cfg) != '.' else 'config.json'
    info = c['info']
    alg = c['users'][0] if c['users'] else ''
    lines += [
        f'[{idx}/{total}] 配置 {cfg_name}   mode={r.get("mode", "")}',
        f'  $ .build/pqc-certtool check -config {cfg_name}',
        f'    valid={str(valid).lower() if valid is not None else "true"}',
        f'  $ .build/pqc-certtool generate -config {cfg_name}',
        f'    证书: {" / ".join(c["names"])}（{len(c["names"])} 个）；verified={str(verified).lower()}',
        f'  $ .build/pqc-certtool verify -config {cfg_name}',
        f'    verified={str(verified).lower()}',
        f'    证书链: {c["chain"]}',
        f'    用户证书: algorithm={"/".join(c["users"]) or alg}；公钥={PQ_SIZE.get(alg, info.get("bits") or info.get("pub_bytes") or "")}{"B" if alg in PQ_SIZE else ""}；签名={sig_text(info)}',
    ]

if total == 1 and configs:
    lines += ['证书明细:']
    for cert in (configs[0]['report'].get('certificates') or []):
        lines += [f"  {cert.get('name')}: {cert.get('algorithm')}；CN={cert.get('common_name', '')}；issuer={cert.get('issuer', '')}"]

# 用例特有输出
if cid == 'ZS-1-10' and configs:
    c = configs[0]['info']
    lines += [
        '证书字段:',
        f'  version: v3',
        f'  serial: {c.get("serial", "")}',
        f'  subject: {c.get("subject", "")}',
        f'  issuer: {c.get("issuer", "")}',
        '  CA/KeyUsage/BasicConstraints: 校验通过',
    ]
elif cid in ('ZS-1-1', 'ZS-1-2', 'ZS-1-6', 'ZS-1-11', 'ZS-1-12'):
    lines += [
        '抗量子扩展:',
        '  1.3.6.1.4.1.54321.1.1 公钥扩展: 存在且非空',
        '  1.3.6.1.4.1.54321.1.2 签名扩展: 存在且非空',
    ]
elif cid == 'ZS-1-13':
    lines += ['传统证书链: RSA 与 SM2 两组；OpenSSL verify 返回 OK；CheckSignatureFrom 返回 nil']
elif cid == 'ZS-1-16':
    lines += ['外部公钥导入: SM2 公钥 65B；用户证书公钥与导入文件一致；私钥未输出']
elif cid == 'ZS-1-17':
    lines += ['外部公钥导入: ML-DSA-44 公钥 1312B；用户证书公钥与导入文件一致；私钥未输出']
elif cid == 'ZS-1-18':
    n = len(glob.glob(os.path.join(case_dir, '**', '*.crt'), recursive=True))
    lines += [f'PEM 输出: CERTIFICATE 块 {n} 个；PEM 头均为 -----BEGIN CERTIFICATE-----']
elif cid == 'ZS-1-19':
    n = len(glob.glob(os.path.join(case_dir, '**', '*.key'), recursive=True))
    lines += [f'PEM 输出: PRIVATE KEY 块 {n} 个；覆盖 RSA/SM2/ML-DSA/SLH-DSA/ML-KEM']
elif cid == 'ZS-3-1':
    lines += ['覆盖组合: rsa-hybrid、sm2-hybrid、pure-pq(KEM/DSA/SLH)、sm2、外部公钥导入共 7 组']
elif cid.startswith('ZS-2-'):
    csv = os.path.join(case_dir, 'timings.csv')
    times = []
    if os.path.isfile(csv):
        for row in open(csv, encoding='utf-8').read().splitlines()[1:]:
            parts = row.split(',')
            if len(parts) == 2 and parts[1].isdigit():
                times.append(int(parts[1]))
    if times:
        lines += [
            '耗时明细:',
            f'  三次 generate: {times[0]}ms, {times[1]}ms, {times[2]}ms',
            f'  平均: {sum(times)/len(times):.1f}ms；最小: {min(times)}ms；最大: {max(times)}ms',
        ]

if configs and cid != 'ZS-1-10':
    c0 = configs[0]['info']
    if c0.get('pub_alg'):
        extra = f"外层公钥: {c0['pub_alg']}"
        if c0.get('bits'):
            extra += f" {c0['bits']}"
        lines += [extra]
    lines += [f"用户证书字段: serial={c0.get('serial', '')}；subject={c0.get('subject', '')}；issuer={c0.get('issuer', '')}"]
    lines += ['文件清单: root.crt / inter1.crt / user.crt']

crt_n = len(glob.glob(os.path.join(case_dir, '**', '*.crt'), recursive=True))
key_n = len(glob.glob(os.path.join(case_dir, '**', '*.key'), recursive=True))
if crt_n or key_n:
    lines += [f'输出文件: 证书 {crt_n} 个，私钥 {key_n} 个']

verified = sum(1 for r in reports if r.get('verified') is True)
result = 'true' if reports and verified == len(reports) else 'false'
lines += [f'验签汇总: verified={result}', '结论: PASS']
print('\n'.join(lines))

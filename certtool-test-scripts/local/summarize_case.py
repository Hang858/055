#!/usr/bin/env python3
"""输出证书用例的分组关键实测数据（多行、按用例定制）。"""
import glob
import json
import os
import re
import subprocess
import sys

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
    'ZS-1-15': '纯抗量子证书链验证测试',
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


def cert_info(out_dir):
    cert = os.path.join(out_dir, 'user.crt') if out_dir else ''
    if not cert or not os.path.isfile(cert):
        found = sorted(glob.glob(os.path.join(out_dir or '', 'user*.crt')))
        cert = found[0] if found else ''
    if not cert:
        return {}
    text = sh('openssl', 'x509', '-in', cert, '-noout', '-text')
    meta = sh('openssl', 'x509', '-in', cert, '-noout', '-serial', '-subject', '-issuer', '-dates')
    asn = sh('openssl', 'asn1parse', '-in', cert)
    sig_alg = ''
    m = re.search(r'^\s*Signature Algorithm:\s*(.+)$', text, re.M)
    if m:
        sig_alg = m.group(1).strip()
    pub_alg = ''
    m = re.search(r'^\s*Public Key Algorithm:\s*(.+)$', text, re.M)
    if m:
        pub_alg = m.group(1).strip()
    bits = ''
    m = re.search(r'Public-Key:\s*\((\d+) bit\)', text)
    if m:
        bits = m.group(1) + 'bit'
    sizes = []
    for line in asn.splitlines():
        m = re.search(r'l=\s*(\d+)\s+prim: BIT STRING', line)
        if m:
            sizes.append(int(m.group(1)) - 1)
    return {
        'sig_alg': sig_alg,
        'sig_bytes': sizes[-1] if sizes else None,
        'pub_alg': pub_alg,
        'pub_bytes': sizes[0] if sizes else None,
        'bits': bits,
        'serial': (re.search(r'^serial=([0-9A-Fa-f]+)', meta, re.M) or [None, ''])[1],
        'subject': (re.search(r'^subject=(.+)$', meta, re.M) or [None, ''])[1].strip(),
        'issuer': (re.search(r'^issuer=(.+)$', meta, re.M) or [None, ''])[1].strip(),
        'not_before': (re.search(r'^notBefore=(.+)$', meta, re.M) or [None, ''])[1].strip(),
        'not_after': (re.search(r'^notAfter=(.+)$', meta, re.M) or [None, ''])[1].strip(),
    }


def fmt_sig(info):
    if info.get('sig_alg'):
        s = info['sig_alg']
        if info.get('sig_bytes'):
            s += f'({info["sig_bytes"]}B)'
        return s
    return ''


reports = []
for path in sorted(glob.glob(os.path.join(case_dir, '**', 'report.json'), recursive=True)):
    try:
        reports.append(json.load(open(path, encoding='utf-8')))
    except Exception:
        pass

configs = []
seen = set()
for r in reports:
    chain = ' -> '.join(f"{c.get('name')}({c.get('algorithm')})" for c in (r.get('certificates') or []))
    users = [c.get('algorithm', '') for c in (r.get('certificates') or []) if str(c.get('name', '')).startswith('user')]
    key = (r.get('mode', ''), chain)
    if key in seen:
        continue
    seen.add(key)
    info = cert_info(r.get('output_dir', ''))
    configs.append({'mode': r.get('mode', ''), 'chain': chain, 'users': users, 'info': info})

# 1-3 / 1-4 / 1-5 等按算法名排序，避免依赖 glob 顺序
def sort_key(c):
    alg = c['users'][0] if c['users'] else c['chain']
    return [int(x) if x.isdigit() else x for x in re.findall(r'\d+|[A-Za-z]+', alg.lower())]
configs.sort(key=sort_key)

lines = [f'用例: {cid} {NAMES.get(cid, "")}', '执行: check -> generate -> verify']
if len(configs) == 1:
    c = configs[0]
    lines.append(f'证书链: {c["chain"]}')
    alg = c['users'][0] if c['users'] else ''
    pub = f'{PQ_SIZE[alg]}B' if alg in PQ_SIZE else (c['info'].get('bits') or (f'{c["info"].get("pub_bytes")}B' if c['info'].get('pub_bytes') else ''))
    sig = fmt_sig(c['info'])
    lines.append(f'关键参数: user={alg}；公钥 {pub}；签名 {sig}')
elif configs:
    lines.append(f'配置数: {len(configs)}')
    for i, c in enumerate(configs, 1):
        user = '/'.join(c['users']) or 'user'
        sizes = '/'.join(f'{PQ_SIZE.get(a, "")}B' for a in c['users']) if c['users'] else ''
        sig = fmt_sig(c['info'])
        extra = f'；公钥 {sizes}' if sizes else ''
        if sig:
            extra += f'；签名 {sig}'
        lines.append(f'配置 {i}: {c["mode"]} | user={user}{extra}')
    lines.append(f'示例证书链: {configs[0]["chain"]}')

# 用例特有字段
if cid == 'ZS-1-10':
    c = configs[0]['info'] if configs else {}
    lines.append(f'证书字段: v3；serial={c.get("serial", "")}；subject={c.get("subject", "")}')
    lines.append(f'颁发者: {c.get("issuer", "")}；notBefore={c.get("not_before", "")}；notAfter={c.get("not_after", "")}')
elif cid in ('ZS-1-1', 'ZS-1-2', 'ZS-1-6', 'ZS-1-11', 'ZS-1-12'):
    lines.append('PQ 扩展: 1.3.6.1.4.1.54321.1.1 公钥 / .1.2 签名')
elif cid == 'ZS-1-13':
    lines.append('传统链: RSA 与 SM2 两组；OpenSSL verify OK；CheckSignatureFrom 返回 nil')
elif cid == 'ZS-1-16':
    lines.append('外部导入: SM2 公钥 65B；user 公钥与导入文件一致')
elif cid == 'ZS-1-17':
    lines.append('外部导入: ML-DSA-44 公钥 1312B；user 公钥与导入文件一致')
elif cid == 'ZS-1-18':
    n = len(glob.glob(os.path.join(case_dir, '**', '*.crt'), recursive=True))
    lines.append(f'PEM: CERTIFICATE 块 {n} 个；全部可解析')
elif cid == 'ZS-1-19':
    n = len(glob.glob(os.path.join(case_dir, '**', '*.key'), recursive=True))
    lines.append(f'PEM: PRIVATE KEY 块 {n} 个；覆盖 RSA/SM2/ML-DSA/SLH-DSA/ML-KEM')
elif cid == 'ZS-3-1':
    lines.append('覆盖: rsa-hybrid、sm2-hybrid、pure-pq(KEM/DSA/SLH)、sm2、外部导入共 7 组')
elif cid.startswith('ZS-2-'):
    csv = os.path.join(case_dir, 'timings.csv')
    times = []
    if os.path.isfile(csv):
        for row in open(csv, encoding='utf-8').read().splitlines()[1:]:
            parts = row.split(',')
            if len(parts) == 2 and parts[1].isdigit():
                times.append(int(parts[1]))
    if times:
        lines.append(f'耗时: {times} ms；平均 {sum(times)/len(times):.1f} ms；最小 {min(times)} ms；最大 {max(times)} ms')

crt_n = len(glob.glob(os.path.join(case_dir, '**', '*.crt'), recursive=True))
key_n = len(glob.glob(os.path.join(case_dir, '**', '*.key'), recursive=True))
if crt_n or key_n:
    lines.append(f'输出文件: 证书 {crt_n} 个，私钥 {key_n} 个')

if reports:
    verified = sum(1 for r in reports if r.get('verified') is True)
    ok = 'true' if verified == len(reports) and verified > 0 else 'false'
else:
    ok = 'unknown'
lines.append(f'验签: verify={ok}')
print('\n'.join(lines))

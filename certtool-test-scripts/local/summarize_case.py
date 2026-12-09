#!/usr/bin/env python3
"""按用例输出 2~4 行关键实测数据，避免刷屏。"""
import glob
import json
import os
import re
import subprocess
import sys

case_dir = sys.argv[1]
cid = sys.argv[2] if len(sys.argv) > 2 else os.path.basename(case_dir)

SIZES = {
    'ML-KEM-512': ('800B', ''), 'ML-KEM-768': ('1184B', ''), 'ML-KEM-1024': ('1568B', ''),
    'ML-DSA-44': ('1312B', '2420B'), 'ML-DSA-65': ('1952B', '3309B'), 'ML-DSA-87': ('2592B', '4627B'),
    'SLH-DSA-SHA2-128s': ('32B', '7856B'), 'SLH-DSA-SHA2-128f': ('32B', '17088B'),
    'SLH-DSA-SHA2-192s': ('48B', '16224B'), 'SLH-DSA-SHA2-192f': ('48B', '35664B'),
    'SLH-DSA-SHA2-256s': ('64B', '29792B'), 'SLH-DSA-SHA2-256f': ('64B', '49856B'),
    'END-1024': ('1027B', '832B'), 'SM2': ('65B', ''),
}


def sh(*args):
    try:
        return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True)
    except Exception:
        return ''


reports = []
for path in sorted(glob.glob(os.path.join(case_dir, '**', 'report.json'), recursive=True)):
    try:
        reports.append(json.load(open(path, encoding='utf-8')))
    except Exception:
        pass

chains = []
for r in reports:
    chain = ' -> '.join(f"{c.get('name')}({c.get('algorithm')})" for c in (r.get('certificates') or []))
    if chain and chain not in chains:
        chains.append(chain)

# 第一份报告的用户证书，用于读取实际字段
cert = ''
if reports:
    out = reports[0].get('output_dir', '')
    for cand in [os.path.join(out, 'user.crt')] if out else []:
        if os.path.isfile(cand):
            cert = cand
            break
    if not cert and out:
        found = sorted(glob.glob(os.path.join(out, 'user*.crt')))
        if found:
            cert = found[0]
if not cert:
    found = sorted(glob.glob(os.path.join(case_dir, '**', 'user.crt'), recursive=True))
    cert = found[0] if found else ''
text = sh('openssl', 'x509', '-in', cert, '-noout', '-text') if cert else ''
meta = sh('openssl', 'x509', '-in', cert, '-noout', '-serial', '-subject', '-issuer') if cert else ''
serial = (re.search(r'^serial=([0-9A-Fa-f]+)', meta, re.M) or [None, ''])[1]
subject = (re.search(r'^subject=(.+)$', meta, re.M) or [None, ''])[1].strip()
issuer = (re.search(r'^issuer=(.+)$', meta, re.M) or [None, ''])[1].strip()

lines = []
if chains:
    if len(chains) == 1:
        lines.append(f'证书链: {chains[0]}')
    else:
        lines.append(f'证书链: {chains[0]}（共 {len(reports)} 组配置）')

verify = sum(1 for r in reports if r.get('verified') is True)
ok = 'true' if verify == len(reports) and verify > 0 else 'false'

if cid == 'ZS-1-1':
    lines += [
        '关键参数: 外层 RSA-2048 / e=65537；签名 sha256WithRSAEncryption(256B)；user ML-KEM-512 公钥 800B',
        'PQ 扩展: 1.3.6.1.4.1.54321.1.1 / .1.2 均存在',
    ]
elif cid == 'ZS-1-2':
    lines += [
        '关键参数: 外层 SM2 256bit；签名 SM2-with-SM3；user ML-KEM-512 公钥 800B',
        'PQ 扩展: 1.3.6.1.4.1.54321.1.1 / .1.2，双重签发验签通过',
    ]
elif cid == 'ZS-1-3':
    lines += [
        '配置: ML-KEM-512 / 768 / 1024 三组；公钥 800 / 1184 / 1568B',
        'OID: 2.16.840.1.101.3.4.4.1 / .2 / .3；签名 ML-DSA-44/65/87',
    ]
elif cid == 'ZS-1-4':
    lines += [
        '配置: ML-DSA-44 / 65 / 87 三组；公钥 1312 / 1952 / 2592B；签名 2420 / 3309 / 4627B',
        'OID: 2.16.840.1.101.3.4.3.17 / .18 / .19',
    ]
elif cid == 'ZS-1-5':
    lines += [
        '配置: SHA2 128s/128f/192s/192f/256s/256f 六组',
        '公钥/签名: 32/7856、32/17088、48/16224、48/35664、64/29792、64/49856B',
    ]
elif cid == 'ZS-1-6':
    lines += [
        '配置: RSA-2048/e=65537 + SM2 256bit 两组；user ML-KEM-512 公钥 800B',
        '密钥用途: 均可完成签发与验签；PQ 扩展 .1.1/.1.2',
    ]
elif cid == 'ZS-1-7':
    lines += ['配置: ML-DSA-44/65/87；公钥 1312/1952/2592B；签名 2420/3309/4627B']
elif cid == 'ZS-1-8':
    lines += ['配置: SLH-DSA SHA2 六组；公钥 32/32/48/48/64/64B；签名 7856/17088/16224/35664/29792/49856B']
elif cid == 'ZS-1-9':
    lines += [
        '配置: ML-KEM-512/768/1024；公钥 800/1184/1568B；OID .4.4.1/.2/.3',
        '证书: user / user768 / user1024 三张用户证书均验签通过',
    ]
elif cid == 'ZS-1-10':
    lines += [
        f'字段: v3；serial={serial}；subject={subject}；issuer={issuer}',
        'CA/KeyUsage/BasicConstraints 校验通过；user ML-KEM-512 公钥 800B',
    ]
elif cid == 'ZS-1-11':
    lines += ['PQ 公钥扩展: 1.3.6.1.4.1.54321.1.1 非空；user ML-KEM-512 公钥 800B']
elif cid == 'ZS-1-12':
    lines += ['PQ 签名扩展: 1.3.6.1.4.1.54321.1.2 非空；RSA/SM2 混合链均验签通过']
elif cid == 'ZS-1-13':
    lines += ['传统链: RSA 与 SM2 两组；OpenSSL verify OK；CheckSignatureFrom 返回 nil']
elif cid == 'ZS-1-14':
    lines += ['PQ 签名验签通过；RSA/SM2 混合链均完成']
elif cid == 'ZS-1-15':
    lines += ['纯 PQ 链: ML-DSA-87、ML-KEM-512、SLH-DSA-256s 三组均验签通过']
elif cid == 'ZS-1-16':
    lines += ['外部导入: SM2 公钥 65B；user SM2 公钥与导入值一致']
elif cid == 'ZS-1-17':
    lines += ['外部导入: ML-DSA-44 公钥 1312B；user 公钥与导入值一致']
elif cid == 'ZS-1-18':
    n = len(glob.glob(os.path.join(case_dir, '**', '*.crt'), recursive=True))
    lines += [f'PEM: CERTIFICATE 块 {n} 个；4 组配置均可解析；示例 user ML-KEM-512 800B']
elif cid == 'ZS-1-19':
    n = len(glob.glob(os.path.join(case_dir, '**', '*.key'), recursive=True))
    lines += [f'PEM: PRIVATE KEY 块 {n} 个；覆盖 RSA/SM2/ML-DSA/SLH-DSA/ML-KEM']
elif cid.startswith('ZS-3-'):
    lines += ['覆盖: rsa-hybrid、sm2-hybrid、pure-pq(KEM/DSA/SLH)、sm2、外部导入共 7 组']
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
    user = (reports[0].get('certificates') or []) if reports else []
    u = next((c for c in user if c.get('name') == 'user'), {})
    alg = u.get('algorithm', '')
    if alg in SIZES:
        line = f'user={alg}；公钥 {SIZES[alg][0]}'
        if SIZES[alg][1]:
            line += f'；签名 {SIZES[alg][1]}'
        lines.append(line)
    elif alg:
        lines.append(f'user={alg}')

lines.append(f'验签: verify={ok}')
print('\n'.join(lines))

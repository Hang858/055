#!/usr/bin/env python3
"""提取证书用例的关键实测数据，输出一行，避免刷屏。"""
import glob
import json
import os
import re
import subprocess
import sys

case_dir = sys.argv[1]
cid = sys.argv[2] if len(sys.argv) > 2 else os.path.basename(case_dir)


def sh(*args):
    try:
        return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True)
    except Exception:
        return ''


reports = sorted(glob.glob(os.path.join(case_dir, '**', 'report.json'), recursive=True))
report_objs = []
for path in reports:
    try:
        report_objs.append(json.load(open(path, encoding='utf-8')))
    except Exception:
        pass

user_alg = ''
if report_objs:
    certs = report_objs[0].get('certificates') or []
    u = next((c for c in certs if c.get('name') == 'user'), None)
    if u:
        user_alg = u.get('algorithm', '')

cert = ''
if report_objs:
    out = report_objs[0].get('output_dir', '')
    if out:
        exact = os.path.join(out, 'user.crt')
        if os.path.isfile(exact):
            cert = exact
        else:
            found = sorted(glob.glob(os.path.join(out, 'user*.crt')))
            if found:
                cert = found[0]
if not cert:
    found = sorted(glob.glob(os.path.join(case_dir, '**', 'user.crt'), recursive=True))
    if not found:
        found = sorted(glob.glob(os.path.join(case_dir, '**', 'user*.crt'), recursive=True))
    if found:
        cert = found[0]
text = sh('openssl', 'x509', '-in', cert, '-noout', '-text') if cert else ''
dates = sh('openssl', 'x509', '-in', cert, '-noout', '-subject', '-issuer', '-serial', '-dates') if cert else ''
asn = sh('openssl', 'asn1parse', '-in', cert) if cert else ''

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
serial = ''
m = re.search(r'^serial=([0-9A-Fa-f]+)', dates, re.M)
if m:
    serial = m.group(1)
subject = ''
m = re.search(r'^subject=(.+)$', dates, re.M)
if m:
    subject = m.group(1).strip()
issuer = ''
m = re.search(r'^issuer=(.+)$', dates, re.M)
if m:
    issuer = m.group(1).strip()
not_before = ''
m = re.search(r'^notBefore=(.+)$', dates, re.M)
if m:
    not_before = m.group(1).strip()

# 证书 SPKI / 签名 BIT STRING 长度（去掉 unused-bits 字节）
sizes = []
for line in asn.splitlines():
    m = re.search(r'l=\s*(\d+)\s+prim: BIT STRING', line)
    if m:
        sizes.append(int(m.group(1)) - 1)
pub_bytes = sizes[0] if sizes else None
sig_bytes = sizes[-1] if sizes else None

oids = sorted(set(re.findall(r'1\.3\.6\.1\.4\.1\.54321\.\d+\.\d+', text)))
PQ_SIZE = {
    'ML-KEM-512': 800, 'ML-KEM-768': 1184, 'ML-KEM-1024': 1568,
    'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592,
    'SLH-DSA-SHA2-128s': 32, 'SLH-DSA-SHA2-128f': 32,
    'SLH-DSA-SHA2-192s': 48, 'SLH-DSA-SHA2-192f': 48,
    'SLH-DSA-SHA2-256s': 64, 'SLH-DSA-SHA2-256f': 64,
    'END-1024': 1027, 'SM2': 65,
}
pq_ext = [o for o in oids if o in ('1.3.6.1.4.1.54321.1.1', '1.3.6.1.4.1.54321.1.2')]

parts = []
if len(report_objs) > 1:
    parts.append(f'{len(report_objs)} 组配置')
if user_alg:
    parts.append(f'user={user_alg}')
pq_size = PQ_SIZE.get(user_alg)
if pq_size:
    parts.append(f'PQ公钥 {pq_size}B')
if pub_alg:
    duplicate = bool(pq_size and pub_bytes == pq_size)
    if bits:
        parts.append(f'外层公钥 {pub_alg} {bits}')
    elif pub_bytes and not duplicate:
        parts.append(f'外层公钥 OID {pub_alg} {pub_bytes}B')
    elif not duplicate:
        parts.append(f'外层公钥 {pub_alg}')
if sig_alg:
    if sig_bytes:
        parts.append(f'签名 {sig_alg} {sig_bytes}B')
    else:
        parts.append(f'签名 {sig_alg}')
if pq_ext:
    parts.append('PQ扩展 ' + '/'.join(o.replace('1.3.6.1.4.1.54321.', '.') for o in pq_ext))
if cid == 'ZS-1-10' and serial:
    parts.append(f'v3 serial={serial} subject={subject}')
elif cid == 'ZS-1-18':
    n = len(glob.glob(os.path.join(case_dir, '**', '*.crt'), recursive=True))
    parts.append(f'CERTIFICATE PEM {n} 个')
elif cid == 'ZS-1-19':
    n = len(glob.glob(os.path.join(case_dir, '**', '*.key'), recursive=True))
    parts.append(f'PRIVATE KEY {n} 个')

verified = sum(1 for d in report_objs if d.get('verified') is True)
parts.append(f'verify={str(verified == len(report_objs) and verified > 0).lower()}')

print('；'.join(parts))

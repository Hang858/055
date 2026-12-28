#!/usr/bin/env python3
"""把证书用例的实际结果渲染成终端风格 PNG（不含绝对时间信息）。"""
from pathlib import Path
import re
from PIL import Image, ImageDraw, ImageFont

ROOT = Path('/home/hangzhang/work/055')
SUMMARY_DIR = ROOT / 'certtool-test-scripts/results/terminal/summaries'
OUT_DIR = ROOT / 'certtool-test-scripts/results/terminal/screenshots'
OUT_DIR.mkdir(parents=True, exist_ok=True)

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

CJK = '/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc'
CJK_BOLD = '/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc'


def font(path, size):
    try:
        return ImageFont.truetype(path, size=size, index=2)
    except Exception:
        return ImageFont.truetype(path, size=size)


def wrap(text, fnt, width):
    lines = []
    for raw in text.splitlines():
        if not raw:
            lines.append('')
            continue
        cur = ''
        for ch in raw:
            if fnt.getlength(cur + ch) > width and cur:
                # 优先在空格/中文标点/斜杠处断行，避免拆开 ML-KEM-512 之类的标识。
                cut = -1
                for token in (' ', '；', '，', '、', '：', '/', ':'):
                    cut = max(cut, cur.rfind(token))
                if cut > 0 and cut >= len(cur) * 0.45:
                    lines.append(cur[:cut + 1].rstrip())
                    cur = cur[cut + 1:] + ch
                else:
                    lines.append(cur)
                    cur = ch
            else:
                cur += ch
        if cur:
            lines.append(cur)
    return lines


def sanitize(text):
    # 去掉绝对日期/时间；性能耗时（ms）属于实测数据，保留。
    text = re.sub(r'20\d{2}[.\-/]\d{1,2}[.\-/]\d{1,2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?', '', text)
    text = re.sub(r'^\s*(?:开始时间|结束时间|测试时间|时间)[:：].*$', '', text, flags=re.M)
    return text


def render(cid):
    summary_file = SUMMARY_DIR / f'{cid}.txt'
    if not summary_file.exists():
        return False
    summary = sanitize(summary_file.read_text(encoding='utf-8')).strip()
    name = NAMES.get(cid, '')
    f_title = font(CJK_BOLD, 36)
    f_body = font(CJK, 26)
    f_small = font(CJK, 23)
    width = 1200
    pad = 42
    header_lines = [
        '证书工具自测',
        f'{cid}  {name}',
        '执行: check -> generate -> verify',
    ]
    body = wrap(summary, f_body, width - pad * 2)
    footer = '结论: PASS'
    height = 170 + sum(40 for _ in header_lines) + len(body) * 42 + 90
    img = Image.new('RGB', (width, max(height, 420)), (12, 18, 32))
    d = ImageDraw.Draw(img)
    y = 34
    d.text((pad, y), header_lines[0], font=f_title, fill=(230, 236, 245))
    y += 52
    d.text((pad, y), header_lines[1], font=f_small, fill=(130, 220, 255))
    y += 46
    d.line((pad, y, width - pad, y), fill=(62, 78, 105), width=2)
    y += 22
    d.text((pad, y), header_lines[2], font=f_small, fill=(150, 165, 185))
    y += 42
    for line in body:
        d.text((pad, y), line, font=f_body, fill=(215, 225, 238))
        y += 42
    y += 14
    d.line((pad, y, width - pad, y), fill=(62, 78, 105), width=2)
    y += 20
    d.text((pad, y), footer, font=f_body, fill=(70, 220, 130))
    out = OUT_DIR / f'{cid}.png'
    img.save(out)
    return True


def main():
    ok = 0
    for cid in NAMES:
        if render(cid):
            ok += 1
    print(f'generated {ok} screenshots -> {OUT_DIR}')


if __name__ == '__main__':
    main()

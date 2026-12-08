import math
from PIL import Image, ImageDraw, ImageFont

W, H = 2400, 1000
S = 3
BLUE = "#2F5597"
ORANGE = "#C55A11"
DARK = "#222222"
GRAY = "#666666"
LIGHT_BLUE = "#F4F7FB"
LIGHT_ORANGE = "#FDF4EE"
BORDER = "#333333"
FONT_CN = "/System/Library/Fonts/STHeiti Medium.ttc"
FONT_EN = "/System/Library/Fonts/Supplemental/Arial.ttf"
FONT_EN_B = "/System/Library/Fonts/Supplemental/Arial Bold.ttf"

img = Image.new("RGB", (W * S, H * S), "white")
d = ImageDraw.Draw(img)
_cache = {}

def font(size, en=False, bold=False):
    key = (size, en, bold)
    if key not in _cache:
        path = FONT_EN_B if (en and bold) else FONT_EN if en else FONT_CN
        _cache[key] = ImageFont.truetype(path, int(size * S), index=0)
    return _cache[key]

def T(x, y, s, size, fill=DARK, en=False, bold=False, anchor="la"):
    d.text((x * S, y * S), s, font=font(size, en, bold), fill=fill, anchor=anchor)

def L(pts, fill, width=2.2, dash=None):
    p = [(x * S, y * S) for x, y in pts]
    if dash is None:
        d.line(p, fill=fill, width=int(width * S), joint="curve")
        return
    on, off = dash
    dist = 0.0
    for a, b in zip(p[:-1], p[1:]):
        seg = math.hypot(b[0] - a[0], b[1] - a[1])
        t = 0.0
        while t < seg:
            phase = dist % (on + off)
            step = min(seg - t, (on if phase < on else on + off - phase))
            if phase < on:
                x1 = a[0] + (b[0] - a[0]) * (t / seg)
                y1 = a[1] + (b[1] - a[1]) * (t / seg)
                x2 = a[0] + (b[0] - a[0]) * ((t + step) / seg)
                y2 = a[1] + (b[1] - a[1]) * ((t + step) / seg)
                d.line([(x1, y1), (x2, y2)], fill=fill, width=int(width * S))
            t += step
            dist += step

def bez(p0, p1, p2, p3, n=220):
    out = []
    for k in range(n + 1):
        t = k / n
        u = 1 - t
        out.append((
            u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0],
            u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1],
        ))
    return out

def arrow(pts, color, width=2.2, dashed=False):
    L(pts, color, width, dash=(9, 6) if dashed else None)
    x1, y1 = pts[-6]
    x2, y2 = pts[-1]
    ang = math.atan2(y2 - y1, x2 - x1)
    head = 13
    w = 6
    p1 = (x2 * S, y2 * S)
    p2 = ((x2 - head * math.cos(ang) + w * math.sin(ang)) * S,
          (y2 - head * math.sin(ang) - w * math.cos(ang)) * S)
    p3 = ((x2 - head * math.cos(ang) - w * math.sin(ang)) * S,
          (y2 - head * math.sin(ang) + w * math.cos(ang)) * S)
    d.polygon([p1, p2, p3], fill=color)

def rect(x, y, w, h, fill, outline=BORDER, r=8, width=1.6):
    d.rounded_rectangle([x * S, y * S, (x + w) * S, (y + h) * S],
                        radius=int(r * S), fill=fill, outline=outline,
                        width=int(width * S))

# subtitle
T(120, 55, "每级证书的 TBS 同时包含经典与抗量子公钥；两条签名链在每级交叉覆盖",
  38, GRAY)

xs = [150, 710, 1270, 1830]
bw, bh = 260, 360
by = 280
labels = ["根证书（自签）", "中间 CA 1", "中间 CA 2", "用户证书"]
algos_c = ["RSA / SM2", "RSA / SM2", "RSA / SM2", "RSA / SM2"]
algos_p = ["ML-DSA · .1.1", "ML-DSA · .1.1", "ML-DSA · .1.1", "ML-DSA/ML-KEM · .1.1"]

for i, x in enumerate(xs):
    T(x + bw / 2, 225, labels[i], 34, GRAY, anchor="mm")
    rect(x, by, bw, bh / 2, LIGHT_BLUE)
    rect(x, by + bh / 2, bw, bh / 2, LIGHT_ORANGE)
    L([(x, by + bh / 2), (x + bw, by + bh / 2)], "#D0D0D0", 1.2)
    d.rounded_rectangle([x * S, by * S, (x + bw) * S, (by + bh) * S],
                        radius=int(8 * S), outline=BORDER, width=int(1.6 * S))
    T(x + 18, by + 22, f"C{i}", 52, BLUE, en=True, bold=True)
    T(x + 18, by + 88, "经典公钥", 30, DARK)
    T(x + 18, by + 124, algos_c[i], 26, GRAY, en=True)
    T(x + 18, by + bh / 2 + 22, f"P{i}", 52, ORANGE, en=True, bold=True)
    T(x + 18, by + bh / 2 + 88, "抗量子公钥 .1.1", 30, DARK)
    T(x + 18, by + bh / 2 + 124, algos_p[i], 26, GRAY, en=True)

yC, yP = by + 90, by + bh / 2 + 90  # 370, 550
cross_y = (yC + yP) / 2

for g in range(3):
    x1 = xs[g] + bw
    x2 = xs[g + 1]
    blue = bez((x1, yC), (x1 + 95, yC), (x2 - 95, yP), (x2, yP))
    orange = bez((x1, yP), (x1 + 95, yP), (x2 - 95, yC), (x2, yC))
    over = "blue" if g % 2 == 0 else "orange"
    if over == "blue":
        arrow(orange, ORANGE, 2.0, dashed=True)
        d.ellipse([((x1 + x2) / 2 - 9) * S, (cross_y - 9) * S,
                   ((x1 + x2) / 2 + 9) * S, (cross_y + 9) * S], fill="white")
        arrow(blue, BLUE, 2.4)
    else:
        arrow(blue, BLUE, 2.4)
        d.ellipse([((x1 + x2) / 2 - 9) * S, (cross_y - 9) * S,
                   ((x1 + x2) / 2 + 9) * S, (cross_y + 9) * S], fill="white")
        arrow(orange, ORANGE, 2.0, dashed=True)
    T((x1 + x2) / 2, 405, f"σC{g}", 26, BLUE, en=True, anchor="mm")
    T((x1 + x2) / 2, 515, f"σP{g}", 26, ORANGE, en=True, anchor="mm")

# legend
ly = 720
L([(150, ly), (260, ly)], BLUE, 2.6)
T(280, ly - 18, "σC：经典签名，覆盖下一级 TBS（含 P 公钥）", 26, DARK)
ly2 = 775
L([(150, ly2), (260, ly2)], ORANGE, 2.2, dash=(9, 6))
T(280, ly2 - 18, "σP：抗量子签名（扩展 .1.2），覆盖下一级 TBS（含 C 公钥）", 26, DARK)
T(150, 850, "两条链在每级交叉：C 覆盖 P，P 覆盖 C；根证书 C0、P0 各自自签。", 24, GRAY)
T(150, 900, "TBS 同时包含两级公钥；用户证书公钥可为签名型或 KEM 型。", 24, GRAY)

img = img.resize((W, H), Image.LANCZOS)
img.save("docs/assets/hybrid_braid.png", dpi=(300, 300))
print("saved docs/assets/hybrid_braid.png", img.size)

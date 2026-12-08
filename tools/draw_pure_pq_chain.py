from PIL import Image, ImageDraw, ImageFont

W, H = 2400, 1200
BG = "white"
DARK = "#1F3864"
BLUE = "#1F4E79"
LIGHT = "#EAF2FB"
GREEN = "#2E7D32"
LIGHT_GREEN = "#E8F5E9"
GRAY = "#404040"
MIDGRAY = "#666666"

FONT_PATH = "/System/Library/Fonts/STHeiti Medium.ttc"

def font(size):
    return ImageFont.truetype(FONT_PATH, size, index=0)

img = Image.new("RGB", (W, H), BG)
d = ImageDraw.Draw(img)

def center(text, y, f, fill):
    box = d.textbbox((0, 0), text, font=f)
    d.text(((W - (box[2] - box[0])) / 2, y), text, font=f, fill=fill)

center("纯抗量子证书链结构（以链 1 为例）", 40, font(62), DARK)
center("根证书 → 中间证书 → 用户证书；每一级由签发者的抗量子私钥对下级证书 TBS 签名", 140, font(30), MIDGRAY)

# boxes
box_w, box_h = 620, 560
box_y = 300
xs = [100, 890, 1680]
titles = ["根证书（自签）", "中间证书", "用户证书（KEM 型）"]
fills = [LIGHT, LIGHT, LIGHT_GREEN]
borders = [BLUE, BLUE, GREEN]
bodies = [
    ["主体：CN=PQ-Root-CA", "公钥：ML-DSA-44", "签名：ML-DSA-44（自签）", "扩展：CA=true，keyCertSign"],
    ["主体：CN=PQ-Intermediate-CA", "公钥：ML-DSA-44", "签名：ML-DSA-44（根 CA）", "扩展：CA=true，keyCertSign"],
    ["主体：CN=PQ-User", "公钥：ML-KEM-512", "签名：ML-DSA-44（中间 CA）", "扩展：CA=false，digitalSignature"],
]

for x, title, fill, border, lines in zip(xs, titles, fills, borders, bodies):
    d.rounded_rectangle([x, box_y, x + box_w, box_y + box_h], radius=18, fill=fill, outline=border, width=4)
    d.rounded_rectangle([x, box_y, x + box_w, box_y + 82], radius=18, fill=border, outline=border, width=4)
    d.rectangle([x, box_y + 60, x + box_w, box_y + 82], fill=border)
    tb = d.textbbox((0, 0), title, font=font(34))
    d.text((x + (box_w - (tb[2] - tb[0])) / 2, box_y + 18), title, font=font(34), fill="white")
    for k, line in enumerate(lines):
        d.text((x + 30, box_y + 125 + k * 100), line, font=font(29), fill=GRAY)

def arrow(x1, x2, y, color):
    d.line([(x1, y), (x2 - 26, y)], fill=color, width=9)
    d.polygon([(x2, y), (x2 - 30, y - 18), (x2 - 30, y + 18)], fill=color)

arrow(xs[0] + box_w + 12, xs[1] - 10, box_y + 280, BLUE)
arrow(xs[1] + box_w + 12, xs[2] - 10, box_y + 280, GREEN)

for x1, x2 in [(xs[0] + box_w, xs[1]), (xs[1] + box_w, xs[2])]:
    mid = (x1 + x2) / 2
    b = d.textbbox((0, 0), "签发", font=font(26))
    d.text((mid - (b[2] - b[0]) / 2, box_y + 220), "签发", font=font(26), fill=GRAY)

center("验证方向：用户证书 → 中间证书 → 根证书，逐级用签发者公钥验证下级 TBS", 910, font(28), MIDGRAY)
center("注：图中以表 31 的链 1 为例（ML-DSA-44 → ML-DSA-44 → ML-KEM-512）；其余四条链仅算法参数不同，结构相同。", 1000, font(27), MIDGRAY)

img.save("docs/assets/pure_pq_chain.png", dpi=(300, 300))
print("saved docs/assets/pure_pq_chain.png", img.size)

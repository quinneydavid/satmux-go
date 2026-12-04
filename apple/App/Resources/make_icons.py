import json, os, sys
from PIL import Image, ImageDraw, ImageFilter
root = sys.argv[1]
S = 1024
def icon(size, rounded=False):
    img = Image.new("RGB", (S, S))
    d = ImageDraw.Draw(img)
    for y in range(S):  # vertical gradient: deep navy to teal
        t = y / S
        d.line([(0, y), (S, y)], fill=(int(10 + 10 * t), int(24 + 90 * t), int(58 + 70 * t)))
    # orbit arcs
    for i, (r, w, a) in enumerate([(380, 34, 255), (300, 26, 190), (220, 20, 130)]):
        c = (512, 700)
        d.arc([c[0] - r, c[1] - r, c[0] + r, c[1] + r], 200, 340, fill=(255, 255, 255), width=w)
    # satellite
    d.ellipse([462, 150, 562, 250], fill=(255, 196, 64))
    d.rectangle([330, 182, 450, 218], fill=(230, 240, 255))
    d.rectangle([574, 182, 694, 218], fill=(230, 240, 255))
    # ground station
    d.polygon([(512, 640), (440, 820), (584, 820)], fill=(255, 255, 255))
    d.ellipse([482, 610, 542, 670], fill=(255, 196, 64))
    if rounded:
        mask = Image.new("L", (S, S), 0)
        ImageDraw.Draw(mask).rounded_rectangle([80, 80, S - 80, S - 80], radius=185, fill=255)
        out = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        out.paste(img.resize((S - 160, S - 160)), (80, 80), mask.crop((80, 80, S - 80, S - 80)))
        img = out
    return img.resize((size, size), Image.LANCZOS)

ios = os.path.join(root, "Resources/iOS.xcassets")
os.makedirs(os.path.join(ios, "AppIcon.appiconset"), exist_ok=True)
icon(1024).save(os.path.join(ios, "AppIcon.appiconset/icon-1024.png"))
json.dump({"images": [{"filename": "icon-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"}],
           "info": {"author": "xcode", "version": 1}}, open(os.path.join(ios, "AppIcon.appiconset/Contents.json"), "w"), indent=2)
json.dump({"info": {"author": "xcode", "version": 1}}, open(os.path.join(ios, "Contents.json"), "w"), indent=2)

mac = os.path.join(root, "Resources/macOS.xcassets")
os.makedirs(os.path.join(mac, "AppIcon.appiconset"), exist_ok=True)
images = []
for pt in (16, 32, 128, 256, 512):
    for scale in (1, 2):
        px = pt * scale
        name = f"icon-{pt}@{scale}x.png"
        icon(px, rounded=True).save(os.path.join(mac, "AppIcon.appiconset", name))
        images.append({"filename": name, "idiom": "mac", "scale": f"{scale}x", "size": f"{pt}x{pt}"})
json.dump({"images": images, "info": {"author": "xcode", "version": 1}},
          open(os.path.join(mac, "AppIcon.appiconset/Contents.json"), "w"), indent=2)
json.dump({"info": {"author": "xcode", "version": 1}}, open(os.path.join(mac, "Contents.json"), "w"), indent=2)
print("icons written")

"""Convert emulator PBM frames to PNGs (Flipper orange) and a contact sheet."""
import glob, os, sys
from PIL import Image

src = sys.argv[1]
scale = int(sys.argv[2]) if len(sys.argv) > 2 else 4
fg, bg = (0, 0, 0), (255, 140, 41)
frames = []
for path in sorted(glob.glob(os.path.join(src, "*.pbm"))):
    with open(path) as f:
        lines = f.read().split("\n")[2:66]
    im = Image.new("RGB", (128, 64), bg)
    for y, row in enumerate(lines):
        for x, ch in enumerate(row):
            if ch == "1":
                im.putpixel((x, y), fg)
    big = im.resize((128 * scale, 64 * scale), Image.NEAREST)
    out = path[:-4] + ".png"
    big.save(out)
    frames.append((os.path.basename(path)[:-4], big))

cols = 3
w, h = 128 * scale, 64 * scale
rows = (len(frames) + cols - 1) // cols
sheet = Image.new("RGB", (cols * (w + 8) + 8, rows * (h + 8) + 8), (40, 40, 40))
for i, (_, im) in enumerate(frames):
    sheet.paste(im, (8 + (i % cols) * (w + 8), 8 + (i // cols) * (h + 8)))
sheet.save(os.path.join(src, "sheet.png"))
print(len(frames), "frames")

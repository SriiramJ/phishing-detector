import os
import sys
import traceback

print("Starting icon generation...")

try:
    from PIL import Image, ImageDraw
    print("Pillow imported OK")

    out_dir = r"D:\phishing-detector\extension\icons"
    os.makedirs(out_dir, exist_ok=True)

    for s in [16, 48, 128]:
        img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        d   = ImageDraw.Draw(img)

        # Blue circle background
        d.ellipse([0, 0, s - 1, s - 1], fill=(26, 115, 232, 255))

        # White shield polygon
        m, h = max(2, s // 8), s // 2
        d.polygon(
            [(h, m), (s-m, m*2), (s-m, h), (h, s-m), (m, h), (m, m*2)],
            fill=(255, 255, 255, 255),
        )

        path = os.path.join(out_dir, f"icon{s}.png")
        img.save(path, format="PNG")
        size = os.path.getsize(path)
        print(f"  icon{s}.png  ->  {size} bytes  [{path}]")

    print("All icons created successfully.")

except Exception:
    print("ERROR:")
    traceback.print_exc()
    sys.exit(1)

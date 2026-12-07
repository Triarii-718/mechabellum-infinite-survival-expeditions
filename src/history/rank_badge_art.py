"""Compose extended rank badges from the game's original exp_LV glyphs."""
from PIL import Image, ImageDraw

RANK_IDS = [15668, 14637, 8302, 10044, 15205, 14129, 12540, 15162, 8798]
BADGE_SIZE = (104, 48)

def make_badges(asset, output):
    originals = {str(i): asset.objects[pid].read().image.convert('RGBA')
                 for i, pid in enumerate(RANK_IDS, 1)}
    red = originals['8']
    digits = {s: im.copy() for s, im in originals.items()}
    # The first three ranks use white/blue/gold. Keep their exact alpha masks,
    # but use the existing red-rank palette at the corresponding scanline.
    for digit in '123':
        im = digits[digit]
        for y in range(im.height):
            ry = min(y, red.height - 1)
            candidates = [red.getpixel((x, ry)) for x in range(red.width)]
            color = max(candidates, key=lambda p: p[3])[:3]
            for x in range(im.width):
                alpha = im.getpixel((x, y))[3]
                im.putpixel((x, y), (*color, alpha))
    # Splice the hollow upper section of 8 through its middle crossbar.
    # Shift by the existing slant; preserve the top, bottom and outer artwork.
    zero = red.copy()
    for y in range(20, 27):
        shift = round(-(y - 18) / 6)
        for x in range(red.width):
            sx = x - shift
            zero.putpixel((x, y), red.getpixel((sx, 18)) if 0 <= sx < red.width else (0, 0, 0, 0))
    digits['0'] = zero
    for digit, im in digits.items():
        im.save(output / f'digit-{digit}.png')
    badges = {}
    for level in range(10, 100):
        glyphs = []
        for digit in str(level):
            im = digits[digit]
            bbox = im.getchannel('A').getbbox()
            # Trim horizontal padding only; keep the original vertical baseline.
            glyphs.append(im.crop((bbox[0], 0, bbox[2], im.height)))
        gap = 2
        width = sum(im.width for im in glyphs) + gap
        assert width <= BADGE_SIZE[0]
        badge = Image.new('RGBA', BADGE_SIZE)
        x = (BADGE_SIZE[0] - width) // 2
        for im in glyphs:
            badge.alpha_composite(im, (x, 0))
            x += im.width + gap
        badges[level] = badge
    # Complete inventory, displayed at 2x for inspection.
    sheet = Image.new('RGBA', (10 * 120, 9 * 74), (25, 30, 37, 255))
    draw = ImageDraw.Draw(sheet)
    for i, (level, im) in enumerate(badges.items()):
        x, y = (i % 10) * 120 + 8, (i // 10) * 74
        sheet.alpha_composite(im, (x, y))
        draw.text((x + 43, y + 50), str(level), fill=(190, 200, 210))
    sheet.save(output / 'all-levels-preview.png')
    samples = [10, 11, 20, 27, 46, 60, 89, 99]
    preview = Image.new('RGBA', (8 * 130, 110), (25, 30, 37, 255))
    dr = ImageDraw.Draw(preview)
    for i, level in enumerate(samples):
        preview.alpha_composite(badges[level], (i * 130 + 13, 12))
        dr.text((i * 130 + 56, 75), str(level), fill='white')
    preview.resize((1040, 110)).save(output / 'preview.png')
    return badges

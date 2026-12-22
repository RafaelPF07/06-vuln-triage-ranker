from PIL import ImageFont  # imported, but draw_banner is never called from an entry point


def draw_banner(text, font_path="DejaVuSans.ttf"):
    font = ImageFont.truetype(font_path, 24)
    return font.getlength(text)

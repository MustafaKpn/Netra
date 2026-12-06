"""Checks that the stylesheet and the page keep to docs/FRONTEND.md.

Run with:  python3 -m unittest discover -s tests -v
"""
import re
import unittest
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "src/network_inspector/web"
CSS = (WEB / "style.css").read_text()
HTML = (WEB / "index.html").read_text()
TOKENS, RULES = CSS.split("/* ------------------------------------------------------------ 2. base */")


def luminance(colour):
    channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    hi, lo = sorted([luminance(a), luminance(b)], reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def token(name):
    """(light, dark) hex values of a light-dark() colour token."""
    found = re.search(rf"--{name}: light-dark\((#[0-9a-f]{{6}}), (#[0-9a-f]{{6}})\)", TOKENS)
    assert found, f"--{name} is not a pair of hex colours"
    return found.groups()


class TokenTests(unittest.TestCase):
    def test_colours_live_only_in_the_token_section(self):
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}\b", RULES), [])

    def test_text_sizes_come_from_the_scale(self):
        sizes = re.findall(r"font-size:\s*([^;}]+)", RULES)
        sizes += re.findall(r"font:\s*(?:\d+\s+)?([^\s/;]+)", RULES)
        allowed = re.compile(r"var\(--t-\w+\)|inherit|\d+px")    # px only inside SVG diagrams
        self.assertEqual([s for s in sizes if not allowed.fullmatch(s.strip())], [])

    def test_contrast_of_every_measured_pair(self):
        needs = {"ink": 7, "ink-mid": 7, "ink-3": 4.5, "accent-ink": 4.5, "good": 4.5,
                 "danger": 4.5, "edge": 3, "axis": 3, "focus": 3, "accent": 3,
                 "series-in": 3, "series-out": 3, "olive": 3, "primary-line": 3, "hue-violet": 3,
                 "hue-teal": 3, "hue-clay": 3, "hue-rose": 3, "hue-sky": 3, "hue-yellow": 3, "amber": 3, "danger-line": 3}
        backgrounds = [token(name) for name in ("page", "surface", "surface-2")]
        for name, need in needs.items():
            for theme in (0, 1):
                for background in backgrounds:
                    ratio = contrast(token(name)[theme], background[theme])
                    self.assertGreaterEqual(
                        ratio, need, f"--{name} on {background[theme]} ({'light', 'dark'}[theme])")
        for theme in (0, 1):
            self.assertGreaterEqual(contrast(token("on-primary")[theme], token("primary")[theme]), 7)
            self.assertGreaterEqual(contrast(token("on-accent")[theme], token("accent-ink")[theme]), 4.5)
            self.assertGreaterEqual(contrast(token("amber-ink")[theme], token("amber-bg")[theme]), 4.5)
            self.assertGreaterEqual(contrast(token("danger")[theme], token("danger-bg")[theme]), 4.5)

    def test_nothing_animates_on_a_loop(self):
        self.assertNotIn("infinite", CSS)

    def test_focus_ring_is_never_removed_from_a_control(self):
        for rule in re.findall(r"([^{}]+)\{[^{}]*outline:\s*(?:none|0)\b", CSS):
            self.assertRegex(rule.strip().splitlines()[-1].strip(), r"^(main:focus|&:focus)$",
                             "only non-interactive containers may drop the outline")


class FileTests(unittest.TestCase):
    def test_every_font_is_bundled_with_its_licence(self):
        fonts = set(re.findall(r'url\("(fonts/[^"]+)"\)', CSS))
        self.assertTrue(fonts)
        for font in fonts:
            self.assertTrue((WEB / font).is_file(), font)
        self.assertEqual({p.name for p in (WEB / "fonts").glob("*.woff2")},
                         {Path(f).name for f in fonts}, "an unused font file is shipped")
        for licence in ("OFL-IBM-Plex.txt", "OFL-Space-Grotesk.txt"):
            self.assertIn("SIL Open Font License", (WEB / "fonts" / licence).read_text())

    def test_nothing_is_loaded_from_the_internet(self):
        self.assertEqual(re.findall(r'url\(\s*["\']?(?:https?:)?//', CSS), [])
        self.assertEqual(re.findall(r'<(?:script|link|img)[^>]+(?:src|href)="https?:', HTML), [])


class MarkupTests(unittest.TestCase):
    def test_page_has_one_main_and_a_skip_link(self):
        self.assertEqual(len(re.findall(r"<main\b", HTML)), 1)
        self.assertIn('<a class="skip" href="#main"', HTML)

    def test_buttons_declare_their_type(self):
        # inside <form method="dialog"> an untyped button is the close button, on purpose
        untyped = [b for b in re.findall(r"<button\b[^>]*>", HTML) if "type=" not in b]
        self.assertEqual([b for b in untyped if "Close settings" not in b], [])

    def test_icons_are_hidden_and_icon_buttons_are_named(self):
        page = HTML.split("</defs>")[1]
        for svg in re.findall(r"<svg\b[^>]*>", page):
            self.assertIn('aria-hidden="true"', svg)
        for button in re.findall(r'<button\b[^>]*class="icon-btn"[^>]*>', page):
            self.assertIn("aria-label=", button)

    def test_column_headers_have_scope(self):
        for th in re.findall(r"<th\b[^>]*>", HTML):
            self.assertIn('scope="col"', th)

    def test_fields_have_a_name(self):
        for field in re.findall(r"<(?:input|select)\b[^>]*>", HTML):
            if 'type="radio"' in field or 'type="checkbox"' in field:
                continue                      # wrapped in their <label>
            if 'id="set-retention"' in field:
                continue                      # wrapped in its <label>
            self.assertIn("aria-label=", field, field)


if __name__ == "__main__":
    unittest.main()

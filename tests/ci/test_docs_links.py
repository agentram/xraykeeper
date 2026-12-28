"""Every relative link and anchor of README and docs leads somewhere."""

import re
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
LINK = re.compile(r'\]\(<?([^)\s>]+)>?(?:\s+"[^"]*")?\)|\b(?:href|src|srcset)="([^"]+)"')


def prose(text):
    """The text without code, where a link is only an example."""
    text = re.sub(r"^\s*(```|~~~).*?^\s*\1\s*$", "", text, flags=re.M | re.S)
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


def anchors(path):
    """The anchors that GitHub makes of the headings, and those written as <a id>."""
    text = prose(path.read_text(encoding="utf-8"))
    found, seen = set(re.findall(r'<a (?:id|name)="([^"]+)"', text)), {}
    for heading in re.findall(r"^#{1,6}\s+(.+?)\s*#*\s*$", text, flags=re.M):
        heading = re.sub(r"\[([^\]]*)\]\([^)]*\)|<[^>]+>|`", r"\1", heading)
        slug = re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(f"{slug}-{count}" if count else slug)
    return found


class Links(unittest.TestCase):
    def test_relative_links_lead_somewhere(self):
        broken = []
        for page in PAGES:
            text = re.sub(r"`[^`\n]*`", "", prose(page.read_text(encoding="utf-8")))
            for match in LINK.finditer(text):
                link = match[1] or match[2]
                if re.match(r"[a-z][a-z0-9+.-]*:", link):
                    continue
                path, _, anchor = link.partition("#")
                target = (page.parent / urllib.parse.unquote(path)).resolve() if path else page
                if not target.exists() or anchor and target.suffix == ".md" and anchor not in anchors(target):
                    broken.append(f"{page.relative_to(ROOT)}: {link}")
        self.assertEqual(broken, [], "\n".join(broken))

    def test_anchors_are_those_of_github(self):
        self.assertIn("xhttp--tls", anchors(ROOT / "docs" / "transports.md"))


if __name__ == "__main__":
    unittest.main()

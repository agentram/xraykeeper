import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / "examples" / "grafana-home"


class GrafanaHome(unittest.TestCase):
    def test_images_are_those_of_core_and_ports_stay_local(self):
        compose = (HOME / "compose.yml").read_text()
        core = (ROOT / "internal" / "defaults" / "images.go").read_text()
        for name in ("Prometheus", "Grafana"):
            image = re.search(rf'Default{name}Image\s*=\s*"([^"]+)"', core).group(1)
            self.assertIn(f"image: {image}\n", compose)
        ports = re.findall(r'^\s*- "([\d.]*:?\d+:\d+)"', compose, re.M)
        self.assertEqual(ports, ["127.0.0.1:9090:9090", "127.0.0.1:3000:3000"])

    def test_dashboards_ask_only_for_numbers_of_the_agent(self):
        source = (ROOT / "cmd" / "xraykeeper-agent" / "metrics.go").read_text()
        exported = set(re.findall(r'Name:\s*"(xraykeeper_agent_\w+)"', source))
        for path in sorted((HOME / "dashboards").glob("*.json")):
            for panel in json.loads(path.read_text())["panels"]:
                for target in panel["targets"]:
                    with self.subTest(path.name, panel=panel["title"]):
                        names = re.findall(r"\b(?:xraykeeper|node|container|haproxy|machine)_\w+", target["expr"])
                        self.assertTrue(names)
                        for name in names:
                            self.assertIn(re.sub(r"_(bucket|sum|count)$", "", name), exported)

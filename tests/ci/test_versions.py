import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import update_issue  # noqa: E402
import versions  # noqa: E402


DIGEST = "sha256:" + "a" * 64


def component(name):
    return next(c for c in versions.COMPONENTS if c.name == name)


class Pins(unittest.TestCase):
    def test_every_pin_has_one_current_version(self):
        for item in versions.COMPONENTS:
            with self.subTest(item.name):
                self.assertTrue(versions.current_version(item))

    def test_different_pins_are_an_error(self):
        nginx = component("nginx")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index, (name, text) in enumerate(nginx.places):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text.format(v=f"1.30.{index}-alpine", d=DIGEST))
            with self.assertRaises(SystemExit):
                versions.current_version(nginx, root)

    def test_update_changes_every_place(self):
        alpine = component("alpine")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, text in alpine.places:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                pin = text.format(v="3.24.2", d=DIGEST)
                path.write_text("A" + pin + "B" + pin)
            new = "sha256:" + "b" * 64
            versions.replace(alpine, ("3.24.2", DIGEST), ("3.25.1", new), root)
            self.assertEqual(versions.current(alpine, root), ("3.25.1", new))

    def test_an_earlier_default_is_noted_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / versions.EARLIER
            path.parent.mkdir(parents=True)
            path.write_text((versions.ROOT / versions.EARLIER).read_text())
            for _ in range(2):
                versions.note_earlier("nginx:1.30.9-alpine@" + DIGEST, root)
            self.assertEqual(path.read_text().count(f'\t"nginx:1.30.9-alpine@{DIGEST}",\n}}\n'), 1)


class Digests(unittest.TestCase):
    def index(self, *platforms):
        manifests = [{"platform": {"os": "linux", "architecture": a}} for a in platforms]
        return json.dumps({"manifests": manifests + [{"platform": {"os": "unknown", "architecture": "unknown"}}]}).encode()

    def test_the_digest_is_the_one_of_the_list_of_platforms(self):
        body = self.index("amd64", "arm64", "s390x")
        with mock.patch.object(versions, "fetch_raw", side_effect=[(b'{"token": "t"}', {}), (body, {})]) as fetch:
            self.assertEqual(versions.image_digest("nginx:1"), "sha256:" + hashlib.sha256(body).hexdigest())
        self.assertEqual(fetch.call_args.args[0], "https://registry-1.docker.io/v2/library/nginx/manifests/1")

    def test_both_platforms_are_needed(self):
        for body in (self.index("amd64"), b'{"config": {}}'):
            with mock.patch.object(versions, "fetch_raw", side_effect=[(b'{"token": "t"}', {}), (body, {})]), self.assertRaises(RuntimeError):
                versions.image_digest("ghcr.io/google/cadvisor:1")

    def test_a_new_build_of_a_tag_is_reported(self):
        pinned = {c.image.format(v=versions.current(c)[0]): versions.current(c)[1] for c in versions.COMPONENTS if c.image}

        def digest(image):
            return "sha256:" + "c" * 64 if image.startswith("nginx:") else pinned[image]
        with mock.patch.object(versions, "upstream_versions", side_effect=lambda c: [versions.current_version(c)]), \
                mock.patch.object(versions, "image_digest", side_effect=digest):
            rows = versions.check(False)
        self.assertEqual([r["component"].name for r in rows if versions.outdated(r)], ["nginx"])
        self.assertIn("(new build)", versions.markdown(rows, False))


class Newest(unittest.TestCase):
    def test_stays_on_the_release_line(self):
        for name, current, upstream, want in (
            ("grafana", "12.4.12", ["12.4.9", "12.4.18", "13.4.1", "12.4.19-rc1"], "12.4.18"),
            ("haproxy", "3.2.9-alpine3.24", ["3.2.29-alpine3.25", "3.2.29-alpine", "3.4.1-alpine3.25"], "3.2.29-alpine3.25"),
            ("nginx", "1.30.9-alpine", ["1.30.10-alpine", "1.31.2-alpine", "1.30.11-alpine-perl"], "1.30.10-alpine"),
            ("prometheus", "v3.17.0", ["v3.16.0", "latest"], "v3.17.0"),
        ):
            with self.subTest(name):
                self.assertEqual(versions.newest(component(name), current, upstream), want)

    def test_prereleases_and_drafts_are_ignored(self):
        releases = [{"tag_name": "v27.1.1", "draft": False, "prerelease": True}, {"tag_name": "v26.12.22", "draft": False, "prerelease": False}]
        with mock.patch.object(versions, "github", return_value=releases):
            self.assertEqual(versions.upstream_versions(component("xray")), ["26.12.22"])

    def test_registry_pages_stay_on_the_registry(self):
        pages = [({"token": "t"}, {}), ({"tags": ["1.0.0"]}, {"Link": '<https://elsewhere.example/v2/x>; rel="next"'})]
        with mock.patch.object(versions, "fetch", side_effect=pages), self.assertRaises(RuntimeError):
            versions.registry_tags("ghcr.io/google/cadvisor")


class Archives(unittest.TestCase):
    def test_archives_need_a_published_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / versions.RELEASES
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({"knife/linux/amd64": {"file": "knife-v1.0.0.zip", "sha256": "0"}, "checker/linux/amd64": {"file": "c", "sha256": "1"}}))
            assets = {"assets": [{"name": "knife-v1.1.0.zip", "digest": "sha256:" + "a" * 64}]}
            with mock.patch.object(versions, "github", return_value=assets):
                versions.update_archives("knife", "owner/knife", "1.0.0", "1.1.0", root)
            updated = json.loads(path.read_text())
            self.assertEqual(updated["knife/linux/amd64"], {"file": "knife-v1.1.0.zip", "sha256": "a" * 64})
            self.assertEqual(updated["checker/linux/amd64"]["sha256"], "1")
            with mock.patch.object(versions, "github", return_value={"assets": []}), self.assertRaises(SystemExit):
                versions.update_archives("knife", "owner/knife", "1.1.0", "1.2.0", root)


class Issue(unittest.TestCase):
    def report(self, updates):
        rows = []
        for item in versions.COMPONENTS:
            newest, fixed = updates.get(item.name, ("current", []))
            rows.append({"component": item, "current": "current", "newest": newest, "error": "", "fixed": fixed, "left": 0})
        return versions.markdown(rows, True)

    def actions(self, report, issue):
        return [name for name, _ in update_issue.plan(report, issue)]

    def test_issue_life(self):
        old = self.report({"nginx": ("new", ["CVE-2026-0001"])})
        issue = {"number": 1, "body": old}
        self.assertEqual(self.actions(self.report({}), None), [])
        self.assertEqual(self.actions(old, None), ["create"])
        self.assertEqual(self.actions(old, issue), ["edit"])
        self.assertEqual(self.actions(self.report({}), issue), ["edit", "close"])

    def test_a_component_that_was_not_read(self):
        issue = {"number": 1, "body": self.report({"nginx": ("new", ["CVE-2026-0001"])})}
        partial = self.report({}).replace("<!-- unread:  -->", "<!-- unread: nginx -->")
        plan = update_issue.plan(partial, issue)
        self.assertEqual([name for name, _ in plan], ["edit"])
        self.assertIn("<!-- security: nginx:CVE-2026-0001 -->", plan[0][1])
        self.assertEqual(self.actions(self.report({"nginx": ("new", ["CVE-2026-0001"])}), {"number": 1, "body": plan[0][1]}), ["edit"])

    def test_only_new_problems_of_exposed_components_notify(self):
        issue = {"number": 1, "body": self.report({"nginx": ("new", ["CVE-2026-0001"])})}
        self.assertEqual(self.actions(self.report({"nginx": ("new", ["CVE-2026-0001"]), "grafana": ("new", ["CVE-2026-0002"])}), issue), ["edit"])
        plan = update_issue.plan(self.report({"nginx": ("new", ["CVE-2026-0001", "CVE-2026-0003"])}), issue)
        self.assertEqual([name for name, _ in plan], ["edit", "comment"])
        self.assertIn("nginx: CVE-2026-0003", plan[1][1])
        self.assertNotIn("CVE-2026-0001", plan[1][1])


if __name__ == "__main__":
    unittest.main()

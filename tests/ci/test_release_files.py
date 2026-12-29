"""Tests for the release scripts: python3 -B -m unittest discover -s tests/ci"""

import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import package_release  # noqa: E402
import release_notes  # noqa: E402
import sbom  # noqa: E402
import third_party_notices  # noqa: E402

CHANGELOG = """# Changelog

## 2.1.0

- `xraykeeper update` is new. It has details that nobody needs here.
- A point about Xray 26.12.22 and e.g. `a.b. C` stays whole
  over two lines (#7).
- See the [guide](docs/upgrades.md#later). More.

## 2.0.0

- Old.
"""


class ReleaseNotesTest(unittest.TestCase):
    def test_first_sentences_of_one_version(self):
        text = release_notes.notes(CHANGELOG, "2.1.0")
        self.assertIn("- `xraykeeper update` is new.\n", text)
        self.assertNotIn("nobody needs", text)
        self.assertIn("- A point about Xray 26.12.22 and e.g. `a.b. C` stays whole over two lines (#7).\n", text)
        self.assertIn("[guide](https://github.com/agentram/xraykeeper/blob/2.1.0/docs/upgrades.md#later).", text)
        self.assertNotIn("Old.", text)

    def test_every_archive_is_offered(self):
        text = release_notes.notes(CHANGELOG, "2.0.0")
        names = [name for _, name in release_notes.FILES]
        self.assertEqual(names, [package_release.archive_name(target) for target in package_release.TARGETS])
        packages = [name for _, name in release_notes.PACKAGES]
        self.assertCountEqual(packages, [name for target in package_release.TARGETS
                                         for name in package_release.linux_packages(target)])
        for name in names + packages:
            self.assertIn(f"/releases/download/2.0.0/{name})", text)
        self.assertNotIn("## Download", release_notes.notes(CHANGELOG, "2.0.0", files=False))

    def test_every_archive_is_tried(self):
        workflow = (ROOT / ".github/workflows/release-files.yml").read_text()
        runners = json.loads(re.search(r"runs-on: \$\{\{ fromJSON\('(.*?)'\)", workflow).group(1))
        tried = json.loads(re.search(r"\|\| '(\[.*?\])'", workflow).group(1))
        self.assertEqual(sorted(tried), sorted(package_release.TARGETS))
        # A pull request has no inputs, and in GitHub's expressions nothing == false is true.
        self.assertIn("fromJSON(format('{0}', inputs.macos) == 'false' && ", workflow)
        self.assertNotIn("inputs.macos == false", workflow)
        self.assertEqual(sorted(runners), sorted(package_release.TARGETS))

    def test_unknown_version_fails(self):
        with self.assertRaises(SystemExit):
            release_notes.notes(CHANGELOG, "3.0.0")

    def test_the_real_changelog(self):
        version = (ROOT / "VERSION").read_text().strip()
        self.assertIn("\n- ", release_notes.notes((ROOT / "CHANGELOG.md").read_text(), version))


class SBOMTest(unittest.TestCase):
    INFO = ("xraykeeper: go1.27.4\n\tpath\txraykeeper/cmd/xraykeeper\n\tmod\txraykeeper\t(devel)\t\n"
            "\tdep\texample.org/a\tv1.0.0\th1:x=\n\tdep\texample.org/b\tv1.0.0\n\t=>\texample.org/fork\tv1.1.0\th1:y=\n"
            "\tbuild\tGOOS=linux\n")

    def test_modules_of_a_program(self):
        self.assertEqual(sbom.modules(self.INFO), {("stdlib", "1.27.4"), ("example.org/a", "v1.0.0"), ("example.org/fork", "v1.1.0")})

    def test_every_default_image_is_listed_with_its_digest(self):
        source = sbom.IMAGES.read_text()
        images = sbom.images(source)
        # One per default: Xray, HAProxy, nginx, Alpine and the five of monitoring.
        self.assertEqual(len(images), 9)
        self.assertEqual({digest for _, _, digest in images}, set(re.findall(r"sha256:[0-9a-f]{64}", source)))

    def test_the_list_is_reproducible_and_offered(self):
        first, second = (sbom.document("2.4.0", {("example.org/a", "v1.0.0"), ("stdlib", "1.27.4")},
                                       {("nginx", "1", "sha256:" + "a" * 64)}) for _ in range(2))
        self.assertEqual(first, second)
        self.assertEqual([part["purl"] for part in first["components"]], [
            "pkg:golang/example.org/a@v1.0.0", "pkg:golang/stdlib@1.27.4",
            "pkg:oci/nginx@sha256%3A" + "a" * 64 + "?repository_url=docker.io%2Flibrary%2Fnginx&tag=1"])
        self.assertIn(f"`{package_release.SBOM}`", release_notes.notes(CHANGELOG, "2.1.0"))
        # The release workflow publishes dist/xraykeeper-* and checksums.txt.
        self.assertTrue(package_release.SBOM.startswith("xraykeeper-"))


class LinuxPackageTest(unittest.TestCase):
    def test_no_build_environment_and_root_owns_the_files(self):
        config = package_release.package_config(Path("/work"), "2.1.0", "arm64")
        self.assertEqual(config["rpm"]["buildhost"], "localhost")
        self.assertEqual({(f["file_info"]["owner"], f["file_info"]["mtime"]) for f in config["contents"]},
                         {("root", "1980-01-01T00:00:00Z")})
        self.assertEqual([f["dst"] for f in config["contents"] if f["file_info"]["mode"] == 0o755],
                         ["/usr/bin/xraykeeper"])


class PackTest(unittest.TestCase):
    FILES = [("xraykeeper", b"program", 0o755), ("LICENSE", b"text", 0o644)]

    def test_archives_are_reproducible_and_keep_modes(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("a.tar.gz", "a.zip"):
                path, sums = Path(folder, name), set()
                for _ in range(2):
                    package_release.pack(path, self.FILES)
                    sums.add(hashlib.sha256(path.read_bytes()).hexdigest())
                self.assertEqual(len(sums), 1, name)
            with tarfile.open(Path(folder, "a.tar.gz")) as archive:
                self.assertEqual([(m.name, m.mode, m.uid, m.uname) for m in archive],
                                 [("xraykeeper", 0o755, 0, ""), ("LICENSE", 0o644, 0, "")])
            with zipfile.ZipFile(Path(folder, "a.zip")) as archive:
                self.assertEqual(archive.read("xraykeeper"), b"program")
                self.assertEqual(archive.getinfo("xraykeeper").external_attr >> 16, 0o755)


class LicenseTest(unittest.TestCase):
    def test_gpl_is_refused(self):
        for text, refused in {
            "under the terms of the GNU General Public License, version 3": True,
            "GNU AFFERO GENERAL PUBLIC LICENSE Version 3": True,
            "Mozilla Public License 2.0 ... Secondary License means the GNU General Public License": False,
            "exception to the GNU Lesser General Public License ... links statically or dynamically ... GNU General Public License": False,
            "MIT License": False,
        }.items():
            self.assertEqual(third_party_notices.strong_copyleft(text), refused, text)


    def test_licenses_inside_a_module_count(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            used, unused = root / "a/b", root / "c"
            used.mkdir(parents=True), unused.mkdir()
            (root / "LICENSE").write_text("MIT root")
            (root / "a/LICENSE").write_text("MIT nested")
            (unused / "LICENSE").write_text("GNU General Public License")
            text = third_party_notices.texts("example.org/m v1", root, {root, used})
            self.assertEqual(text, "MIT root\n\na:\n\nMIT nested")
            with self.assertRaises(SystemExit):
                third_party_notices.texts("example.org/m v1", root, {root, unused})


if __name__ == "__main__":
    unittest.main()

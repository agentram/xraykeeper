import json
import re
import shutil
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ACTION = Path(__file__).resolve().parents[2] / ".github/actions/clean-caches/action.yml"


@unittest.skipUnless(shutil.which("jq"), "jq is not installed")
class CleanCachesTest(unittest.TestCase):
    def deleted(self, caches, open_pulls=()):
        program = re.search(r"jq -r --argjson open \"\$open\" '(.*?)' \"", ACTION.read_text(), re.S).group(1)
        now = datetime.now(timezone.utc)
        rows = [{"id": number, "key": key, "ref": ref, "size_in_bytes": 1,
                 "created_at": (now - timedelta(days=created)).strftime("%Y-%m-%dT%H:%M:%S.123456Z"),
                 "last_accessed_at": (now - timedelta(days=used)).strftime("%Y-%m-%dT%H:%M:%S.123456Z")}
                for number, (key, ref, created, used) in enumerate(caches)]
        out = subprocess.run(["jq", "-r", "--argjson", "open", json.dumps(list(open_pulls)), program],
                             input=json.dumps(rows), capture_output=True, text=True, check=True).stdout
        return [int(line.split()[0]) for line in out.splitlines()]

    def test_main_keeps_the_newest_and_what_is_in_use(self):
        main, go = "refs/heads/main", "setup-go-Linux-x64-go-1.27.5-"
        self.assertEqual(self.deleted([
            (go + "a" * 64, main, 9, 5),  # an older copy that nobody uses
            (go + "b" * 64, main, 8, 1),  # an older copy in use
            (go + "c" * 64, main, 7, 6),  # the newest, also when nobody used it for days
            ("trivy-db-Linux-2026-12-20", main, 8, 7),
            ("trivy-db-Linux-2026-12-27", main, 1, 0),
        ]), [0, 3])

    def test_pull_requests_and_other_branches(self):
        self.assertEqual(self.deleted([
            ("x-" + "a" * 16, "refs/pull/7/merge", 1, 0),
            ("x-" + "a" * 16, "refs/pull/8/merge", 9, 9),
            ("x-" + "a" * 16, "refs/heads/feat/1", 9, 3),
            ("x-" + "a" * 16, "refs/heads/feat/2", 9, 1),
        ], open_pulls=[8]), [0, 2])


if __name__ == "__main__":
    unittest.main()

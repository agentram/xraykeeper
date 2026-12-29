"""Every xraykeeper command in the code blocks of README and docs exists, with all its flags."""

import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
# A flag with a value is followed by the name of its type: "--keep int   how many".
FLAG = re.compile(r"^\s+(?:-(\w), )?--([a-z0-9-]+)(\[=[^\]]*\]| \S+(?=\s{2}))?")
PROGRAM = re.compile(r"^(?:\S*[/\\])?xraykeeper(?:\.exe)?$")


def code_blocks(text):
    """Yields the number of the first line and the lines of every fenced block."""
    fence, block, start = "", [], 0
    for number, line in enumerate(text.splitlines(), 1):
        mark = re.match(r"\s*(`{3,}|~{3,})", line)
        if fence:
            if mark and mark[1].startswith(fence):
                yield start, block
                fence = ""
            else:
                block.append(line)
        elif mark:
            fence, block, start = mark[1], [], number + 1


def commands(lines):
    """Yields the line number and the arguments of every call of the program."""
    joined, first = "", 0
    for offset, line in enumerate(lines):
        first = first if joined else offset
        if line.rstrip().endswith(("\\", " `")):
            joined += line.rstrip()[:-1] + " "
            continue
        text, joined = joined + line, ""
        # <server> is a placeholder here and not a redirection.
        text = re.sub(r"<[^<>|]*>", "PLACEHOLDER", text)
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
        lexer.whitespace_split, lexer.commenters, lexer.escape = True, "#", ""
        try:
            words = list(lexer)
        except ValueError:  # a line of output with a single quote
            continue
        part = []
        for word in [*words, ";"]:
            if word and set(word) <= set(";&|()<>"):
                while part and (part[0] in ("sudo", "$", "PS>") or re.match(r"^[\d*/,-]+$|^[A-Z_]+=", part[0])):
                    part = part[1:]
                if len(part) > 1 and PROGRAM.match(part[0]):
                    yield first, part[1:]
                part = []
            else:
                part.append(word)


class Program:
    def __init__(self, path, home):
        self.path, self.home, self.helps = path, home, {}

    def help(self, command):
        """The subcommands and the flags of a command, as --help names them."""
        if command not in self.helps:
            out = subprocess.run([self.path, *command, "--help"], capture_output=True, text=True,
                                 env={**os.environ, "HOME": self.home, "USERPROFILE": self.home}).stdout
            children, flags, section, usage = set(), {}, "", []
            for line in out.splitlines():
                if line and not line.startswith(" "):
                    section = line
                elif section == "Usage:" and line.strip():
                    usage.append(line.split())
                elif section.startswith(("Available Commands", "Additional")) and line.strip():
                    children.add(line.split()[0])
                elif section.endswith("Flags:") and (found := FLAG.match(line)):
                    takes_value = bool(found[3]) and not found[3].startswith("[")
                    flags["--" + found[2]] = takes_value
                    if found[1]:
                        flags["-" + found[1]] = takes_value
            self.helps[command] = children, flags, usage
        return self.helps[command]

    def hidden(self, command, word):
        """A command that --help does not list has a usage of its own."""
        if not re.match(r"^[a-z][a-z-]*$", word):
            return False
        own = ["xraykeeper", *command, word]
        return any(line[:len(own)] == own for line in self.help((*command, word))[2])

    def problem(self, words):
        """What is wrong with a call, or None."""
        command, index, positional = (), 0, False
        while index < len(words):
            word = words[index]
            index += 1
            if word == "--":
                break
            children, flags, _ = self.help(command)
            if word.startswith("-") and len(word) > 1:
                name, equals, _ = word.partition("=")
                if name not in flags:
                    return f"`{' '.join(('xraykeeper', *command))}` has no flag {name}"
                if flags[name] and not equals:
                    index += 1
            elif not positional and (word in children or children and self.hidden(command, word)):
                command += (word,)
            elif not positional and children and word != "PLACEHOLDER" and not command[:1] == ("help",):
                return f"`{' '.join(('xraykeeper', *command))}` has no command {word}"
            else:
                positional = True
        return None


@unittest.skipUnless(shutil.which("go"), "Go is not installed")
class Commands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        path = str(Path(folder.name) / ("xraykeeper.exe" if os.name == "nt" else "xraykeeper"))
        subprocess.run(["go", "build", "-o", path, "./cmd/xraykeeper"], cwd=ROOT, check=True)
        cls.program = Program(path, folder.name)

    def test_commands_of_the_docs_exist(self):
        wrong, count = [], 0
        for page in PAGES:
            for start, lines in code_blocks(page.read_text(encoding="utf-8")):
                for offset, words in commands(lines):
                    count += 1
                    if problem := self.program.problem(words):
                        wrong.append(f"{page.relative_to(ROOT)}:{start + offset}: {problem}")
        self.assertGreater(count, 0)
        self.assertEqual(wrong, [], "\n".join(wrong))

    def test_wrong_commands_are_found(self):
        for line in ("./xraykeeper server nothing <server>", "xraykeeper deploy --nothing", "sudo xraykeeper nothing"):
            with self.subTest(line):
                (_, words), = commands([line])
                self.assertTrue(self.program.problem(words))
        (_, words), = commands(["30 12 * * * /usr/local/bin/xraykeeper workspace export /copies --keep 14  # daily"])
        self.assertIsNone(self.program.problem(words))


if __name__ == "__main__":
    unittest.main()

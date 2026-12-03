#!/usr/bin/env python3
"""SUP-250 (SERVER 2026-12-03 02:10): every `pip install` in this repo's workflows and scripts carries a hash, or installs only
a local artifact this workflow just built.

A `pip install <name>` takes whatever PyPI serves under that name at run time: the trust problem a sha256-pinned tarball and a
verified signature exist to remove, moved one step sideways (build-libsodium.yml installed PyNaCl that way to CHECK libsodium's
signature). Each install must be one of:
  - `--require-hashes` with `-r <file>`: every requirement pinned by version AND sha256 in that file (pip refuses otherwise);
  - `--no-index`: nothing is fetched; the probe venvs install the wheel the job just built, from dist/.
Anything else is a finding, printed with its file and line. Exit 0 = clean, 1 = findings, 2 = usage.

Usage:  python3 .github/scripts/lint_pip_hashes.py [<repo root>]       (stdlib only: it runs before anything is installed)
        python3 .github/scripts/lint_pip_hashes.py --self-test         (the scanner finds each unhashed spelling)
"""
import pathlib
import re
import sys

INSTALL = re.compile(r"\bpip3?(?:\.exe)?\s+install\b|\b-m\s+pip\s+install\b")
#: A YAML key whose value is prose, never a command (a step's or a job's name, an input's description).
PROSE = re.compile(r"^(?:-\s+)?(?:name|description|title):\s")


def commands(path):
    """(line number, command) for each logical line, backslash and caret continuations joined, comments dropped."""
    out, cur, start = [], "", 0
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not cur:
            start = n
        if line.startswith("#") and not cur:
            continue
        if line.endswith("\\") or line.endswith("^"):
            cur += line[:-1] + " "
            continue
        cur += line
        out.append((start, cur))
        cur = ""
    return out


def findings(root):
    root = pathlib.Path(root)
    files = sorted((root / ".github" / "workflows").glob("*.yml")) + sorted((root / ".github" / "scripts").glob("*.sh"))
    bad = []
    for f in files:
        for n, cmd in commands(f):
            if PROSE.match(cmd) or not INSTALL.search(cmd):
                continue
            hashed = "--require-hashes" in cmd and re.search(r"(^|\s)-r\s+\S", cmd)
            local = "--no-index" in cmd
            if not (hashed or local):
                bad.append(f"{f.relative_to(root)}:{n}: {cmd.strip()[:160]}")
    return bad


def self_test():
    """The scanner is not blind: each unhashed spelling is found, and each allowed one, and prose, is not."""
    import tempfile
    bad = ["run: python -m pip install scons", "run: pip3 install pynacl", "          python3 -m pip install -q \\\n            pynacl",
           "run: pip install --require-hashes pynacl", "run: pip install -r req.txt"]
    good = ["run: 'python -m pip install --require-hashes --only-binary=:all: -r a.txt'", "/tmp/probe/bin/pip install -q --no-deps --no-index dist/*.whl",
            "- name: Every pip install carries a hash", "# pip install pynacl in a comment"]
    with tempfile.TemporaryDirectory() as d:
        wf = pathlib.Path(d) / ".github" / "workflows"
        wf.mkdir(parents=True)
        for i, line in enumerate(bad):
            (wf / f"bad{i}.yml").write_text(line + "\n")
        for i, line in enumerate(good):
            (wf / f"good{i}.yml").write_text(line + "\n")
        found = findings(d)
    flagged = sorted(f.split(":", 1)[0].rsplit("/", 1)[1] for f in found)
    assert flagged == sorted(f"bad{i}.yml" for i in range(len(bad))), flagged
    print(f"lint_pip_hashes --self-test: {len(bad)} unhashed spellings found, {len(good)} allowed lines passed")


def main(argv):
    if argv[1:] == ["--self-test"]:
        self_test()
        return 0
    if len(argv) > 2:
        print(__doc__, file=sys.stderr)
        return 2
    bad = findings(argv[1] if len(argv) == 2 else pathlib.Path(__file__).resolve().parents[2])
    for b in bad:
        print("UNHASHED", b)
    print(f"lint_pip_hashes: {len(bad)} unhashed pip install(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

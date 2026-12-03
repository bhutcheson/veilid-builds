#!/usr/bin/env python3
"""SUP-250 (SERVER 2026-12-03 02:10): every `pip install` in this repo's workflows and scripts carries a hash, or installs only
a local artifact this workflow just built.

A `pip install <name>` takes whatever PyPI serves under that name at run time: the trust problem a sha256-pinned tarball and a
verified signature exist to remove, moved one step sideways (build-libsodium.yml installed PyNaCl that way to CHECK libsodium's
signature). Each install must be one of:
  - `--require-hashes` with `-r <file>`: every requirement pinned by version AND sha256 in that file (pip refuses otherwise);
  - `--no-index` with no `-f`/`--find-links` to a URL: nothing is fetched; the probe venvs install the wheel the job just
    built, from dist/ (REVIEW R1177 (1): `--no-index -f https://...` still fetches, so it is a finding).
Workflows and shell scripts are read line by line (continuations joined). Python scripts (R1177 (2)) are parsed: each call to a
process runner (subprocess's run, call, check_call, check_output, Popen; os.system; the exec and spawn families) has its string
arguments joined and read the same way, so an error message that NAMES pip install is not a finding.
Anything else is a finding, printed with its file and line. Exit 0 = clean, 1 = findings, 2 = usage.

Usage:  python3 .github/scripts/lint_pip_hashes.py [<repo root>]       (stdlib only: it runs before anything is installed)
        python3 .github/scripts/lint_pip_hashes.py --self-test         (the scanner finds each unhashed spelling)
"""
import ast
import pathlib
import re
import sys

INSTALL = re.compile(r"\bpip3?(?:\.exe)?\s+install\b|\b-m\s+pip\s+install\b")
#: A YAML key whose value is prose, never a command (a step's or a job's name, an input's description).
PROSE = re.compile(r"^(?:-\s+)?(?:name|description|title):\s")
#: A find-links value that fetches: -f URL, -fURL, --find-links URL, --find-links=URL.
REMOTE_LINKS = re.compile(r"(?:^|\s)(?:-f\s*|--find-links(?:\s+|=))['\"]?[a-zA-Z][a-zA-Z0-9+.-]*://")
#: Process runners whose arguments are a command line.
RUNNERS = {"run", "call", "check_call", "check_output", "Popen", "system", "getoutput", "getstatusoutput"}
RUNNER_PREFIXES = ("exec", "spawn")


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


def python_commands(path):
    """(line number, command) for each process-runner call in a Python file, its string arguments joined with spaces."""
    out = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if fn not in RUNNERS and not fn.startswith(RUNNER_PREFIXES):
            continue
        words = [c.value for a in node.args for c in ast.walk(a) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        out.append((node.lineno, " ".join(words)))
    return out


def unhashed(cmd):
    """True when a pip install command line is neither hash-checked nor offline."""
    if PROSE.match(cmd) or not INSTALL.search(cmd):
        return False
    hashed = "--require-hashes" in cmd and re.search(r"(^|\s)-r\s*\S", cmd)
    local = "--no-index" in cmd and not REMOTE_LINKS.search(cmd)
    return not (hashed or local)


def findings(root):
    root = pathlib.Path(root)
    gh = root / ".github"
    files = [(f, commands) for f in sorted((gh / "workflows").glob("*.yml")) + sorted((gh / "scripts").glob("*.sh"))]
    files += [(f, python_commands) for f in sorted((gh / "scripts").glob("*.py"))]
    bad = []
    for f, read in files:
        for n, cmd in read(f):
            if unhashed(cmd):
                bad.append(f"{f.relative_to(root)}:{n}: {cmd.strip()[:160]}")
    return bad


def self_test():
    """The scanner is not blind: each unhashed spelling is found, and each allowed one, and prose, is not."""
    import tempfile
    bad = {"yml": ["run: python -m pip install scons", "run: pip3 install pynacl", "          python3 -m pip install -q \\\n            pynacl",
                   "run: pip install --require-hashes pynacl", "run: pip install -r req.txt",
                   "run: pip install --no-index -f https://example.invalid/w/ x", "run: pip install --no-index --find-links=http://h/ x",
                   "run: pip install --no-index -fhttps://h/ x"],
           "py": ["import subprocess, sys\nsubprocess.run([sys.executable, '-m', 'pip', 'install', 'pynacl'])",
                  "import subprocess\nsubprocess.check_call(\n    ['pip', 'install',\n     '--no-index', '--find-links', 'https://h/', 'x'])",
                  "import os\nos.system('pip install pynacl')"]}
    good = {"yml": ["run: 'python -m pip install --require-hashes --only-binary=:all: -r a.txt'",
                    "/tmp/probe/bin/pip install -q --no-deps --no-index dist/*.whl",
                    "run: pip install --no-index -f dist/ x", "run: pip install --no-index --find-links \"$RUNNER_TEMP/w\" x",
                    "- name: Every pip install carries a hash", "# pip install pynacl in a comment"],
            "py": ["raise SystemExit('FAIL: PyNaCl is required (pip install pynacl)')",
                   "import subprocess, sys\nsubprocess.run([sys.executable, '-m', 'pip', 'install', '--require-hashes', '-r', 'r.txt'])",
                   "print('pip install pynacl')"]}
    with tempfile.TemporaryDirectory() as d:
        gh = pathlib.Path(d) / ".github"
        where = {"yml": gh / "workflows", "py": gh / "scripts"}
        for p in where.values():
            p.mkdir(parents=True)
        want = []
        for kind, lines in bad.items():
            for i, line in enumerate(lines):
                (where[kind] / f"bad{i}.{kind}").write_text(line + "\n")
                want.append(f"bad{i}.{kind}")
        for kind, lines in good.items():
            for i, line in enumerate(lines):
                (where[kind] / f"good{i}.{kind}").write_text(line + "\n")
        found = findings(d)
    flagged = sorted(f.split(":", 1)[0].rsplit("/", 1)[1] for f in found)
    assert flagged == sorted(want), flagged
    nb, ng = sum(map(len, bad.values())), sum(map(len, good.values()))
    print(f"lint_pip_hashes --self-test: {nb} unhashed spellings found, {ng} allowed lines passed")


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

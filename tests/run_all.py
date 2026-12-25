#!/usr/bin/env python3
"""Run the selftest of every tool in the repository and of every extra tool.

  python tests/run_all.py            everything
  python tests/run_all.py --main     only the tools in the repository root
  python tests/run_all.py --extras   only the tools under extras/

Prints one line per file and exits 1 when any selftest fails. A tool whose
interpreter is missing (Node.js for the .js extras) is reported as not run,
and that also makes the exit status 1, so a green result always means every
file was really exercised.
"""
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def collect(which):
    files = []
    if which in ("all", "main"):
        files += sorted(os.path.join(ROOT, n) for n in os.listdir(ROOT) if n.endswith(".py"))
    if which in ("all", "extras"):
        for folder, _dirs, names in sorted(os.walk(os.path.join(ROOT, "extras"), onerror=fail_walk)):
            files += sorted(os.path.join(folder, n) for n in names if n.endswith((".py", ".js")))
    return files


def fail_walk(error):
    raise SystemExit("cannot list %s: %s" % (error.filename, error.strerror))


def run(path):
    if path.endswith(".js"):
        node = shutil.which("node")
        if node is None:
            return "NOT RUN", "Node.js is not installed"
        cmd = [node, path, "--selftest"]
    else:
        cmd = [sys.executable, path, "--selftest"]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=900, cwd=os.path.dirname(path))
    except subprocess.TimeoutExpired:
        return "FAIL", "no result within 15 minutes"
    text = (done.stdout + done.stderr).strip().splitlines()
    last = text[-1] if text else "(no output)"
    if done.returncode == 0 and any("SELFTEST OK" in line for line in text):
        return "ok", last
    return "FAIL", "exit status %d: %s" % (done.returncode, last)


def main(argv):
    which = {"--main": "main", "--extras": "extras"}.get(argv[0] if argv else "", "all")
    if argv and which == "all":
        print(__doc__)
        return 2
    files = collect(which)
    if not files:
        print("no tool found under %s" % ROOT)
        return 1
    counts = {"ok": 0, "FAIL": 0, "NOT RUN": 0}
    for path in files:
        state, detail = run(path)
        counts[state] += 1
        print("%-8s %-48s %s" % (state, os.path.relpath(path, ROOT).replace(os.sep, "/"), detail[:110]), flush=True)
    print("%d ok, %d failed, %d not run, of %d files" % (counts["ok"], counts["FAIL"], counts["NOT RUN"], len(files)))
    return 0 if counts["ok"] == len(files) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

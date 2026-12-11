#!/usr/bin/env python3
"""Report unchecked Go errors on staged lines or on lines added over the Prow base."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

MODULES = (Path("."), Path("components/trusted-actions"))
LINTER_PACKAGE = "github.com/golangci/golangci-lint/v2/cmd/golangci-lint"
PIN = re.compile(r"^ *- repo: https://github\.com/golangci/golangci-lint\n +rev: (v\d+\.\d+\.\d+)\s*$", re.M)
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)


def git(*args):
    return subprocess.check_output(["git", "--literal-pathspecs", *args], text=True)


def changed_lines(compare):
    diff = ("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames", "--diff-filter=AMR", *compare)
    entries = iter(git(*diff, "--name-status", "-z").split("\0")[:-1])
    added = {}
    for status in entries:
        paths = [next(entries) for _ in range(2 if status.startswith("R") else 1)]
        path = paths[-1]
        if path.endswith(".go"):
            patch = git(*diff, "--unified=0", "--text", "--", *paths)
            ranges = [range(int(start), int(start) + int(count or 1)) for start, count in HUNK.findall(patch)]
            if any(ranges):
                added[Path(path)] = ranges
    return added


def pinned_linter():
    match = PIN.search(Path(".pre-commit-config.yaml").read_text())
    if not match:
        raise ValueError("could not read the golangci-lint pin in .pre-commit-config.yaml")
    version = match[1]
    binary = shutil.which("golangci-lint")
    if binary:
        reported = subprocess.run([binary, "version"], capture_output=True, text=True, check=False)
        if reported.returncode == 0 and f"version {version[1:]} " in reported.stdout:
            return [binary]
    return ["go", "run", f"{LINTER_PACKAGE}@{version}"]


def lint(module, linter):
    config = Path(".golangci.errcheck.yml").resolve(strict=True)
    result = subprocess.run(
        [*linter, "run", "--config", str(config), "--issues-exit-code=0",
         "--allow-serial-runners", "--path-mode=abs", "--show-stats=false",
         "--output.text.path=", "--output.json.path=stdout", "./..."],
        cwd=module, stdout=subprocess.PIPE, text=True, check=False,
    )
    if result.returncode:
        raise ValueError(f"{module}: golangci-lint exited {result.returncode}; analysis incomplete")
    report = json.loads(result.stdout)
    if report["Report"].get("Error"):
        raise ValueError(f"{module}: {report['Report']['Error']}")
    for issue in report["Issues"] or []:
        # golangci-lint can emit typecheck errors even with an errcheck-only config.
        if issue["FromLinter"] != "errcheck":
            raise ValueError(f"{module}: {issue['FromLinter']}: {issue['Pos']['Filename']}: "
                             f"{issue['Text']}")
        pos = issue["Pos"]
        path = (module.resolve() / pos["Filename"]).resolve().relative_to(Path.cwd())
        yield path, pos["Line"], pos["Column"], issue["Text"]


def report(findings):
    production = tests = 0
    for module, path, line, column, message in sorted(findings):
        relative = path.relative_to(module)
        is_test = (path.name.endswith("_test.go") or relative.parts[0] in {"tests", "integration"}
                   or "testdata" in relative.parts[:-1])
        tests += is_test
        production += not is_test
        scope = "test" if is_test else "production"
        yield f"{module} [{scope}] {path}:{line}:{column}: {message}"
    yield f"Unchecked Go errors on added lines: {production} production, {tests} test (advisory)"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--prow", action="store_true")
    args = parser.parse_args()
    output = []
    status = 0
    try:
        os.chdir(git("rev-parse", "--show-toplevel").rstrip("\n"))
        if args.prow:
            base = os.environ.get("PULL_BASE_SHA", "")
            if not re.fullmatch(r"[0-9a-f]{40}", base):
                raise ValueError("PULL_BASE_SHA must contain the PR base commit SHA")
            git("merge-base", "--is-ancestor", base, "HEAD")
            compare = (base, "HEAD")
        else:
            compare = ("--cached",)
        added = changed_lines(compare)
        if not added:
            output.append("No added Go lines; skipping unchecked-error analysis.")
        else:
            unstaged = git("diff", "--no-renames", "--name-only", "-z").split("\0") if args.staged else []
            if any(p.endswith(".go") or Path(p).name in {"go.mod", "go.sum", "go.work", "go.work.sum",
                                                         ".golangci.errcheck.yml", ".pre-commit-config.yaml"}
                   for p in unstaged):
                raise ValueError("unstaged Go inputs; run this check via pre-commit to isolate staged edits")
            linter = pinned_linter()
            findings = []
            by_module = {module: set() for module in MODULES}
            for path in added:
                module = MODULES[1] if path.is_relative_to(MODULES[1]) else MODULES[0]
                by_module[module].add(path)
            for module, paths in by_module.items():
                if paths:
                    findings.extend((module, path, line, column, message)
                                    for path, line, column, message in lint(module, linter)
                                    if path in paths and any(line in span for span in added[path]))
            output.extend(report(findings))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        output.append(f"Unchecked Go error analysis failed: {exc}")
        status = 2

    summary = "\n".join(output)
    print(summary, file=sys.stderr if status else sys.stdout)
    if args.prow and (artifacts := os.environ.get("ARTIFACT_DIR")):
        Path(artifacts).mkdir(parents=True, exist_ok=True)
        (Path(artifacts) / "unchecked-errors.txt").write_text(summary + "\n")
    return status


if __name__ == "__main__":
    sys.exit(main())

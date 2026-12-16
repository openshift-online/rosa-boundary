#!/usr/bin/env python3
"""Report unchecked Go errors on staged lines or on lines added over the Prow base."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MODULES = (Path("."), Path("components/trusted-actions"))
LINTER_PACKAGE = "github.com/golangci/golangci-lint/v2/cmd/golangci-lint"
PIN = re.compile(r"^ *- repo: https://github\.com/golangci/golangci-lint\n +rev: (v\d+\.\d+\.\d+)\s*$", re.M)


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def module_patch(module, compare):
    paths = ["*.go"]
    if module == MODULES[0]:
        paths.append(f":(exclude){MODULES[1]}/")
    return subprocess.check_output(
        ["git", "diff", "--relative", "--no-color", "--no-ext-diff", "--no-textconv",
         "--src-prefix=a/", "--dst-prefix=b/", "--find-renames", "--diff-filter=AMR",
         *compare, "--", *paths], cwd=module,
    )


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


def lint(module, linter, patch):
    config = Path(".golangci.errcheck.yml").resolve(strict=True)
    with tempfile.NamedTemporaryFile() as diff:
        diff.write(patch)
        diff.flush()
        result = subprocess.run(
            [*linter, "run", "--config", str(config), "--new-from-patch", diff.name,
             "--issues-exit-code=0", "--allow-serial-runners", "--path-mode=abs", "--show-stats=false",
             "--output.text.path=", "--output.json.path=stdout", "./..."],
            # Go may reuse a symlinked PWD, which stops native diff paths matching.
            cwd=module, env={**os.environ, "PWD": str(module.resolve())},
            stdout=subprocess.PIPE, text=True, check=False,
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
        patches = {module: patch for module in MODULES if (patch := module_patch(module, compare))}
        if not patches:
            output.append("No Go patch; skipping unchecked-error analysis.")
        else:
            unstaged = git("diff", "--no-renames", "--name-only", "-z").split("\0") if args.staged else []
            if any(p.endswith(".go") or Path(p).name in {"go.mod", "go.sum", "go.work", "go.work.sum",
                                                         ".golangci.errcheck.yml", ".pre-commit-config.yaml"}
                   for p in unstaged):
                raise ValueError("unstaged Go inputs; run this check via pre-commit to isolate staged edits")
            linter = pinned_linter()
            output.extend(report((module, *issue) for module, patch in patches.items()
                                 for issue in lint(module, linter, patch)))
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

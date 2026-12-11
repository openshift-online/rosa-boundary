import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/errcheck_changed.py"
TA = Path("components/trusted-actions")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def git(*args):
        return subprocess.check_output(["git", *args], text=True).strip()

    git("init", "-q")
    (TA / "pkg").mkdir(parents=True)
    Path("pkg").mkdir()
    for module in (Path("."), TA):
        (module / "pkg/file.go").write_text("package pkg\nfunc legacy() { unchecked() }\n")
    git("add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
        "commit", "-qm", "base")
    (tmp_path / ".pre-commit-config.yaml").write_text(
        "repos:\n  - repo: https://github.com/golangci/golangci-lint\n    rev: v2.15.0\n"
    )
    (tmp_path / ".golangci.errcheck.yml").touch()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "golangci-lint"
    issues = [
        {"FromLinter": "errcheck", "Pos": {"Filename": file, "Line": line, "Column": 1}, "Text": message}
        for file, line, message in [("pkg/file.go", 3, "new unchecked"), ("pkg/file.go", 4, "new blank assignment"),
                                    ("pkg/file_test.go", 2, "test discard")]
    ]
    fake.write_text(
        f"#!{sys.executable}\nimport json, os, sys\nfrom pathlib import Path\n"
        "if sys.argv[1] == 'version':\n    print('golangci-lint has version 2.15.0 built with Go')\n"
        "elif os.environ.get('ANALYZER_FAIL'):\n    sys.exit(3)\n"
        "else:\n"
        "    patch = Path(sys.argv[sys.argv.index('--new-from-patch') + 1]).read_text()\n"
        "    assert '+++ b/components/' not in patch and '+func legacy' not in patch\n"
        f"    issues = {issues!r}\n"
        "    findings = [issue for issue, marker in zip(issues, ('+func one', '+func two', '+func test'))\n"
        "                if marker in patch]\n"
        "    print(json.dumps({'Issues': findings, 'Report': {}}))\n"
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.delenv("ARTIFACT_DIR", raising=False)
    return git


def run(mode):
    return subprocess.run([sys.executable, str(SCRIPT), mode], text=True, capture_output=True)


@pytest.mark.parametrize("module", [Path("."), TA])
def test_staged_changed_lines_are_advisory(repo, module):
    with (module / "pkg/file.go").open("a") as go:
        go.write("func one() { unchecked() }\nfunc two() { _ = unchecked() }\n")
    repo("add", str(module / "pkg/file.go"))
    result = run("--staged")
    assert result.returncode == 0, result.stderr
    assert f"{module} [production] {module / 'pkg/file.go'}:3:1: new unchecked" in result.stdout
    assert f"{module} [production] {module / 'pkg/file.go'}:4:1: new blank assignment" in result.stdout
    assert "legacy" not in result.stdout
    assert "2 production, 0 test" in result.stdout


def test_prow_uses_base_commit_and_writes_report(repo, monkeypatch, tmp_path):
    monkeypatch.setenv("PULL_BASE_SHA", repo("rev-parse", "HEAD"))
    monkeypatch.setenv("ARTIFACT_DIR", str(tmp_path / "artifacts"))
    (TA / "pkg/file_test.go").write_text("package pkg\nfunc test() { unchecked() }\n")
    repo("add", str(TA))
    repo("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
         "commit", "-qm", "test-only PR")
    result = run("--prow")
    assert result.returncode == 0, result.stderr
    assert "0 production, 1 test" in result.stdout
    assert (tmp_path / "artifacts/unchecked-errors.txt").read_text() == result.stdout
    monkeypatch.setenv("PULL_BASE_SHA", "f" * 40)
    assert run("--prow").returncode == 2


def test_no_go_skips_but_analyzer_failure_exits_nonzero(repo, monkeypatch):
    monkeypatch.setenv("ANALYZER_FAIL", "1")
    Path("README.md").touch()
    repo("add", "README.md")
    assert "skipping" in run("--staged").stdout
    Path("pkg/file.go").write_text("package pkg\nfunc broken() {}\n")
    repo("add", "pkg/file.go")
    failed = run("--staged")
    assert failed.returncode == 2
    assert "golangci-lint exited 3" in failed.stderr


def test_renamed_file_only_reports_new_lines(repo):
    repo("mv", "pkg/file.go", "pkg/renamed file.go")
    result = run("--staged")
    assert result.returncode == 0, result.stderr
    assert "0 production, 0 test" in result.stdout

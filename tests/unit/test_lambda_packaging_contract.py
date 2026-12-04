"""Local packaging contracts for Lambda ZIPs."""

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LAMBDA = ROOT / 'lambda'
CREATE = LAMBDA / 'create-investigation'
COMMON_STORE = LAMBDA / 'common' / 'investigation_store.py'
PAGERDUTY = LAMBDA / 'pagerduty-create-investigation'
REAPER = LAMBDA / 'reap-investigations'
REGIONAL = ROOT / 'deploy' / 'regional'


def test_create_investigation_zip_sources():
    terraform = (REGIONAL / 'lambda-create-investigation.tf').read_text(encoding='utf-8')
    archive = terraform.split('data "archive_file" "create_investigation_lambda" {')[1].split('\n}')[0]
    sources = [CREATE / 'handler.py', CREATE / 'close_requests.py', COMMON_STORE]
    assert sorted(re.findall(r'filename\s*=\s*"([^"]+)"', archive)) == sorted(src.name for src in sources)
    for src in sources:
        assert (CREATE / src.name).samefile(src)
        assert f'file("${{path.module}}/../../{src.relative_to(ROOT).as_posix()}")' in archive


def zip_excludes(terraform_file):
    terraform = (REGIONAL / terraform_file).read_text(encoding='utf-8')
    excludes = re.search(r'excludes\s*=\s*\[(.*?)\]', terraform, re.DOTALL)
    assert excludes is not None, f'{terraform_file} no longer declares ZIP excludes'
    return set(re.findall(r'"([^"]+)"', excludes.group(1)))


def test_reaper_zip_excludes_tests_and_keeps_runtime_modules():
    """The reaper still archives its directory; new test files must be excluded."""
    terraform_file = 'lambda-reap-investigations.tf'
    source_dir = 'reap-investigations'
    excluded = zip_excludes(terraform_file)
    present = sorted(path.name for path in (LAMBDA / source_dir).glob('*.py'))
    assert present, f'no Python modules found for {source_dir}'
    for name in present:
        if name.startswith('test_') or name == 'conftest.py':
            assert name in excluded, f'{name} must not ship in the ZIP configured by {terraform_file}'
        else:
            assert name not in excluded, f'{name} is a runtime module and must ship'


REAPER_MODULES = {
    'close_observability', 'boundary_close_records', 'investigation_sessions', 'close_finalization', 'workspace_verification',
}


@pytest.mark.parametrize('path,local', [
    (CREATE / 'close_requests.py', {'close_requests', 'handler', 'investigation_store'}),
    (COMMON_STORE, set()),
    (PAGERDUTY / 'handler.py', {'investigation_store'}),
    *((REAPER / f'{module}.py', REAPER_MODULES) for module in sorted(REAPER_MODULES)),
])
def test_modules_import_only_what_the_lambda_bundles(path, local):
    """Third-party imports must already be declared dependencies.

    Lambda modules import each other by plain module name because they sit
    side by side in the task root. The only third-party packages available
    are the declared ones; boto3/botocore are supplied by every bundle.
    """
    imported = set()
    for line in path.read_text(encoding='utf-8').splitlines():
        match = re.match(r'(?:from|import)\s+([A-Za-z_][\w.]*)', line.strip())
        if match:
            imported.add(match.group(1).split('.')[0])
    allowed_third_party = {'boto3', 'botocore'}
    unexpected = imported - allowed_third_party - local - sys.stdlib_module_names - {'__future__'}
    assert not unexpected, (
        f'{path.relative_to(ROOT)} imports {sorted(unexpected)}, '
        'which its Lambda bundle does not install')

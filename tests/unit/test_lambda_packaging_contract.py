"""Local packaging contracts for Lambda images and ZIPs.

The create-investigation image filters COPY sources through .containerignore.
Its ZIP explicitly includes application modules; the reaper still archives
a directory with exclusions.
"""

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
CONTAINERFILE = CREATE / 'Containerfile'
CONTAINERIGNORE = LAMBDA / '.containerignore'
REGIONAL = ROOT / 'deploy' / 'regional'

# COPY [--flag ...] src... dest — with no --from, the sources are build-context
# paths, which is what .containerignore filters.
COPY_LINE = re.compile(r'^\s*COPY\s+(?P<rest>.+)$', re.MULTILINE)


def copied_context_files(containerfile_text):
    """Source paths a COPY takes from the build context, not another stage."""
    sources = []
    for match in COPY_LINE.finditer(containerfile_text):
        tokens = match.group('rest').split()
        flags = [token for token in tokens if token.startswith('--')]
        if any(flag.startswith('--from=') for flag in flags):
            continue
        operands = [token for token in tokens if not token.startswith('--')]
        # The last operand is the destination.
        sources.extend(operands[:-1])
    return sources


def whitelisted(containerignore_text):
    return {line[1:].strip() for line in containerignore_text.splitlines()
            if line.startswith('!')}


def test_every_file_the_containerfile_copies_is_whitelisted():
    copied = copied_context_files(CONTAINERFILE.read_text(encoding='utf-8'))
    assert copied, 'no context COPY found; the Containerfile layout changed'
    ignore = CONTAINERIGNORE.read_text(encoding='utf-8')
    assert '*' in ignore.splitlines(), '.containerignore must deny sources by default'
    allowed = whitelisted(ignore)
    missing = [source for source in copied if source not in allowed]
    assert not missing, (
        f'{missing} are COPYed by the Containerfile but filtered out by '
        f'.containerignore; the image build fails with "no items matching glob"')


def test_the_whitelist_does_not_carry_files_the_build_no_longer_copies():
    """A stale whitelist entry is harmless but hides what the image contains."""
    copied = set(copied_context_files(CONTAINERFILE.read_text(encoding='utf-8')))
    allowed = whitelisted(CONTAINERIGNORE.read_text(encoding='utf-8'))
    assert allowed == copied, (
        'the .containerignore whitelist and the Containerfile COPY sources have '
        'drifted apart')


def test_create_investigation_zip_sources():
    terraform = (REGIONAL / 'lambda-create-investigation.tf').read_text(encoding='utf-8')
    archive = terraform.split('data "archive_file" "create_investigation_lambda" {')[1].split('\n}')[0]
    sources = [CREATE / 'handler.py', CREATE / 'close_requests.py', COMMON_STORE]
    assert sorted(re.findall(r'filename\s*=\s*"([^"]+)"', archive)) == sorted(src.name for src in sources)
    for src in sources:
        assert (CREATE / src.name).samefile(src)
        assert src.relative_to(LAMBDA).as_posix() in copied_context_files(CONTAINERFILE.read_text(encoding='utf-8'))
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

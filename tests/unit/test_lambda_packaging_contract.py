"""Local source contracts; deployed ZIP+layer imports require separate verification."""
import ast
import re
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LAMBDA = ROOT / 'lambda'
MODULES = {
    'seed-context': {'handler'},
    'create-investigation': {'handler', 'investigation_store', 'close_requests'},
    'pagerduty-create-investigation': {'handler', 'investigation_store'},
    'pagerduty-intake': {'handler'},
    'reap-tasks': {'handler', 'task_observability'},
    'reap-investigations': {'handler', 'boundary_close_records', 'investigation_sessions',
                            'close_finalization', 'close_observability', 'workspace_verification'},
}


@pytest.mark.parametrize('service', MODULES)
def test_zip_sources_and_imports(service):
    tf = (ROOT / 'deploy/modules' / service / 'main.tf' if service.startswith('pagerduty-') else
          ROOT / 'deploy/regional' / f'lambda-{service}.tf')
    archive = tf.read_text().split('data "archive_file" ')[1].split('\n}')[0]
    # Both explicit source blocks and dynamic source maps produce flat ZIP entries.
    entries = re.findall(r'filename\s*=\s*"([^"]+)"\s+content\s*=\s*file\("([^"]+)"\)', archive)
    entries += re.findall(r'"([^"]+\.py)"\s*=\s*"([^"]+)"', archive)
    expected = MODULES[service] | {'boundary_observability'}
    assert sorted(name for name, _ in entries) == sorted(f'{module}.py' for module in expected)
    source_dir = (ROOT / 'components' if service == 'seed-context' else LAMBDA) / service
    assert (source_dir / 'boundary_observability.py').samefile(LAMBDA / 'common/boundary_observability.py')
    for name, source in entries:
        path = Path(source.replace('${path.module}', str(tf.parent)).replace('${local.lambda_dir}', str(LAMBDA)))
        directory = LAMBDA / 'common' if name in {'boundary_observability.py', 'investigation_store.py'} else source_dir
        assert path.samefile(directory / name)
        imports = set()
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split('.')[0])
        assert not imports - sys.stdlib_module_names - expected - {'aws_lambda_powertools', 'boto3', 'botocore'}


def test_all_test_environments_resolve_the_same_powertools_release():
    versions = []
    for directory in [ROOT, LAMBDA / 'typecheck', LAMBDA / 'create-investigation']:
        packages = tomllib.loads((directory / 'uv.lock').read_text())['package']
        versions.append(next(p['version'] for p in packages if p['name'] == 'aws-lambda-powertools'))
    assert len(set(versions)) == 1

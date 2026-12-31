"""Inspect the real archive provider output. Requires Terraform and regional providers."""

import hashlib
import os
import shutil
import subprocess
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
REGIONAL = Path('deploy/regional')
SOURCE = Path('lambda/create-investigation')
SEED_HANDLER = Path('components/seed-context/handler.py')
MEMBERS = {
    'boundary_observability.py': Path('lambda/common/boundary_observability.py'),
    'close_requests.py': SOURCE / 'close_requests.py',
    'handler.py': SOURCE / 'handler.py',
    'investigation_store.py': Path('lambda/common/investigation_store.py'),
}
MOCK = Path('tests/create-investigation-package.tftest.hcl')


def test_archive_is_byte_exact_and_changes_only_with_application_source(tmp_path):
    regional = tmp_path / REGIONAL
    source = tmp_path / SOURCE
    (regional / 'tests').mkdir(parents=True)
    source.mkdir(parents=True)
    for config in (ROOT / REGIONAL).glob('*.tf'):
        shutil.copy(config, regional)
    shutil.copy(ROOT / REGIONAL / MOCK, regional / MOCK)
    for name in ('pagerduty-create-investigation', 'pagerduty-intake'):
        module = Path('deploy/modules') / name
        (tmp_path / module).mkdir(parents=True)
        for config in (ROOT / module).glob('*.tf'):
            shutil.copy(config, tmp_path / module)
    # Terraform evaluates file() in sibling ZIP definitions even in targeted plans.
    (tmp_path / SEED_HANDLER.parent).mkdir(parents=True)
    shutil.copy(ROOT / SEED_HANDLER, tmp_path / SEED_HANDLER)
    for directory in ('common', 'create-investigation', 'reap-tasks', 'reap-investigations',
                      'pagerduty-create-investigation', 'pagerduty-intake'):
        relative = Path('lambda') / directory
        (tmp_path / relative).mkdir(parents=True, exist_ok=True)
        for path in (ROOT / relative).glob('*.py'):
            shutil.copy(path, tmp_path / relative)

    # Keep workstation CLI arguments, credentials and state paths out of the fixture.
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('TF_CLI_ARGS', 'TF_VAR_', 'AWS_')) and key not in ('TF_DATA_DIR', 'TF_WORKSPACE')}
    env.update(AWS_ACCESS_KEY_ID='test', AWS_SECRET_ACCESS_KEY='test', AWS_EC2_METADATA_DISABLED='true',
               AWS_ENDPOINT_URL='http://127.0.0.1:9')
    subprocess.run(['terraform', 'init', '-backend=false', '-input=false'], cwd=regional, env=env, check=True)

    def archive_digest():
        subprocess.run(['terraform', 'test', f'-filter={MOCK}'], cwd=regional, env=env, check=True)
        artifact = regional / '.terraform/lambda/create-investigation.zip'
        with ZipFile(artifact) as archive:
            assert sorted(archive.namelist()) == list(MEMBERS)
            for name in MEMBERS:
                assert archive.read(name) == (tmp_path / MEMBERS[name]).read_bytes()
        return hashlib.sha256(artifact.read_bytes()).digest()

    baseline = archive_digest()
    with ZipFile(regional / '.terraform/lambda/seed-context.zip') as archive:
        assert sorted(archive.namelist()) == ['boundary_observability.py', 'handler.py']
        assert archive.read('handler.py') == (ROOT / SEED_HANDLER).read_bytes()
        assert archive.read('boundary_observability.py') == (ROOT / MEMBERS['boundary_observability.py']).read_bytes()
    (source / 'unrelated.py').write_text('# must not ship\n')
    assert archive_digest() == baseline
    for member in MEMBERS.values():
        path = tmp_path / member
        original = path.read_bytes()
        path.write_bytes(original + b'\n# source edit\n')
        assert archive_digest() != baseline
        path.write_bytes(original)

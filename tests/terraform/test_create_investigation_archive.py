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
MEMBERS = {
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
    module = Path('deploy/modules/pagerduty-create-investigation')
    shutil.copytree(ROOT / module, tmp_path / module)
    for path in (*MEMBERS.values(), Path('lambda/pagerduty-create-investigation/handler.py')):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / path, tmp_path / path)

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
    (source / 'unrelated.py').write_text('# must not ship\n')
    assert archive_digest() == baseline
    for member in MEMBERS.values():
        path = tmp_path / member
        original = path.read_bytes()
        path.write_bytes(original + b'\n# source edit\n')
        assert archive_digest() != baseline
        path.write_bytes(original)

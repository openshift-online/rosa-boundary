"""Exercise an unmounted investigation workspace on a real local filesystem."""

import json
import os
from datetime import datetime, timedelta
from unittest.mock import Mock

import pytest


EVENT = {'cluster_id': 'cluster-1', 'investigation_id': 'pd-ABC',
         'access_point_id': 'fsap-00000000000000001'}


@pytest.fixture
def seed(tmp_path, monkeypatch):
    import handler

    monkeypatch.setattr(handler, 'MOUNT', tmp_path)
    monkeypatch.setenv('EFS_FILESYSTEM_ID', 'fs-123')
    monkeypatch.setattr(handler, 'SRE_OWNER', (os.getuid(), os.getgid()))
    ap = {
        'FileSystemId': 'fs-123', 'AccessPointId': EVENT['access_point_id'],
        'LifeCycleState': 'available', 'RootDirectory': {'Path': '/cluster-1/pd-ABC'},
        'Tags': [{'Key': k, 'Value': v} for k, v in {
            'ManagedBy': 'rosa-boundary-lambda', 'BoundaryResource': 'investigation',
            'ClusterID': 'cluster-1', 'InvestigationID': 'pd-ABC',
        }.items()],
    }
    efs = Mock()
    # The role can only describe access points scoped by FileSystemId.
    def paginate(*, FileSystemId):
        assert FileSystemId == 'fs-123'
        return [{'AccessPoints': []}, {'AccessPoints': [ap]}]

    efs.get_paginator.return_value.paginate.side_effect = paginate
    monkeypatch.setattr(handler.boto3, 'client', lambda service: efs)
    return handler.lambda_handler, ap, tmp_path / 'cluster-1' / 'pd-ABC' / 'context'


def test_seed_before_first_mount(seed):
    invoke, _, context = seed
    invoke(EVENT, None)
    snapshot = (context / 'cluster.json').read_bytes()
    assert len(snapshot) <= 16384
    data = json.loads(snapshot)
    assert datetime.fromisoformat(data.pop('captured_at')).utcoffset() == timedelta(0)
    assert data == {'cluster_id': 'cluster-1'}
    assert 'cluster.json' in (context / 'INDEX.md').read_text()


@pytest.mark.parametrize('change', [
    {'FileSystemId': 'fs-other'}, {'LifeCycleState': 'deleting'},
    {'RootDirectory': {'Path': '/other/workspace'}}, {'Tags': []},
    {'AccessPointId': 'fsap-fffffffffffffffff'},
])
def test_skip_stale_or_unrelated_access_point(seed, change):
    invoke, ap, context = seed
    ap.update(change)
    invoke(EVENT, None)
    assert not context.parent.exists()


@pytest.mark.parametrize('key', ['AuditCloseRequest', 'AuditCloseSeal'])
def test_skip_closing_workspace(seed, key):
    invoke, ap, context = seed
    ap['Tags'].append({'Key': key, 'Value': 'requested'})
    invoke(EVENT, None)
    assert not context.parent.exists()


def test_duplicate_preserves_investigator_changes(seed):
    invoke, _, context = seed
    invoke(EVENT, None)
    snapshot = context / 'cluster.json'
    snapshot.write_text('updated')
    invoke(EVENT, None)
    assert snapshot.read_text() == 'updated'


def test_workspace_link_is_not_followed(seed, tmp_path):
    invoke, _, context = seed
    context.parent.mkdir(parents=True)
    context.symlink_to(tmp_path)
    invoke(EVENT, None)
    assert not (tmp_path / 'cluster.json').exists()


def test_reject_path_components(seed):
    invoke, _, context = seed
    with pytest.raises(RuntimeError, match='seeding failed'):
        invoke(dict(EVENT, investigation_id='../other'), None)
    assert not context.parent.parent.exists()


def test_failure_leaves_context_writable_without_logging_raw_error(seed, monkeypatch):
    import handler

    invoke, _, context = seed
    owners = {}
    monkeypatch.setattr(os, 'fchown', lambda fd, uid, gid: owners.update({os.fstat(fd).st_ino: (uid, gid)}))
    monkeypatch.setattr(handler, 'write_file', Mock(side_effect=PermissionError('private detail')))
    with pytest.raises(RuntimeError, match=r'^Investigation context seeding failed: write PermissionError$'):
        invoke(EVENT, None)
    assert owners[context.stat().st_ino] == handler.SRE_OWNER

"""Exercise the private handler with the actual workspace and admission helpers."""

import json
from datetime import datetime, timezone
from unittest.mock import Mock, call, patch

import pytest
from botocore.exceptions import ClientError

import handler


EVENT = {'cluster_id': 'cluster-123', 'incident_id': 'PABC123'}
FILESYSTEM = 'fs-12345678'
ACCESS_POINT = 'fsap-00000000'
INVESTIGATION = 'pd-PABC123'
REQUEST_PREFIX = '_boundary-close/requests/cluster-123/pd-PABC123/'
STATUS_KEY = '_boundary-close/status/cluster-123/pd-PABC123.json'
EMPTY_LIST = {'KeyCount': 0, 'IsTruncated': False}
ERROR = 'PagerDuty investigation request failed'
COLLISION = {'investigation_id': INVESTIGATION, 'status': 'name_collision'}


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv('EFS_FILESYSTEM_ID', FILESYSTEM)
    monkeypatch.setenv('S3_AUDIT_BUCKET', 'test-audit')
    monkeypatch.setenv('AWS_ACCOUNT_ID', '123456789012')
    efs, s3 = Mock(), Mock()
    clients = {'efs': efs, 's3': s3}
    s3.list_objects_v2.return_value = EMPTY_LIST
    paginate = efs.get_paginator.return_value.paginate
    paginate.return_value = [{'AccessPoints': []}]

    def create(**params):
        ap = dict(params, AccessPointId=ACCESS_POINT, LifeCycleState='available')
        paginate.return_value = [{'AccessPoints': [ap]}]
        return ap

    efs.create_access_point.side_effect = create
    with patch('boto3.client', side_effect=clients.__getitem__) as client:
        yield efs, s3
    assert all(request.args[0] in clients for request in client.call_args_list)


@pytest.fixture
def seed_client(aws, monkeypatch):
    monkeypatch.setenv('SEED_CONTEXT_FUNCTION_NAME', 'seed-context')
    efs, s3 = aws
    seed = Mock()
    clients = {'efs': efs, 's3': s3, 'lambda': seed}
    with patch('boto3.client', side_effect=lambda name, **kwargs: clients[name]) as client:
        yield seed, client


def test_seed_context_when_create_response_omits_tags(aws, seed_client):
    efs, _ = aws
    create = efs.create_access_point.side_effect

    def create_without_tags(**params):
        point = create(**params)
        return {'AccessPointId': point['AccessPointId']}

    efs.create_access_point.side_effect = create_without_tags
    assert handler.lambda_handler(EVENT, None)['access_point_id'] == ACCESS_POINT
    seed_client[0].invoke.assert_called_once()


def test_seed_context_only_on_creation(seed_client):
    seed, client = seed_client
    for _ in range(2):
        assert handler.lambda_handler(EVENT, None)['access_point_id'] == ACCESS_POINT
    seed.invoke.assert_called_once()
    params = seed.invoke.call_args.kwargs
    assert params['InvocationType'] == 'Event'
    assert params['FunctionName'] == 'seed-context'
    assert json.loads(params['Payload']) == {
        'cluster_id': EVENT['cluster_id'], 'investigation_id': INVESTIGATION,
        'access_point_id': ACCESS_POINT,
    }
    config, = [req.kwargs['config'] for req in client.call_args_list if req.args == ('lambda',)]
    assert config.connect_timeout <= 1 and config.read_timeout <= 2
    assert config.retries['total_max_attempts'] == 1


def test_seed_context_failure_is_best_effort(seed_client, caplog, capsys):
    seed, _ = seed_client
    seed.invoke.side_effect = RuntimeError('sensitive-value')
    assert handler.lambda_handler(EVENT, None)['access_point_id'] == ACCESS_POINT
    seed.invoke.assert_called_once()
    captured = capsys.readouterr()
    assert 'sensitive-value' not in captured.out + captured.err + caplog.text


def test_create_then_reuse_same_managed_workspace(aws):
    efs, s3 = aws
    expected = {'access_point_id': ACCESS_POINT, 'investigation_id': INVESTIGATION}
    assert handler.lambda_handler(EVENT, None) == expected
    assert handler.lambda_handler(EVENT, None) == expected
    efs.create_access_point.assert_called_once()
    params = efs.create_access_point.call_args.kwargs
    assert params['FileSystemId'] == FILESYSTEM
    assert params['RootDirectory']['Path'] == '/cluster-123/pd-PABC123'
    assert params['PosixUser'] == {'Uid': 1000, 'Gid': 1000}
    tags = {tag['Key']: tag['Value'] for tag in params['Tags']}
    assert tags['PagerDutyIncidentID'] == EVENT['incident_id']
    assert 'oidc_sub' not in tags
    assert 'username' not in tags
    assert s3.list_objects_v2.call_args_list == [
        call(Bucket='test-audit', Prefix=prefix, MaxKeys=1, ExpectedBucketOwner='123456789012')
        for prefix in (REQUEST_PREFIX, STATUS_KEY) * 5
    ]


@pytest.mark.parametrize('event', [
    None,
    {'incident_id': 'PABC123'},
    dict(EVENT, token='sensitive-value'),
    dict(EVENT, cluster_id=7),
    dict(EVENT, incident_id='PABC123\n'),
    dict(EVENT, cluster_id='cluster-123\n'),
    dict(EVENT, cluster_id='../cluster'),
    dict(EVENT, incident_id='-PABC123'),
    dict(EVENT, incident_id='P' * 62),
    {'cluster_id': 'a' * 64, 'incident_id': 'P' * 32},
])
def test_invalid_payload_rejected_without_aws_calls(aws, event):
    efs, s3 = aws
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(event, None)
    assert not efs.mock_calls
    assert not s3.mock_calls


def test_bad_request_after_warm_reuse_does_not_log_previous_identity_or_payload(aws, caplog):
    handler.lambda_handler(EVENT, None)
    assert handler.logger.get_current_keys()['incident_id'] == EVENT['incident_id']
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(dict(EVENT, jwt='sensitive-value'), None)
    keys = handler.logger.get_current_keys()
    assert 'cluster_id' not in keys and 'incident_id' not in keys
    assert 'sensitive-value' not in caplog.text


def test_logging_failure_does_not_replace_sanitized_error(aws):
    with patch.object(handler.logger, 'warning', side_effect=OSError('logging unavailable')):
        with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
            handler.lambda_handler({}, None)


def test_efs_path_can_be_exactly_one_hundred_characters(aws):
    efs, _ = aws
    handler.lambda_handler({'cluster_id': 'a' * 64, 'incident_id': 'P' * 31}, None)
    assert len(efs.create_access_point.call_args.kwargs['RootDirectory']['Path']) == 100


def human_access_point(investigation_id, access_point_id=ACCESS_POINT):
    return {
        'AccessPointId': access_point_id,
        'LifeCycleState': 'available',
        'RootDirectory': {'Path': f'/cluster-123/{investigation_id}'},
        'Tags': [{'Key': key, 'Value': value} for key, value in {
            'ClusterID': EVENT['cluster_id'],
            'InvestigationID': investigation_id,
            'ManagedBy': 'rosa-boundary-lambda',
            'CreatedAt': datetime.now(timezone.utc).isoformat(),
            'oidc_sub': 'human-sre-subject',
            'username': 'human-sre',
        }.items()],
    }


def test_human_collision_skips_creation_on_first_delivery_and_replay(aws):
    efs, _ = aws
    pager = efs.get_paginator.return_value.paginate
    pager.return_value = [{'AccessPoints': [human_access_point(INVESTIGATION)]}]
    assert handler.lambda_handler(EVENT, None) == COLLISION
    assert handler.lambda_handler(EVENT, None) == COLLISION
    efs.create_access_point.assert_not_called()
    efs.delete_access_point.assert_not_called()
    efs.tag_resource.assert_not_called()


def test_mismatched_access_point_fails_without_provisioning(aws):
    efs, _ = aws
    point = human_access_point(INVESTIGATION)
    point['RootDirectory']['Path'] += '-other'
    efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': [point]}]
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(EVENT, None)
    efs.create_access_point.assert_not_called()


@pytest.mark.parametrize('already_exists_error', [False, True])
def test_human_wins_during_create(aws, seed_client, already_exists_error):
    efs, _ = aws
    pager = efs.get_paginator.return_value.paginate
    human = human_access_point(INVESTIGATION)

    def human_wins(**_):
        pager.return_value = [{'AccessPoints': [human]}]
        if already_exists_error:
            raise ClientError({
                'Error': {'Code': 'AccessPointAlreadyExists'},
                'AccessPointId': ACCESS_POINT,
            }, 'CreateAccessPoint')
        return human

    efs.create_access_point.side_effect = human_wins
    assert handler.lambda_handler(EVENT, None) == COLLISION
    seed_client[0].invoke.assert_not_called()
    assert handler.lambda_handler(EVENT, None) == COLLISION
    efs.create_access_point.assert_called_once()
    assert efs.create_access_point.call_args.kwargs['RootDirectory']['Path'] == f'/cluster-123/{INVESTIGATION}'
    efs.delete_access_point.assert_not_called()
    efs.tag_resource.assert_not_called()


def test_ambiguous_creation_fails_closed(aws, seed_client):
    efs, _ = aws
    pager = efs.get_paginator.return_value.paginate
    create = efs.create_access_point.side_effect

    def duplicate_points(**params):
        machine = create(**params)
        human = human_access_point(INVESTIGATION, 'fsap-00000001')
        pager.return_value = [{'AccessPoints': [machine, human]}]
        return machine

    efs.create_access_point.side_effect = duplicate_points
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(EVENT, None)
    seed_client[0].invoke.assert_not_called()
    efs.create_access_point.assert_called_once()
    efs.delete_access_point.assert_not_called()


@pytest.mark.parametrize(('managed_by', 'incident'), [
    ('rosa-boundary-lambda', 'OTHER'), ('other', EVENT['incident_id']),
])
def test_unrelated_access_point_does_not_get_reused(aws, managed_by, incident):
    efs, _ = aws
    point = human_access_point(INVESTIGATION)
    tags = {tag['Key']: tag['Value'] for tag in point['Tags']}
    tags.update(ManagedBy=managed_by, PagerDutyIncidentID=incident)
    point['Tags'] = [{'Key': key, 'Value': value} for key, value in tags.items()]
    efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': [point]}]
    assert handler.lambda_handler(EVENT, None) == COLLISION
    efs.create_access_point.assert_not_called()
    efs.tag_resource.assert_not_called()


@pytest.mark.parametrize(('admission_phase', 'created'), [(0, False), (1, False), (2, True)])
def test_close_race_refuses_admission_and_leaves_workspace_for_finalizer(
        aws, admission_phase, created):
    efs, s3 = aws
    s3.list_objects_v2.side_effect = [EMPTY_LIST] * (admission_phase * 2) + [
        {'KeyCount': 1, 'IsTruncated': False, 'Contents': [{'Key': REQUEST_PREFIX + 'close'}]},
    ]
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(EVENT, None)
    assert efs.create_access_point.call_count == int(created)
    efs.delete_access_point.assert_not_called()


def test_durable_status_prevents_replay_after_access_point_deletion(aws):
    efs, s3 = aws
    assert handler.lambda_handler(EVENT, None)['investigation_id'] == INVESTIGATION
    efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]
    efs.reset_mock()
    s3.list_objects_v2.side_effect = [
        EMPTY_LIST, {'KeyCount': 1, 'IsTruncated': False, 'Contents': [{'Key': STATUS_KEY}]},
    ]
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(EVENT, None)
    assert not efs.mock_calls


def test_aws_admission_error_is_generic_and_blocks_creation(aws, caplog):
    efs, s3 = aws
    s3.list_objects_v2.side_effect = ClientError(
        {'Error': {'Code': 'AccessDenied', 'Message': 'private-details'}}, 'ListObjectsV2')
    with pytest.raises(RuntimeError, match=f'^{ERROR}$') as raised:
        handler.lambda_handler(EVENT, None)
    assert raised.value.__suppress_context__
    assert 'private-details' not in caplog.text
    assert not efs.mock_calls


def test_efs_error_logs_operation_but_not_details(aws, caplog):
    efs, _ = aws
    efs.create_access_point.side_effect = ClientError(
        {'Error': {'Code': 'AccessDenied', 'Message': 'private-details'}}, 'CreateAccessPoint')
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(EVENT, None)
    assert 'CreateAccessPoint' in caplog.text
    assert 'private-details' not in caplog.text

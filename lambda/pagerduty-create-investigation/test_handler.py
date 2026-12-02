"""Exercise the private handler with the actual workspace and admission helpers."""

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


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv('EFS_FILESYSTEM_ID', FILESYSTEM)
    monkeypatch.setenv('S3_AUDIT_BUCKET', 'test-audit')
    monkeypatch.setenv('AWS_ACCOUNT_ID', '123456789012')
    monkeypatch.setenv('INVESTIGATION_BINDINGS_TABLE', 'investigation-bindings')
    efs, s3, db = Mock(), Mock(), Mock()
    clients = {'efs': efs, 's3': s3, 'dynamodb': db}
    bindings = {}
    db.get_item.side_effect = lambda *, Key, **_: bindings.get(Key['incident_id']['S'], {})
    db.put_item.side_effect = lambda *, Item, **_: bindings.update({
        Item['incident_id']['S']: {'Item': Item},
    })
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


def already_bound():
    db = handler.boto3.client('dynamodb')
    db.put_item(Item={
        'incident_id': {'S': EVENT['incident_id']},
        'cluster_id': {'S': EVENT['cluster_id']},
        'investigation_id': {'S': INVESTIGATION},
    })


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
    assert tags['WorkspaceOrigin'] == 'pagerduty'
    assert tags['OriginIncidentID'] == EVENT['incident_id']
    assert 'oidc_sub' not in tags
    assert 'username' not in tags
    assert s3.list_objects_v2.call_args_list == [
        call(Bucket='test-audit', Prefix=prefix, MaxKeys=1, ExpectedBucketOwner='123456789012')
        for prefix in (REQUEST_PREFIX, STATUS_KEY) * 6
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


def test_human_collision_falls_back_and_replay_keeps_fallback(aws):
    efs, _ = aws
    pager = efs.get_paginator.return_value.paginate
    pager.return_value = [{'AccessPoints': [human_access_point(INVESTIGATION)]}]
    expected = {'access_point_id': ACCESS_POINT, 'investigation_id': f'{INVESTIGATION}-auto'}
    assert handler.lambda_handler(EVENT, None) == expected
    # The mock replaces the listing with only the new AP: the base name is free again.
    assert handler.lambda_handler(EVENT, None) == expected
    efs.create_access_point.assert_called_once()
    assert efs.create_access_point.call_args.kwargs['RootDirectory']['Path'].endswith('-auto')


def test_both_candidate_ids_occupied_fails_without_provisioning(aws):
    efs, _ = aws
    efs.get_paginator.return_value.paginate.return_value = [{
        'AccessPoints': [human_access_point(INVESTIGATION), human_access_point(f'{INVESTIGATION}-auto')],
    }]
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(EVENT, None)
    efs.create_access_point.assert_not_called()
    handler.boto3.client('dynamodb').put_item.assert_not_called()


@pytest.mark.parametrize('during_create', [False, True])
@pytest.mark.parametrize('fallback_occupied', [False, True])
def test_human_wins_base_during_initial_invocation(aws, during_create, fallback_occupied):
    efs, _ = aws
    pager = efs.get_paginator.return_value.paginate
    fallback = f'{INVESTIGATION}-auto'
    human_points = [human_access_point(INVESTIGATION)]
    if fallback_occupied:
        human_points.append(human_access_point(fallback))

    if during_create:
        create = efs.create_access_point.side_effect

        def human_wins(**params):
            if params['RootDirectory']['Path'].endswith(f'/{INVESTIGATION}'):
                pager.return_value = [{'AccessPoints': human_points}]
                raise ClientError({
                    'Error': {'Code': 'AccessPointAlreadyExists'},
                    'AccessPointId': ACCESS_POINT,
                }, 'CreateAccessPoint')
            return create(**params)

        efs.create_access_point.side_effect = human_wins
    else:
        pager.return_value = [{'AccessPoints': human_points}]
        # The initial lookup sees an open name; the lookup after binding sees the winner.
        pager.side_effect = lambda **_: ([{'AccessPoints': []}]
                                         if pager.call_count == 1 else pager.return_value)

    db = handler.boto3.client('dynamodb')
    expected = {'access_point_id': ACCESS_POINT, 'investigation_id': fallback}
    if fallback_occupied:
        for _ in range(2):
            with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
                handler.lambda_handler(EVENT, None)
    else:
        assert handler.lambda_handler(EVENT, None) == expected
        assert handler.lambda_handler(EVENT, None) == expected

    assert db.put_item.call_count == 2
    replacement = db.put_item.call_args.kwargs
    assert replacement['ConditionExpression'] == 'cluster_id = :cluster AND investigation_id = :base'
    assert replacement['ExpressionAttributeValues'] == {
        ':cluster': {'S': EVENT['cluster_id']}, ':base': {'S': INVESTIGATION},
    }
    assert replacement['Item']['investigation_id'] == {'S': fallback}
    assert efs.create_access_point.call_count == int(during_create) + int(not fallback_occupied)
    efs.delete_access_point.assert_not_called()
    efs.tag_resource.assert_not_called()


def test_ambiguous_base_creation_does_not_rebind(aws):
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
    efs.create_access_point.assert_called_once()
    handler.boto3.client('dynamodb').put_item.assert_called_once()


@pytest.mark.parametrize('concurrent', [False, True])
def test_refuses_human_workspace_after_id_is_bound(aws, concurrent):
    efs, _ = aws
    pager = efs.get_paginator.return_value.paginate
    human_ap = human_access_point(INVESTIGATION)
    already_bound()
    if concurrent:
        def concurrent_winner(**_):
            pager.return_value = [{'AccessPoints': [human_ap]}]
            raise ClientError({
                'Error': {'Code': 'AccessPointAlreadyExists'},
                'AccessPointId': ACCESS_POINT,
            }, 'CreateAccessPoint')
        efs.create_access_point.side_effect = concurrent_winner
    else:
        pager.return_value = [{'AccessPoints': [human_ap]}]
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(EVENT, None)
    assert efs.create_access_point.call_count == int(concurrent)
    efs.delete_access_point.assert_not_called()
    efs.tag_resource.assert_not_called()


@pytest.mark.parametrize(('admission_phase', 'created'), [(0, False), (1, False), (2, True)])
def test_close_race_refuses_admission_and_leaves_workspace_for_finalizer(
        aws, admission_phase, created):
    efs, s3 = aws
    already_bound()
    s3.list_objects_v2.side_effect = [EMPTY_LIST] * (admission_phase * 2) + [
        {'KeyCount': 1, 'IsTruncated': False, 'Contents': [{'Key': REQUEST_PREFIX + 'close'}]},
    ]
    with pytest.raises(RuntimeError, match=f'^{ERROR}$'):
        handler.lambda_handler(EVENT, None)
    assert efs.create_access_point.call_count == int(created)
    efs.delete_access_point.assert_not_called()


def test_durable_status_prevents_replay_after_access_point_deletion(aws):
    efs, s3 = aws
    already_bound()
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

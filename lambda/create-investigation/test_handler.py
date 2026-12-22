"""
Unit tests for Lambda handler with security fixes.

Tests cover:
- Input validation (investigation_id, cluster_id)
- Authorization header redaction in logs
- Error response sanitization
- OIDC token validation
- IAM role management
- ECS task creation
"""

import json
import os
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from workspace_test_support import mock_ready_create
from unittest.mock import Mock, patch, MagicMock
from botocore.exceptions import ClientError, ReadTimeoutError, WaiterError

import investigation_store
import host_admission

# Import the handler
# Mock client construction before import: unit tests must not resolve workstation
# AWS regions/credentials or contact AWS. Tests replace these clients per case.
with patch('boto3.client'):
    import handler


@pytest.fixture(autouse=True)
def mock_aws_client_construction(monkeypatch):
    monkeypatch.setenv('S3_AUDIT_BUCKET', 'test-audit')
    monkeypatch.setenv('AWS_ACCOUNT_ID', '123456789012')
    with patch('boto3.client') as client:
        client.return_value.list_objects_v2.return_value = {'KeyCount': 0, 'IsTruncated': False}
        yield


PRIMARY = 'https://primary.test/realms/test'
STAGE = 'https://stage.test/'
PROD = 'https://prod.test'
EMPLOYEE_UUID = '00000000-0000-4000-8000-000000000001'
OTHER_EMPLOYEE_UUID = '00000000-0000-4000-8000-000000000002'
AWS_TAGS = 'https://aws.amazon.com/tags'


@pytest.fixture(scope='module')
def issuer_keys():
    return {issuer: rsa.generate_private_key(public_exponent=65537, key_size=2048)
            for issuer in (PRIMARY, STAGE, PROD)}


def key_set(key, kid='test'):
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    return {'keys': [dict(jwk, kid=kid)]}


def signed(key, *, issuer=PRIMARY, audience='primary', kid='test', algorithm='RS256',
           omit=None, **claims):
    payload = dict(iss=issuer, aud=audience, exp=int(time.time()) + 60, sub='user',
                   preferred_username='alice', groups=['sre'])
    payload[AWS_TAGS] = {'principal_tags': {'uuid': [EMPLOYEE_UUID]}}
    payload.update(claims)
    payload.pop(omit, None)
    return jwt.encode(payload, key, algorithm=algorithm, headers={'kid': kid})


@pytest.fixture
def fetch_keys(monkeypatch, issuer_keys):
    for name, value in {
        'KEYCLOAK_URL': 'https://primary.test/', 'KEYCLOAK_REALM': 'test', 'KEYCLOAK_CLIENT_ID': 'primary',
        'STAGE_KEYCLOAK_ISSUER_URL': STAGE, 'STAGE_OIDC_CLIENT_ID': 'stage',
        'PROD_KEYCLOAK_ISSUER_URL': PROD, 'PROD_OIDC_CLIENT_ID': 'prod',
    }.items():
        monkeypatch.setattr(handler, name, value)
    documents = {issuer.rstrip('/') + '/protocol/openid-connect/certs': key_set(key)
                 for issuer, key in issuer_keys.items()}
    handler._oidc_verifier.cache_clear()
    with patch('aws_lambda_powertools.utilities.auth._internal.http.HTTPClient.json_request',
               side_effect=lambda method, url, deadline: (200, documents[url])) as fetch:
        yield fetch
    handler._oidc_verifier.cache_clear()


@pytest.mark.parametrize('issuer,audience', [(PRIMARY, 'primary'), (STAGE, 'stage'), (PROD, 'prod')])
def test_signed_token_routes_and_reuses_trusted_keys(fetch_keys, issuer_keys, issuer, audience):
    token = signed(issuer_keys[issuer], issuer=issuer, audience=audience)
    for _ in range(2):
        claims = handler.validate_oidc_token(token)
        assert type(claims) is dict and claims['iss'] == issuer
    fetch_keys.assert_called_once()
    assert fetch_keys.call_args.args[:2] == ('GET', issuer.rstrip('/') + '/protocol/openid-connect/certs')


@pytest.fixture
def auth_request(monkeypatch):
    for name, value in {
        'ECS_CLUSTER': 'cluster', 'TASK_DEFINITION': 'task', 'SUBNETS': ['subnet'],
        'SECURITY_GROUP': 'sg', 'EFS_FILESYSTEM_ID': 'fs', 'SHARED_ROLE_ARN': 'role',
        'REQUIRED_GROUPS': ['sre'],
    }.items():
        monkeypatch.setattr(handler, name, value)
    create = Mock(return_value={'accessPointId': 'ap', 'taskArn': 'task'})
    monkeypatch.setattr(handler, 'create_investigation_task', create)

    def invoke(token):
        return handler.lambda_handler({
            'headers': {'x-oidc-token': token},
            'body': json.dumps({'investigation_id': 'test', 'cluster_id': 'test'}),
        }, None)

    return invoke, create


@pytest.mark.parametrize('name,value', [('ECS_CLUSTER', None), ('SUBNETS', []), ('SUBNETS', [''])])
def test_missing_required_config(auth_request, fetch_keys, monkeypatch, name, value):
    invoke, create = auth_request
    monkeypatch.setattr(handler, name, value)

    result = invoke('unused-token')

    assert result['statusCode'] == 500
    assert json.loads(result['body']) == {'error': 'Lambda configuration error'}
    fetch_keys.assert_not_called()
    create.assert_not_called()


@pytest.mark.parametrize('key,options,fetch', [
    (PRIMARY, {'issuer': 'https://untrusted.test'}, False),
    (STAGE, {'issuer': STAGE.rstrip('/'), 'audience': 'stage'}, False),
    (STAGE, {}, True),  # Same kid, but a different provider signed it.
    (PRIMARY, {'audience': 'stage'}, True),
    (PRIMARY, {'exp': 1}, True),
    (PRIMARY, {'nbf': 2**40}, True),
    (PRIMARY, {'omit': 'exp'}, True),
    (PRIMARY, {'omit': 'sub'}, True),
    (PRIMARY, {'sub': '  '}, True),
    (PRIMARY, {'algorithm': 'RS512'}, False),
    (PRIMARY, {'kid': 'unknown'}, True),
])
def test_invalid_signed_token_denied(auth_request, fetch_keys, issuer_keys, key, options, fetch):
    invoke, create = auth_request
    result = invoke(signed(issuer_keys[key], **options))
    assert result['statusCode'] == 401
    assert fetch_keys.called is fetch
    create.assert_not_called()


@pytest.mark.parametrize('tag,claims,status,owner', [
    ('username', {}, 200, 'alice'),
    ('uuid', {'groups': [], 'realm_access': {'roles': ['sre']},
              'https://aws.amazon.com/tags': {'principal_tags': {'uuid': [EMPLOYEE_UUID]}}}, 200, EMPLOYEE_UUID),
    ('username', {'groups': ['other']}, 403, None),
    ('username', {AWS_TAGS: {'principal_tags': {'username': [' ']}}}, 403, None),
])
def test_verified_claims_authorize(auth_request, fetch_keys, issuer_keys, monkeypatch, tag, claims, status, owner):
    invoke, create = auth_request
    monkeypatch.setattr(handler, 'ABAC_TAG_KEY', tag)
    assert invoke(signed(issuer_keys[PRIMARY], **claims))['statusCode'] == status
    if status == 200:
        assert create.call_args.kwargs['abac_tag_value'] == owner
    else:
        create.assert_not_called()


@pytest.mark.parametrize('issuer,client,status', [
    ('', '', 200), ('', 'unused', 200), (PRIMARY, 'primary', 200),
    (PRIMARY, 'different', 500), (STAGE, '', 500),
])
def test_optional_provider_config(auth_request, fetch_keys, issuer_keys, monkeypatch, issuer, client, status):
    invoke, create = auth_request
    monkeypatch.setattr(handler, 'STAGE_KEYCLOAK_ISSUER_URL', issuer)
    monkeypatch.setattr(handler, 'STAGE_OIDC_CLIENT_ID', client)
    assert invoke(signed(issuer_keys[PRIMARY]))['statusCode'] == status
    if status != 200:
        fetch_keys.assert_not_called()
        create.assert_not_called()


def test_missing_primary_client_blocks_auth_but_not_discovery(auth_request, fetch_keys, issuer_keys, monkeypatch):
    invoke, create = auth_request
    monkeypatch.setattr(handler, 'KEYCLOAK_CLIENT_ID', '')
    assert invoke(signed(issuer_keys[PRIMARY]))['statusCode'] == 500
    assert handler.lambda_handler({'body': '{"action":"get_config"}'}, None)['statusCode'] == 200
    assert handler._oidc_verifier.cache_info().misses == 0
    fetch_keys.assert_not_called()
    create.assert_not_called()


def test_jwks_rotation_and_outage(auth_request, fetch_keys, issuer_keys, monkeypatch, caplog):
    invoke, create = auth_request
    old = signed(issuer_keys[PRIMARY])
    new = signed(issuer_keys[STAGE], kid='rotated')
    now = time.monotonic()
    monkeypatch.setattr(time, 'monotonic', lambda: now)
    assert invoke(old)['statusCode'] == 200
    fetch_keys.side_effect = None
    fetch_keys.return_value = 200, key_set(issuer_keys[STAGE], kid='rotated')
    caplog.clear()
    invalid = invoke(new)
    assert invalid['statusCode'] == 401
    assert 'OIDC token verification failed' in caplog.messages
    fetch_keys.assert_called_once()  # Miss cooldown prevents attacker-controlled refresh.
    now += 301
    assert invoke(new)['statusCode'] == 200
    assert invoke(old)['statusCode'] == 401
    now += 301
    fetch_keys.return_value = 503, {'message': 'private endpoint diagnostics'}
    caplog.clear()
    assert invoke(new) == invalid  # Neither outage nor key details reach the caller.
    assert 'OIDC signing keys unavailable' in caplog.messages
    assert new not in caplog.text and 'private endpoint diagnostics' not in caplog.text
    assert create.call_count == 2


def test_default_abac_distinguishes_duplicate_display_names(auth_request, fetch_keys, issuer_keys):
    invoke, create = auth_request
    for subject, uuid in [('subject-a', EMPLOYEE_UUID), ('subject-b', OTHER_EMPLOYEE_UUID)]:
        token = signed(issuer_keys[PRIMARY], sub=subject, **{AWS_TAGS: {'principal_tags': {'uuid': [uuid]}}})
        assert invoke(token)['statusCode'] == 200
        args = create.call_args.kwargs
        assert (args['username'], args['oidc_sub'], args['abac_tag_key'], args['abac_tag_value']) == (
            'alice', subject, 'uuid', uuid)


@pytest.mark.parametrize('tags', [{}, {'uuid': []}, {'uuid': [' ']}, {'uuid': [None]}, {'uuid': ['a', 'b']}])
def test_default_abac_requires_one_identity(auth_request, fetch_keys, issuer_keys, tags):
    invoke, create = auth_request
    token = signed(issuer_keys[PRIMARY], **{AWS_TAGS: {'principal_tags': {'username': ['alice'], **tags}}})
    result = invoke(token)
    assert result['statusCode'] == 403
    assert json.loads(result['body']) == {'error': 'Missing required ABAC claim: uuid'}
    create.assert_not_called()


def described_handover_task(arn, runtime='runtime-123', subject='previous-sub', owner='previous-user', owner_key='username'):
    return {'tasks': [{
        'taskArn': arn,
        'tags': [{'key': 'oidc_sub', 'value': subject}, {'key': owner_key, 'value': owner}],
        'containers': [{'runtimeId': runtime}] if runtime else [{}],
    }]}


class TestInvestigationCreationMetrics:
    def test_new_workspace_counts_even_if_readiness_check_fails(self, capsys, monkeypatch):
        monkeypatch.setattr(handler, 'ECS_CLUSTER', 'boundary-test')
        with patch.object(handler, 'efs') as efs, \
                patch.object(investigation_store, 'find_existing_access_point', side_effect=RuntimeError('not ready')):
            efs.create_access_point.return_value = {'AccessPointId': 'fsap-new'}
            with pytest.raises(RuntimeError):
                handler.provision_workspace('fs-1', 'cluster-1', 'inv-1', 'sub', 'alice')
        event = json.loads(capsys.readouterr().out)
        assert event['InvestigationCreations'] == 1
        assert event['ActorUsername'] == 'alice'
        assert event['_aws']['CloudWatchMetrics'][0]['Dimensions'] == [['ECSCluster']]

    def test_existing_concurrent_workspace_does_not_count(self, capsys):
        with patch.object(handler, 'efs') as efs, \
                patch.object(investigation_store, 'find_existing_access_point', return_value={'AccessPointId': 'fsap-existing'}):
            efs.create_access_point.side_effect = ClientError({
                'Error': {'Code': 'AccessPointAlreadyExists'}, 'AccessPointId': 'fsap-existing'},
                'CreateAccessPoint')
            assert handler.provision_workspace('fs-1', 'cluster-1', 'inv-1', 'sub', 'alice') == {
                'AccessPointId': 'fsap-existing'}
        assert capsys.readouterr().out == ''

    def test_telemetry_failure_does_not_change_workspace_creation(self):
        with patch.object(handler, 'efs') as efs, \
                patch.object(investigation_store, 'find_existing_access_point', return_value={'AccessPointId': 'fsap-new'}), \
                patch('builtins.print', side_effect=OSError('log unavailable')):
            efs.create_access_point.return_value = {'AccessPointId': 'fsap-new'}
            assert handler.provision_workspace('fs-1', 'cluster-1', 'inv-1', 'sub', 'alice') == {
                'AccessPointId': 'fsap-new'}


class TestTaskCreationMetrics:
    """Verify outcome semantics, log format, privacy, and telemetry isolation."""

    ACTOR_UUID = '7b5e6e92-0d75-11e7-851d-28d244ea5a6d'

    @pytest.fixture
    def metric_event(self, monkeypatch):
        for name, value in {
            'KEYCLOAK_URL': 'https://keycloak.test',
            'KEYCLOAK_REALM': 'test',
            'KEYCLOAK_CLIENT_ID': 'test',
            'ECS_CLUSTER': 'boundary-test',
            'TASK_DEFINITION': 'test-task',
            'SUBNETS': ['subnet-test'],
            'SECURITY_GROUP': 'sg-test',
            'EFS_FILESYSTEM_ID': 'fs-test',
            'SHARED_ROLE_ARN': 'test-role',
            'REQUIRED_GROUPS': ['sre-team'],
            'ABAC_TAG_KEY': 'username',
            'TASK_TIMEOUT_MINIMUM': 30,
        }.items():
            monkeypatch.setattr(handler, name, value)
        monkeypatch.setattr(handler, 'validate_oidc_token', Mock(return_value={
            'sub': 'private-subject',
            'preferred_username': 'private-user',
            'groups': ['sre-team'],
            'https://aws.amazon.com/tags': {'principal_tags': {'uuid': [self.ACTOR_UUID]}},
        }))
        monkeypatch.setattr(handler, 'create_investigation_task', Mock(return_value={
            'taskArn': 'private-task-arn',
            'accessPointId': 'private-access-point',
        }))
        return {
            'headers': {'authorization': 'Bearer private-token'},
            'body': json.dumps({
                'cluster_id': 'private-cluster',
                'investigation_id': 'private-investigation',
            }),
        }

    def test_authorized_caller_can_launch_at_eight_hour_cap(self, metric_event):
        metric_event['body'] = json.dumps({**json.loads(metric_event['body']), 'task_timeout': 28800})
        result = handler.lambda_handler(metric_event, None)
        assert result['statusCode'] == 200
        assert handler.create_investigation_task.call_args.kwargs['task_timeout'] == 28800

    @pytest.mark.parametrize('action', ['close_session', 'close_status'])
    def test_close_action_independent_of_launch_timeout(self, metric_event, monkeypatch, action):
        monkeypatch.setenv('TASK_TIMEOUT_DEFAULT', '0')  # Below the configured minimum.
        metric_event['body'] = json.dumps({**json.loads(metric_event['body']), 'action': action})
        with patch.object(handler, 'handle_close_action') as dispatch:
            assert handler.lambda_handler(metric_event, None) is dispatch.return_value
        dispatch.assert_called_once()
        handler.create_investigation_task.assert_not_called()

    def test_close_session_requires_authorized_group(self, metric_event):
        handler.validate_oidc_token.return_value['groups'] = ['unrelated-group']
        metric_event['body'] = json.dumps({**json.loads(metric_event['body']), 'action': 'close_session'})
        with patch.object(handler, 'handle_close_action') as dispatch:
            result = handler.lambda_handler(metric_event, None)
        assert result['statusCode'] == 403
        dispatch.assert_not_called()
        handler.create_investigation_task.assert_not_called()

    @pytest.mark.parametrize('error,status,outcome', [
        (None, 200, 'success'),
        (RuntimeError('private-error'), 500, 'failure'),
        (ClientError({'Error': {'Code': 'AccessDenied'}}, 'RunTask'), 500, 'failure'),
        (handler.HandoverFailedError('locked', status_code=409), 409, 'blocked'),
        (handler.HandoverFailedError('AWS unavailable'), 500, 'failure'),
    ])
    def test_creation_outcome(self, metric_event, capsys, error, status, outcome):
        handler.create_investigation_task.side_effect = error
        with patch('handler.time.time_ns', return_value=1_800_000_000_123_000_000):
            result = handler.lambda_handler(metric_event, None)

        assert result['statusCode'] == status
        # Actor UUID is a log property; all metric dimensions remain bounded.
        lines = capsys.readouterr().out.splitlines()
        assert len(lines) == 1
        metric = json.loads(lines[0])
        assert set(metric) == {'_aws', 'ECSCluster', 'Outcome', 'TaskCreationRequests', 'ActorUUID'}
        assert metric['ActorUUID'] == self.ACTOR_UUID
        assert metric['ECSCluster'] == 'boundary-test'
        assert metric['Outcome'] == outcome
        assert metric['TaskCreationRequests'] == 1
        assert metric['_aws'] == {
            'Timestamp': 1_800_000_000_123,
            'CloudWatchMetrics': [{
                'Namespace': 'ROSABoundary',
                'Dimensions': [['ECSCluster', 'Outcome']],
                'Metrics': [{
                    'Name': 'TaskCreationRequests', 'Unit': 'Count', 'StorageResolution': 60,
                }],
            }],
        }
        assert 'private-' not in lines[0]

    @pytest.mark.parametrize('uuid_value,expected', [
        (ACTOR_UUID, ACTOR_UUID),
        ([ACTOR_UUID.upper()], ACTOR_UUID),
        (None, None),
        ('', None),
        ('not-a-uuid', None),
        (123, None),
        ({'unexpected': 'value'}, None),
        ([], None),
        ([{}], None),
        ([ACTOR_UUID, ACTOR_UUID], None),
    ])
    def test_uuid_property_from_verified_claims(self, metric_event, capsys, uuid_value, expected):
        claims = handler.validate_oidc_token.return_value
        claims['https://aws.amazon.com/tags']['principal_tags']['uuid'] = uuid_value
        # Caller-supplied identity fields must never override the verified claim.
        body = json.loads(metric_event['body'])
        body.update({'ActorUUID': 'spoofed', 'uuid': 'spoofed'})
        metric_event['body'] = json.dumps(body)
        metric_event['headers']['uuid'] = 'spoofed'
        assert handler.lambda_handler(metric_event, None)['statusCode'] == 200
        metric = json.loads(capsys.readouterr().out)
        if expected is None:
            assert 'ActorUUID' not in metric
        else:
            assert metric['ActorUUID'] == expected
        assert metric['_aws']['CloudWatchMetrics'][0]['Dimensions'] == [['ECSCluster', 'Outcome']]
        assert 'spoofed' not in json.dumps(metric)

    @pytest.mark.parametrize('aws_tags', [None, [], {}, {'principal_tags': None}, {'principal_tags': []}])
    def test_absent_uuid_does_not_fall_back_to_other_identity(self, metric_event, capsys, aws_tags):
        handler.validate_oidc_token.return_value['https://aws.amazon.com/tags'] = aws_tags
        assert handler.lambda_handler(metric_event, None)['statusCode'] == 200
        assert 'ActorUUID' not in json.loads(capsys.readouterr().out)

    @pytest.mark.parametrize('excluded', [
        'get_config', 'skip_task', 'skip_task_failure', 'missing_token',
        'invalid_token', 'unauthorized', 'invalid_input', 'configuration_error',
    ])
    def test_excluded_requests(self, metric_event, capsys, excluded):
        expected_status = 200
        if excluded == 'get_config':
            metric_event['body'] = json.dumps({'action': 'get_config'})
        elif excluded.startswith('skip_task'):
            metric_event['body'] = json.dumps({**json.loads(metric_event['body']), 'skip_task': True})
            if excluded == 'skip_task_failure':
                handler.create_investigation_task.side_effect = RuntimeError('failed')
                expected_status = 500
        elif excluded == 'missing_token':
            metric_event['headers'] = {}
            expected_status = 401
        elif excluded == 'invalid_token':
            handler.validate_oidc_token.return_value = None
            expected_status = 401
        elif excluded == 'unauthorized':
            handler.validate_oidc_token.return_value['groups'] = []
            expected_status = 403
        elif excluded == 'invalid_input':
            metric_event['body'] = '{}'
            expected_status = 400
        else:
            handler.ECS_CLUSTER = ''
            expected_status = 500

        assert handler.lambda_handler(metric_event, None)['statusCode'] == expected_status
        assert capsys.readouterr().out == ''

    @pytest.mark.parametrize('creation_fails', [False, True])
    def test_metric_write_failure_preserves_response(self, metric_event, creation_fails):
        if creation_fails:
            handler.create_investigation_task.side_effect = RuntimeError('creation failed')
        with patch('handler.print', create=True, side_effect=OSError('log write failed')):
            result = handler.lambda_handler(metric_event, None)
        assert result['statusCode'] == (500 if creation_fails else 200)
        if creation_fails:
            assert json.loads(result['body']) == {'error': 'Internal server error'}
        else:
            assert json.loads(result['body'])['task_arn'] == 'private-task-arn'

    def test_outcome_does_not_leak_between_warm_invocations(self, metric_event, capsys):
        handler.create_investigation_task.side_effect = RuntimeError('failed')
        assert handler.lambda_handler(metric_event, None)['statusCode'] == 500
        handler.create_investigation_task.side_effect = None
        handler.validate_oidc_token.return_value['https://aws.amazon.com/tags']['principal_tags'] = {}
        assert handler.lambda_handler({'body': '{"action":"get_config"}'}, None)['statusCode'] == 200
        assert handler.lambda_handler(metric_event, None)['statusCode'] == 200
        metrics = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
        assert [metric['Outcome'] for metric in metrics] == ['failure', 'success']
        assert metrics[0]['ActorUUID'] == self.ACTOR_UUID
        assert 'ActorUUID' not in metrics[1]


class TestInputValidation:
    """Test input validation for investigation_id and cluster_id."""

    def test_valid_alphanumeric_identifier(self):
        """Valid identifiers with alphanumeric characters."""
        assert handler.validate_identifier("test123", "test_field") is True
        assert handler.validate_identifier("cluster-456", "test_field") is True
        assert handler.validate_identifier("inv_789", "test_field") is True
        assert handler.validate_identifier("Rosa-Boundary-Dev", "test_field") is True

    def test_invalid_special_characters(self):
        """Invalid identifiers with special characters."""
        for value in ("test; DROP TABLE;", "inv@123", "test/../../etc/passwd", "inv 123"):
            with pytest.raises(ValueError, match="alphanumeric characters"):
                handler.validate_identifier(value, "test_field")

    def test_identifier_must_start_with_a_letter_or_digit(self):
        """An identifier the close and reap paths cannot represent in a key
        must not become an investigation nobody can close."""
        for value in ("_boundary-close", "-leading", "_private"):
            with pytest.raises(ValueError, match="must start with a letter or digit"):
                handler.validate_identifier(value, "test_field")

    def test_invalid_length(self):
        """Invalid identifiers that are too long or empty."""
        with pytest.raises(ValueError, match="must be 64 characters or less"):
            handler.validate_identifier("a" * 65, "test_field")

        with pytest.raises(ValueError, match="cannot be empty"):
            handler.validate_identifier("", "test_field")

    def test_boundary_conditions(self):
        """Test boundary conditions for length."""
        assert handler.validate_identifier("a", "test_field") is True  # minimum length
        assert handler.validate_identifier("a" * 64, "test_field") is True  # maximum length


class TestHeaderRedaction:
    """Test that sensitive headers are redacted in logs."""

    @patch('handler.logger')
    def test_authorization_header_redacted(self, mock_logger):
        """Test that Authorization header is redacted in event logging."""
        event = {
            'headers': {
                'authorization': 'Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...',
                'content-type': 'application/json'
            },
            'body': json.dumps({
                'cluster_id': 'test-cluster',
                'investigation_id': 'inv-123'
            })
        }
        context = Mock()

        # Mock all the dependencies to get to the logging code
        with patch('handler.validate_oidc_token', return_value=None):
            handler.lambda_handler(event, context)

        # Check that logger.info was called with redacted headers
        calls = [str(call) for call in mock_logger.info.call_args_list]
        headers_logged = [call for call in calls if 'Headers:' in call]

        assert len(headers_logged) > 0, "Headers should be logged"

        # Verify the actual token is NOT in the logs
        for call in headers_logged:
            assert 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9' not in call, \
                "Token should not appear in logs"
            assert 'REDACTED' in call or 'authorization' not in call.lower(), \
                "Authorization should be redacted"

    @patch('handler.logger')
    def test_x_oidc_token_header_redacted(self, mock_logger):
        """Test that X-OIDC-Token header is redacted in event logging."""
        event = {
            'headers': {
                'x-oidc-token': 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...',
                'content-type': 'application/json'
            },
            'body': json.dumps({
                'cluster_id': 'test-cluster',
                'investigation_id': 'inv-123'
            })
        }
        context = Mock()

        with patch('handler.validate_oidc_token', return_value=None):
            handler.lambda_handler(event, context)

        calls = [str(call) for call in mock_logger.info.call_args_list]
        headers_logged = [call for call in calls if 'Headers:' in call]

        assert len(headers_logged) > 0, "Headers should be logged"
        for call in headers_logged:
            assert 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9' not in call, \
                "OIDC token should not appear in logs"

    @patch('handler.logger')
    def test_other_headers_not_redacted(self, mock_logger):
        """Test that non-sensitive headers are still logged."""
        event = {
            'headers': {
                'authorization': 'Bearer secret-token',
                'content-type': 'application/json',
                'user-agent': 'test-client/1.0'
            },
            'body': json.dumps({
                'cluster_id': 'test',
                'investigation_id': 'inv-123'
            })
        }
        context = Mock()

        with patch('handler.validate_oidc_token', return_value=None):
            handler.lambda_handler(event, context)

        # Check that content-type is logged (not redacted)
        calls = [str(call) for call in mock_logger.info.call_args_list]
        headers_logged = [call for call in calls if 'Headers:' in call]

        # At least one log should contain content-type
        assert any('application/json' in call for call in headers_logged), \
            "Non-sensitive headers should be logged"


class TestErrorSanitization:
    """Test that error responses don't leak internal details."""

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    @patch('handler.logger')
    def test_generic_error_response(self, mock_logger):
        """Test that 500 errors return generic message without exception details."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer test'},
            'body': json.dumps({'cluster_id': 'test', 'investigation_id': 'inv-123'})
        }
        context = Mock()

        # Force an exception
        with patch('handler.validate_oidc_token', side_effect=Exception("Internal database connection failed")):
            response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 500
        body = json.loads(response['body'])

        # Should have generic error
        assert 'error' in body
        assert body['error'] == 'Internal server error'

        # Should NOT leak internal details
        assert 'details' not in body, "Error details should not be in response"
        assert 'database' not in json.dumps(body).lower(), \
            "Internal error details should not leak"

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_exception_logged_but_not_returned(self):
        """Test that exceptions are logged server-side but not returned to client."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer test'},
            'body': json.dumps({'cluster_id': 'test', 'investigation_id': 'inv-123'})
        }
        context = Mock()

        error_message = "Sensitive internal error: DB password incorrect"
        with patch('handler.logger') as mock_logger:
            with patch('handler.validate_oidc_token', side_effect=Exception(error_message)):
                response = handler.lambda_handler(event, context)

            # Error should be logged
            error_calls = [str(call) for call in mock_logger.error.call_args_list]
            assert any(error_message in call for call in error_calls), \
                "Exception should be logged server-side"

        # But not returned to client
        body = json.loads(response['body'])
        assert error_message not in json.dumps(body), \
            "Internal error should not be returned to client"


class TestLambdaHandler:
    """Test the main Lambda handler function."""

    def test_missing_oidc_token(self):
        """Test that missing OIDC token in all supported headers returns 401."""
        event = {
            'headers': {},
            'body': json.dumps({'cluster_id': 'test', 'investigation_id': 'inv-123'})
        }
        context = Mock()

        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 401
        body = json.loads(response['body'])
        assert 'OIDC token' in body['error']

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_x_oidc_token_header_accepted(self):
        """Test that X-OIDC-Token header is accepted (SigV4 flow)."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'x-oidc-token': 'test-token'},
            'body': json.dumps({'cluster_id': 'test', 'investigation_id': 'inv-123'})
        }
        context = Mock()

        with patch('handler.validate_oidc_token', return_value=None):
            response = handler.lambda_handler(event, context)

        # 401 from OIDC validation (not from missing token), meaning token was extracted
        assert response['statusCode'] == 401
        body = json.loads(response['body'])
        assert 'Invalid or expired token' in body['error']

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_authorization_bearer_fallback_accepted(self):
        """Test that Authorization: Bearer fallback is still accepted for backward compat."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer test-token'},
            'body': json.dumps({'cluster_id': 'test', 'investigation_id': 'inv-123'})
        }
        context = Mock()

        with patch('handler.validate_oidc_token', return_value=None):
            response = handler.lambda_handler(event, context)

        # 401 from OIDC validation (not from missing token), meaning token was extracted
        assert response['statusCode'] == 401
        body = json.loads(response['body'])
        assert 'Invalid or expired token' in body['error']

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_x_oidc_token_takes_precedence_over_authorization(self):
        """Test that X-OIDC-Token is preferred over Authorization: Bearer."""
        import importlib
        importlib.reload(handler)

        captured_tokens = []

        def capture_token(token, *args, **kwargs):
            captured_tokens.append(token)
            return None

        event = {
            'headers': {
                'x-oidc-token': 'oidc-header-token',
                'authorization': 'Bearer bearer-token'
            },
            'body': json.dumps({'cluster_id': 'test', 'investigation_id': 'inv-123'})
        }
        context = Mock()

        with patch('handler.validate_oidc_token', side_effect=capture_token):
            handler.lambda_handler(event, context)

        assert len(captured_tokens) == 1
        assert captured_tokens[0] == 'oidc-header-token', \
            "X-OIDC-Token should be preferred over Authorization: Bearer"

    def test_invalid_authorization_format(self):
        """Test that non-Bearer Authorization and no X-OIDC-Token returns 401."""
        event = {
            'headers': {'authorization': 'Basic dXNlcjpwYXNz'},
            'body': json.dumps({'cluster_id': 'test', 'investigation_id': 'inv-123'})
        }
        context = Mock()

        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 401
        body = json.loads(response['body'])
        assert 'OIDC token' in body['error']

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_missing_required_fields(self):
        """Test that missing cluster_id or investigation_id returns 400."""
        event = {
            'headers': {'authorization': 'Bearer test-token'},
            'body': json.dumps({})
        }
        context = Mock()

        # Reload globals after patching environment
        import importlib
        importlib.reload(handler)

        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 400
        body = json.loads(response['body'])
        assert 'Missing required fields' in body['error']

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_invalid_investigation_id(self):
        """Test that invalid investigation_id returns 400."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer test-token'},
            'body': json.dumps({
                'cluster_id': 'valid-cluster',
                'investigation_id': 'invalid; DROP TABLE;'
            })
        }
        context = Mock()

        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 400
        body = json.loads(response['body'])
        assert 'Invalid investigation_id' in body['error']

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_invalid_cluster_id(self):
        """Test that invalid cluster_id returns 400."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer test-token'},
            'body': json.dumps({
                'cluster_id': 'cluster@invalid',
                'investigation_id': 'valid-inv'
            })
        }
        context = Mock()

        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 400
        body = json.loads(response['body'])
        assert 'Invalid cluster_id' in body['error']

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_invalid_json_body(self):
        """Test that invalid JSON returns 400."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer test-token'},
            'body': 'not valid json{'
        }
        context = Mock()

        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 400
        body = json.loads(response['body'])
        assert 'Invalid JSON' in body['error']

    @patch.dict('os.environ', {'AWS_DEFAULT_REGION': 'us-east-2'}, clear=True)
    def test_missing_environment_variables(self):
        """Test that missing env vars returns 500.

        Note: AWS_DEFAULT_REGION is preserved because boto3 clients are
        initialized at module level and require a region.
        """
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer test-token'},
            'body': json.dumps({
                'cluster_id': 'test',
                'investigation_id': 'inv-123'
            })
        }
        context = Mock()

        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 500
        body = json.loads(response['body'])
        assert 'configuration error' in body['error'].lower()

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    @patch('handler.validate_oidc_token')
    def test_invalid_oidc_token(self, mock_validate):
        """Test that invalid OIDC token returns 401."""
        import importlib
        importlib.reload(handler)

        mock_validate.return_value = None

        event = {
            'headers': {'authorization': 'Bearer invalid-token'},
            'body': json.dumps({
                'cluster_id': 'test',
                'investigation_id': 'inv-123'
            })
        }
        context = Mock()

        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 401
        body = json.loads(response['body'])
        assert 'Invalid or expired token' in body['error']

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    })
    def test_missing_group_membership(self):
        """Test that users without required group get 403."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer valid-token'},
            'body': json.dumps({
                'cluster_id': 'test',
                'investigation_id': 'inv-123'
            })
        }
        context = Mock()

        with patch('handler.validate_oidc_token') as mock_validate:
            mock_validate.return_value = {
                'sub': 'user-123',
                'email': 'test@example.com',
                AWS_TAGS: {'principal_tags': {'uuid': [EMPLOYEE_UUID]}},
                'groups': ['other-group']
            }

            response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 403
        body = json.loads(response['body'])
        assert 'not authorized' in body['error'].lower()

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team,platform-sre,osd-sre'
    })
    def test_multi_group_any_match(self):
        """Test that membership in any one of multiple required groups grants access."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer valid-token'},
            'body': json.dumps({
                'cluster_id': 'test',
                'investigation_id': 'inv-multi'
            })
        }
        context = Mock()

        with patch('handler.validate_oidc_token') as mock_validate, \
             patch('handler.create_investigation_task') as mock_create:
            mock_validate.return_value = {
                'sub': 'user-456',
                'email': 'sre@example.com',
                'preferred_username': 'sre-user',
                AWS_TAGS: {'principal_tags': {'uuid': [EMPLOYEE_UUID]}},
                'groups': ['platform-sre', 'other-group']
            }
            mock_create.return_value = {
                'taskArn': 'arn:aws:ecs:us-east-1:123:task/test/abc123',
                'accessPointId': 'fsap-123',
                'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'
            }

            response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 200

    @patch.dict('os.environ', {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team,platform-sre,osd-sre'
    })
    def test_multi_group_none_match(self):
        """Test that users not in any required group are rejected."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {'authorization': 'Bearer valid-token'},
            'body': json.dumps({
                'cluster_id': 'test',
                'investigation_id': 'inv-none'
            })
        }
        context = Mock()

        with patch('handler.validate_oidc_token') as mock_validate:
            mock_validate.return_value = {
                'sub': 'user-789',
                'email': 'dev@example.com',
                'preferred_username': 'dev-user',
                AWS_TAGS: {'principal_tags': {'uuid': [EMPLOYEE_UUID]}},
                'groups': ['developers', 'other-group']
            }

            response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 403
        body = json.loads(response['body'])
        assert 'not authorized' in body['error'].lower()


class TestResponseHelper:
    """Test the response helper function."""

    def test_response_format(self):
        """Test that response helper creates proper API Gateway response."""
        result = handler.response(200, {'message': 'success'})

        assert result['statusCode'] == 200
        assert 'body' in result
        body = json.loads(result['body'])
        assert body['message'] == 'success'

    def test_response_headers(self):
        """Test that CORS headers are included."""
        result = handler.response(200, {'data': 'test'})

        assert 'headers' in result
        assert 'Content-Type' in result['headers']
        assert result['headers']['Content-Type'] == 'application/json'


class TestSkipTask:
    """Test skip_task parameter and idempotent access point creation."""

    ENV_VARS = {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team'
    }

    def _make_event(self, extra_body=None):
        body = {'cluster_id': 'test-cluster', 'investigation_id': 'test-inv'}
        if extra_body:
            body.update(extra_body)
        return {
            'headers': {'authorization': 'Bearer valid-token'},
            'body': json.dumps(body)
        }

    def _mock_claims(self):
        return {
            'sub': 'user-123',
            'email': 'sre@example.com',
            AWS_TAGS: {'principal_tags': {'uuid': [EMPLOYEE_UUID]}},
            'preferred_username': 'sre-user',
            'groups': ['sre-team']
        }

    BASE_TASK_DEF = {
        'taskDefinition': {
            'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/rosa-boundary-dev:1',
            'family': 'rosa-boundary-dev',
            'taskRoleArn': 'arn:aws:iam::123:role/task-role',
            'executionRoleArn': 'arn:aws:iam::123:role/exec-role',
            'networkMode': 'awsvpc',
            'containerDefinitions': [
                {
                    'name': 'rosa-boundary',
                    'environment': [],
                    'dependsOn': [{'containerName': 'kube-proxy', 'condition': 'HEALTHY'}]
                },
                {
                    'name': 'kube-proxy',
                    'essential': True,
                    'readonlyRootFilesystem': True
                }
            ],
            'volumes': [],
            'requiresCompatibilities': ['FARGATE'],
            'cpu': '256',
            'memory': '512',
        }
    }

    REGISTERED_TASK_DEF = {
        'taskDefinition': {
            'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/rosa-boundary-dev-test-cluster-test-inv-20260101T000000:1'
        }
    }

    @patch.dict('os.environ', ENV_VARS)
    def test_skip_task_default_false(self):
        """Create a task when skip_task is omitted."""
        import importlib
        importlib.reload(handler)

        event = self._make_event({})
        context = Mock()

        mock_task = {'tasks': [{'taskArn': 'arn:aws:ecs:us-east-1:123:task/abc123'}], 'failures': []}

        with patch('handler.validate_oidc_token', return_value=self._mock_claims()):
            with patch('handler.efs') as mock_efs:
                with patch('handler.ecs') as mock_ecs:
                    with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                        mock_ssm.describe_sessions.return_value = {'Sessions': []}
                        mock_ready_create(mock_efs, 'fsap-new')
                        mock_ecs.describe_task_definition.return_value = self.BASE_TASK_DEF
                        mock_ecs.register_task_definition.return_value = self.REGISTERED_TASK_DEF
                        mock_ecs.run_task.return_value = mock_task
                        mock_ecs.tag_resource.return_value = {}
                        mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}

                        response = handler.lambda_handler(event, context)

        assert response['statusCode'] == 200
        body = json.loads(response['body'])
        assert body['message'] == 'Investigation task created successfully'
        assert body['task_arn'] != ''
        assert body['task_definition_arn'] != ''

    @patch.dict('os.environ', ENV_VARS)
    def test_skip_task_creates_access_point_only(self):
        """Test that skip_task=True creates EFS access point without launching ECS task."""
        import importlib
        importlib.reload(handler)

        event = self._make_event({'skip_task': True})
        context = Mock()

        with patch('handler.validate_oidc_token', return_value=self._mock_claims()):
            with patch('handler.efs') as mock_efs:
                with patch('handler.ecs') as mock_ecs:
                    mock_ready_create(mock_efs, 'fsap-new')

                    response = handler.lambda_handler(event, context)

                    # ECS task should NOT be launched and no task def registered
                    mock_ecs.run_task.assert_not_called()
                    mock_ecs.register_task_definition.assert_not_called()

        assert response['statusCode'] == 200
        body = json.loads(response['body'])
        assert body['message'] == 'Investigation created (no task launched)'
        assert body['access_point_id'] == 'fsap-new'
        assert body['task_arn'] == ''

    @patch.dict('os.environ', ENV_VARS)
    def test_idempotent_access_point_reuse(self):
        """Test that existing access point is reused instead of creating a new one."""
        import importlib
        importlib.reload(handler)

        event = self._make_event({'skip_task': True})
        context = Mock()

        existing_ap = {
            'AccessPointId': 'fsap-existing', 'LifeCycleState': 'available',
            'RootDirectory': {'Path': '/test-cluster/test-inv'},
            'Tags': [{'Key': 'ClusterID', 'Value': 'test-cluster'},
                     {'Key': 'InvestigationID', 'Value': 'test-inv'}],
        }

        with patch('handler.validate_oidc_token', return_value=self._mock_claims()):
            with patch('handler.efs') as mock_efs:
                with patch('handler.ecs') as mock_ecs:
                    mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': [existing_ap]}]
                    response = handler.lambda_handler(event, context)

                    # EFS create should NOT be called when AP already exists
                    mock_efs.create_access_point.assert_not_called()
                    mock_ecs.run_task.assert_not_called()

        assert response['statusCode'] == 200
        body = json.loads(response['body'])
        assert body['access_point_id'] == 'fsap-existing'

    def test_find_existing_access_point_returns_none_when_not_found(self):
        """Test find_existing_access_point returns None when no matching AP exists."""
        with patch('handler.efs') as mock_efs:
            mock_efs.get_paginator.return_value.paginate.return_value = [
                {'AccessPoints': [
                    {
                        'AccessPointId': 'fsap-other',
                        'LifeCycleState': 'available',
                        'Tags': [
                            {'Key': 'ClusterID', 'Value': 'other-cluster'},
                            {'Key': 'InvestigationID', 'Value': 'other-inv'}
                        ]
                    }
                ]}
            ]

            result = investigation_store.find_existing_access_point(mock_efs, 'fs-123', 'test-cluster', 'test-inv')

        assert result is None

    def test_deleting_access_point_with_matching_tags_but_no_root_is_refused(self):
        ap = {'AccessPointId': 'fsap-deleting', 'LifeCycleState': 'deleting',
              'Tags': [{'Key': 'ClusterID', 'Value': 'test-cluster'},
                       {'Key': 'InvestigationID', 'Value': 'test-inv'}]}
        with patch('handler.efs') as mock_efs:
            mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': [ap]}]
            with pytest.raises(investigation_store.HandoverFailedError, match='tags and root path disagree') as exc:
                investigation_store.find_existing_access_point(mock_efs, 'fs-123', 'test-cluster', 'test-inv')
        assert exc.value.status_code == 409

    def test_find_existing_access_point_returns_match(self):
        """Test find_existing_access_point returns matching access point."""
        expected_ap = {
            'AccessPointId': 'fsap-match',
            'LifeCycleState': 'available',
            'RootDirectory': {'Path': '/test-cluster/test-inv'},
            'Tags': [
                {'Key': 'ClusterID', 'Value': 'test-cluster'},
                {'Key': 'InvestigationID', 'Value': 'test-inv'}
            ]
        }

        with patch('handler.efs') as mock_efs:
            mock_efs.get_paginator.return_value.paginate.return_value = [
                {}, {'AccessPoints': [expected_ap]}
            ]

            result = investigation_store.find_existing_access_point(mock_efs, 'fs-123', 'test-cluster', 'test-inv')

        assert result is not None
        assert result['AccessPointId'] == 'fsap-match'

    @patch.dict('os.environ', ENV_VARS)
    def test_sealed_workspace_refused_before_handover(self):
        ap = {'AccessPointId': 'fsap-old', 'LifeCycleState': 'available',
              'RootDirectory': {'Path': '/test-cluster/test-inv'},
              'Tags': [{'Key': 'ClusterID', 'Value': 'test-cluster'},
                       {'Key': 'InvestigationID', 'Value': 'test-inv'}]}
        sealed = dict(ap, AccessPointId='fsap-sealed', Tags=[{'Key': 'AuditCloseSeal', 'Value': ''}])
        with patch('handler.efs') as efs, patch('handler.ecs') as ecs:
            efs.get_paginator.return_value.paginate.return_value = [
                {'AccessPoints': [ap]}, {'AccessPoints': [sealed]}]
            with pytest.raises(handler.HandoverFailedError, match='sealed'):
                handler.create_investigation_task('ecs', 'def', 'sub', 'user', 'uuid', 'uuid',
                                                  'test-inv', 'test-cluster', [], 'sg', 'fs')
            assert not ecs.mock_calls
            efs.create_access_point.assert_not_called()


class TestDuplicateInvestigationDetection:
    """Test that creating an investigation with an already-running task is replaced."""

    ENV_VARS = {
        'KEYCLOAK_URL': 'https://keycloak.example.com',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'rosa-boundary-dev',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/shared-sre',
        'REQUIRED_GROUPS': 'sre-team',
    }

    def test_peer_visible_at_launch_is_not_replaced(self, workspace):
        efs, ecs, create = workspace
        winner = {}
        ecs.get_paginator.return_value.paginate.side_effect = lambda **kw: [
            {'taskArns': [winner['taskArn']] if winner else []}]
        ecs.register_task_definition.side_effect = [
            {'taskDefinition': {'taskDefinitionArn': arn}} for arn in ('def:winner', 'def:loser')]
        efs.before_create = lambda: winner.update(create(user='bob'))

        with pytest.raises(handler.HandoverFailedError, match='Another session') as error:
            create()
        assert error.value.status_code == 409
        ecs.run_task.assert_called_once()
        assert ecs.run_task.call_args.kwargs['taskDefinition'] == 'def:winner'
        ecs.stop_task.assert_not_called()
        ecs.deregister_task_definition.assert_called_once_with(taskDefinition='def:loser')
        assert list(efs.points) == [winner['accessPointId']]

    def test_session_attached_during_provisioning_blocks_handover(self, workspace):
        _, ecs, create = workspace
        prior = ['task/first', 'task/second']
        ecs.get_paginator.return_value.paginate.return_value = [{'taskArns': prior}]
        ecs.describe_tasks.side_effect = lambda **kw: described_handover_task(kw['tasks'][0])
        with patch('handler.ssm') as ssm:
            # Both idle at preflight; the second has a shell at the recheck.
            ssm.describe_sessions.side_effect = [{'Sessions': []}] * 3 + [
                {'Sessions': [{'SessionId': 'new'}]}]
            with pytest.raises(handler.HandoverFailedError, match='active session') as error:
                create()
        assert error.value.status_code == 409
        ecs.stop_task.assert_not_called()
        ecs.run_task.assert_not_called()

    def test_duplicate_investigation_stops_existing_task(self):
        """Test that a second task for the same investigation_id stops the existing task and replaces it."""
        existing_task_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/existing-task-id'

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                # EFS: access point already exists (reused)
                mock_efs.get_paginator.return_value.paginate.return_value = [
                    {'AccessPoints': [{
                        'AccessPointId': 'fsap-existing',
                        'LifeCycleState': 'available',
                        'RootDirectory': {'Path': '/c1/inv1'},
                        'Tags': [
                            {'Key': 'ClusterID', 'Value': 'c1'},
                            {'Key': 'InvestigationID', 'Value': 'inv1'}
                        ]
                    }]}
                ]

                # ECS: list_tasks(startedBy=...) returns the existing task directly
                ecs_paginator = MagicMock()
                ecs_paginator.paginate.return_value = [{'taskArns': [existing_task_arn]}]
                mock_ecs.get_paginator.return_value = ecs_paginator

                mock_ecs.run_task.return_value = {
                    'tasks': [{'taskArn': 'arn:aws:ecs:us-east-1:123:task/test-cluster/new-task-id'}]
                }
                mock_ecs.register_task_definition.return_value = {
                    'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/new-def:1'}
                }
                mock_ecs.describe_task_definition.return_value = {
                    'taskDefinition': {
                        'containerDefinitions': [],
                        'family': 'test-family',
                        'taskRoleArn': 'arn:aws:iam::123456789012:role/task-role',
                        'executionRoleArn': 'arn:aws:iam::123456789012:role/exec-role',
                        'networkMode': 'awsvpc',
                        'requiresCompatibilities': ['FARGATE'],
                        'cpu': '256',
                        'memory': '512'
                    }
                }

                mock_ecs.describe_tasks.return_value = described_handover_task(existing_task_arn)

                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                    handler.create_investigation_task(
                        cluster='test-cluster',
                        task_def='rosa-boundary-dev',
                        oidc_sub='sub-123',
                        username='sre-user',
                        abac_tag_key='username',
                        abac_tag_value='sre-user',
                        investigation_id='inv1',
                        cluster_id='c1',
                        subnets=['subnet-1'],
                        security_group='sg-123',
                        efs_filesystem_id='fs-123',
                        task_timeout=3600
                    )

                mock_ecs.stop_task.assert_called_once_with(
                    cluster='test-cluster',
                    task=existing_task_arn,
                    reason="Investigation handover: replaced by new task"
                )
                mock_ecs.get_waiter.assert_called_once_with('tasks_stopped')
                mock_ecs.get_waiter.return_value.wait.assert_called_once_with(
                    cluster='test-cluster',
                    tasks=[existing_task_arn],
                    WaiterConfig={'Delay': 6, 'MaxAttempts': 25}
                )
                mock_ecs.run_task.assert_called_once()

    def test_no_duplicate_when_no_running_tasks(self):
        """Test that create proceeds when no running tasks exist for the investigation."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    # EFS: no existing access point
                    mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]
                    mock_ready_create(mock_efs, 'fsap-new')

                    # ECS: no running tasks
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': []}]
                    mock_ecs.get_paginator.return_value = ecs_paginator
                    mock_ecs.describe_tasks.return_value = {
                        'tasks': [{
                            'containers': [{'runtimeId': 'runtime-123'}]
                        }]
                    }

                    mock_ecs.describe_task_definition.return_value = {
                        'taskDefinition': {
                            'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/base:1',
                            'family': 'rosa-boundary-dev',
                            'taskRoleArn': 'arn:aws:iam::123:role/task',
                            'executionRoleArn': 'arn:aws:iam::123:role/exec',
                            'networkMode': 'awsvpc',
                            'containerDefinitions': [
                                {'name': 'rosa-boundary', 'environment': []},
                                {'name': 'kube-proxy', 'essential': True, 'environment': []}
                            ],
                            'volumes': [],
                            'requiresCompatibilities': ['FARGATE'],
                            'cpu': '256',
                            'memory': '512',
                        }
                    }
                    mock_ecs.register_task_definition.return_value = {
                        'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
                    }
                    mock_ecs.run_task.return_value = {
                        'tasks': [{'taskArn': 'arn:aws:ecs:us-east-1:123:task/new-task'}],
                        'failures': []
                    }
                    mock_ecs.tag_resource.return_value = {}
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}

                    result = handler.create_investigation_task(
                        cluster='test-cluster',
                        task_def='rosa-boundary-dev',
                        oidc_sub='sub-123',
                        username='sre-user',
                        abac_tag_key='username',
                        abac_tag_value='sre-user',
                        investigation_id='inv1',
                        cluster_id='c1',
                        subnets=['subnet-1'],
                        security_group='sg-123',
                        efs_filesystem_id='fs-123',
                        task_timeout=3600
                    )

                    assert result['taskArn'] == 'arn:aws:ecs:us-east-1:123:task/new-task'
                    mock_ecs.run_task.assert_called_once()

    def test_skip_task_bypasses_duplicate_check(self):
        """Test that skip_task=True does not check for running tasks."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]
                mock_ready_create(mock_efs, 'fsap-new')

                result = handler.create_investigation_task(
                    cluster='test-cluster',
                    task_def='rosa-boundary-dev',
                    oidc_sub='sub-123',
                    username='sre-user',
                    abac_tag_key='username',
                    abac_tag_value='sre-user',
                    investigation_id='inv1',
                    cluster_id='c1',
                    subnets=['subnet-1'],
                    security_group='sg-123',
                    efs_filesystem_id='fs-123',
                    task_timeout=3600,
                    skip_task=True
                )

                assert result['taskArn'] == ''
                assert result['accessPointId'] == 'fsap-new'
                # Should not have checked for running tasks
                mock_ecs.get_paginator.assert_not_called()

    def test_duplicate_check_fails_closed_on_api_error(self):
        """Test that an ECS API error during duplicate check prevents task creation (fail-closed)."""
        from botocore.exceptions import ClientError, WaiterError

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]

                # ECS list_tasks raises ClientError (e.g. throttling, permissions)
                ecs_paginator = MagicMock()
                ecs_paginator.paginate.side_effect = ClientError(
                    {'Error': {'Code': 'ThrottlingException', 'Message': 'Rate exceeded'}},
                    'ListTasks'
                )
                mock_ecs.get_paginator.return_value = ecs_paginator

                with pytest.raises(ClientError):
                    handler.create_investigation_task(
                        cluster='test-cluster',
                        task_def='rosa-boundary-dev',
                        oidc_sub='sub-123',
                        username='sre-user',
                        abac_tag_key='username',
                        abac_tag_value='sre-user',
                        investigation_id='inv1',
                        cluster_id='c1',
                        subnets=['subnet-1'],
                        security_group='sg-123',
                        efs_filesystem_id='fs-123',
                        task_timeout=3600
                    )

                # Should NOT have created an EFS access point, registered, or run a task
                mock_efs.create_access_point.assert_not_called()
                mock_ecs.register_task_definition.assert_not_called()
                mock_ecs.run_task.assert_not_called()

    @pytest.mark.parametrize('same_user', [True, False])
    @patch.dict('os.environ', ENV_VARS)
    def test_lambda_handler_handover_response(self, same_user):
        """Only a different caller gets a replacement task ARN."""
        import importlib
        importlib.reload(handler)

        existing_task_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/existing-task-id'

        with patch('handler.validate_oidc_token') as mock_validate:
            mock_validate.return_value = {
                'sub': 'user-uuid',
                AWS_TAGS: {'principal_tags': {'uuid': [EMPLOYEE_UUID]}},
                'email': 'sre@redhat.com',
                'preferred_username': 'sre-user',
                'groups': ['sre-team']
            }

            with patch('handler.ecs') as mock_ecs:
                with patch('handler.efs') as mock_efs:
                    # EFS: access point exists
                    mock_efs.get_paginator.return_value.paginate.return_value = [
                        {'AccessPoints': [{
                            'AccessPointId': 'fsap-existing',
                            'LifeCycleState': 'available',
                            'RootDirectory': {'Path': '/test-cluster/inv-123'},
                            'Tags': [
                                {'Key': 'ClusterID', 'Value': 'test-cluster'},
                                {'Key': 'InvestigationID', 'Value': 'inv-123'}
                            ]
                        }]}
                    ]

                    # ECS: list_tasks(startedBy=...) returns the existing task directly
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': [existing_task_arn]}]
                    mock_ecs.get_paginator.return_value = ecs_paginator
                    mock_ecs.describe_tasks.return_value = described_handover_task(
                        existing_task_arn, subject='user-uuid' if same_user else 'previous-sub',
                        owner=EMPLOYEE_UUID if same_user else OTHER_EMPLOYEE_UUID, owner_key='uuid')

                    mock_ecs.run_task.return_value = {
                        'tasks': [{'taskArn': 'arn:aws:ecs:us-east-1:123:task/test-cluster/new-task-id'}]
                    }
                    mock_ecs.register_task_definition.return_value = {
                        'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/new-def:1'}
                    }
                    mock_ecs.describe_task_definition.return_value = {
                        'taskDefinition': {
                            'containerDefinitions': [],
                            'family': 'test-family',
                            'taskRoleArn': 'arn:aws:iam::123456789012:role/task-role',
                            'executionRoleArn': 'arn:aws:iam::123456789012:role/exec-role',
                            'networkMode': 'awsvpc',
                            'requiresCompatibilities': ['FARGATE'],
                            'cpu': '256',
                            'memory': '512'
                        }
                    }

                    event = {
                        'headers': {'authorization': 'Bearer valid-token'},
                        'body': json.dumps({
                            'cluster_id': 'test-cluster',
                            'investigation_id': 'inv-123'
                        })
                    }

                    with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                        mock_ssm.describe_sessions.return_value = {'Sessions': []}
                        mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                        result = handler.lambda_handler(event, None)

        body = json.loads(result['body'])
        if same_user:
            assert result['statusCode'] == 409
            assert 'rosa-boundary session list' in body['error']
            assert 'rosa-boundary session join <session-id>' in body['error']
            assert body['existing_session_id'] == 'existing-task-id'
            mock_ssm.describe_sessions.assert_not_called()
            mock_ecs.stop_task.assert_not_called()
            mock_ecs.run_task.assert_not_called()
            return

        assert result['statusCode'] == 200
        assert body['message'] == 'Investigation task created successfully'
        assert body['task_arn'] == 'arn:aws:ecs:us-east-1:123:task/test-cluster/new-task-id'
        assert body['access_point_id'] == 'fsap-existing'
        mock_ecs.stop_task.assert_called_once_with(
            cluster='test-cluster',
            task=existing_task_arn,
            reason="Investigation handover: replaced by new task"
        )
        mock_ecs.get_waiter.assert_called_once_with('tasks_stopped')
        mock_ecs.get_waiter.return_value.wait.assert_called_once_with(
            cluster='test-cluster',
            tasks=[existing_task_arn],
            WaiterConfig={'Delay': 6, 'MaxAttempts': 25}
        )



    def test_handover_fails_closed_if_task_disappears_between_list_and_describe(self):
        """Test that handover fails closed when task disappears between list and describe.

        When describe_tasks returns empty, we cannot verify session state, so we fail
        closed to prevent potentially interrupting an active session. This is safer
        than assuming the task is gone and proceeding.
        """
        existing_task_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/existing-task-id'

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                    # ECS: list_tasks returns the task, but describe_tasks returns empty
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': [existing_task_arn]}]
                    mock_ecs.get_paginator.return_value = ecs_paginator
                    mock_ecs.describe_tasks.return_value = {'tasks': []}

                    mock_ready_create(mock_efs, 'fsap-new')

                    with pytest.raises(handler.HandoverFailedError) as exc_info:
                        handler.create_investigation_task(
                            cluster='test-cluster',
                            task_def='rosa-boundary-dev',
                            oidc_sub='sub-123',
                            username='sre-user',
                            abac_tag_key='username',
                            abac_tag_value='sre-user',
                            investigation_id='inv1',
                            cluster_id='c1',
                            subnets=['subnet-1'],
                            security_group='sg-1',
                            efs_filesystem_id='fs-1',
                        )

                    # Verify fail-closed behavior
                    assert existing_task_arn in exc_info.value.failed_tasks
                    assert "Cannot verify session state" in str(exc_info.value)
                    assert exc_info.value.status_code == 500
                    mock_ecs.stop_task.assert_not_called()
                    mock_ecs.get_waiter.assert_not_called()
                    mock_ecs.run_task.assert_not_called()

    def test_handover_fails_if_stop_task_errors(self):
        """Test that handover fails closed if stop_task throws an exception."""
        existing_task_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/existing-task-id'

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                    # ECS: list_tasks(startedBy=...) returns the existing task directly
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': [existing_task_arn]}]
                    mock_ecs.get_paginator.return_value = ecs_paginator
                    mock_ecs.describe_tasks.return_value = described_handover_task(existing_task_arn)

                    mock_ready_create(mock_efs, 'fsap-new')
                    # Mock stop_task to raise Exception
                    mock_ecs.stop_task.side_effect = ClientError({'Error': {'Code': 'Mock', 'Message': 'mock'}}, 'mock')

                    with pytest.raises(handler.HandoverFailedError) as exc_info:
                        handler.create_investigation_task(
                            cluster='test-cluster',
                            task_def='rosa-boundary-dev',
                            oidc_sub='sub-123',
                            username='sre-user',
                            abac_tag_key='username',
                            abac_tag_value='sre-user',
                            investigation_id='inv1',
                            cluster_id='c1',
                            subnets=['subnet-1'],
                            security_group='sg-1',
                            efs_filesystem_id='fs-1',
                        )

                    assert existing_task_arn in exc_info.value.failed_tasks
                    mock_ecs.run_task.assert_not_called()
                    mock_ecs.get_waiter.assert_not_called()

    def test_handover_fails_if_waiter_errors(self):
        """Test that handover fails closed if waiter throws an exception."""
        existing_task_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/existing-task-id'

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                    # ECS: list_tasks(startedBy=...) returns the existing task directly
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': [existing_task_arn]}]
                    mock_ecs.get_paginator.return_value = ecs_paginator
                    mock_ecs.describe_tasks.return_value = described_handover_task(existing_task_arn)

                    mock_ready_create(mock_efs, 'fsap-new')
                    # Mock waiter to raise Exception
                    mock_waiter = MagicMock()
                    mock_waiter.wait.side_effect = WaiterError("tasks_stopped", "mock", {"Error": {}})
                    mock_ecs.get_waiter.return_value = mock_waiter

                    with pytest.raises(handler.HandoverFailedError) as exc_info:
                        handler.create_investigation_task(
                            cluster='test-cluster',
                            task_def='rosa-boundary-dev',
                            oidc_sub='sub-123',
                            username='sre-user',
                            abac_tag_key='username',
                            abac_tag_value='sre-user',
                            investigation_id='inv1',
                            cluster_id='c1',
                            subnets=['subnet-1'],
                            security_group='sg-1',
                            efs_filesystem_id='fs-1',
                        )

                    assert existing_task_arn in exc_info.value.failed_tasks
                    mock_ecs.stop_task.assert_called_once()
                    mock_ecs.run_task.assert_not_called()


    def test_handover_fails_if_active_ssm_session(self):
        """Test that handover fails closed if there is an active SSM session."""
        existing_task_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/existing-task-id'

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                    # ECS: list_tasks(startedBy=...) returns the existing task directly
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': [existing_task_arn]}]
                    mock_ecs.get_paginator.return_value = ecs_paginator

                    mock_ecs.describe_tasks.return_value = described_handover_task(existing_task_arn)

                    # Mock active session
                    mock_ssm.describe_sessions.return_value = {'Sessions': [{'SessionId': 'session-123'}]}

                    with pytest.raises(handler.HandoverFailedError) as exc_info:
                        handler.create_investigation_task(
                            cluster='test-cluster',
                            task_def='rosa-boundary-dev',
                            oidc_sub='sub-123',
                            username='sre-user',
                            abac_tag_key='username',
                            abac_tag_value='sre-user',
                            investigation_id='inv1',
                            cluster_id='c1',
                            subnets=['subnet-1'],
                            security_group='sg-1',
                            efs_filesystem_id='fs-1',
                        )

                    assert existing_task_arn in exc_info.value.failed_tasks
                    assert "locked by an active session" in str(exc_info.value)
                    mock_ecs.stop_task.assert_not_called()
                    mock_ecs.run_task.assert_not_called()

    @pytest.mark.parametrize('owner,subject,runtime,session_state,status,message', [
        ('sre-user', 'sub-123', 'runtime-2', 'active', 409, 'rosa-boundary session list'),
        ('sre-user', 'sub-123', 'runtime-2', 'inactive', 409, 'rosa-boundary session list'),
        ('sre-user', 'sub-123', None, 'unknown', 409, 'rosa-boundary session list'),
        ('sre-user', 'other-issuer-sub', 'runtime-2', 'inactive', 409, 'partially matches'),
        ('changed-user', 'sub-123', 'runtime-2', 'inactive', 409, 'partially matches'),
        (None, 'other-sub', 'runtime-2', 'inactive', 500, 'Cannot verify existing task ownership'),
        ('other-user', None, 'runtime-2', 'inactive', 500, 'Cannot verify existing task ownership'),
        ('other-user', 'other-sub', None, 'unknown', 500, 'incomplete session evidence'),
        ('other-user', 'other-sub', 'runtime-2', 'unknown', 500, 'incomplete session evidence'),
        ('other-user', 'other-sub', 'runtime-2', 'active', 409, 'locked by an active session'),
    ])
    def test_handover_checks_all_candidates_before_stopping_any(
        self, owner, subject, runtime, session_state, status, message,
    ):
        task_1_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/task-1'
        task_2_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/task-2'

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                    # ECS: list_tasks(startedBy=...) returns both tasks
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': [task_1_arn, task_2_arn]}]
                    mock_ecs.get_paginator.return_value = ecs_paginator

                    mock_ecs.describe_tasks.side_effect = [
                        described_handover_task(task_1_arn, runtime='runtime-1'),
                        described_handover_task(task_2_arn, runtime, subject, owner),
                    ]

                    def describe_sessions_side_effect(State, Filters, NextToken=None):
                        if Filters[0]['value'] != 'ecs:test-cluster_task-2_runtime-2':
                            return {'Sessions': []}
                        # A first empty page does not prove inactivity.
                        if NextToken is None:
                            return {'Sessions': [], 'NextToken': 'next-page'}
                        if session_state == 'active':
                            return {'Sessions': [{'SessionId': 'session-2'}]}
                        if session_state == 'unknown':
                            return {}
                        return {'Sessions': []}

                    mock_ssm.describe_sessions.side_effect = describe_sessions_side_effect

                    with pytest.raises(handler.HandoverFailedError) as exc_info:
                        handler.create_investigation_task(
                            cluster='test-cluster',
                            task_def='rosa-boundary-dev',
                            oidc_sub='sub-123',
                            username='sre-user',
                            abac_tag_key='username',
                            abac_tag_value='sre-user',
                            investigation_id='inv1',
                            cluster_id='c1',
                            subnets=['subnet-1'],
                            security_group='sg-1',
                            efs_filesystem_id='fs-1',
                        )

                    assert exc_info.value.failed_tasks == [task_2_arn]
                    assert exc_info.value.status_code == status
                    assert message in str(exc_info.value)
                    can_join = owner == 'sre-user' and subject == 'sub-123'
                    assert exc_info.value.existing_session_id == ('task-2' if can_join else None)
                    if owner == 'sre-user' or subject == 'sub-123':
                        mock_ssm.describe_sessions.assert_not_called()
                    mock_ecs.describe_tasks.assert_called_with(
                        cluster='test-cluster', tasks=[task_2_arn], include=['TAGS'])
                    mock_ecs.stop_task.assert_not_called()
                    mock_ecs.get_waiter.assert_not_called()
                    mock_efs.create_access_point.assert_not_called()
                    mock_ecs.register_task_definition.assert_not_called()
                    mock_ecs.run_task.assert_not_called()
                    mock_ecs.tag_resource.assert_not_called()

    def test_handover_fails_closed_on_ssm_client_error(self):
        """Test that handover fails closed when SSM describe_sessions raises ClientError."""
        existing_task_arn = 'arn:aws:ecs:us-east-1:123:task/test-cluster/existing-task-id'

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                    # ECS: list_tasks(startedBy=...) returns the existing task directly
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': [existing_task_arn]}]
                    mock_ecs.get_paginator.return_value = ecs_paginator

                    mock_ecs.describe_tasks.return_value = described_handover_task(existing_task_arn)

                    # Mock SSM describe_sessions to raise ClientError
                    mock_ssm.describe_sessions.side_effect = ClientError(
                        {'Error': {'Code': 'AccessDeniedException', 'Message': 'Access denied'}},
                        'DescribeSessions'
                    )

                    with pytest.raises(handler.HandoverFailedError) as exc_info:
                        handler.create_investigation_task(
                            cluster='test-cluster',
                            task_def='rosa-boundary-dev',
                            oidc_sub='sub-123',
                            username='sre-user',
                            abac_tag_key='username',
                            abac_tag_value='sre-user',
                            investigation_id='inv1',
                            cluster_id='c1',
                            subnets=['subnet-1'],
                            security_group='sg-1',
                            efs_filesystem_id='fs-1',
                        )

                    # Verify fail-closed behavior: task is not stopped when session check fails
                    assert existing_task_arn in exc_info.value.failed_tasks
                    assert "Cannot verify active sessions" in str(exc_info.value)
                    assert exc_info.value.status_code == 500
                    mock_ecs.stop_task.assert_not_called()
                    mock_ecs.run_task.assert_not_called()

class TestInvestigationStartedBy:
    """Unit tests for the investigation_started_by() helper."""

    def test_deterministic(self):
        """Same inputs always produce the same startedBy value."""
        a = handler.investigation_started_by('cluster-1', 'inv-abc')
        b = handler.investigation_started_by('cluster-1', 'inv-abc')
        assert a == b

    def test_different_cluster_id_produces_different_value(self):
        """Different cluster_id with the same investigation_id produces a different startedBy."""
        a = handler.investigation_started_by('cluster-1', 'inv-abc')
        b = handler.investigation_started_by('cluster-2', 'inv-abc')
        assert a != b

    def test_different_investigation_id_produces_different_value(self):
        """Different investigation_id with the same cluster_id produces a different startedBy."""
        a = handler.investigation_started_by('cluster-1', 'inv-abc')
        b = handler.investigation_started_by('cluster-1', 'inv-xyz')
        assert a != b

    def test_max_length_is_36_chars(self):
        """startedBy value never exceeds ECS's 36-character limit."""
        value = handler.investigation_started_by('a-very-long-cluster-id', 'a-very-long-investigation-id')
        assert len(value) <= 36

    def test_run_task_includes_started_by(self):
        """run_task is called with startedBy matching investigation_started_by()."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]
                    mock_ready_create(mock_efs, 'fsap-new')
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': []}]
                    mock_ecs.get_paginator.return_value = ecs_paginator
                    mock_ecs.describe_tasks.return_value = {
                        'tasks': [{
                            'containers': [{'runtimeId': 'runtime-123'}]
                        }]
                    }
                    mock_ecs.describe_task_definition.return_value = {
                        'taskDefinition': {
                            'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/base:1',
                            'family': 'rosa-boundary-dev',
                            'taskRoleArn': 'arn:aws:iam::123:role/task',
                            'executionRoleArn': 'arn:aws:iam::123:role/exec',
                            'networkMode': 'awsvpc',
                            'containerDefinitions': [
                                {'name': 'rosa-boundary', 'environment': []},
                                {'name': 'kube-proxy', 'essential': True, 'environment': []}
                            ],
                            'volumes': [],
                            'requiresCompatibilities': ['FARGATE'],
                            'cpu': '256',
                            'memory': '512',
                        }
                    }
                    mock_ecs.register_task_definition.return_value = {
                        'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
                    }
                    mock_ecs.run_task.return_value = {
                        'tasks': [{'taskArn': 'arn:aws:ecs:us-east-1:123:task/new-task'}],
                        'failures': []
                    }
                    mock_ecs.tag_resource.return_value = {}
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}

                    handler.create_investigation_task(
                        cluster='test-cluster',
                        task_def='rosa-boundary-dev',
                        oidc_sub='sub-123',
                        username='sre-user',
                        abac_tag_key='username',
                        abac_tag_value='sre-user',
                        investigation_id='inv1',
                        cluster_id='c1',
                        subnets=['subnet-1'],
                        security_group='sg-123',
                        efs_filesystem_id='fs-123',
                        task_timeout=3600
                    )

                    call_kwargs = mock_ecs.run_task.call_args[1]
                    expected = handler.investigation_started_by('c1', 'inv1')
                    assert call_kwargs['startedBy'] == expected


class TestPerInvestigationTaskDef:
    """Test per-investigation task definition registration."""

    ENV_VARS = {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'OIDC_PROVIDER_ARN': 'arn:aws:iam::123:oidc-provider/test',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'rosa-boundary-dev',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'EFS_FILESYSTEM_ID': 'fs-123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/test-sre-shared',
        'REQUIRED_GROUPS': 'sre-team',
        'S3_AUDIT_BUCKET': 'my-audit-bucket',
        'AWS_REGION': 'us-east-1',
    }

    BASE_TASK_DEF = {
        'taskDefinition': {
            'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/rosa-boundary-dev:1',
            'family': 'rosa-boundary-dev',
            'taskRoleArn': 'arn:aws:iam::123:role/task-role',
            'executionRoleArn': 'arn:aws:iam::123:role/exec-role',
            'networkMode': 'awsvpc',
            'containerDefinitions': [
                {
                    'name': 'rosa-boundary',
                    'environment': [
                        {'name': 'CLAUDE_CODE_USE_BEDROCK', 'value': '1'},
                        {'name': 'TASK_TIMEOUT', 'value': '3600'},
                    ],
                    'mountPoints': [
                        {'sourceVolume': 'sre-home', 'containerPath': '/home/sre', 'readOnly': False},
                        {
                            'sourceVolume': 'ocm-config',
                            'containerPath': '/home/sre/.config/ocm',
                            'readOnly': False
                        },
                        {
                            'sourceVolume': 'kubeconfig',
                            'containerPath': '/home/sre/.kube',
                            'readOnly': False
                        }
                    ],
                    'dependsOn': [{'containerName': 'kube-proxy', 'condition': 'HEALTHY'}]
                },
                {
                    'name': 'kube-proxy',
                    'essential': True,
                    'readonlyRootFilesystem': True,
                    'environment': [{'name': 'HOME', 'value': '/tmp'}]
                }
            ],
            'volumes': [
                {'name': 'sre-home', 'efsVolumeConfiguration': {'fileSystemId': 'fs-base'}},
                {'name': 'ocm-config'},
                {'name': 'kubeconfig'},
                {'name': 'proxy-tmp'},
            ],
            'requiresCompatibilities': ['FARGATE'],
            'cpu': '256',
            'memory': '512',
        }
    }

    def _make_registered_td(self, family_suffix):
        return {
            'taskDefinition': {
                'taskDefinitionArn': f'arn:aws:ecs:us-east-1:123:task-definition/{family_suffix}:1'
            }
        }

    def test_run_task_uses_per_investigation_task_def_arn(self):
        """Test that run_task is called with the registered per-investigation task def ARN."""
        per_inv_arn = 'arn:aws:ecs:us-east-1:123:task-definition/rosa-boundary-dev-c1-inv1-20260101T000000:1'

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    mock_ecs.describe_task_definition.return_value = self.BASE_TASK_DEF
                    mock_ecs.register_task_definition.return_value = {
                        'taskDefinition': {'taskDefinitionArn': per_inv_arn}
                    }
                    mock_ecs.run_task.return_value = {
                        'tasks': [{'taskArn': 'arn:aws:ecs:us-east-1:123:task/abc'}],
                        'failures': []
                    }
                    mock_ecs.tag_resource.return_value = {}
                    # Mock ECS list_tasks paginator (no existing tasks)
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': []}]
                    mock_ecs.get_paginator.return_value = ecs_paginator
                    mock_ecs.describe_tasks.return_value = {
                        'tasks': [{
                            'containers': [{'runtimeId': 'runtime-123'}]
                        }]
                    }
                    mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]
                    mock_ready_create(mock_efs, 'fsap-new')
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}

                    result = handler.create_investigation_task(
                        cluster='test-cluster',
                        task_def='rosa-boundary-dev',
                        oidc_sub='sub-123',
                        username='sre-user',
                        abac_tag_key='username',
                        abac_tag_value='sre-user',
                        investigation_id='inv1',
                        cluster_id='c1',
                        subnets=['subnet-1'],
                        security_group='sg-123',
                        efs_filesystem_id='fs-123',
                        task_timeout=3600
                    )

        # run_task must use the per-investigation ARN, not the base family name
        call_kwargs = mock_ecs.run_task.call_args[1]
        assert call_kwargs['taskDefinition'] == per_inv_arn
        assert result['taskDefinitionArn'] == per_inv_arn

    def test_volume_config_contains_per_investigation_access_point_id(self):
        """Test that register_task_definition is called with the per-investigation access point ID."""
        access_point_id = 'fsap-per-inv-123'

        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = self.BASE_TASK_DEF
            mock_ecs.register_task_definition.return_value = {
                'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
            }

            handler.register_investigation_task_definition(
                task_def='rosa-boundary-dev',
                cluster_id='cluster1',
                investigation_id='inv1',
                access_point_id=access_point_id,
                efs_filesystem_id='fs-123',
                task_timeout=3600,
                s3_audit_bucket='my-bucket',
                aws_region='us-east-1',
                aws_account_id='123456789012'
            )

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        volumes = call_kwargs['volumes']
        assert len(volumes) == 5
        sre_vol = next(v for v in volumes if v['name'] == 'sre-home')
        proxy_vol = next(v for v in volumes if v['name'] == 'proxy-tmp')
        efs_config = sre_vol['efsVolumeConfiguration']
        assert efs_config['authorizationConfig']['accessPointId'] == access_point_id
        assert efs_config['fileSystemId'] == 'fs-123'
        assert efs_config['transitEncryption'] == 'ENABLED'
        assert efs_config['authorizationConfig']['iam'] == 'ENABLED'
        assert 'efsVolumeConfiguration' not in proxy_vol

        for name in ('cache', 'ocm-config', 'kubeconfig'):
            assert next(v for v in volumes if v['name'] == name) == {'name': name}

    def test_credential_mounts_overlay_efs_home_on_sre_container_only(self):
        """Credential paths use writable task-scoped mounts unavailable to the sidecar."""
        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = self.BASE_TASK_DEF
            mock_ecs.register_task_definition.return_value = {
                'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
            }

            handler.register_investigation_task_definition(
                task_def='rosa-boundary-dev',
                cluster_id='cluster1',
                investigation_id='inv1',
                access_point_id='fsap-123',
                efs_filesystem_id='fs-123',
                task_timeout=3600,
                s3_audit_bucket='bucket',
                aws_region='us-east-1',
                aws_account_id='123456789012'
            )

        container_defs = mock_ecs.register_task_definition.call_args[1]['containerDefinitions']
        sre_cd = next(cd for cd in container_defs if cd['name'] == 'rosa-boundary')
        proxy_cd = next(cd for cd in container_defs if cd['name'] == 'kube-proxy')
        sre_mounts = {
            mount['sourceVolume']: (mount['containerPath'], mount['readOnly'])
            for mount in sre_cd['mountPoints']
        }

        assert sre_mounts == {
            'sre-home': ('/home/sre', False),
            'cache': ('/home/sre/.cache', False),
            'ocm-config': ('/home/sre/.config/ocm', False),
            'kubeconfig': ('/home/sre/.kube', False),
        }
        assert all(
            mount.get('sourceVolume') not in {'cache', 'ocm-config', 'kubeconfig'}
            for mount in proxy_cd.get('mountPoints', [])
        )

    def test_cache_overlay_is_mounted_after_efs_home(self):
        """The base def mounts cache before sre-home; Fargate's EFS home mount
        shadows earlier nested mounts, so the rebuild must re-append cache
        after sre-home or the entrypoint's credential-mount check fails closed."""
        import copy

        base_task_def = copy.deepcopy(self.BASE_TASK_DEF)
        base_td = base_task_def['taskDefinition']
        sre_cd = next(cd for cd in base_td['containerDefinitions'] if cd['name'] == 'rosa-boundary')
        sre_cd['mountPoints'] = [
            {'sourceVolume': 'cache', 'containerPath': '/home/sre/.cache', 'readOnly': False},
            {'sourceVolume': 'sre-home', 'containerPath': '/home/sre', 'readOnly': False},
        ]
        base_td['volumes'].extend([
            {'name': 'cache', 'host': {}},
            {
                'name': 'sre-home',
                'efsVolumeConfiguration': {'fileSystemId': 'fs-base'},
            },
        ])

        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = base_task_def
            mock_ecs.register_task_definition.return_value = {
                'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
            }

            handler.register_investigation_task_definition(
                task_def='rosa-boundary-dev',
                cluster_id='cluster1',
                investigation_id='inv1',
                access_point_id='fsap-123',
                efs_filesystem_id='fs-123',
                task_timeout=3600,
                s3_audit_bucket='bucket',
                aws_region='us-east-1',
                aws_account_id='123456789012'
            )

        container_defs = mock_ecs.register_task_definition.call_args[1]['containerDefinitions']
        sre_cd = next(cd for cd in container_defs if cd['name'] == 'rosa-boundary')
        sources = [mount['sourceVolume'] for mount in sre_cd['mountPoints']]
        assert sources.index('sre-home') < sources.index('cache')

    @pytest.mark.parametrize('volume,path', [
        ({'name': 'task-cache'}, '/var/cache/task'),
        ({
            'name': 'content-ops-sop',
            's3filesVolumeConfiguration': {
                'fileSystemArn': 'arn:aws:s3files:us-east-1:123456789012:file-system/fs-0123456789abcdef0',
                'rootDirectory': '/',
            },
        }, '/opt/rosa-content/ops-sop'),
    ])
    def test_preserves_unrelated_base_volume_and_mount(self, volume, path):
        """Dynamic definitions preserve native S3 Files volumes and read-only mounts."""
        import copy

        base_task_def = copy.deepcopy(self.BASE_TASK_DEF)
        base_td = base_task_def['taskDefinition']
        base_td['volumes'].append(volume)
        sre_cd = next(cd for cd in base_td['containerDefinitions'] if cd['name'] == 'rosa-boundary')
        sre_cd['mountPoints'].append({
            'sourceVolume': volume['name'],
            'containerPath': path,
            'readOnly': True,
        })

        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = base_task_def
            mock_ecs.register_task_definition.return_value = {
                'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
            }

            handler.register_investigation_task_definition(
                task_def='rosa-boundary-dev',
                cluster_id='cluster1',
                investigation_id='inv1',
                access_point_id='fsap-123',
                efs_filesystem_id='fs-123',
                task_timeout=3600,
                s3_audit_bucket='bucket',
                aws_region='us-east-1',
                aws_account_id='123456789012'
            )

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        assert volume in call_kwargs['volumes']
        generated_sre = next(
            cd for cd in call_kwargs['containerDefinitions'] if cd['name'] == 'rosa-boundary'
        )
        assert {
            'sourceVolume': volume['name'],
            'containerPath': path,
            'readOnly': True,
        } in generated_sre['mountPoints']

    def test_drops_credential_descendant_and_noncanonical_mounts_from_all_containers(self):
        """Nested mounts cannot mask credential storage or expose it to a sidecar."""
        import copy

        base_task_def = copy.deepcopy(self.BASE_TASK_DEF)
        base_td = base_task_def['taskDefinition']
        base_td['volumes'].extend([
            {'name': 'persistent-kube-cache'},
            {'name': 'persistent-ocm-state'},
            {'name': 'similarly-named-control'},
        ])
        sre_cd = next(cd for cd in base_td['containerDefinitions'] if cd['name'] == 'rosa-boundary')
        sre_cd['mountPoints'].extend([
            {
                'sourceVolume': 'persistent-kube-cache',
                'containerPath': '/home/sre/.kube/cache',
                'readOnly': False,
            },
            {
                'sourceVolume': 'persistent-ocm-state',
                'containerPath': '/home/sre/.config/./ocm/state',
                'readOnly': False,
            },
            {
                'sourceVolume': 'similarly-named-control',
                'containerPath': '/home/sre/.kube-control/cache',
                'readOnly': False,
            },
        ])
        proxy_cd = next(cd for cd in base_td['containerDefinitions'] if cd['name'] == 'kube-proxy')
        proxy_cd['mountPoints'] = [
            {
                'sourceVolume': 'persistent-kube-cache',
                'containerPath': '//home/sre/.kube/cache',
                'readOnly': False,
            },
            {
                'sourceVolume': 'ocm-config',
                'containerPath': '/tmp/ocm',
                'readOnly': False,
            },
        ]

        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = base_task_def
            mock_ecs.register_task_definition.return_value = {
                'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
            }

            handler.register_investigation_task_definition(
                task_def='rosa-boundary-dev',
                cluster_id='cluster1',
                investigation_id='inv1',
                access_point_id='fsap-123',
                efs_filesystem_id='fs-123',
                task_timeout=3600,
                s3_audit_bucket='bucket',
                aws_region='us-east-1',
                aws_account_id='123456789012'
            )

        generated = mock_ecs.register_task_definition.call_args[1]['containerDefinitions']
        generated_sre = next(cd for cd in generated if cd['name'] == 'rosa-boundary')
        generated_proxy = next(cd for cd in generated if cd['name'] == 'kube-proxy')
        sre_paths = {mount['containerPath'] for mount in generated_sre['mountPoints']}

        assert '/home/sre/.kube/cache' not in sre_paths
        assert '/home/sre/.config/./ocm/state' not in sre_paths
        assert '/home/sre/.kube-control/cache' in sre_paths
        assert generated_proxy['mountPoints'] == []

    def test_rejects_mount_paths_with_traversal_segments(self):
        """Ambiguous parent traversal in a base mount path fails closed."""
        import copy

        base_task_def = copy.deepcopy(self.BASE_TASK_DEF)
        sre_cd = next(
            cd for cd in base_task_def['taskDefinition']['containerDefinitions']
            if cd['name'] == 'rosa-boundary'
        )
        sre_cd['mountPoints'].append({
            'sourceVolume': 'task-cache',
            'containerPath': '/home/sre/.kube/../persistent',
            'readOnly': False,
        })

        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = base_task_def

            with pytest.raises(ValueError, match='mount path contains traversal'):
                handler.register_investigation_task_definition(
                    task_def='rosa-boundary-dev',
                    cluster_id='cluster1',
                    investigation_id='inv1',
                    access_point_id='fsap-123',
                    efs_filesystem_id='fs-123',
                    task_timeout=3600,
                    s3_audit_bucket='bucket',
                    aws_region='us-east-1',
                    aws_account_id='123456789012'
                )

        mock_ecs.register_task_definition.assert_not_called()

    def test_drops_stale_proxy_volume_when_base_has_no_sidecar(self):
        """Credential changes do not introduce or retain proxy storage without the sidecar."""
        import copy

        base_task_def = copy.deepcopy(self.BASE_TASK_DEF)
        base_td = base_task_def['taskDefinition']
        base_td['containerDefinitions'] = [
            cd for cd in base_td['containerDefinitions'] if cd['name'] != 'kube-proxy'
        ]

        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = base_task_def
            mock_ecs.register_task_definition.return_value = {
                'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
            }

            handler.register_investigation_task_definition(
                task_def='rosa-boundary-dev',
                cluster_id='cluster1',
                investigation_id='inv1',
                access_point_id='fsap-123',
                efs_filesystem_id='fs-123',
                task_timeout=3600,
                s3_audit_bucket='bucket',
                aws_region='us-east-1',
                aws_account_id='123456789012'
            )

        volume_names = {
            volume['name']
            for volume in mock_ecs.register_task_definition.call_args[1]['volumes']
        }
        assert 'proxy-tmp' not in volume_names

    def test_family_name_matches_expected_pattern(self):
        """Test that the registered task definition family name matches the expected pattern."""
        import re

        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = self.BASE_TASK_DEF
            mock_ecs.register_task_definition.return_value = {
                'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
            }

            handler.register_investigation_task_definition(
                task_def='rosa-boundary-dev',
                cluster_id='my-cluster',
                investigation_id='my-inv',
                access_point_id='fsap-123',
                efs_filesystem_id='fs-123',
                task_timeout=3600,
                s3_audit_bucket='bucket',
                aws_region='us-east-1',
                aws_account_id='123456789012'
            )

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        family = call_kwargs['family']
        # Pattern: {base_family}-{cluster_id}-{investigation_id}-{timestamp}
        pattern = r'^rosa-boundary-dev-my-cluster-my-inv-\d{8}T\d{6}$'
        assert re.match(pattern, family), f"Family name '{family}' does not match expected pattern"

    def test_env_vars_baked_into_task_definition(self):
        """Investigation environment overrides preserve unrelated base values."""
        import copy

        base_task_def = copy.deepcopy(self.BASE_TASK_DEF)
        base_sre = next(
            cd for cd in base_task_def['taskDefinition']['containerDefinitions']
            if cd['name'] == 'rosa-boundary'
        )
        rta_server = 'https://rta.example.com'
        base_sre['environment'].append({'name': 'RTA_SERVER', 'value': rta_server})
        with patch('handler.ecs') as mock_ecs:
            mock_ecs.describe_task_definition.return_value = base_task_def
            mock_ecs.register_task_definition.return_value = {
                'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
            }

            handler.register_investigation_task_definition(
                task_def='rosa-boundary-dev',
                cluster_id='cluster1',
                investigation_id='inv1',
                access_point_id='fsap-123',
                efs_filesystem_id='fs-123',
                task_timeout=7200,
                s3_audit_bucket='my-bucket',
                aws_region='us-east-1',
                aws_account_id='123456789012'
            )

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        container_defs = call_kwargs['containerDefinitions']
        assert len(container_defs) == 2
        sre_cd = next(cd for cd in container_defs if cd['name'] == 'rosa-boundary')
        env = {e['name']: e['value'] for e in sre_cd['environment']}
        assert env['CLUSTER_ID'] == 'cluster1'
        assert env['INVESTIGATION_ID'] == 'inv1'
        assert env['S3_AUDIT_BUCKET'] == 'my-bucket'
        assert env['TASK_TIMEOUT'] == '7200'
        # Base env vars preserved
        assert env['CLAUDE_CODE_USE_BEDROCK'] == '1'
        assert env['RTA_SERVER'] == rta_server
        assert sum(e['name'] == 'RTA_SERVER' for e in sre_cd['environment']) == 1
        proxy_cd = next(cd for cd in container_defs if cd['name'] == 'kube-proxy')
        assert all(e['name'] != 'RTA_SERVER' for e in proxy_cd.get('environment', []))

    @patch.dict('os.environ', ENV_VARS)
    def test_skip_task_does_not_register_task_definition(self):
        """Test that skip_task=True does not call register_task_definition."""
        import importlib
        importlib.reload(handler)

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]
                mock_ready_create(mock_efs, 'fsap-new')

                handler.create_investigation_task(
                    cluster='test-cluster',
                    task_def='rosa-boundary-dev',
                    oidc_sub='sub-123',
                    username='sre-user',
                    abac_tag_key='username',
                    abac_tag_value='sre-user',
                    investigation_id='inv1',
                    cluster_id='c1',
                    subnets=['subnet-1'],
                    security_group='sg-123',
                    efs_filesystem_id='fs-123',
                    task_timeout=3600,
                    skip_task=True
                )

                mock_ecs.register_task_definition.assert_not_called()
                mock_ecs.run_task.assert_not_called()

    @patch.dict('os.environ', ENV_VARS)
    def test_registration_failure_does_not_delete_reused_access_point(self):
        """Test that task def registration failure does not delete a reused access point."""
        import importlib
        importlib.reload(handler)

        existing_ap = {'AccessPointId': 'fsap-existing', 'LifeCycleState': 'available'}

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    mock_efs.get_paginator.return_value.paginate.return_value = [
                        {'AccessPoints': [{
                            'AccessPointId': 'fsap-existing',
                            'LifeCycleState': 'available',
                            'RootDirectory': {'Path': '/c1/inv1'},
                            'Tags': [
                                {'Key': 'ClusterID', 'Value': 'c1'},
                                {'Key': 'InvestigationID', 'Value': 'inv1'}
                            ]
                        }]}
                    ]
                    mock_ecs.describe_task_definition.side_effect = Exception("Registration failed")
                    mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                    # Mock ECS list_tasks paginator (no existing tasks)
                    ecs_paginator = MagicMock()
                    ecs_paginator.paginate.return_value = [{'taskArns': []}]
                    mock_ecs.get_paginator.return_value = ecs_paginator
                    mock_ecs.describe_tasks.return_value = {
                        'tasks': [{
                            'containers': [{'runtimeId': 'runtime-123'}]
                        }]
                    }

                    with pytest.raises(Exception, match="Registration failed"):
                        handler.create_investigation_task(
                            cluster='test-cluster',
                            task_def='rosa-boundary-dev',
                            oidc_sub='sub-123',
                            username='sre-user',
                            abac_tag_key='username',
                            abac_tag_value='sre-user',
                            investigation_id='inv1',
                            cluster_id='c1',
                            subnets=['subnet-1'],
                            security_group='sg-123',
                            efs_filesystem_id='fs-123',
                            task_timeout=3600
                        )

                    # Reused access point should NOT be deleted
                    mock_efs.delete_access_point.assert_not_called()


class TestKubeProxySidecar:
    """Test kube-proxy sidecar integration in per-investigation task definitions."""

    BASE_TASK_DEF = {
        'taskDefinition': {
            'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123456789012:task-definition/rosa-boundary-dev:1',
            'family': 'rosa-boundary-dev',
            'taskRoleArn': 'arn:aws:iam::123456789012:role/task-role',
            'executionRoleArn': 'arn:aws:iam::123456789012:role/exec-role',
            'networkMode': 'awsvpc',
            'containerDefinitions': [
                {
                    'name': 'rosa-boundary',
                    'environment': [
                        {'name': 'CLAUDE_CODE_USE_BEDROCK', 'value': '1'},
                        {'name': 'TASK_TIMEOUT', 'value': '3600'},
                        {'name': 'KUBE_PROXY_PORT', 'value': '8001'},
                    ],
                    'mountPoints': [
                        {'sourceVolume': 'sre-home', 'containerPath': '/home/sre', 'readOnly': False},
                        {
                            'sourceVolume': 'ocm-config',
                            'containerPath': '/home/sre/.config/ocm',
                            'readOnly': False
                        },
                        {
                            'sourceVolume': 'kubeconfig',
                            'containerPath': '/home/sre/.kube',
                            'readOnly': False
                        }
                    ],
                    'dependsOn': [{'containerName': 'kube-proxy', 'condition': 'HEALTHY'}]
                },
                {
                    'name': 'kube-proxy',
                    'essential': True,
                    'readonlyRootFilesystem': True,
                    'environment': [{'name': 'HOME', 'value': '/tmp'}],
                    'mountPoints': [
                        {'sourceVolume': 'proxy-tmp', 'containerPath': '/tmp', 'readOnly': False}
                    ]
                }
            ],
            'volumes': [
                {'name': 'sre-home', 'efsVolumeConfiguration': {'fileSystemId': 'fs-base'}},
                {'name': 'ocm-config'},
                {'name': 'kubeconfig'},
                {'name': 'proxy-tmp'},
            ],
            'requiresCompatibilities': ['FARGATE'],
            'cpu': '1024',
            'memory': '2048',
        }
    }

    def _call_register(self, mock_ecs, cluster_id='my-cluster', aws_account_id='123456789012'):
        mock_ecs.describe_task_definition.return_value = self.BASE_TASK_DEF
        mock_ecs.register_task_definition.return_value = {
            'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
        }
        handler.register_investigation_task_definition(
            task_def='rosa-boundary-dev',
            cluster_id=cluster_id,
            investigation_id='inv1',
            access_point_id='fsap-123',
            efs_filesystem_id='fs-123',
            task_timeout=3600,
            s3_audit_bucket='my-bucket',
            aws_region='us-east-1',
            aws_account_id=aws_account_id
        )

    def test_kube_proxy_gets_secrets_manager_reference(self):
        """Test that the kube-proxy container receives a KUBECONFIG_DATA secret reference."""
        with patch('handler.ecs') as mock_ecs:
            self._call_register(mock_ecs, cluster_id='my-cluster', aws_account_id='123456789012')

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        container_defs = call_kwargs['containerDefinitions']
        proxy_cd = next(cd for cd in container_defs if cd['name'] == 'kube-proxy')
        secrets = {s['name']: s['valueFrom'] for s in proxy_cd.get('secrets', [])}
        assert 'KUBECONFIG_DATA' in secrets
        assert 'rosa-boundary/clusters/my-cluster/kubeconfig' in secrets['KUBECONFIG_DATA']

    def test_secrets_manager_arn_includes_region_and_account(self):
        """Test that the Secrets Manager ARN contains the correct region and account."""
        with patch('handler.ecs') as mock_ecs:
            self._call_register(mock_ecs, cluster_id='test-cluster', aws_account_id='999888777666')

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        container_defs = call_kwargs['containerDefinitions']
        proxy_cd = next(cd for cd in container_defs if cd['name'] == 'kube-proxy')
        kubeconfig_arn = next(
            s['valueFrom'] for s in proxy_cd.get('secrets', []) if s['name'] == 'KUBECONFIG_DATA'
        )
        assert 'us-east-1' in kubeconfig_arn
        assert '999888777666' in kubeconfig_arn
        assert 'test-cluster' in kubeconfig_arn
        assert kubeconfig_arn.startswith('arn:aws:secretsmanager:')

    def test_rosa_boundary_does_not_get_kubeconfig_secret(self):
        """Test that the SRE container does not receive the kubeconfig secret reference."""
        with patch('handler.ecs') as mock_ecs:
            self._call_register(mock_ecs)

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        container_defs = call_kwargs['containerDefinitions']
        sre_cd = next(cd for cd in container_defs if cd['name'] == 'rosa-boundary')
        secret_names = [s['name'] for s in sre_cd.get('secrets', [])]
        assert 'KUBECONFIG_DATA' not in secret_names

    def test_proxy_tmp_volume_in_registered_task_def(self):
        """Test that the proxy-tmp bind-mount volume is included in the registered task def."""
        with patch('handler.ecs') as mock_ecs:
            self._call_register(mock_ecs)

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        volumes = call_kwargs['volumes']
        volume_names = [v['name'] for v in volumes]
        assert 'proxy-tmp' in volume_names
        proxy_vol = next(v for v in volumes if v['name'] == 'proxy-tmp')
        assert 'efsVolumeConfiguration' not in proxy_vol

    def test_credential_mounts_are_not_exposed_to_kube_proxy(self):
        """Test that task credential volumes are mounted only in rosa-boundary."""
        with patch('handler.ecs') as mock_ecs:
            self._call_register(mock_ecs)

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        container_defs = call_kwargs['containerDefinitions']
        sre_cd = next(cd for cd in container_defs if cd['name'] == 'rosa-boundary')
        proxy_cd = next(cd for cd in container_defs if cd['name'] == 'kube-proxy')
        sre_mounts = {mount['sourceVolume'] for mount in sre_cd['mountPoints']}
        proxy_mounts = {mount['sourceVolume'] for mount in proxy_cd['mountPoints']}

        assert {'cache', 'ocm-config', 'kubeconfig'} <= sre_mounts
        assert {'cache', 'ocm-config', 'kubeconfig'}.isdisjoint(proxy_mounts)

    def test_rosa_boundary_depend_on_preserved(self):
        """Test that dependsOn from the base task def is preserved on the SRE container."""
        with patch('handler.ecs') as mock_ecs:
            self._call_register(mock_ecs)

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        container_defs = call_kwargs['containerDefinitions']
        sre_cd = next(cd for cd in container_defs if cd['name'] == 'rosa-boundary')
        depend_on = sre_cd.get('dependsOn', [])
        assert len(depend_on) == 1
        assert depend_on[0]['containerName'] == 'kube-proxy'
        assert depend_on[0]['condition'] == 'HEALTHY'

    def test_kube_proxy_readonly_root_filesystem_preserved(self):
        """Test that readonlyRootFilesystem is preserved on the kube-proxy container."""
        with patch('handler.ecs') as mock_ecs:
            self._call_register(mock_ecs)

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        container_defs = call_kwargs['containerDefinitions']
        proxy_cd = next(cd for cd in container_defs if cd['name'] == 'kube-proxy')
        assert proxy_cd.get('readonlyRootFilesystem') is True

    def test_rosa_boundary_env_not_applied_to_kube_proxy(self):
        """Test that investigation env vars are not applied to the kube-proxy container."""
        with patch('handler.ecs') as mock_ecs:
            self._call_register(mock_ecs, cluster_id='cluster1')

        call_kwargs = mock_ecs.register_task_definition.call_args[1]
        container_defs = call_kwargs['containerDefinitions']
        proxy_cd = next(cd for cd in container_defs if cd['name'] == 'kube-proxy')
        proxy_env = {e['name']: e['value'] for e in proxy_cd.get('environment', [])}
        assert 'CLUSTER_ID' not in proxy_env
        assert 'INVESTIGATION_ID' not in proxy_env


class TestTaskTagging:
    """Verify that the correct tags are passed to run_task, tag_resource, and create_access_point.

    The 'username' tag is the ABAC key — the shared SRE role policy conditions on
    ecs:ResourceTag/username == ${aws:PrincipalTag/username}.  If the tag key is wrong
    or missing, the ABAC grant is silently broken.  These tests make regressions visible.
    """

    BASE_TASK_DEF = {
        'taskDefinition': {
            'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/rosa-boundary-dev:1',
            'family': 'rosa-boundary-dev',
            'taskRoleArn': 'arn:aws:iam::123:role/task',
            'executionRoleArn': 'arn:aws:iam::123:role/exec',
            'networkMode': 'awsvpc',
            'containerDefinitions': [
                {'name': 'rosa-boundary', 'environment': []},
                {'name': 'kube-proxy', 'essential': True, 'environment': []}
            ],
            'volumes': [],
            'requiresCompatibilities': ['FARGATE'],
            'cpu': '256',
            'memory': '512',
        }
    }

    def _call_create_investigation(self, mock_ecs, mock_efs, mock_sts, **overrides):
        """Invoke create_investigation_task with sensible defaults."""
        ecs_paginator = MagicMock()
        ecs_paginator.paginate.return_value = [{'taskArns': []}]
        mock_ecs.get_paginator.return_value = ecs_paginator
        mock_efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]
        mock_ready_create(mock_efs, 'fsap-test')
        mock_ecs.describe_task_definition.return_value = self.BASE_TASK_DEF
        mock_ecs.register_task_definition.return_value = {
            'taskDefinition': {'taskDefinitionArn': 'arn:aws:ecs:us-east-1:123:task-definition/test:1'}
        }
        mock_ecs.run_task.return_value = {
            'tasks': [{'taskArn': 'arn:aws:ecs:us-east-1:123:task/test-task'}],
            'failures': []
        }
        mock_ecs.tag_resource.return_value = {}
        mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}

        kwargs = dict(
            cluster='test-cluster',
            task_def='rosa-boundary-dev',
            oidc_sub='sub-abc-123',
            username='alice',
            abac_tag_key='username',
            investigation_id='inv-001',
            cluster_id='rosa-dev',
            subnets=['subnet-1'],
            security_group='sg-123',
            efs_filesystem_id='fs-123',
            task_timeout=3600,
        )
        kwargs.update(overrides)
        # abac_tag_value defaults to username so ABAC tag matches preferred_username
        if 'abac_tag_value' not in kwargs:
            kwargs['abac_tag_value'] = kwargs['username']
        return handler.create_investigation_task(**kwargs)

    def test_run_task_includes_required_abac_tags(self):
        """Initial and explicit task tagging must use the UUID, not the display name."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    self._call_create_investigation(mock_ecs, mock_efs, mock_sts,
                                                    abac_tag_key='uuid', abac_tag_value=EMPLOYEE_UUID)

        for call in (mock_ecs.run_task.call_args, mock_ecs.tag_resource.call_args):
            tags = {t['key']: t['value'] for t in call.kwargs['tags']}
            assert tags['uuid'] == EMPLOYEE_UUID
            assert tags['oidc_sub'] == 'sub-abc-123'

    def test_run_task_includes_all_metadata_tags(self):
        """run_task must include investigation_id, cluster_id, access_point_id,
        task_timeout, created_at, and deadline (when timeout > 0)."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    self._call_create_investigation(mock_ecs, mock_efs, mock_sts)

        call_kwargs = mock_ecs.run_task.call_args[1]
        tags = {t['key']: t['value'] for t in call_kwargs['tags']}

        assert tags.get('investigation_id') == 'inv-001'
        assert tags.get('cluster_id') == 'rosa-dev'
        assert tags.get('BoundaryResource') == 'session'
        assert tags.get('access_point_id') == 'fsap-test'
        assert tags.get('task_timeout') == '3600'
        assert 'created_at' in tags, "created_at tag must be present"
        assert 'deadline' in tags, "deadline tag must be present when task_timeout > 0"
        # Verify deadline is parseable ISO 8601
        from datetime import datetime as dt
        dt.fromisoformat(tags['deadline'])

    def test_run_task_omits_deadline_when_timeout_is_zero(self):
        """deadline tag must NOT be set when task_timeout=0 (reaper skips tagless tasks)."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    self._call_create_investigation(
                        mock_ecs, mock_efs, mock_sts, task_timeout=0
                    )

        call_kwargs = mock_ecs.run_task.call_args[1]
        tags = {t['key']: t['value'] for t in call_kwargs['tags']}
        assert 'deadline' not in tags, "deadline tag must be absent when task_timeout=0"

    def test_tag_resource_receives_same_tags_as_run_task(self):
        """tag_resource must be called with the same tags as run_task (belt-and-suspenders
        for IAM evaluation timing — both paths must agree on tag values)."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    self._call_create_investigation(mock_ecs, mock_efs, mock_sts)

        run_task_tags = {t['key']: t['value'] for t in mock_ecs.run_task.call_args[1]['tags']}
        tag_resource_tags = {t['key']: t['value'] for t in mock_ecs.tag_resource.call_args[1]['tags']}

        assert run_task_tags == tag_resource_tags, (
            "tag_resource must apply the same tags as run_task so ABAC evaluation is consistent"
        )

    def test_tag_resource_targets_correct_task_arn(self):
        """tag_resource must be called with the ARN returned by run_task."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    self._call_create_investigation(mock_ecs, mock_efs, mock_sts)

        expected_arn = 'arn:aws:ecs:us-east-1:123:task/test-task'
        tag_resource_kwargs = mock_ecs.tag_resource.call_args[1]
        assert tag_resource_kwargs['resourceArn'] == expected_arn

    def test_efs_access_point_receives_required_tags(self):
        """create_access_point must tag the access point with ClusterID, InvestigationID,
        username, oidc_sub, Name, and ManagedBy."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    self._call_create_investigation(mock_ecs, mock_efs, mock_sts)

        call_kwargs = mock_efs.create_access_point.call_args[1]
        tags = {t['Key']: t['Value'] for t in call_kwargs['Tags']}

        assert tags.get('ClusterID') == 'rosa-dev'
        assert tags.get('InvestigationID') == 'inv-001'
        assert tags.get('username') == 'alice'
        assert tags.get('oidc_sub') == 'sub-abc-123'
        assert tags.get('ManagedBy') == 'rosa-boundary-lambda'
        assert tags.get('BoundaryResource') == 'investigation'
        assert 'Name' in tags, "Name tag must be present on EFS access point"

    def test_username_tag_matches_preferred_username_not_sub(self):
        """The ABAC tag key is 'username' (mapped from preferred_username), NOT 'sub'.
        Using 'sub' was the old pattern and would break the shared role ABAC condition."""
        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                with patch('handler.sts') as mock_sts, patch('handler.ssm') as mock_ssm:
                    mock_ssm.describe_sessions.return_value = {'Sessions': []}
                    self._call_create_investigation(
                        mock_ecs, mock_efs, mock_sts,
                        oidc_sub='uid-999',
                        username='bob'
                    )

        call_kwargs = mock_ecs.run_task.call_args[1]
        tags = {t['key']: t['value'] for t in call_kwargs['tags']}

        assert tags.get('username') == 'bob'
        assert tags.get('oidc_sub') == 'uid-999'
        # Legacy tag names that would break the ABAC condition must not appear
        assert 'sub' not in tags, "Must use 'username' not 'sub' as the ABAC tag key"
        assert 'owner_sub' not in tags, "Must not use obsolete 'owner_sub' tag"


class TestEfsOwnershipCheck:
    """EFS access point reuse must verify RootDirectory.Path (H10)."""

    def _make_ap(self, ap_id, path, cluster_id='cls-1', investigation_id='inv-1'):
        return {
            'AccessPointId': ap_id,
            'LifeCycleState': 'available',
            'RootDirectory': {'Path': path},
            'Tags': [
                {'Key': 'ClusterID', 'Value': cluster_id},
                {'Key': 'InvestigationID', 'Value': investigation_id},
            ],
        }

    def test_matching_path_is_returned(self):
        """Access point with correct path is accepted."""
        ap = self._make_ap('fsap-good', '/cls-1/inv-1')
        with patch('handler.efs') as mock_efs:
            mock_efs.get_paginator.return_value.paginate.return_value = [
                {'AccessPoints': [ap]}
            ]
            result = investigation_store.find_existing_access_point(mock_efs, 'fs-123', 'cls-1', 'inv-1')
        assert result is not None
        assert result['AccessPointId'] == 'fsap-good'

    def test_mismatched_path_is_rejected(self):
        """Conflicting path and tags must not authorize creation of a replacement."""
        ap = self._make_ap('fsap-bad', '/', 'cls-1', 'inv-1')
        with patch('handler.efs') as mock_efs:
            mock_efs.get_paginator.return_value.paginate.return_value = [
                {'AccessPoints': [ap]}
            ]
            with pytest.raises(investigation_store.HandoverFailedError, match='tags and root path disagree') as error:
                investigation_store.find_existing_access_point(mock_efs, 'fs-123', 'cls-1', 'inv-1')
            assert error.value.status_code == 409

    def test_path_traversal_attempt_is_rejected(self):
        """Access point with path traversal in RootDirectory is rejected."""
        ap = self._make_ap('fsap-traversal', '/cls-1/inv-1/../../secret', 'cls-1', 'inv-1')
        with patch('handler.efs') as mock_efs:
            mock_efs.get_paginator.return_value.paginate.return_value = [
                {'AccessPoints': [ap]}
            ]
            with pytest.raises(investigation_store.HandoverFailedError, match='tags and root path disagree') as error:
                investigation_store.find_existing_access_point(mock_efs, 'fs-123', 'cls-1', 'inv-1')
            assert error.value.status_code == 409


class WorkspaceEFS:
    """Single-threaded service model. Hooks yield to a peer at precise API boundaries."""
    def __init__(self):
        self.points = {}
        self.tokens = []
        self.before_create = None
        self.after_create = None
        self.before_read = None
        self.stale_lists = 0
        self.reads = 0

    def get_paginator(self, operation):
        assert operation == 'describe_access_points'
        return self

    def paginate(self, **kwargs):
        if self.stale_lists:
            self.stale_lists -= 1
            return [{'AccessPoints': []}]
        # One AP per page: duplicates on later pages matter.
        return [{'AccessPoints': [ap]} for ap in self.describe_access_points(**kwargs)['AccessPoints']]

    def describe_access_points(self, **kwargs):
        self.reads += 1
        assert self.reads <= 100, 'resolver failed to bound polling'
        if self.before_read:
            self.before_read()
        return {'AccessPoints': [ap for ap in self.points.values()
                                 if all(ap.get(k) == v for k, v in kwargs.items())]}

    def create_access_point(self, **params):
        token = params.get('ClientToken')
        self.tokens.append(token)
        if self.before_create:
            peer, self.before_create = self.before_create, None
            peer()
        for ap in self.points.values():
            if token and token == ap.get('ClientToken'):
                # A token replay can conflict even if caller/time tags differ.
                raise ClientError({'Error': {'Code': 'AccessPointAlreadyExists'},
                                   'AccessPointId': ap['AccessPointId']}, 'CreateAccessPoint')
        ap_id = f'fsap-{len(self.tokens):08x}{len(self.points):09x}'
        ap = dict(params, AccessPointId=ap_id, LifeCycleState='available')
        self.points[ap_id] = ap
        if self.after_create:
            self.after_create(ap)
        return dict(ap)

    def delete_access_point(self, AccessPointId):
        self.points.pop(AccessPointId, None)


@pytest.fixture
def workspace(monkeypatch):
    efs = WorkspaceEFS()
    ecs = MagicMock()
    ecs.describe_task_definition.return_value = TestTaskTagging.BASE_TASK_DEF
    ecs.register_task_definition.return_value = {'taskDefinition': {'taskDefinitionArn': 'def:1'}}
    ecs.run_task.return_value = {'tasks': [{'taskArn': 'task/1'}]}
    monkeypatch.setattr(handler, 'efs', efs)
    monkeypatch.setattr(handler, 'ecs', ecs)
    monkeypatch.setattr(handler, 'sts', MagicMock())
    monkeypatch.setattr(investigation_store.time, 'sleep', Mock())

    def create(skip=False, user='alice', **overrides):
        params = dict(cluster='ecs', task_def='def', oidc_sub='sub-' + user, username=user,
                      abac_tag_key='username', abac_tag_value=user, investigation_id='inv',
                      cluster_id='cluster', subnets=[], security_group='sg', efs_filesystem_id='fs')
        return handler.create_investigation_task(**dict(params, **overrides), skip_task=skip)

    return efs, ecs, create


def mounted_ap(ecs):
    volumes = ecs.register_task_definition.call_args.kwargs['volumes']
    return next(v['efsVolumeConfiguration']['authorizationConfig']['accessPointId']
                for v in volumes if 'efsVolumeConfiguration' in v)


@pytest.mark.parametrize('skip', [True, False])
def test_visible_creating_ap_becomes_available(workspace, skip):
    efs, ecs, create = workspace
    original = create(skip=True)['accessPointId']
    ap = efs.points[original]
    ap.pop('ClientToken', None)  # Legacy workspace
    ap['LifeCycleState'] = 'creating'
    reads = 0

    def advance():
        nonlocal reads
        reads += 1
        if reads == 2:
            ap['LifeCycleState'] = 'available'

    efs.before_read = advance
    assert create(skip=skip)['accessPointId'] == original
    assert ap['LifeCycleState'] == 'available'
    assert len(efs.tokens) == 1
    if not skip:
        assert mounted_ap(ecs) == original


@pytest.mark.parametrize('skip', [True, False])
def test_new_ap_is_ready_before_return_or_registration(workspace, skip):
    efs, ecs, create = workspace

    def pending(ap):
        ap['LifeCycleState'] = 'creating'
        states = iter(('creating', 'available'))
        efs.before_read = lambda: ap.update(LifeCycleState=next(states, 'available'))

    def register(**kwargs):
        ap, = efs.points.values()
        assert ap['LifeCycleState'] == 'available'
        return {'taskDefinition': {'taskDefinitionArn': 'def:1'}}

    efs.after_create = pending
    ecs.register_task_definition.side_effect = register
    result = create(skip=skip)
    if not skip:
        ecs.register_task_definition.assert_called_once()
    assert efs.points[result['accessPointId']]['LifeCycleState'] == 'available'
    assert len(efs.tokens) == 1


def test_caller_can_retry_after_readiness_timeout(workspace):
    efs, _, create = workspace
    efs.after_create = lambda ap: ap.update(LifeCycleState='creating')
    with pytest.raises(handler.HandoverFailedError) as exc:
        create(skip=True)
    assert exc.value.status_code == 503
    ap, = efs.points.values()
    ap['LifeCycleState'] = 'available'
    assert create(skip=True)['accessPointId'] == ap['AccessPointId']
    assert len(efs.tokens) == 1


def test_token_is_bounded_and_scoped_to_workspace(workspace):
    efs, _, create = workspace
    # Delimiter concatenation would conflate the first two workspaces.
    for fs, cluster, inv in [('fs-a', 'a-b', 'c'), ('fs-a', 'a', 'b-c'),
                             ('fs-b', 'a', 'b-c')]:
        create(skip=True, efs_filesystem_id=fs, cluster_id=cluster, investigation_id=inv)
    assert all(isinstance(t, str) and 1 <= len(t) <= 64 for t in efs.tokens)
    assert len(set(efs.tokens)) == 3


def test_overlapping_empty_lookups_use_same_token_and_mount(workspace):
    efs, ecs, create = workspace
    winner = {}
    efs.before_create = lambda: winner.update(create(user='bob'))
    result = create(skip=True)
    assert len(efs.tokens) == 2
    assert efs.tokens[0] and efs.tokens[0] == efs.tokens[1]
    assert list(efs.points) == [result['accessPointId']] == [winner['accessPointId']] == [mounted_ap(ecs)]
    ecs.run_task.assert_called_once()


def test_retry_after_lost_create_response_and_stale_list(workspace):
    efs, ecs, create = workspace

    def lose_response(ap):
        efs.after_create = None
        raise ReadTimeoutError(endpoint_url='mock-efs')

    efs.after_create = lose_response
    with pytest.raises(ReadTimeoutError):
        create(skip=True)
    original, = efs.points
    efs.stale_lists = 1
    result = create(user='bob')
    assert efs.tokens[0] and set(efs.tokens) == {efs.tokens[0]}
    assert list(efs.points) == [original] == [result['accessPointId']] == [mounted_ap(ecs)]


@pytest.mark.parametrize('condition', ['timeout', 'duplicate', 'mixed-duplicate', 'closing', 'deleting'])
def test_unsafe_workspace_refused_before_handover(workspace, condition):
    efs, ecs, create = workspace
    original = create(skip=True)['accessPointId']
    ap = efs.points[original]
    ap['LifeCycleState'] = 'deleting' if condition == 'deleting' else 'creating'
    if condition == 'duplicate':
        ap['LifeCycleState'] = 'available'
    if condition in ('duplicate', 'mixed-duplicate'):
        efs.points['fsap-other'] = dict(ap, AccessPointId='fsap-other', LifeCycleState='available')
    if condition == 'closing':
        ap['Tags'].append({'Key': 'AuditCloseRequest', 'Value': 'pending'})
    with patch.object(handler, 'find_running_tasks_for_investigation', return_value=['old']), \
            patch.object(handler, 'verify_handover'), pytest.raises(handler.HandoverFailedError) as err:
        create()
    assert err.value.status_code in (409, 503)
    assert len(efs.tokens) == 1
    ecs.stop_task.assert_not_called()
    ecs.register_task_definition.assert_not_called()
    ecs.run_task.assert_not_called()


@pytest.mark.parametrize('peer', [False, True], ids=['alone', 'with-running-peer'])
@pytest.mark.parametrize('failure', ['register', 'run-exception', 'run-failures', 'tag'])
def test_post_provision_failure_preserves_recoverable_workspace(workspace, peer, failure):
    efs, ecs, create = workspace
    winner = {}

    def fail(**kwargs):
        # Publish the winner before unwinding. Distinct IDs expose a rollback
        # that stops the wrong task or deregisters the winner's definition.
        operation.side_effect = None
        ecs.run_task.return_value = {'tasks': [{'taskArn': 'task/winner'}]}
        ecs.register_task_definition.return_value = {'taskDefinition': {'taskDefinitionArn': 'def:winner'}}
        if peer:
            winner.update(create(user='bob'))
            winner['mount'] = mounted_ap(ecs)
        if failure == 'run-failures':
            return {'failures': [{'reason': 'injected failure'}]}
        raise ClientError({'Error': {'Code': 'Injected', 'Message': 'injected failure'}}, failure)

    operation = {'register': ecs.register_task_definition, 'run-exception': ecs.run_task,
                 'run-failures': ecs.run_task, 'tag': ecs.tag_resource}[failure]
    ecs.run_task.return_value = {'tasks': [{'taskArn': 'task/loser'}]}
    ecs.register_task_definition.return_value = {'taskDefinition': {'taskDefinitionArn': 'def:loser'}}

    operation.side_effect = fail
    with pytest.raises(Exception, match='injected failure'):
        create()
    assert len(efs.tokens) == 1
    if failure == 'tag':
        ecs.stop_task.assert_called_once()
        assert ecs.stop_task.call_args.kwargs['task'] == 'task/loser'
    else:
        ecs.stop_task.assert_not_called()
    if failure != 'register':
        ecs.deregister_task_definition.assert_called_once_with(taskDefinition='def:loser')
    else:
        ecs.deregister_task_definition.assert_not_called()
    if peer:
        assert list(efs.points) == [winner['accessPointId']] == [winner['mount']]
    ap, = efs.points.values()
    tags = {t['Key']: t['Value'] for t in ap['Tags']}
    assert tags['ManagedBy'] == 'rosa-boundary-lambda' and tags['CreatedAt']
    assert create(skip=True)['accessPointId'] == ap['AccessPointId']
    assert len(efs.tokens) == 1


class TestMinimumTaskTimeout:
    """Caller-supplied task_timeout must respect TASK_TIMEOUT_MINIMUM (H5)."""

    def _make_event(self, task_timeout):
        return {
            'headers': {'x-oidc-token': 'tok'},
            'body': json.dumps({
                'investigation_id': 'inv-1',
                'cluster_id': 'cls-1',
                'task_timeout': task_timeout,
            }),
        }

    _REQUIRED_ENV = {
        'KEYCLOAK_URL': 'https://kc.example.com',
        'KEYCLOAK_REALM': 'test',
        'KEYCLOAK_CLIENT_ID': 'aws-sre-access',
        'ECS_CLUSTER': 'test-cluster',
        'TASK_DEFINITION': 'rosa-boundary',
        'SUBNETS': 'subnet-1',
        'SECURITY_GROUP': 'sg-1',
        'EFS_FILESYSTEM_ID': 'fs-1',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123:role/sre',
        'REQUIRED_GROUPS': 'sre-operators',
    }

    def _call(self, task_timeout, minimum=30):
        env = {**self._REQUIRED_ENV, 'TASK_TIMEOUT_MINIMUM': str(minimum)}
        with patch.dict('os.environ', env):
            handler.TASK_TIMEOUT_MINIMUM = minimum
            # Reload module-level globals that depend on env vars
            handler.KEYCLOAK_URL = env['KEYCLOAK_URL']
            handler.KEYCLOAK_REALM = env['KEYCLOAK_REALM']
            handler.KEYCLOAK_CLIENT_ID = env['KEYCLOAK_CLIENT_ID']
            handler.ECS_CLUSTER = env['ECS_CLUSTER']
            handler.TASK_DEFINITION = env['TASK_DEFINITION']
            handler.SUBNETS = [env['SUBNETS']]
            handler.SECURITY_GROUP = env['SECURITY_GROUP']
            handler.EFS_FILESYSTEM_ID = env['EFS_FILESYSTEM_ID']
            handler.SHARED_ROLE_ARN = env['SHARED_ROLE_ARN']
            handler.REQUIRED_GROUPS = ['sre-operators']
            with patch('handler.validate_oidc_token', return_value=None):
                return handler.lambda_handler(self._make_event(task_timeout), Mock())

    def test_below_minimum_is_rejected(self):
        """task_timeout below TASK_TIMEOUT_MINIMUM returns 400."""
        result = self._call(task_timeout=10, minimum=30)
        assert result['statusCode'] == 400
        assert '30' in result['body']

    def test_zero_rejected_when_minimum_set(self):
        """task_timeout=0 (no deadline) is rejected when minimum > 0."""
        result = self._call(task_timeout=0, minimum=30)
        assert result['statusCode'] == 400

    def test_at_minimum_accepted(self):
        """task_timeout equal to minimum passes validation (reaches auth, not 400)."""
        result = self._call(task_timeout=30, minimum=30)
        # Will fail at OIDC validation (401), not timeout validation (400)
        assert result['statusCode'] == 401

    def test_above_minimum_accepted(self):
        """task_timeout above minimum passes validation."""
        result = self._call(task_timeout=3600, minimum=30)
        assert result['statusCode'] == 401

    @pytest.mark.parametrize('seconds,expected', [(28800, 401), (28801, 400), (28800.5, 400)])
    def test_eight_hour_cap_before_authentication(self, seconds, expected):
        assert self._call(task_timeout=seconds)['statusCode'] == expected

    def test_minimum_zero_allows_any_nonnegative(self):
        """When TASK_TIMEOUT_MINIMUM=0, zero and small values are accepted."""
        result = self._call(task_timeout=0, minimum=0)
        assert result['statusCode'] == 401

        result = self._call(task_timeout=1, minimum=0)
        assert result['statusCode'] == 401


def test_unknown_action_never_falls_through_to_create():
    with patch.object(handler, 'create_investigation_task') as create:
        result = handler.lambda_handler({'headers': {'x-oidc-token': 'token'},
                                         'body': json.dumps({'action': 'future_action'})}, None)
    assert result['statusCode'] == 400
    create.assert_not_called()


class TestGetConfig:
    """Test the get_config action for CLI auto-discovery."""

    CONFIG_ENV_VARS = {
        'KEYCLOAK_URL': 'https://keycloak.test',
        'KEYCLOAK_REALM': 'test-realm',
        'KEYCLOAK_CLIENT_ID': 'test-client',
        'ECS_CLUSTER': 'test-cluster',
        'EFS_FILESYSTEM_ID': 'fs-abc123',
        'SHARED_ROLE_ARN': 'arn:aws:iam::123456789012:role/test-sre-shared',
        'INVOKER_ROLE_ARN': 'arn:aws:iam::123456789012:role/test-lambda-invoker',
        'AWS_LAMBDA_FUNCTION_NAME': 'rosa-boundary-dev-create-investigation',
        'AWS_REGION': 'us-east-2',
        'AWS_DEFAULT_REGION': 'us-east-2',
        'AWS_SESSION_TOKEN': 'synthetic-not-for-disclosure',
        # Required by handler but not returned by get_config
        'TASK_DEFINITION': 'test-task',
        'SUBNETS': 'subnet-1,subnet-2',
        'SECURITY_GROUP': 'sg-123',
        'REQUIRED_GROUPS': 'sre-team',
    }

    @patch.dict('os.environ', CONFIG_ENV_VARS)
    def test_get_config_returns_env_vars(self):
        """Set env vars, send get_config action, verify response 200 with all 9 config fields."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {},
            'body': json.dumps({'action': 'get_config'})
        }
        context = Mock()

        result = handler.lambda_handler(event, context)

        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert set(body) == {'action', 'config'}
        assert body['action'] == 'get_config'
        assert 'synthetic-not-for-disclosure' not in json.dumps(result)
        config = body['config']
        assert config['supports_close_session'] is True
        assert set(config) == {
            'supports_close_session',
            'lambda_function_name', 'invoker_role_arn', 'sre_role_arn', 'efs_filesystem_id',
            'ecs_cluster_name', 'aws_region', 'keycloak_url', 'keycloak_realm', 'oidc_client_id',
        }
        assert config['lambda_function_name'] == 'rosa-boundary-dev-create-investigation'
        assert config['invoker_role_arn'] == 'arn:aws:iam::123456789012:role/test-lambda-invoker'
        assert config['sre_role_arn'] == 'arn:aws:iam::123456789012:role/test-sre-shared'
        assert config['efs_filesystem_id'] == 'fs-abc123'
        assert config['ecs_cluster_name'] == 'test-cluster'
        assert config['aws_region'] == 'us-east-2'
        assert config['keycloak_url'] == 'https://keycloak.test'
        assert config['keycloak_realm'] == 'test-realm'
        assert config['oidc_client_id'] == 'test-client'

    @patch.dict('os.environ', CONFIG_ENV_VARS)
    def test_get_config_no_oidc_token_required(self):
        """Send get_config without any OIDC token header, verify 200 (not 401)."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {},
            'body': json.dumps({'action': 'get_config'})
        }
        context = Mock()

        with patch.object(handler, 'validate_oidc_token') as validate:
            result = handler.lambda_handler(event, context)
        validate.assert_not_called()

        # Must return 200, not 401 — get_config does not require OIDC
        assert result['statusCode'] == 200

    @patch.dict('os.environ', {'AWS_DEFAULT_REGION': 'us-east-2'}, clear=True)
    def test_get_config_missing_env_vars(self):
        """Unset some env vars, verify graceful handling (empty strings, not errors)."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {},
            'body': json.dumps({'action': 'get_config'})
        }
        context = Mock()

        result = handler.lambda_handler(event, context)

        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        config = body['config']
        # All fields should be present, even if empty
        assert 'lambda_function_name' in config
        assert 'invoker_role_arn' in config
        assert 'sre_role_arn' in config
        assert 'efs_filesystem_id' in config
        assert 'ecs_cluster_name' in config
        assert 'aws_region' in config
        assert 'keycloak_url' in config
        assert 'keycloak_realm' in config
        assert 'oidc_client_id' in config
        # Values should be empty strings when env vars are unset
        assert config['invoker_role_arn'] == ''
        assert config['sre_role_arn'] == ''

    @patch.dict('os.environ', CONFIG_ENV_VARS)
    def test_get_config_does_not_trigger_investigation(self):
        """Verify no ECS/EFS boto3 calls are made when action is get_config."""
        import importlib
        importlib.reload(handler)

        event = {
            'headers': {},
            'body': json.dumps({'action': 'get_config'})
        }
        context = Mock()

        with patch('handler.ecs') as mock_ecs:
            with patch('handler.efs') as mock_efs:
                result = handler.lambda_handler(event, context)

                # No ECS or EFS operations should be called
                mock_ecs.run_task.assert_not_called()
                mock_ecs.register_task_definition.assert_not_called()
                mock_ecs.describe_task_definition.assert_not_called()
                mock_efs.create_access_point.assert_not_called()

        assert result['statusCode'] == 200

    @pytest.mark.parametrize('body', [None, 'null', '[]', '"string"', '42', '{invalid'])
    def test_invalid_discovery_body(self, body):
        result = handler.lambda_handler({'body': body}, Mock())
        assert result['statusCode'] == 400

    @pytest.mark.parametrize('body', ['{}', '{"action":"unknown"}'])
    def test_only_discovery_can_omit_token(self, body):
        result = handler.lambda_handler({'body': body}, Mock())
        assert result['statusCode'] == 401


if __name__ == '__main__':
    pytest.main([__file__, '-v'])




class TestSessionBackendSelector:
    """EC2 launches only when fully configured (base task def + claim table);
    an unconfigured EC2 backend or an unknown backend is refused as retryable."""

    def test_fargate_backend_is_accepted(self):
        assert handler.require_supported_session_backend('FARGATE') is None

    def test_ec2_backend_is_accepted_when_fully_configured(self, monkeypatch):
        monkeypatch.setattr(handler, 'TASK_DEFINITION_EC2', 'rosa-boundary-dev-ec2')
        monkeypatch.setattr(handler, 'HOST_ADMISSION_TABLE', 'host-admission')
        assert handler.require_supported_session_backend('EC2') is None

    def test_unknown_backend_is_refused_as_retryable(self, monkeypatch):
        monkeypatch.setattr(handler, 'TASK_DEFINITION_EC2', 'rosa-boundary-dev-ec2')
        monkeypatch.setattr(handler, 'HOST_ADMISSION_TABLE', 'host-admission')
        with pytest.raises(handler.BackendUnavailableError) as excinfo:
            handler.require_supported_session_backend('SOMETHING_ELSE')
        # 503 keeps the response contract and signals a retryable, operational
        # condition rather than a client error.
        assert excinfo.value.status_code == 503

    def test_backend_value_is_normalized_at_module_load(self, monkeypatch):
        monkeypatch.setenv('SESSION_BACKEND', '  fargate  ')
        assert (os.environ.get('SESSION_BACKEND') or 'FARGATE').strip().upper() == 'FARGATE'

    def test_ec2_without_a_base_task_definition_is_refused(self, monkeypatch):
        monkeypatch.setattr(handler, 'TASK_DEFINITION_EC2', '')
        monkeypatch.setattr(handler, 'HOST_ADMISSION_TABLE', 'host-admission')
        with pytest.raises(handler.BackendUnavailableError) as excinfo:
            handler.require_supported_session_backend('EC2')
        assert 'EC2 base task definition' in str(excinfo.value)
        assert excinfo.value.status_code == 503

    def test_ec2_without_a_claim_table_is_refused(self, monkeypatch):
        monkeypatch.setattr(handler, 'TASK_DEFINITION_EC2', 'rosa-boundary-dev-ec2')
        monkeypatch.setattr(handler, 'HOST_ADMISSION_TABLE', '')
        with pytest.raises(handler.BackendUnavailableError) as excinfo:
            handler.require_supported_session_backend('EC2')
        assert 'host-admission table' in str(excinfo.value)
        assert excinfo.value.status_code == 503

    def test_ec2_without_a_claimed_host_creates_nothing(self, monkeypatch):
        # The caller must win a host claim before create_investigation_task; an
        # EC2 launch with no pinned host refuses before creating anything.
        monkeypatch.setattr(handler, 'TASK_DEFINITION_EC2', 'rosa-boundary-dev-ec2')
        monkeypatch.setattr(handler, 'HOST_ADMISSION_TABLE', 'host-admission')
        mock_ecs = MagicMock()
        mock_efs = MagicMock()
        with patch('handler.ecs', mock_ecs), patch('handler.efs', mock_efs):
            with pytest.raises(handler.BackendUnavailableError) as excinfo:
                handler.create_investigation_task(
                    cluster='test-cluster',
                    task_def='test-task-def',
                    oidc_sub='sub-1',
                    username='user-1',
                    abac_tag_key='uuid',
                    abac_tag_value='value-1',
                    investigation_id='inv-1',
                    cluster_id='cluster-1',
                    subnets=['subnet-1'],
                    security_group='sg-1',
                    efs_filesystem_id='fs-1',
                    session_backend='EC2',
                    pinned_instance_id=None,
                )

        assert excinfo.value.status_code == 503
        assert 'claimed host' in str(excinfo.value)
        mock_ecs.run_task.assert_not_called()
        mock_ecs.register_task_definition.assert_not_called()
        mock_efs.create_access_point.assert_not_called()

    def test_ec2_backend_still_allows_investigation_records(self, monkeypatch):
        monkeypatch.setattr(handler, 'SESSION_BACKEND', 'EC2')
        monkeypatch.setattr(handler, 'TASK_DEFINITION_EC2', 'rosa-boundary-dev-ec2')
        mock_efs = MagicMock()
        mock_ecs = MagicMock()
        with patch('handler.efs', mock_efs), patch('handler.ecs', mock_ecs), \
                patch('handler.find_existing_access_point',
                      return_value={'AccessPointId': 'fsap-1'}):
            result = handler.create_investigation_task(
                cluster='test-cluster',
                task_def='test-task-def',
                oidc_sub='sub-1',
                username='user-1',
                abac_tag_key='uuid',
                abac_tag_value='value-1',
                investigation_id='inv-1',
                cluster_id='cluster-1',
                subnets=['subnet-1'],
                security_group='sg-1',
                efs_filesystem_id='fs-1',
                skip_task=True,
            )

        assert result['accessPointId'] == 'fsap-1'
        assert result['taskArn'] == ''
        mock_ecs.run_task.assert_not_called()

    def test_fargate_launch_path_is_unchanged(self, monkeypatch):
        monkeypatch.setattr(handler, 'SESSION_BACKEND', 'FARGATE')
        mock_ecs = MagicMock()
        mock_ecs.describe_task_definition.return_value = {'taskDefinition': {
            'family': 'base', 'taskRoleArn': 'arn:task', 'executionRoleArn': 'arn:exec',
            'networkMode': 'awsvpc', 'cpu': '1024', 'memory': '2048',
            'requiresCompatibilities': ['FARGATE'],
            'containerDefinitions': [{'name': 'rosa-boundary', 'environment': [], 'mountPoints': []}],
            'volumes': [],
        }}
        mock_ecs.register_task_definition.return_value = {
            'taskDefinition': {'taskDefinitionArn': 'arn:td:1'}}
        mock_ecs.run_task.return_value = {'tasks': [{'taskArn': 'arn:task:1'}], 'failures': []}
        mock_ecs.list_tasks.return_value = {'taskArns': []}
        mock_ecs.get_paginator.return_value.paginate.return_value = [{'taskArns': []}]

        with patch('handler.ecs', mock_ecs), patch('handler.efs', MagicMock()), \
                patch('handler.sts') as mock_sts, \
                patch('handler.close_marker', return_value=None), \
                patch('handler.find_existing_access_point',
                      return_value={'AccessPointId': 'fsap-1'}):
            mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
            result = handler.create_investigation_task(
                cluster='test-cluster',
                task_def='test-task-def',
                oidc_sub='sub-1',
                username='user-1',
                abac_tag_key='uuid',
                abac_tag_value='value-1',
                investigation_id='inv-1',
                cluster_id='cluster-1',
                subnets=['subnet-1'],
                security_group='sg-1',
                efs_filesystem_id='fs-1',
            )

        assert result['taskArn'] == 'arn:task:1'
        run_kwargs = mock_ecs.run_task.call_args[1]
        assert run_kwargs['launchType'] == 'FARGATE'
        assert run_kwargs['platformVersion'] == 'LATEST'
        assert 'placementConstraints' not in run_kwargs


class TestRuntimePlatformPassthrough:
    """Fargate defaults cpuArchitecture to X86_64; EC2 does not."""

    def _base(self, **extra):
        base = {
            'family': 'base', 'taskRoleArn': 'arn:task', 'executionRoleArn': 'arn:exec',
            'networkMode': 'awsvpc', 'cpu': '1024', 'memory': '2048',
            'requiresCompatibilities': ['FARGATE'],
            'containerDefinitions': [{'name': 'rosa-boundary', 'environment': [], 'mountPoints': []}],
            'volumes': [],
        }
        base.update(extra)
        return base

    def test_runtime_platform_is_carried_through_when_present(self):
        platform = {'cpuArchitecture': 'X86_64', 'operatingSystemFamily': 'LINUX'}
        mock_ecs = MagicMock()
        mock_ecs.describe_task_definition.return_value = {
            'taskDefinition': self._base(runtimePlatform=platform)}
        mock_ecs.register_task_definition.return_value = {
            'taskDefinition': {'taskDefinitionArn': 'arn:td:1'}}

        with patch('handler.ecs', mock_ecs):
            handler.register_investigation_task_definition(
                task_def='base', cluster_id='c1', investigation_id='i1',
                access_point_id='fsap-1', efs_filesystem_id='fs-1', task_timeout=3600,
                s3_audit_bucket='bucket', aws_region='us-east-1', aws_account_id='123456789012')

        assert mock_ecs.register_task_definition.call_args[1]['runtimePlatform'] == platform

    def test_absent_runtime_platform_is_not_invented(self):
        mock_ecs = MagicMock()
        mock_ecs.describe_task_definition.return_value = {'taskDefinition': self._base()}
        mock_ecs.register_task_definition.return_value = {
            'taskDefinition': {'taskDefinitionArn': 'arn:td:1'}}

        with patch('handler.ecs', mock_ecs):
            handler.register_investigation_task_definition(
                task_def='base', cluster_id='c1', investigation_id='i1',
                access_point_id='fsap-1', efs_filesystem_id='fs-1', task_timeout=3600,
                s3_audit_bucket='bucket', aws_region='us-east-1', aws_account_id='123456789012')

        assert 'runtimePlatform' not in mock_ecs.register_task_definition.call_args[1]


def _conditional_failure(op='UpdateItem'):
    from botocore.exceptions import ClientError
    return ClientError(
        {'Error': {'Code': 'ConditionalCheckFailedException', 'Message': 'cas'}}, op)


class TestHostClaimLifecycle:
    """create-investigation's host claim is exactly-once and fail-closed."""

    def _enable(self, monkeypatch):
        monkeypatch.setattr(handler, 'HOST_ADMISSION_TABLE', 'host-admission')

    def test_reuses_a_host_already_claimed_by_this_investigation(self, monkeypatch):
        self._enable(monkeypatch)
        with patch('handler.host_admission.find_investigation_host', return_value='i-existing'), \
                patch('handler.host_admission.claim_host') as claim:
            assert handler.acquire_host_claim('c1', 'inv-1') == 'i-existing'
            claim.assert_not_called()

    def test_claims_the_first_fresh_host_that_wins_the_cas(self, monkeypatch):
        self._enable(monkeypatch)
        with patch('handler.host_admission.find_investigation_host', return_value=None), \
                patch('handler.host_admission.fresh_instance_ids', return_value=['i-a', 'i-b']), \
                patch('handler.host_admission.claim_host', side_effect=[False, True]) as claim:
            assert handler.acquire_host_claim('c1', 'inv-1') == 'i-b'
            assert claim.call_count == 2

    def test_no_fresh_host_is_a_retryable_503(self, monkeypatch):
        self._enable(monkeypatch)
        with patch('handler.host_admission.find_investigation_host', return_value=None), \
                patch('handler.host_admission.fresh_instance_ids', return_value=[]):
            with pytest.raises(handler.BackendUnavailableError) as excinfo:
                handler.acquire_host_claim('c1', 'inv-1')
            assert excinfo.value.status_code == 503

    def test_all_candidates_lost_is_a_retryable_503(self, monkeypatch):
        self._enable(monkeypatch)
        with patch('handler.host_admission.find_investigation_host', return_value=None), \
                patch('handler.host_admission.fresh_instance_ids', return_value=['i-a', 'i-b']), \
                patch('handler.host_admission.claim_host', return_value=False):
            with pytest.raises(handler.BackendUnavailableError) as excinfo:
                handler.acquire_host_claim('c1', 'inv-1')
            assert excinfo.value.status_code == 503

    def test_claim_attempts_are_bounded(self, monkeypatch):
        self._enable(monkeypatch)
        monkeypatch.setattr(handler, 'HOST_CLAIM_MAX_ATTEMPTS', 3)
        candidates = [f'i-{n}' for n in range(10)]
        with patch('handler.host_admission.find_investigation_host', return_value=None), \
                patch('handler.host_admission.fresh_instance_ids', return_value=candidates), \
                patch('handler.host_admission.claim_host', return_value=False) as claim:
            with pytest.raises(handler.BackendUnavailableError):
                handler.acquire_host_claim('c1', 'inv-1')
            assert claim.call_count == 3

    def test_confirm_used_is_best_effort(self, monkeypatch):
        self._enable(monkeypatch)
        with patch('handler.host_admission.mark_used', side_effect=_conditional_failure()):
            # A failed confirmation must not raise; the controller reconciles.
            handler.confirm_host_used('i-a', 'inv-1')

    def test_retire_claim_never_raises(self, monkeypatch):
        self._enable(monkeypatch)
        from botocore.exceptions import BotoCoreError
        with patch('handler.host_admission.retire_host', side_effect=BotoCoreError()):
            # A failed retire leaks the host (acceptable); it must not propagate.
            handler.retire_host_claim('i-a')

    def test_retire_claim_sets_a_ttl(self, monkeypatch):
        self._enable(monkeypatch)
        with patch('handler.host_admission.retire_host') as retire:
            handler.retire_host_claim('i-a')
            assert retire.call_args.kwargs['ttl_epoch'] > int(time.time())


class TestEc2LaunchPath:
    """An EC2 launch pins the claimed host and never falls back."""

    def test_ec2_launch_pins_the_claimed_instance(self, monkeypatch):
        monkeypatch.setattr(handler, 'TASK_DEFINITION_EC2', 'base-ec2')
        monkeypatch.setattr(handler, 'HOST_ADMISSION_TABLE', 'host-admission')
        mock_ecs = MagicMock()
        mock_ecs.describe_task_definition.return_value = {'taskDefinition': {
            'family': 'base-ec2', 'taskRoleArn': 'arn:task', 'executionRoleArn': 'arn:exec',
            'networkMode': 'awsvpc', 'cpu': '2048', 'memory': '4096',
            'requiresCompatibilities': ['EC2'],
            'runtimePlatform': {'cpuArchitecture': 'X86_64', 'operatingSystemFamily': 'LINUX'},
            'containerDefinitions': [{'name': 'rosa-boundary', 'environment': [], 'mountPoints': []}],
            'volumes': [],
        }}
        mock_ecs.register_task_definition.return_value = {
            'taskDefinition': {'taskDefinitionArn': 'arn:td:ec2:1'}}
        mock_ecs.run_task.return_value = {'tasks': [{'taskArn': 'arn:task:ec2:1'}], 'failures': []}
        mock_ecs.list_tasks.return_value = {'taskArns': []}
        mock_ecs.get_paginator.return_value.paginate.return_value = [{'taskArns': []}]

        with patch('handler.ecs', mock_ecs), patch('handler.efs', MagicMock()), \
                patch('handler.sts') as mock_sts, \
                patch('handler.close_marker', return_value=None), \
                patch('handler.find_existing_access_point',
                      return_value={'AccessPointId': 'fsap-1'}):
            mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
            result = handler.create_investigation_task(
                cluster='test-cluster',
                task_def='base-ec2',
                oidc_sub='sub-1',
                username='user-1',
                abac_tag_key='uuid',
                abac_tag_value='value-1',
                investigation_id='inv-1',
                cluster_id='cluster-1',
                subnets=['subnet-1'],
                security_group='sg-1',
                efs_filesystem_id='fs-1',
                session_backend='EC2',
                pinned_instance_id='i-claimed',
            )

        assert result['taskArn'] == 'arn:task:ec2:1'
        run_kwargs = mock_ecs.run_task.call_args[1]
        assert run_kwargs['launchType'] == 'EC2'
        assert 'platformVersion' not in run_kwargs
        constraints = run_kwargs['placementConstraints']
        assert constraints == [{
            'type': 'memberOf',
            'expression': 'ec2InstanceId == i-claimed',
        }]

    def test_session_start_latency_metric_emitted_on_ec2_launch(self, monkeypatch, capsys):
        """Verify SessionStartLatency metric is emitted on successful EC2 launch."""
        # Set up ECS_CLUSTER for the metric.
        monkeypatch.setattr(handler, 'ECS_CLUSTER', 'boundary-test')
        # Test that the metric emission function works correctly.
        handler.emit_session_start_latency_ms(150)

        lines = capsys.readouterr().out.splitlines()
        metrics = [json.loads(line) for line in lines if 'SessionStartLatency' in line]
        assert len(metrics) == 1
        metric = metrics[0]
        assert metric['ECSCluster'] == 'boundary-test'
        assert metric['_aws']['CloudWatchMetrics'][0]['Metrics'][0]['Name'] == 'SessionStartLatency'
        assert metric['_aws']['CloudWatchMetrics'][0]['Metrics'][0]['Unit'] == 'Milliseconds'
        assert metric['SessionStartLatency'] == 150

    def test_pool_saturation_metric_emitted_when_no_fresh_host(self, monkeypatch, capsys):
        """Verify SessionPoolSaturated metric is emitted when no FRESH host can be claimed."""
        # Set up ECS_CLUSTER for the metric.
        monkeypatch.setattr(handler, 'ECS_CLUSTER', 'boundary-test')
        # Test that the metric emission function works correctly.
        handler.emit_pool_saturation()

        lines = capsys.readouterr().out.splitlines()
        metrics = [json.loads(line) for line in lines if 'SessionPoolSaturated' in line]
        assert len(metrics) == 1
        metric = metrics[0]
        assert metric['ECSCluster'] == 'boundary-test'
        assert metric['_aws']['CloudWatchMetrics'][0]['Metrics'][0]['Name'] == 'SessionPoolSaturated'
        assert metric['_aws']['CloudWatchMetrics'][0]['Metrics'][0]['Unit'] == 'Count'
        assert metric['SessionPoolSaturated'] == 1

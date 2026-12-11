"""Direct SDK invocations and Function URLs share a proxy response, not an HTTP router."""

import json
from unittest.mock import patch

import pytest

with patch('boto3.client'):
    import handler


@pytest.mark.parametrize('transport', [
    pytest.param({}, id='cli-invoke'),
    pytest.param({'version': '2.0', 'routeKey': '$default', 'rawPath': '/',
                  'requestContext': {'http': {'method': 'POST', 'path': '/'}}}, id='function-url'),
])
@pytest.mark.parametrize(('body', 'status', 'field', 'expected'), [
    ('{"action":"get_config"}', 200, 'action', 'get_config'),
    ('{"action":"close_status"}', 401, 'error', 'Missing OIDC token. Provide X-OIDC-Token header.'),
    ('null', 400, 'error', 'Request body must be a JSON object'),
    ('{', 400, 'error', 'Invalid JSON in request body'),
])
def test_proxy_contract(transport, body, status, field, expected):
    response = handler.lambda_handler({**transport, 'headers': {}, 'body': body}, None)
    assert response['statusCode'] == status
    assert response['headers']['Content-Type'] == 'application/json'
    assert json.loads(response['body'])[field] == expected
